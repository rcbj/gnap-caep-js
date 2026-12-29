import { CacheStore } from './cache.js';
import { GNAPClientError, GNAPError } from './errors.js';
import { GrantSet } from './grant-set.js';
import { MemoryTokenStore } from './stores.js';
import { Emitter, withLock } from './util.js';

const MAX_TIMEOUT_MS = 2 ** 31 - 1;

/** GNAP errors that say a token can never be rotated again: the grant is gone. */
const FATAL_ROTATION_ERRORS = ['invalid_rotation', 'invalid_continuation', 'invalid_client', 'request_denied'];

/**
 * Caches GrantSets per key (typically one per signed-in person) and keeps their access tokens fresh by
 * GNAP token rotation (RFC 9635 section 6.1).
 *
 * - `getTokenSet(key)` always returns a token valid for at least `refreshSkewSec`, rotating on demand.
 * - With `autoRefresh` (default), a timer rotates each token `refreshSkewSec` before it expires.
 * - Concurrent rotations for the same key are coalesced into one request; across tabs sharing a store, a
 *   rotation holds a Web Lock and reuses the token another tab has just obtained, so a management token
 *   is never presented twice. The new grant is written back by compare-and-set against the entry the
 *   rotation started from, so a grant deleted meanwhile (signed out, revoked) is never written back.
 * - Every entry is kept through a `CacheStore`: encrypted, at a slot named by an HMAC of the key, and
 *   checked against `idleTimeout` and `absoluteLifetime` when read (docs/token-cache.md).
 *
 * Events:
 *   "rotated"         (key, grantSet)  — a new access token obtained by rotation
 *   "rotation_error"  (key, error)     — rotation failed (tokens are dropped when the grant is gone)
 *   "expired"         (key)            — tokens for key could not be renewed and were removed
 *   "removed"         (key)            — tokens deleted via delete()
 */
export class TokenManager extends Emitter {
  #client;
  /** @type {CacheStore} */
  #store;
  #timers = new Map();
  #wanted = new Set();
  #inflight = new Map();
  #opts;

  /**
   * @param {import('./gnap-client.js').GNAPClient} client
   * @param {{ store?: import('./stores.js').TokenStore|CacheStore, refreshSkewSec?: number, autoRefresh?: boolean,
   *   minRefreshDelayMs?: number, retryDelayMs?: number,
   *   cacheKeyProvider?: import('./cache.js').CacheKeyProvider, idleTimeout?: number, absoluteLifetime?: number,
   *   namespace?: string }} [opts]
   *   `cacheKeyProvider`: the keys an application-supplied store is encrypted with (the library's own stores
   *   bring theirs). `idleTimeout` (default 24 h) and `absoluteLifetime` (default 30 days) are milliseconds,
   *   `0` turning that one off. `namespace` (default "gnap-caep-client:tokens") binds the entries to this cache.
   */
  constructor(client, { store = new MemoryTokenStore(), refreshSkewSec = 60, autoRefresh = true, minRefreshDelayMs = 1000, retryDelayMs = 5000,
    cacheKeyProvider, idleTimeout, absoluteLifetime, namespace = 'gnap-caep-client:tokens' } = {}) {
    super();
    this.#client = client;
    this.#store = store instanceof CacheStore ? store : new CacheStore(store, { cacheKeyProvider, idleTimeout, absoluteLifetime, namespace });
    this.#opts = { refreshSkewSec, autoRefresh, minRefreshDelayMs, retryDelayMs };
  }

  /** The cache this manager keeps its grants in. */
  get cache() { return this.#store; }

  /**
   * Stores a grant for a key and (unless `schedule: false`) schedules its proactive rotation.
   * @param {string} key
   * @param {GrantSet|object} grantSet
   * @param {{ schedule?: boolean }} [opts]
   * @returns {Promise<GrantSet>}
   */
  async set(key, grantSet, { schedule = true } = {}) {
    const ts = GrantSet.from(grantSet);
    await this.#store.set(key, ts.serialize());
    if (schedule) this.#wanted.add(key);
    else this.unschedule(key);
    this.#schedule(key, ts);
    return ts;
  }

  /**
   * Schedules the proactive rotation of the token already stored for key.
   * @param {string} key
   * @returns {Promise<void>}
   */
  async schedule(key) {
    this.#wanted.add(key);
    const ts = await this.get(key);
    if (ts) this.#schedule(key, ts);
  }

  /**
   * Stops rotating key's token in the background; it stays stored.
   * @param {string} key
   */
  unschedule(key) {
    this.#wanted.delete(key);
    clearTimeout(this.#timers.get(key));
    this.#timers.delete(key);
  }

  /**
   * @param {string} key
   * @returns {Promise<GrantSet|undefined>} The cached grant (possibly expired) for key.
   */
  async get(key) {
    return (await this.#entry(key))?.ts;
  }

  /** The cached entry for key; an entry past its lifetime is deleted and "expired" emitted. */
  async #entry(key) {
    const e = await this.#store.read(key);
    if (!e) return undefined;
    if (!('value' in e)) {
      this.unschedule(key);
      this.emit('expired', key);
      return undefined;
    }
    return { ts: GrantSet.from(e.value), version: e.version, createdAt: e.createdAt };
  }

  /**
   * Rotates key's access token now. Concurrent calls share a single request.
   * @param {string} key
   * @returns {Promise<GrantSet>}
   */
  rotate(key) {
    return this.#rotate(key);
  }

  /**
   * `seen`: the grant the caller decided to rotate. When another rotation has replaced it by the time the
   * lock is held, that one's token is used rather than rotating a second time.
   */
  #rotate(key, seen) {
    const existing = this.#inflight.get(key);
    if (existing) return existing;
    const p = (async () => {
      const before = seen ?? await this.get(key);
      if (!before) throw new GNAPClientError(`No tokens cached for ${key}`, { code: 'no_tokens' });
      try {
        return await withLock(rotationLock(key), async () => {
          // Another tab sharing the store may have rotated while this one waited for the lock.
          let entry = await this.#entry(key);
          if (!entry) throw new GNAPClientError(`Tokens for ${key} were removed`, { code: 'no_tokens' });
          const current = entry.ts;
          if (current.access_token !== before.access_token && !current.isExpired(this.#opts.refreshSkewSec)) {
            this.#schedule(key, current);
            return current;
          }
          let next;
          try {
            next = await this.#client.rotate(current);
          } catch (err) {
            // The AS refused the token just sent: if another process sharing the store rotated it first,
            // its token is the one to use; otherwise the grant is gone (and dropped below).
            if (err instanceof GNAPError && err.error === 'invalid_rotation') {
              const again = await this.#entry(key);
              if (again && again.ts.access_token !== current.access_token && !again.ts.isExpired()) {
                this.#schedule(key, again.ts);
                return again.ts;
              }
            }
            throw err;
          }
          // Written back only over the entry the rotation started from. Deleted meanwhile (signed out, or
          // revoked by a security event, in any tab): the new token is revoked rather than left valid at the
          // AS, and the entry stays deleted.
          for (let attempt = 0; ; attempt++) {
            if (await this.#store.compareAndSet(key, entry, next.serialize())) break;
            const now = await this.#entry(key);
            if (!now || now.ts.access_token !== current.access_token || attempt >= 4) {
              await this.#client.revokeToken(next).catch(() => {});
              if (now && now.ts.access_token !== current.access_token) {
                // Somebody wrote a newer grant (a new sign-in): it wins.
                this.#schedule(key, now.ts);
                return now.ts;
              }
              throw new GNAPClientError(`Tokens for ${key} were removed during rotation`, { code: 'no_tokens' });
            }
            entry = now; // only its lastUsedAt moved
          }
          this.#schedule(key, next);
          this.emit('rotated', key, next);
          return next;
        });
      } catch (err) {
        this.emit('rotation_error', key, err);
        if (err instanceof GNAPError && FATAL_ROTATION_ERRORS.includes(err.error)) await this.#drop(key, 'expired');
        throw err;
      }
    })().finally(() => this.#inflight.delete(key));
    this.#inflight.set(key, p);
    return p;
  }

  /**
   * Removes the grant for key, optionally revoking it at the AS: the whole grant (section 5.4), or with
   * `revoke: 'token'` only its access token (section 6.2).
   * @param {string} key
   * @param {{ revoke?: boolean|'grant'|'token' }} [opts]
   * @returns {Promise<GrantSet|undefined>}
   */
  async delete(key, { revoke = false } = {}) {
    // Under the rotation lock: a rotation in flight finishes first, so it can't write its token back.
    const ts = await withLock(rotationLock(key), async () => {
      let held;
      try {
        held = await this.get(key);
      } catch {
        // Unreadable (a key provider that failed): removing the slot needs no key, so it is removed anyway;
        // there is nothing to revoke with.
        held = undefined;
      }
      await this.#drop(key, 'removed');
      return held;
    });
    if (revoke && ts) {
      if (revoke === 'token') await this.#client.revokeToken(ts).catch(() => {});
      else {
        const revoked = await this.#client.revokeGrant(ts).catch(() => false);
        if (!revoked) await this.#client.revokeToken(ts).catch(() => {});
      }
    }
    return ts;
  }

  /**
   * Returns the cached grant for key, rotating first if the access token is (nearly) expired.
   * @param {string} key
   * @param {{ forceRefresh?: boolean }} [opts]
   * @returns {Promise<GrantSet>}
   */
  async getTokenSet(key, { forceRefresh = false } = {}) {
    let ts = await this.get(key);
    if (!ts) throw new GNAPClientError(`No tokens cached for ${key}`, { code: 'no_tokens' });
    if (forceRefresh || ts.isExpired(this.#opts.refreshSkewSec)) {
      if (ts.canRotate()) {
        ts = await this.#rotate(key, ts);
      } else if (ts.isExpired()) {
        await this.#drop(key, 'expired');
        throw new GNAPClientError('Access token expired and cannot be rotated', { code: 'token_expired' });
      }
    }
    return ts;
  }

  /** Cancels all rotation timers (call on shutdown). */
  close() {
    for (const t of this.#timers.values()) clearTimeout(t);
    this.#timers.clear();
    this.#wanted.clear();
  }

  async #drop(key, event) {
    this.unschedule(key);
    await this.#store.delete(key);
    this.emit(event, key);
  }

  #schedule(key, ts) {
    clearTimeout(this.#timers.get(key));
    this.#timers.delete(key);
    if (!this.#opts.autoRefresh || !this.#wanted.has(key) || ts.expires_at === undefined || !ts.canRotate()) return;
    const dueMs = (ts.expires_at - ts.effectiveSkew(this.#opts.refreshSkewSec)) * 1000 - Date.now();
    const delay = Math.min(MAX_TIMEOUT_MS, Math.max(this.#opts.minRefreshDelayMs, dueMs));
    const timer = setTimeout(() => {
      this.#timers.delete(key);
      this.rotate(key).catch(() => this.#retry(key));
    }, delay);
    timer.unref?.();
    this.#timers.set(key, timer);
  }

  /** After a transient background-rotation failure (already surfaced via "rotation_error"), try again later. */
  async #retry(key) {
    const ts = await this.get(key);
    if (!ts || this.#timers.has(key) || !this.#wanted.has(key)) return;
    if (ts.isExpired()) {
      await this.#drop(key, 'expired');
      return;
    }
    const timer = setTimeout(() => {
      this.#timers.delete(key);
      this.rotate(key).catch(() => this.#retry(key));
    }, this.#opts.retryDelayMs);
    timer.unref?.();
    this.#timers.set(key, timer);
  }
}

/** The lock one key's rotations and deletes share, across this origin's tabs. */
function rotationLock(key) {
  return `gnap-caep-client:rotate:${key}`;
}
