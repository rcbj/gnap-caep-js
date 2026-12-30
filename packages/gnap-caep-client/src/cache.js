// The token cache's protection at rest: every entry a store holds is an AES-256-GCM envelope made with
// WebCrypto, every slot is named by an HMAC of its id, and every read checks the entry's lifetimes.
//
// Nothing here needs anything outside the browser (or Node.js): the library's own stores get a
// non-extractable key of their own, and a store an application supplies is encrypted only when the
// application gives it a `cacheKeyProvider`. See docs/token-cache.md.

import { GNAPClientError } from './errors.js';
import { base64url, randomToken, rotationLock, tryWithLock } from './util.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const INSPECT = Symbol.for('nodejs.util.inspect.custom');
const AAD_LABEL = 'iya-token-cache/v1';
const MINUTE = 60_000;
const DAY = 86_400_000;
/** What #open answers for an entry under a key id this provider does not know. */
const MISS = Symbol('miss');

/** Default `idleTimeout`: 24 hours, in milliseconds. */
export const DEFAULT_IDLE_TIMEOUT = DAY;
/** Default `absoluteLifetime`: 30 days, in milliseconds. */
export const DEFAULT_ABSOLUTE_LIFETIME = 30 * DAY;

/**
 * Where a cache's keys come from. Every method may return a promise.
 *
 * - `current()`: the key new entries are written with, and its id.
 * - `byId(kid)`: the key an entry written under `kid` is read with, or undefined once it is gone.
 *   Rotation: write with `current()`, read by the entry's `kid`, so older entries stay readable until
 *   they expire.
 * - `indexKey()`: the HMAC-SHA-256 key slot names are made with. It must stay the same for as long as
 *   the entries should be found.
 *
 * Keys are WebCrypto `CryptoKey`s: AES-GCM (256 bits) for `current`/`byId`, HMAC SHA-256 for
 * `indexKey`. An object of your own with these three methods is a provider too, e.g. one that asks a key
 * service to unwrap a data key.
 * @typedef {object} CacheKeyProvider
 * @property {() => Promise<{ kid: string, key: CryptoKey }>|{ kid: string, key: CryptoKey }} current
 * @property {(kid: string) => Promise<CryptoKey|undefined>|CryptoKey|undefined} byId
 * @property {() => Promise<CryptoKey>|CryptoKey} indexKey
 */

/** Generates a non-extractable AES-256-GCM key and a non-extractable HMAC-SHA-256 key. */
async function generateKeys() {
  const [key, index] = await Promise.all([
    crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
    crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']),
  ]);
  return { kid: randomToken(9), key, index };
}

/**
 * A key generated when the provider is built, held in memory only: non-extractable, never exported,
 * never logged. What the library's `MemoryTokenStore` uses, and what `IndexedDBCacheKeyProvider` falls
 * back to. Entries written with it cannot be read once the page (or process) is gone, which for a memory
 * store is the point.
 * @implements {CacheKeyProvider}
 */
export class RandomCacheKeyProvider {
  /** @type {Promise<{ kid: string, key: CryptoKey, index: CryptoKey }>} */
  #keys;

  constructor() {
    this.#keys = generateKeys();
  }

  async current() {
    const { kid, key } = await this.#keys;
    return { kid, key };
  }

  /** @param {string} kid */
  async byId(kid) {
    const k = await this.#keys;
    return kid === k.kid ? k.key : undefined;
  }

  async indexKey() {
    return (await this.#keys).index;
  }

  toString() { return '[RandomCacheKeyProvider]'; }
  toJSON() { return '[RandomCacheKeyProvider]'; }
  [INSPECT]() { return '[RandomCacheKeyProvider]'; }
}

/** One provider per database name in this JavaScript realm, so every store and tab shares the key. */
const sharedIndexedDBProviders = new Map();

/**
 * A non-extractable key generated once and kept in IndexedDB, as a `CryptoKey` (structured clone): every
 * tab of this origin reads the same key, so the persistent stores' entries survive a reload, and no
 * script can read the key out. Where IndexedDB is missing or fails in any way, the provider falls back,
 * silently, to a key held in memory (`RandomCacheKeyProvider`): the cache still works, and a reload then
 * means signing in again.
 *
 * `IndexedDBCacheKeyProvider.shared()` is what the library's `IndexedDBTokenStore` and
 * `WebStorageTokenStore` use.
 * @implements {CacheKeyProvider}
 */
export class IndexedDBCacheKeyProvider {
  #database;
  /** @type {Promise<{ kid: string, key: CryptoKey, index: CryptoKey }>|undefined} */
  #keys;
  #fallback = false;

  /** @param {{ database?: string }} [opts] */
  constructor({ database = 'gnap-caep-client-cache-key' } = {}) {
    this.#database = database;
  }

  /**
   * The provider for `database` that every store in this realm shares.
   * @param {string} [database]
   * @returns {IndexedDBCacheKeyProvider}
   */
  static shared(database = 'gnap-caep-client-cache-key') {
    let p = sharedIndexedDBProviders.get(database);
    if (!p) {
      p = new IndexedDBCacheKeyProvider({ database });
      sharedIndexedDBProviders.set(database, p);
    }
    return p;
  }

  /** Whether the key is held in memory because IndexedDB was not usable. Resolves once the key is loaded. */
  async inMemory() {
    await this.#load();
    return this.#fallback;
  }

  #load() {
    this.#keys ??= (async () => {
      const fresh = await generateKeys();
      try {
        return await loadOrStore(this.#database, fresh);
      } catch {
        // IndexedDB is missing, blocked (private browsing, storage partitioning) or broken: the key stays
        // in memory, which is what a memory store would have had anyway. Nothing to report: the cache
        // works, and is only shorter-lived.
        this.#fallback = true;
        return fresh;
      }
    })();
    return this.#keys;
  }

  async current() {
    const { kid, key } = await this.#load();
    return { kid, key };
  }

  /** @param {string} kid */
  async byId(kid) {
    const k = await this.#load();
    return kid === k.kid ? k.key : undefined;
  }

  async indexKey() {
    return (await this.#load()).index;
  }

  toString() { return '[IndexedDBCacheKeyProvider]'; }
  toJSON() { return '[IndexedDBCacheKeyProvider]'; }
  [INSPECT]() { return '[IndexedDBCacheKeyProvider]'; }
}

/**
 * Reads the key record from IndexedDB, or stores `fresh` when there is none, in ONE readwrite
 * transaction: two tabs starting at once agree on whichever key was written first.
 */
function loadOrStore(database, fresh) {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined' || !indexedDB) {
      reject(new Error('IndexedDB is not available'));
      return;
    }
    const open = indexedDB.open(database, 1);
    open.onupgradeneeded = () => open.result.createObjectStore('keys');
    open.onerror = () => reject(open.error);
    open.onblocked = () => reject(new Error('IndexedDB is blocked'));
    open.onsuccess = () => {
      const db = open.result;
      let result;
      try {
        const tx = db.transaction('keys', 'readwrite');
        const store = tx.objectStore('keys');
        const get = store.get('current');
        get.onsuccess = () => {
          const held = get.result;
          if (held?.kid && held.key && held.index) {
            result = held;
          } else {
            store.put(fresh, 'current');
            result = fresh;
          }
        };
        tx.oncomplete = () => {
          db.close();
          resolve(result);
        };
        tx.onerror = () => {
          db.close();
          reject(tx.error);
        };
        tx.onabort = () => {
          db.close();
          reject(tx.error ?? new Error('IndexedDB transaction aborted'));
        };
      } catch (err) {
        db.close();
        reject(err);
      }
    };
  });
}

/**
 * Keys the application supplies, for a store it supplies (one shared by several pages or kept on a
 * server). Each key is an AES-GCM `CryptoKey` or 32 raw bytes, imported non-extractable; `indexKey` is an
 * HMAC `CryptoKey` or raw bytes (at least 32). Rotation: add the new key under a new id and make it
 * `currentKid`; keep the old one until the entries written with it have expired.
 * @implements {CacheKeyProvider}
 */
export class StaticCacheKeyProvider {
  /** @type {Promise<Map<string, CryptoKey>>} */
  #keys;
  /** @type {Promise<CryptoKey>} */
  #index;
  #currentKid;

  /**
   * @param {{ keys: Record<string, CryptoKey|BufferSource>, currentKid: string, indexKey: CryptoKey|BufferSource }} opts
   */
  constructor({ keys, currentKid, indexKey }) {
    if (!keys || typeof keys !== 'object' || !Object.hasOwn(keys, currentKid)) {
      throw new TypeError('StaticCacheKeyProvider: keys must hold currentKid');
    }
    if (!indexKey) throw new TypeError('StaticCacheKeyProvider: indexKey is required');
    this.#currentKid = currentKid;
    this.#keys = Promise.all(Object.entries(keys).map(async ([kid, k]) => [kid, await importAesKey(k)]))
      .then((entries) => new Map(entries));
    this.#index = importHmacKey(indexKey);
    // A rejected import is reported when the provider is first used, not as an unhandled rejection now.
    this.#keys.catch(() => {});
    this.#index.catch(() => {});
  }

  async current() {
    const key = (await this.#keys).get(this.#currentKid);
    return { kid: this.#currentKid, key: /** @type {CryptoKey} */ (key) };
  }

  /** @param {string} kid */
  async byId(kid) {
    return (await this.#keys).get(kid);
  }

  indexKey() {
    return this.#index;
  }

  toString() { return '[StaticCacheKeyProvider]'; }
  toJSON() { return '[StaticCacheKeyProvider]'; }
  [INSPECT]() { return '[StaticCacheKeyProvider]'; }
}

async function importAesKey(k) {
  if (isCryptoKey(k)) return k;
  const bytes = toBytes(k);
  if (bytes.length !== 32) throw new TypeError('A cache key must be 32 bytes (AES-256)');
  return crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function importHmacKey(k) {
  if (isCryptoKey(k)) return k;
  const bytes = toBytes(k);
  if (bytes.length < 32) throw new TypeError('An index key must be at least 32 bytes');
  return crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
}

function isCryptoKey(k) {
  return typeof CryptoKey !== 'undefined' && k instanceof CryptoKey;
}

function toBytes(k) {
  if (k instanceof Uint8Array) return k;
  if (k instanceof ArrayBuffer) return new Uint8Array(k);
  if (ArrayBuffer.isView(k)) return new Uint8Array(k.buffer, k.byteOffset, k.byteLength);
  throw new TypeError('A key must be a CryptoKey or bytes');
}

/** The additional authenticated data: each part as a 4-byte big-endian length and its UTF-8 bytes. */
function aad(...parts) {
  const encoded = parts.map((p) => encoder.encode(p));
  const out = new Uint8Array(encoded.reduce((n, b) => n + 4 + b.length, 0));
  const view = new DataView(out.buffer);
  let at = 0;
  for (const b of encoded) {
    view.setUint32(at, b.length);
    out.set(b, at + 4);
    at += 4 + b.length;
  }
  return out;
}

/**
 * Strict base64url: only the URL-safe alphabet, no padding, and the canonical encoding of what it decodes
 * to (no stray low bits in the last character). Anything else throws, and is a malformed envelope.
 */
function fromBase64url(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new TypeError('not base64url');
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '='));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (base64url(out) !== s) throw new TypeError('not canonical base64url');
  return out;
}

/**
 * Seals one record the way a cache entry is sealed (AES-256-GCM, fresh nonce, AAD binding the namespace,
 * the id and the key id), for state kept outside a CacheStore: a pending grant between the redirect to
 * the AS and the finish. `clear` members stay outside the ciphertext. @internal
 * @param {CacheKeyProvider} provider
 * @param {string} namespace
 * @param {string} id
 * @param {any} value
 * @param {Record<string, any>} [clear]
 */
export async function sealRecord(provider, namespace, id, value, clear = {}) {
  const { kid, key } = await provider.current();
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad(AAD_LABEL, namespace, id, kid) },
    key, encoder.encode(JSON.stringify(value)));
  return { ...clear, v: 1, kid, nonce: base64url(nonce), ct: base64url(ct) };
}

/**
 * Opens a record `sealRecord()` made; undefined when it is not one, or cannot be opened. @internal
 * @param {CacheKeyProvider} provider
 * @param {string} namespace
 * @param {string} id
 * @param {any} raw
 */
export async function openRecord(provider, namespace, id, raw) {
  if (!raw || raw.v !== 1 || typeof raw.kid !== 'string' || typeof raw.nonce !== 'string' || typeof raw.ct !== 'string') return undefined;
  try {
    const key = await provider.byId(raw.kid);
    if (!key) return undefined;
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64url(raw.nonce), additionalData: aad(AAD_LABEL, namespace, id, raw.kid) },
      key, fromBase64url(raw.ct));
    return JSON.parse(decoder.decode(pt));
  } catch {
    // Not openable here (altered, another key, a provider that failed): the pending grant is not ours.
    return undefined;
  }
}

/** Warned once per page (or process): an application store holds its entries unencrypted. */
let warnedPlaintext = false;

/**
 * A store's entries as this library reads and writes them: encrypted when there is a key, at a slot named
 * by an HMAC of the id, with a version for compare-and-set and the lifetimes checked at every read.
 *
 * The library's own stores (`MemoryTokenStore`, `IndexedDBTokenStore`, `WebStorageTokenStore`) bring a
 * key of their own. A store the application supplies is encrypted when `cacheKeyProvider` is given;
 * without one its entries stay unencrypted, as before, and one warning names the option.
 *
 * An entry that does not decrypt or authenticate — written with a key that is gone, altered, or written
 * before this version — is deleted and read as no entry: the person signs in again.
 */
export class CacheStore {
  #store;
  /** @type {CacheKeyProvider|null} */
  #keys;
  #namespace;
  #idle;
  #absolute;
  #now;

  /**
   * @param {import('./stores.js').TokenStore} store  The backing store.
   * @param {{ cacheKeyProvider?: CacheKeyProvider|null, namespace?: string, idleTimeout?: number,
   *   absoluteLifetime?: number, now?: () => number }} [opts]
   *   `idleTimeout` and `absoluteLifetime` are milliseconds; `0` turns that one off.
   */
  constructor(store, { cacheKeyProvider, namespace = 'gnap-caep-client', idleTimeout = DEFAULT_IDLE_TIMEOUT,
    absoluteLifetime = DEFAULT_ABSOLUTE_LIFETIME, now = Date.now } = {}) {
    if (!store || typeof store.get !== 'function' || typeof store.set !== 'function' || typeof store.delete !== 'function') {
      throw new TypeError('A token store needs get, set and delete');
    }
    this.#store = store;
    this.#keys = cacheKeyProvider ?? /** @type {any} */ (store).defaultCacheKeyProvider ?? null;
    if (!this.#keys && !warnedPlaintext) {
      warnedPlaintext = true;
      console.warn('[gnap-caep-client] The token store is not one of this library\'s stores and no cacheKeyProvider is set: '
        + 'its entries are kept unencrypted. Set cacheKeyProvider to encrypt them.');
    }
    this.#namespace = namespace;
    this.#idle = checkMs(idleTimeout, 'idleTimeout');
    this.#absolute = checkMs(absoluteLifetime, 'absoluteLifetime');
    this.#now = now;
  }

  /** Whether entries are encrypted. */
  get encrypted() { return !!this.#keys; }

  /** The backing store. */
  get backing() { return this.#store; }

  /**
   * The slot an id is kept at: base64url(HMAC-SHA-256(indexKey, namespace + id)), or base64url(SHA-256)
   * without a key.
   * @param {string} id
   * @returns {Promise<string>}
   */
  async slot(id) {
    const data = encoder.encode(`${this.#namespace}\n${id}`);
    if (!this.#keys) return base64url(await crypto.subtle.digest('SHA-256', data));
    try {
      return base64url(await crypto.subtle.sign('HMAC', await this.#keys.indexKey(), data));
    } catch (err) {
      throw providerError(err);
    }
  }

  /**
   * Reads an entry. An expired entry is deleted and comes back as `{ expired: true }`; one that cannot be
   * read is deleted and comes back undefined. With `lifetimes` (the default), `lastUsedAt` is written
   * back at most once a minute, by compare-and-set.
   * @param {string} id
   * @param {{ lifetimes?: boolean, strict?: boolean }} [opts]
   * An entry under a key id the provider does not know is kept and read as undefined (during a rolling
   * rotation another page may know it). A provider that fails makes the read throw
   * (`cache_key_unavailable`) and keeps the entry. Only a malformed or unauthentic entry is deleted.
   * With `strict`, an unknown key id throws `cache_key_unavailable` too, so a caller can tell it from absence.
   * @returns {Promise<{ value: any, version: string, createdAt: number, lastUsedAt: number }|{ expired: true }|undefined>}
   */
  async read(id, { lifetimes = true, strict = false } = {}) {
    const slot = await this.slot(id);
    const raw = await this.#store.get(slot);
    if (raw === undefined || raw === null) return undefined;
    const opened = await this.#open(slot, raw);
    if (opened === MISS) {
      // A key id this instance does not know (yet): kept. `strict` callers must not take it for absence.
      if (strict) throw new GNAPClientError('The token cache holds an entry under a key this page does not have; the entry is kept', { code: 'cache_key_unavailable' });
      return undefined;
    }
    if (!opened) {
      // Malformed, or failed authentication: never readable by anybody.
      await this.#store.delete(slot);
      return undefined;
    }
    const entry = opened;
    if (!lifetimes) return entry;
    const now = this.#now();
    if ((this.#absolute && entry.createdAt + this.#absolute <= now) || (this.#idle && entry.lastUsedAt + this.#idle <= now)) {
      await this.#store.delete(slot);
      return { expired: true };
    }
    if (now - entry.lastUsedAt >= MINUTE) {
      const touched = { ...entry, lastUsedAt: now, version: nextVersion(entry.version) };
      try {
        // Under the lock rotations and deletes hold (Web Storage's compare-and-set is atomic only within a
        // tab), and skipped while somebody holds it: inside a rotation, or racing one.
        const done = await tryWithLock(rotationLock(id), async () => this.#cas(slot, entry.version, await this.#seal(slot, touched)));
        if (done) return touched;
      } catch {
        // The write-back is an optimisation: a failure to make it leaves the entry as it was read.
      }
    }
    return entry;
  }

  /**
   * The value held for an id, or undefined (none, unreadable, or expired).
   * @param {string} id
   * @param {{ lifetimes?: boolean, strict?: boolean }} [opts]
   */
  async get(id, opts) {
    const e = await this.read(id, opts);
    return e && 'value' in e ? e.value : undefined;
  }

  /**
   * Writes a new entry for an id, whatever is there: a new sign-in, so its lifetime starts now, in a new
   * version generation.
   * @param {string} id
   * @param {any} value
   */
  async set(id, value) {
    const slot = await this.slot(id);
    const now = this.#now();
    await this.#store.set(slot, await this.#seal(slot, { value, version: newVersion(), createdAt: now, lastUsedAt: now }));
  }

  /**
   * Replaces an id's entry only if it is still at `expectedVersion` (and still there), keeping its
   * `createdAt`. False when somebody else wrote or deleted it meanwhile.
   * @param {string} id
   * @param {{ version: string, createdAt: number }} expected  The entry as `read()` returned it.
   * @param {any} value
   * @returns {Promise<boolean>}
   */
  async compareAndSet(id, expected, value) {
    const slot = await this.slot(id);
    const now = this.#now();
    const next = { value, version: nextVersion(expected.version), createdAt: expected.createdAt, lastUsedAt: now };
    return this.#cas(slot, expected.version, await this.#seal(slot, next));
  }

  /**
   * The entry held for an id exactly as stored (sealed), to put back with `restore()` if a change made
   * after it has to be undone. Undefined when there is none. @internal
   * @param {string} id
   */
  async snapshot(id) {
    return this.#store.get(await this.slot(id));
  }

  /**
   * Puts back what `snapshot()` returned: the entry as it was, or no entry. @internal
   * @param {string} id
   * @param {any} raw
   */
  async restore(id, raw) {
    const slot = await this.slot(id);
    if (raw === undefined || raw === null) await this.#store.delete(slot);
    else await this.#store.set(slot, raw);
  }

  /**
   * What is held for an id, without deleting anything and without needing to read it: `none`, `readable`
   * (with the entry), or `unreadable` (a key this page does not have, a provider failure, an entry that
   * fails authentication or is malformed). `marker` is the entry's sign-in generation, from its clear
   * `version`: set when a sign-in writes the entry and kept by every later write to it (a touch, a
   * rotation, a re-seal under another key). A row with no valid `version` (an earlier format) has none:
   * its marker is its exact content. @internal
   * @param {string} id
   * @returns {Promise<{ state: 'none'|'readable'|'unreadable', marker?: string, entry?: any }>}
   */
  async inspect(id) {
    const slot = await this.slot(id);
    const raw = await this.#store.get(slot);
    if (raw === undefined || raw === null) return { state: 'none' };
    const marker = markerOf(raw);
    let opened;
    try {
      opened = await this.#open(slot, raw);
    } catch {
      // The provider failed: unreadable now, and kept.
      return { state: 'unreadable', marker };
    }
    if (opened === MISS || !opened) return { state: 'unreadable', marker };
    return { state: 'readable', marker, entry: opened };
  }

  /**
   * Deletes an id's entry only if it still carries `marker`, by compare-and-delete on the version held:
   * `deleted`, `kept` (none there, or a newer sign-in's), or `changed` (written between the read and
   * the delete; nothing deleted). @internal
   * @param {string} id
   * @param {string} marker
   * @returns {Promise<'deleted'|'kept'|'changed'>}
   */
  async deleteIfMarker(id, marker) {
    const slot = await this.slot(id);
    const raw = await this.#store.get(slot);
    if (raw === undefined || raw === null || markerOf(raw) !== marker) return 'kept';
    return (await this.#casDelete(slot, raw)) ? 'deleted' : 'changed';
  }

  async #casDelete(slot, raw) {
    const store = /** @type {any} */ (this.#store);
    const version = raw?.version;
    if (typeof store.compareAndDelete === 'function') return !!(await store.compareAndDelete(slot, version));
    // A store without compareAndDelete: get, check, delete. Not atomic across processes.
    const held = await store.get(slot);
    if (held === undefined || held === null || held?.version !== version || markerOf(held) !== markerOf(raw)) return false;
    await store.delete(slot);
    return true;
  }

  /** @param {string} id */
  async delete(id) {
    await this.#store.delete(await this.slot(id));
  }

  async #cas(slot, expectedVersion, next) {
    const store = /** @type {any} */ (this.#store);
    if (typeof store.compareAndSet === 'function') return !!(await store.compareAndSet(slot, expectedVersion, next));
    // A store without compareAndSet: get, check, set. Not atomic across processes (docs/token-cache.md).
    const held = await store.get(slot);
    if (held?.version !== expectedVersion) return false;
    await store.set(slot, next);
    return true;
  }

  async #seal(slot, entry) {
    if (!this.#keys) return { v: 0, ...entry };
    let kid;
    let key;
    try {
      ({ kid, key } = await this.#keys.current());
    } catch (err) {
      throw providerError(err);
    }
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    let ct;
    try {
      ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad(AAD_LABEL, this.#namespace, slot, kid) },
        key, encoder.encode(JSON.stringify(entry)));
    } catch (err) {
      throw providerError(err);
    }
    return { v: 1, kid, nonce: base64url(nonce), ct: base64url(ct), version: entry.version };
  }

  /**
   * The entry an envelope holds; `MISS` for a key id the provider does not know; undefined for an
   * envelope that is malformed or fails authentication (the caller deletes it). Throws when the provider
   * fails.
   */
  async #open(slot, raw) {
    if (!raw || typeof raw !== 'object') return undefined;
    let entry;
    if (!this.#keys) {
      if (raw.v !== 0) return undefined;
      entry = raw;
    } else {
      if (raw.v !== 1 || typeof raw.kid !== 'string' || typeof raw.nonce !== 'string' || typeof raw.ct !== 'string'
        || !isVersion(raw.version)) return undefined;
      let nonce;
      let ct;
      try {
        nonce = fromBase64url(raw.nonce);
        ct = fromBase64url(raw.ct);
      } catch {
        // Not base64url: malformed.
        return undefined;
      }
      if (nonce.length !== 12 || ct.length < 16) return undefined;
      let key;
      try {
        key = await this.#keys.byId(raw.kid);
      } catch (err) {
        throw providerError(err);
      }
      if (!key) return MISS;
      let pt;
      try {
        pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad(AAD_LABEL, this.#namespace, slot, raw.kid) },
          key, ct);
      } catch (err) {
        // OperationError is the authentication tag failing: the entry is not authentic. Anything else
        // (a provider handing back something that is not an AES-GCM key) is the provider's failure.
        if (err?.name === 'OperationError') return undefined;
        throw providerError(err);
      }
      try {
        entry = JSON.parse(decoder.decode(pt));
      } catch {
        // Authentic but not ours to read: malformed.
        return undefined;
      }
      // The version outside the ciphertext is what compare-and-set compares; it must be the sealed one.
      if (entry?.version !== raw.version) return undefined;
    }
    if (!isVersion(entry?.version) || typeof entry.createdAt !== 'number' || typeof entry.lastUsedAt !== 'number'
      || !('value' in entry)) return undefined;
    return { value: entry.value, version: entry.version, createdAt: entry.createdAt, lastUsedAt: entry.lastUsedAt };
  }

  toString() { return '[CacheStore]'; }
  toJSON() { return '[CacheStore]'; }
  [INSPECT]() { return '[CacheStore]'; }
}

/**
 * A fresh version: a random generation (96 bits) and a counter. A new entry always starts a new
 * generation, so a compare-and-set that read an entry since deleted can never match the entry written
 * after it, whatever the counters.
 */
function newVersion() {
  return `${randomToken(12)}.1`;
}

/** The next version in the same generation. */
function nextVersion(version) {
  const at = version.lastIndexOf('.');
  const n = Number(version.slice(at + 1));
  // Past 2^53 a number no longer counts by one: start a new generation rather than repeat a version.
  if (!Number.isSafeInteger(n + 1)) return newVersion();
  return `${version.slice(0, at)}.${n + 1}`;
}

/** A row's sign-in marker: its version's generation, or, for a row with no valid version, its content. */
function markerOf(raw) {
  if (isVersion(raw?.version)) return `g:${raw.version.slice(0, raw.version.lastIndexOf('.'))}`;
  try {
    return `row:${JSON.stringify(raw)}`;
  } catch {
    return 'row:?';
  }
}

function isVersion(v) {
  return typeof v === 'string' && /^[A-Za-z0-9_-]{16}\.[1-9][0-9]*$/.test(v);
}

/** A key provider that failed (threw, rejected, gave something that is not a key): never the entry's fault. */
function providerError(err) {
  return new GNAPClientError('The token cache\'s key provider failed; the entry is kept', { code: 'cache_key_unavailable', cause: err });
}

function checkMs(value, name) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) throw new TypeError(`${name} must be a number of milliseconds, 0 for off`);
  return value;
}

/** For tests: lets the plaintext warning be seen again. @internal */
export function resetPlaintextWarning() {
  warnedPlaintext = false;
}
