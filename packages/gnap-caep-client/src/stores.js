import { IndexedDBCacheKeyProvider, RandomCacheKeyProvider } from './cache.js';

/**
 * Storage for tokens and for in-flight authorization transactions.
 *
 * Token store interface (async or sync methods). `TokenManager` and `AccountManager` keep in it the
 * envelopes `CacheStore` makes (docs/token-cache.md), at slots named by an HMAC of the account key.
 * `compareAndSet` is optional: it replaces the value at `key` only if the value held there has
 * `version === expectedVersion` (a string: a random generation and a counter), atomically, and says
 * whether it did. Without it the library reads,
 * checks and writes.
 * @typedef {object} TokenStore
 * @property {(key: string) => Promise<object|undefined>|object|undefined} get
 * @property {(key: string, value: object) => Promise<void>|void} set
 * @property {(key: string) => Promise<void>|void} delete
 * @property {(key: string, expectedVersion: string, value: object) => Promise<boolean>|boolean} [compareAndSet]
 */

/** @typedef {Record<string, any>} StoredTokens  A token set as a store keeps it (`GrantSet#serialize()`). */

const INSPECT = Symbol.for('nodejs.util.inspect.custom');

/** The version of a held value, as compareAndSet compares it. */
function versionOf(held) {
  return held && typeof held === 'object' && held.version !== undefined ? held.version : undefined;
}

/**
 * Tokens in memory only (the default, and what the browser-based apps BCP recommends): nothing
 * persists, so a page reload means signing in again, and nothing is left behind in storage for
 * injected script to read later.
 */
export class MemoryTokenStore {
  #map = new Map();
  /** @type {RandomCacheKeyProvider|undefined} */
  #keys;
  /** @param {string} key @returns {StoredTokens|undefined} */
  get(key) { return this.#map.get(key); }
  /** @param {string} key @param {StoredTokens} value */
  set(key, value) { this.#map.set(key, value); }
  /** @param {string} key */
  delete(key) { this.#map.delete(key); }
  /** @returns {string[]} */
  keys() { return [...this.#map.keys()]; }

  /**
   * Replaces the value at key only if the one held is at `expectedVersion`. Synchronous, so atomic.
   * @param {string} key @param {string} expectedVersion @param {StoredTokens} value
   * @returns {boolean}
   */
  compareAndSet(key, expectedVersion, value) {
    if (versionOf(this.#map.get(key)) !== expectedVersion) return false;
    this.#map.set(key, value);
    return true;
  }

  /**
   * Deletes the value at key only if one is held and it is at `expectedVersion`. Synchronous, so atomic.
   * @param {string} key @param {string|undefined} expectedVersion
   * @returns {boolean}
   */
  compareAndDelete(key, expectedVersion) {
    const held = this.#map.get(key);
    if (held === undefined || versionOf(held) !== expectedVersion) return false;
    this.#map.delete(key);
    return true;
  }

  /**
   * The key this store's cache entries are encrypted with: generated for this store, non-extractable,
   * in memory only. Every TokenManager and AccountManager over this store shares it.
   * @returns {RandomCacheKeyProvider}
   */
  get defaultCacheKeyProvider() {
    this.#keys ??= new RandomCacheKeyProvider();
    return this.#keys;
  }

  toString() { return '[MemoryTokenStore]'; }
  toJSON() { return '[MemoryTokenStore]'; }
  [INSPECT]() { return `[MemoryTokenStore ${this.#map.size} entries]`; }
}

/**
 * Tokens in Web Storage (sessionStorage by default), so a reload keeps the session. Anything script in
 * the page can read, it can read: pair this with DPoP so the stored tokens are useless without the
 * non-extractable key.
 */
export class WebStorageTokenStore {
  #storage;
  #prefix;

  /** @param {{ storage?: Storage, prefix?: string }} [opts] */
  constructor({ storage = globalThis.sessionStorage, prefix = 'gnap-caep-client:tokens:' } = {}) {
    if (!storage) throw new TypeError('Web Storage is not available here');
    this.#storage = storage;
    this.#prefix = prefix;
  }

  /** @param {string} key @returns {StoredTokens|undefined} */
  get(key) {
    const raw = this.#storage.getItem(this.#prefix + key);
    return raw ? JSON.parse(raw) : undefined;
  }

  /** @param {string} key @param {StoredTokens} value */
  set(key, value) { this.#storage.setItem(this.#prefix + key, JSON.stringify(value)); }
  /** @param {string} key */
  delete(key) { this.#storage.removeItem(this.#prefix + key); }

  /** The keys held under this store's prefix. @returns {string[]} */
  keys() {
    const out = [];
    for (let i = 0; i < this.#storage.length; i++) {
      const k = this.#storage.key(i);
      if (k?.startsWith(this.#prefix)) out.push(k.slice(this.#prefix.length));
    }
    return out;
  }

  /**
   * Replaces the value at key only if the one held is at `expectedVersion`. Web Storage is synchronous
   * within a page, and the library's writers hold a Web Lock across tabs.
   * @param {string} key @param {string} expectedVersion @param {StoredTokens} value
   * @returns {boolean}
   */
  compareAndSet(key, expectedVersion, value) {
    let held;
    try {
      held = this.get(key);
    } catch {
      held = undefined;
    }
    if (versionOf(held) !== expectedVersion) return false;
    this.set(key, value);
    return true;
  }

  /**
   * Deletes the value at key only if one is held and it is at `expectedVersion` (atomic within a tab,
   * like `compareAndSet`).
   * @param {string} key @param {string|undefined} expectedVersion
   * @returns {boolean}
   */
  compareAndDelete(key, expectedVersion) {
    let held;
    try {
      held = this.get(key);
    } catch {
      held = undefined;
    }
    if (held === undefined || versionOf(held) !== expectedVersion) return false;
    this.delete(key);
    return true;
  }

  /**
   * The key this store's cache entries are encrypted with: non-extractable, kept in IndexedDB where it
   * works and in memory otherwise (`IndexedDBCacheKeyProvider.shared()`).
   */
  get defaultCacheKeyProvider() { return IndexedDBCacheKeyProvider.shared(); }

  toString() { return '[WebStorageTokenStore]'; }
  toJSON() { return '[WebStorageTokenStore]'; }
  [INSPECT]() { return '[WebStorageTokenStore]'; }
}

/**
 * Tokens in IndexedDB, shared by every tab of this origin and kept until deleted. This is the cache an
 * AccountManager uses for all the accounts signed in in this browser. As with Web Storage, script in the
 * page can read it: pair it with DPoP so the stored tokens are useless without the non-extractable key.
 */
export class IndexedDBTokenStore {
  #name;

  /** @param {{ database?: string }} [opts] */
  constructor({ database = 'gnap-caep-client-tokens' } = {}) {
    if (typeof indexedDB === 'undefined') throw new TypeError('IndexedDB is not available here');
    this.#name = database;
  }

  #open() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(this.#name, 1);
      req.onupgradeneeded = () => req.result.createObjectStore('tokens');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async #tx(mode, fn) {
    const db = await this.#open();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction('tokens', mode);
        const req = fn(tx.objectStore('tokens'));
        tx.oncomplete = () => resolve(req.result);
        tx.onerror = () => reject(tx.error);
        // An aborted transaction (quota exceeded, the database closed under it) fires abort, not error.
        tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
      });
    } finally {
      db.close();
    }
  }

  /** @param {string} key @returns {Promise<StoredTokens|undefined>} */
  get(key) { return this.#tx('readonly', (s) => s.get(key)); }
  /** @param {string} key @param {StoredTokens} value */
  async set(key, value) { await this.#tx('readwrite', (s) => s.put(value, key)); }
  /** @param {string} key */
  async delete(key) { await this.#tx('readwrite', (s) => s.delete(key)); }
  /** @returns {Promise<string[]>} */
  async keys() { return (await this.#tx('readonly', (s) => s.getAllKeys())).map(String); }

  /**
   * Replaces the value at key only if the one held is at `expectedVersion`, in one readwrite
   * transaction: atomic across every tab of this origin.
   * @param {string} key @param {string} expectedVersion @param {StoredTokens} value
   * @returns {Promise<boolean>}
   */
  async compareAndSet(key, expectedVersion, value) {
    const db = await this.#open();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction('tokens', 'readwrite');
        const store = tx.objectStore('tokens');
        let done = false;
        const get = store.get(key);
        get.onsuccess = () => {
          if (versionOf(get.result) !== expectedVersion) return;
          store.put(value, key);
          done = true;
        };
        tx.oncomplete = () => resolve(done);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
      });
    } finally {
      db.close();
    }
  }

  /**
   * Deletes the value at key only if one is held and it is at `expectedVersion`, in one readwrite
   * transaction.
   * @param {string} key @param {string|undefined} expectedVersion
   * @returns {Promise<boolean>}
   */
  async compareAndDelete(key, expectedVersion) {
    const db = await this.#open();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction('tokens', 'readwrite');
        const store = tx.objectStore('tokens');
        let done = false;
        const get = store.get(key);
        get.onsuccess = () => {
          if (get.result === undefined || versionOf(get.result) !== expectedVersion) return;
          store.delete(key);
          done = true;
        };
        tx.oncomplete = () => resolve(done);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
      });
    } finally {
      db.close();
    }
  }

  /**
   * The key this store's cache entries are encrypted with: non-extractable, kept in IndexedDB
   * (`IndexedDBCacheKeyProvider.shared()`), in memory if that ever fails.
   */
  get defaultCacheKeyProvider() { return IndexedDBCacheKeyProvider.shared(); }

  toString() { return '[IndexedDBTokenStore]'; }
  toJSON() { return '[IndexedDBTokenStore]'; }
  [INSPECT]() { return '[IndexedDBTokenStore]'; }
}

/**
 * Grant transactions (the client nonce, the server nonce, the continuation) between the redirect to the AS and the
 * callback, sealed by `GNAPClient` where it can. Keyed by a random id of its own; `take()` removes the entry as it reads it, so each transaction — and
 * therefore each authorization response — can be used exactly once.
 *
 * Uses sessionStorage when present (per tab, cleared when the tab closes, survives the round trip to
 * the AS) and memory otherwise.
 */
export class TransactionStore {
  #storage;
  #memory = new Map();
  #prefix;

  /** @param {{ storage?: Storage|null, prefix?: string }} [opts] */
  constructor({ storage = globalThis.sessionStorage ?? null, prefix = 'gnap-caep-client:txn:' } = {}) {
    this.#storage = storage;
    this.#prefix = prefix;
  }

  /** @param {string} id @param {Record<string, any>} transaction */
  set(id, transaction) {
    const value = JSON.stringify(transaction);
    if (this.#storage) this.#storage.setItem(this.#prefix + id, value);
    else this.#memory.set(id, value);
  }

  /**
   * Reads and removes a transaction.
   * @param {string} id
   * @returns {Record<string, any>|undefined}
   */
  take(id) {
    if (typeof id !== 'string' || !id) return undefined;
    let raw;
    if (this.#storage) {
      raw = this.#storage.getItem(this.#prefix + id);
      this.#storage.removeItem(this.#prefix + id);
    } else {
      raw = this.#memory.get(id);
      this.#memory.delete(id);
    }
    return raw ? JSON.parse(raw) : undefined;
  }

  /**
   * The ids of every transaction held, without removing any. A GNAP redirect finish carries no `state`:
   * the client recognises its transaction by recomputing the interaction hash with each one's nonces.
   * @returns {string[]}
   */
  ids() {
    if (!this.#storage) return [...this.#memory.keys()];
    const out = [];
    for (let i = 0; i < this.#storage.length; i++) {
      const k = this.#storage.key(i);
      if (k?.startsWith(this.#prefix)) out.push(k.slice(this.#prefix.length));
    }
    return out;
  }

  /**
   * Reads a transaction without removing it.
   * @param {string} id
   * @returns {Record<string, any>|undefined}
   */
  peek(id) {
    if (typeof id !== 'string' || !id) return undefined;
    const raw = this.#storage ? this.#storage.getItem(this.#prefix + id) : this.#memory.get(id);
    try {
      return raw ? JSON.parse(raw) : undefined;
    } catch {
      return undefined;
    }
  }

  toString() { return '[TransactionStore]'; }
  toJSON() { return '[TransactionStore]'; }
  [INSPECT]() { return '[TransactionStore]'; }

  /**
   * Removes transactions older than `maxAgeMs` (abandoned sign-ins).
   * @param {number} maxAgeMs
   */
  sweep(maxAgeMs) {
    const cutoff = Date.now() - maxAgeMs;
    const expired = (raw) => {
      try {
        return (JSON.parse(raw).createdAt ?? 0) < cutoff;
      } catch {
        return true;
      }
    };
    if (this.#storage) {
      for (let i = this.#storage.length - 1; i >= 0; i--) {
        const k = this.#storage.key(i);
        if (k?.startsWith(this.#prefix) && expired(this.#storage.getItem(k))) this.#storage.removeItem(k);
      }
    } else {
      for (const [k, raw] of this.#memory) if (expired(raw)) this.#memory.delete(k);
    }
  }
}
