import { calculateJwkThumbprint, exportJWK, importJWK } from 'jose';
import { signerFor } from './crypto/algorithms.js';
import { PROVIDERS } from './crypto/providers.js';
import { base64url } from './util.js';

/**
 * Client key algorithms this library can sign HTTP messages with: every asymmetric JWS algorithm
 * iya-sts accepts from a client. ES256 is the default. Who signs each is its row in
 * `src/crypto/algorithms.js`: the `standard` ones (ES*, PS*, RS*, EdDSA with Ed25519) are WebCrypto keys
 * that jose generates and that can be non-extractable; the `iya` ones (ES256K, ML-DSA, SLH-DSA and the
 * composites) are held as bytes and are always extractable.
 */
export const CLIENT_KEY_ALGS = Object.freeze([
  'ES256', 'ES384', 'ES512', 'PS256', 'PS384', 'PS512', 'RS256', 'RS384', 'RS512', 'EdDSA',
  'ES256K', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s',
  'ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384', 'ML-DSA-87-ES384',
  'ML-DSA-44-Ed25519', 'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448',
]);

/**
 * The post-quantum algorithms iya-sts advertises for GNAP key proofs but refuses until
 * rcbj/iya-sts#2709. They are offered, and work with an AS that accepts them.
 */
export const GNAP_PENDING_ALGS = Object.freeze(CLIENT_KEY_ALGS.filter((a) => /^(ML|SLH)-DSA-/.test(a)));

const unsupported = (alg) => new TypeError(alg === 'Ed448'
  ? 'EdDSA with Ed448 is not offered: browsers\' WebCrypto has no Ed448 signing'
  : `Unsupported client key alg ${alg} (supported: ${CLIENT_KEY_ALGS.join(', ')})`);

/**
 * Where the client key pair is kept between page loads. `extractable: true` says the store can only hold
 * an extractable key (Web Storage holds strings), so `ClientKey.loadOrCreate` generates one.
 * @typedef {object} KeyStore
 * @property {() => Promise<StoredKey|undefined>} get
 * @property {(value: StoredKey) => Promise<void>} set
 * @property {() => Promise<void>} delete
 * @property {boolean} [extractable]
 */

/**
 * A WebCrypto key pair, or, for an algorithm WebCrypto lacks, the secret key bytes.
 * @typedef {object} StoredKey
 * @property {string} alg
 * @property {CryptoKeyPair} [keyPair]
 * @property {Uint8Array} [secret]
 */

/**
 * The client instance's key (RFC 9635 section 7.1). In GNAP the key IS the client: it is presented by
 * value in the first request, and every request after is signed with it, so each token the AS issues is
 * bound to it. This library proves it with HTTP message signatures (`httpsig`, RFC 9421).
 *
 * A WebCrypto key (ES*, PS*, RS*, EdDSA with Ed25519; the default is ES256) is generated NON-EXTRACTABLE
 * unless its store needs otherwise: script running in the page (including injected script) can ask it
 * to sign while the page is open, but can never read it out, so a stolen access token or continuation
 * token is useless anywhere else. `IndexedDBKeyStore` keeps that non-extractable key across page loads.
 * `WebStorageKeyStore` keeps an EXTRACTABLE copy in sessionStorage for this tab (Web Storage holds
 * strings). An ES256K, ML-DSA, SLH-DSA or composite key is held as bytes (WebCrypto has none of these)
 * and is ALWAYS extractable, whatever the store. `extractable` says which a key is.
 *
 * The JWK's `kid` is its RFC 7638 thumbprint, and is the `keyid` of every signature.
 */
export class ClientKey {
  #privateKey;
  /** @type {Uint8Array|undefined} */
  #secret;
  /** Whether script in the page can read the private key. @type {boolean} */
  extractable = false;
  /** The secret key bytes of a byte-held key, for a KeyStore. @type {Uint8Array|undefined} */
  secret;
  /** The public JWK, with `alg` and `kid`. @type {Record<string, any>} */
  publicJwk;
  /** @type {string} */
  alg;
  /** RFC 7638 SHA-256 thumbprint of the public key; also its `kid`. @type {string} */
  thumbprint;
  /** @type {CryptoKeyPair|undefined} */
  keyPair;

  /**
   * Use `ClientKey.create()` or `ClientKey.loadOrCreate()` rather than this.
   * @param {string} alg
   * @param {CryptoKey|undefined} privateKey
   * @param {Record<string, any>} publicJwk
   * @param {string} thumbprint
   */
  constructor(alg, privateKey, publicJwk, thumbprint) {
    if (!CLIENT_KEY_ALGS.includes(alg)) throw unsupported(alg);
    this.alg = alg;
    this.#privateKey = privateKey;
    this.publicJwk = publicJwk;
    this.thumbprint = thumbprint;
  }

  /**
   * Builds a key from a CryptoKeyPair (or, for ES256K, ML-DSA, SLH-DSA and the composites, from its
   * secret key bytes), generating a new one if none is given. Generated WebCrypto keys are
   * non-extractable unless `extractable` is set, which sessionStorage requires; RSA keys are 3072 bits.
   * @param {{ alg?: string, keyPair?: CryptoKeyPair, secret?: Uint8Array, extractable?: boolean }} [opts]
   * @returns {Promise<ClientKey>}
   */
  static async create({ alg = 'ES256', keyPair, secret, extractable = false } = {}) {
    if (!CLIENT_KEY_ALGS.includes(alg)) throw unsupported(alg);
    const provider = PROVIDERS[/** @type {'standard'|'iya'} */ (signerFor(alg))];
    const held = await provider.createKey(alg, { keyPair, secret, extractable });
    // RFC 7638 thumbprint: EC `crv kty x y`, RSA `e kty n`, OKP `crv kty x`, AKP (RFC 9964) `alg kty pub`.
    const thumbprint = await calculateJwkThumbprint(held.publicJwk, 'sha256');
    const key = new ClientKey(alg, held.privateKey, { ...held.publicJwk, alg, kid: thumbprint }, thumbprint);
    if (held.secret) {
      key.#secret = held.secret;
      key.secret = held.secret;
    }
    key.keyPair = held.keyPair;
    key.extractable = held.extractable;
    return key;
  }

  /**
   * Loads the key held in `store`, or creates one and stores it.
   * @param {KeyStore} store
   * @param {{ alg?: string }} [opts]
   * @returns {Promise<ClientKey>}
   */
  static async loadOrCreate(store, { alg = 'ES256' } = {}) {
    const held = await store.get();
    if (held?.alg === alg && held.keyPair) return ClientKey.create({ alg, keyPair: held.keyPair });
    if (held?.alg === alg && held.secret) return ClientKey.create({ alg, secret: held.secret });
    const key = await ClientKey.create({ alg, extractable: store.extractable === true });
    await store.set(key.secret ? { alg, secret: key.secret } : { alg, keyPair: /** @type {CryptoKeyPair} */ (key.keyPair) });
    return key;
  }

  /**
   * The key object a grant request carries by value (RFC 9635 section 7.1): the proof method and the
   * public JWK. Register exactly this on the AS (iya-sts: the application's `gnapKey`).
   * @returns {{ proof: string, jwk: Record<string, any> }}
   */
  keyObject() {
    return { proof: 'httpsig', jwk: { ...this.publicJwk } };
  }

  /**
   * Signs bytes with the private key, as RFC 9421 section 3.3.7 does for a JWS algorithm: the JWS
   * signature encoding. ECDSA signatures are the raw `r || s` concatenation (what WebCrypto produces);
   * a composite is the ML-DSA signature then the DER ECDSA or the EdDSA signature.
   * @param {Uint8Array} data
   * @returns {Promise<Uint8Array>}
   */
  async sign(data) {
    if (this.#secret) return PROVIDERS.iya.sign(this.alg, this.#secret, data);
    return PROVIDERS.standard.sign(this.alg, this.#privateKey, data);
  }
}

/**
 * Keeps one client key pair in IndexedDB. CryptoKeys are stored as-is (structured clone), so a
 * non-extractable private key survives page loads without ever being exported.
 */
export class IndexedDBKeyStore {
  #name;
  #key;

  /** @param {{ database?: string, key?: string }} [opts] */
  constructor({ database = 'gnap-caep-client', key = 'client-key' } = {}) {
    this.#name = database;
    this.#key = key;
  }

  #open() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(this.#name, 1);
      req.onupgradeneeded = () => req.result.createObjectStore('keys');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async #tx(mode, fn) {
    const db = await this.#open();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction('keys', mode);
        const req = fn(tx.objectStore('keys'));
        tx.oncomplete = () => resolve(req.result);
        tx.onerror = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  /** @returns {Promise<StoredKey|undefined>} */
  get() { return this.#tx('readonly', (s) => s.get(this.#key)); }
  /** @param {StoredKey} value @returns {Promise<void>} */
  set(value) { return this.#tx('readwrite', (s) => s.put(value, this.#key)); }
  /** @returns {Promise<void>} */
  delete() { return this.#tx('readwrite', (s) => s.delete(this.#key)); }
}

/**
 * Keeps one client key pair in Web Storage, sessionStorage by default. Storage holds strings, so the
 * private key is a JWK (or, for a byte-held algorithm, the secret key in base64url) and therefore extractable. It survives a reload and the round trip to the
 * authorization server, and it is cleared when the tab closes.
 */
export class WebStorageKeyStore {
  #storage;
  #key;

  /** @param {{ storage?: Storage, key?: string }} [opts] */
  constructor({ storage = globalThis.sessionStorage, key = 'gnap-caep-client:client-key' } = {}) {
    if (!storage) throw new TypeError('Web Storage is not available here');
    this.extractable = true;
    this.#storage = storage;
    this.#key = key;
  }

  /** @returns {Promise<StoredKey|undefined>} */
  async get() {
    const raw = this.#storage.getItem(this.#key);
    if (!raw) return undefined;
    const saved = JSON.parse(raw);
    if (saved?.alg && typeof saved.secret === 'string') {
      return { alg: saved.alg, secret: Uint8Array.from(atob(saved.secret.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)) };
    }
    if (!saved?.alg || !saved.privateJwk || !saved.publicJwk) return undefined;
    const [privateKey, publicKey] = await Promise.all([
      importJWK(saved.privateJwk, saved.alg, { extractable: true }),
      importJWK(saved.publicJwk, saved.alg),
    ]);
    return { alg: saved.alg, keyPair: { privateKey: /** @type {CryptoKey} */ (privateKey), publicKey: /** @type {CryptoKey} */ (publicKey) } };
  }

  /** @param {StoredKey} value @returns {Promise<void>} */
  async set(value) {
    if (value?.secret) {
      this.#storage.setItem(this.#key, JSON.stringify({ alg: value.alg, secret: base64url(value.secret) }));
      return;
    }
    const privateKey = value?.keyPair?.privateKey;
    if (!privateKey?.extractable) throw new TypeError('WebStorageKeyStore can only store an extractable private key');
    const [privateJwk, publicJwk] = await Promise.all([exportJWK(privateKey), exportJWK(value.keyPair.publicKey)]);
    this.#storage.setItem(this.#key, JSON.stringify({ alg: value.alg, privateJwk, publicJwk }));
  }

  async delete() {
    this.#storage.removeItem(this.#key);
  }
}

/** Keeps a client key in memory only (a new key, so a new client instance, after every page load). */
export class MemoryKeyStore {
  #value;
  /** @returns {Promise<StoredKey|undefined>} */
  async get() { return this.#value; }
  /** @param {StoredKey} value */
  async set(value) { this.#value = value; }
  async delete() { this.#value = undefined; }
}
