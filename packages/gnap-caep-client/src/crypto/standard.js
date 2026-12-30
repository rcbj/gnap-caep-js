import { exportJWK, generateKeyPair, importJWK, jwtVerify } from 'jose';

/**
 * The `standard` provider (see src/crypto/algorithms.js): panva `jose` over the platform's WebCrypto.
 *
 * - A JWT in an algorithm whose every row is `standard` goes to jose's `jwtVerify` whole: jose parses it,
 *   refuses `none`, `crit` and anything outside `algorithms`, picks the key from the JWK Set by `kid`, key
 *   type, curve, `use` and `key_ops`, refuses RSA keys under 2048 bits, and checks the claims.
 * - A client key is generated, imported and exported by jose (`generateKeyPair`, `importJWK`, `exportJWK`).
 *   jose has no detached signing primitive (its signing input is always the base64url header, a dot and
 *   the payload), so the RFC 9421 signature base of an `httpsig` key proof is signed by WebCrypto's
 *   `sign()` with that key; the result is the JWS signature encoding (ECDSA as raw `r || s`), which is what
 *   RFC 9421 section 3.3.7 asks for. The same holds for `verifyBytes`.
 *
 * Nothing here is mutable: the adapter is frozen and keeps no state between calls.
 */

/** WebCrypto verification parameters for the algorithms jose verifies (RFC 7518; ECDSA as raw r || s). */
const WEBCRYPTO_VERIFY = {
  ES256: { name: 'ECDSA', hash: 'SHA-256' }, ES384: { name: 'ECDSA', hash: 'SHA-384' }, ES512: { name: 'ECDSA', hash: 'SHA-512' },
  PS256: { name: 'RSA-PSS', saltLength: 32 }, PS384: { name: 'RSA-PSS', saltLength: 48 }, PS512: { name: 'RSA-PSS', saltLength: 64 },
  RS256: { name: 'RSASSA-PKCS1-v1_5' }, RS384: { name: 'RSASSA-PKCS1-v1_5' }, RS512: { name: 'RSASSA-PKCS1-v1_5' },
};

/** WebCrypto parameters for signing with each JWS algorithm (RFC 9421 section 3.3.7). */
const SIGN_PARAMS = {
  ES256: { name: 'ECDSA', hash: 'SHA-256' },
  ES384: { name: 'ECDSA', hash: 'SHA-384' },
  ES512: { name: 'ECDSA', hash: 'SHA-512' },
  PS256: { name: 'RSA-PSS', saltLength: 32 },
  PS384: { name: 'RSA-PSS', saltLength: 48 },
  PS512: { name: 'RSA-PSS', saltLength: 64 },
  RS256: { name: 'RSASSA-PKCS1-v1_5' },
  RS384: { name: 'RSASSA-PKCS1-v1_5' },
  RS512: { name: 'RSASSA-PKCS1-v1_5' },
  EdDSA: { name: 'Ed25519' },
};

/** @type {import('./providers.js').JoseProvider} */
export const standard = Object.freeze({
  name: /** @type {const} */ ('standard'),

  /**
   * @param {string} token
   * @param {any} keySource
   * @param {Record<string, any>} options
   */
  verifyJwt(token, keySource, options) {
    return jwtVerify(token, keySource, options);
  },

  /**
   * Never throws: a key or signature WebCrypto refuses is `false`.
   * @param {string} alg
   * @param {Record<string, any>} jwk
   * @param {Uint8Array} input
   * @param {Uint8Array} sig
   */
  async verifyBytes(alg, jwk, input, sig) {
    try {
      if (alg === 'EdDSA' && jwk.crv === 'Ed25519') {
        const key = await importJWK({ kty: 'OKP', crv: 'Ed25519', x: jwk.x }, 'Ed25519');
        return await crypto.subtle.verify({ name: 'Ed25519' }, /** @type {CryptoKey} */ (key), /** @type {BufferSource} */ (sig), /** @type {BufferSource} */ (input));
      }
      const params = WEBCRYPTO_VERIFY[alg];
      if (!params) return false;
      const { kty, crv, x, y, n, e } = jwk;
      const key = await importJWK(Object.fromEntries(Object.entries({ kty, crv, x, y, n, e }).filter(([, v]) => v !== undefined)), alg);
      return await crypto.subtle.verify(params, /** @type {CryptoKey} */ (key), /** @type {BufferSource} */ (sig), /** @type {BufferSource} */ (input));
    } catch {
      return false;
    }
  },

  /**
   * A WebCrypto key pair, generated when none is given: non-extractable unless `extractable` is set;
   * RSA keys are 3072 bits (iya-sts in product mode refuses a peer RSA key under 3072 bits,
   * keys.peerRsaMinBits).
   * @param {string} alg
   * @param {{ keyPair?: CryptoKeyPair, extractable?: boolean }} opts
   */
  async createKey(alg, { keyPair, extractable = false }) {
    const pair = keyPair ?? await generateKeyPair(alg, { extractable, ...(/^(RS|PS)/.test(alg) ? { modulusLength: 3072 } : {}) });
    const { kty, crv, x, y, n, e } = await exportJWK(pair.publicKey);
    const publicJwk = Object.fromEntries(Object.entries({ kty, crv, x, y, n, e }).filter(([, v]) => v !== undefined));
    return { publicJwk, keyPair: pair, privateKey: pair.privateKey, extractable: pair.privateKey.extractable === true };
  },

  /**
   * @param {string} alg
   * @param {CryptoKey} privateKey
   * @param {Uint8Array} data
   */
  async sign(alg, privateKey, data) {
    return new Uint8Array(await crypto.subtle.sign(SIGN_PARAMS[alg], privateKey, /** @type {BufferSource} */ (data)));
  },
});
