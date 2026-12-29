import { byteKey, signBytes } from './iya-sign.js';
import { verifySignature } from './iya-verify.js';

/**
 * The `iya` provider (see src/crypto/algorithms.js): this library's own code for the JWS algorithms
 * neither jose nor browsers' WebCrypto offer yet, over @noble/curves, @noble/post-quantum and
 * @noble/hashes (`iya-verify.js` verifies, `iya-sign.js` signs; both moved unchanged from `jws.js` and
 * `signer.js`). It has no `verifyJwt`: a JWT in one of these algorithms is parsed, its key chosen and its
 * claims checked by `src/jws.js` (with jose's `decodeProtectedHeader` and `UnsecuredJWT.decode`), and only
 * the signature comes here. A key is held as bytes and is always extractable.
 *
 * Nothing here is mutable: the adapter is frozen, and the lazily imported modules are cached promises.
 */
/** @type {import('./providers.js').JoseProvider} */
export const iya = Object.freeze({
  name: /** @type {const} */ ('iya'),

  /**
   * False for a bad signature or key; throws jose's `JOSENotSupported` when a noble module cannot load.
   * @param {string} alg
   * @param {Record<string, any>} jwk
   * @param {Uint8Array} input
   * @param {Uint8Array} sig
   */
  verifyBytes(alg, jwk, input, sig) {
    return verifySignature(alg, jwk, input, sig);
  },

  /**
   * @param {string} alg
   * @param {{ secret?: Uint8Array }} opts generated when `secret` is absent
   */
  async createKey(alg, { secret }) {
    const held = await byteKey(alg, secret);
    return { publicJwk: held.publicJwk, secret: held.secret, extractable: true };
  },

  /**
   * @param {string} alg
   * @param {Uint8Array} secret
   * @param {Uint8Array} data
   */
  sign(alg, secret, data) {
    return signBytes(alg, secret, data);
  },
});
