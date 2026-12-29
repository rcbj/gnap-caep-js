import { iya } from './iya.js';
import { standard } from './standard.js';

/**
 * The JOSE provider interface both adapters implement. Which one runs for an algorithm is decided by
 * `src/crypto/algorithms.js` only; the checks above them (the allow-list, `crit` and `b64`, key selection by
 * `kid` from the JWK Set, the key fitting the algorithm, RSA of 2048 bits or more, `typ` and the claims, the
 * error classes callers see) are in `src/jws.js` and `src/keys.js` and are the same whichever runs.
 *
 * This library decrypts nothing (it receives no JWE), so the interface has no decryption.
 *
 * @typedef {object} HeldKey
 * @property {Record<string, string>} publicJwk the bare public JWK (no `alg`, no `kid`; an AKP key carries its `alg`)
 * @property {boolean} extractable whether script in the page can read the private key
 * @property {CryptoKeyPair} [keyPair] a WebCrypto key pair (`standard`)
 * @property {CryptoKey} [privateKey] its private key (`standard`)
 * @property {Uint8Array} [secret] the secret key bytes (`iya`)
 *
 * @typedef {object} JoseProvider
 * @property {'standard'|'iya'} name
 * @property {(token: string, keySource: any, options: Record<string, any>) => Promise<{ payload: Record<string, any>, protectedHeader: Record<string, any> }>} [verifyJwt]
 *   a whole JWT with the library's own parsing, key selection and claim checks (`standard` only)
 * @property {(alg: string, jwk: Record<string, any>, input: Uint8Array, sig: Uint8Array) => Promise<boolean>} verifyBytes
 *   a signature over bytes with one public JWK, in the JWS signature encoding
 * @property {(alg: string, opts: { keyPair?: CryptoKeyPair, extractable?: boolean, secret?: Uint8Array }) => Promise<HeldKey>} createKey
 *   generates a client key, or imports the one given
 * @property {(alg: string, privateKey: any, data: Uint8Array) => Promise<Uint8Array>} sign
 *   signs bytes (an RFC 9421 signature base) with a key `createKey` returned
 */

/** The adapters by name. Frozen: registered once, when the module loads, and never changed. */
export const PROVIDERS = Object.freeze({ standard, iya });
