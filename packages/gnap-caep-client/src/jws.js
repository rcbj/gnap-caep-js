import { base64url, decodeProtectedHeader, errors, UnsecuredJWT } from 'jose';
import { rowsFor, verifiedByStandard, verifierFor } from './crypto/algorithms.js';
import { PROVIDERS } from './crypto/providers.js';

/**
 * JWT verification for every algorithm in `ASYMMETRIC_JWS_ALGS`: the wrapper above both cryptography
 * providers. Which provider verifies an algorithm is decided by `src/crypto/algorithms.js` and nowhere else.
 *
 * - An algorithm whose every row is `standard` (RS*, PS*, ES256/384/512, `Ed25519`) goes to jose's
 *   `jwtVerify` unchanged, and so does `EdDSA` when every key that could verify it is Ed25519. jose parses the
 *   token, applies the allow-list, refuses `crit`, selects the key and checks the claims.
 * - jose has no plugin interface, so for the rest (`iya` rows: ES256K, `EdDSA` with Ed448, ML-DSA, SLH-DSA and
 *   the composites) this module does what jose would: it decodes the header with jose, applies the same
 *   allow-list, refuses `crit` and `b64`, selects keys from the JWK Set by `kid`, key type, curve, `alg`, `use`
 *   and `key_ops`, has the row's provider check the signature with each, and has jose check the claims
 *   (`UnsecuredJWT.decode` on the verified payload) with the same options and error classes.
 *
 * Errors are jose's own classes, so callers map them the same way whichever provider ran.
 */

/** jose's whole-JWT path: only the `standard` provider has one. */
const joseVerifyJwt = /** @type {NonNullable<import('./crypto/providers.js').JoseProvider['verifyJwt']>} */ (PROVIDERS.standard.verifyJwt);
const NONE_HEADER = base64url.encode(JSON.stringify({ alg: 'none' }));
const utf8 = new TextEncoder();

/**
 * Verifies a compact JWS JWT and its claims: a drop-in for jose's `jwtVerify` with a JWK Set from
 * `createRemoteJWKSet` (or `createLocalJWKSet`), covering every algorithm in `ASYMMETRIC_JWS_ALGS`.
 * @param {string} token
 * @param {any} keySource a jose JWK Set function (it has `jwks()`)
 * @param {Record<string, any> & { algorithms?: string[], typ?: string }} [options] jose's JWTVerifyOptions
 * @returns {Promise<{ payload: Record<string, any>, protectedHeader: Record<string, any> }>}
 */
export async function verifyJwt(token, keySource, options = {}) {
  if (typeof token !== 'string') throw new errors.JWSInvalid('Compact JWS must be a string');
  const parts = token.split('.');
  if (parts.length !== 3) throw new errors.JWSInvalid('Invalid Compact JWS');
  let header;
  try {
    header = decodeProtectedHeader(token);
  } catch (cause) {
    throw new errors.JWSInvalid('JWS Protected Header is invalid', { cause });
  }
  const { alg } = header;
  if (typeof alg !== 'string' || !rowsFor(alg).length || verifiedByStandard(alg)) {
    return joseVerifyJwt(token, keySource, options);
  }
  if (options.algorithms && !options.algorithms.includes(alg)) {
    throw new errors.JOSEAlgNotAllowed('"alg" (Algorithm) Header Parameter value not allowed');
  }
  if (header.crit !== undefined) throw new errors.JWSInvalid('Extension Header Parameter "crit" is not supported');
  if (header.b64 !== undefined) throw new errors.JWSInvalid('The "b64" Header Parameter is not supported');

  const keys = await selectKeys(keySource, header);
  // EdDSA with Ed25519 keys only: every key's row is `standard`, so jose's own path, unchanged.
  if (keys.every((k) => verifierFor(alg, k) === 'standard')) {
    return joseVerifyJwt(token, keySource, options);
  }

  const signature = decodeSegment(parts[2], 'signature');
  const input = utf8.encode(`${parts[0]}.${parts[1]}`);
  let verified = false;
  for (const jwk of keys) {
    const provider = PROVIDERS[/** @type {'standard'|'iya'} */ (verifierFor(alg, jwk))];
    if (await provider.verifyBytes(alg, jwk, input, signature)) {
      verified = true;
      break;
    }
  }
  if (!verified) throw new errors.JWSSignatureVerificationFailed();

  const { typ, algorithms, ...claimOptions } = options;
  if (typ !== undefined && (typeof header.typ !== 'string' || normalizeTyp(header.typ) !== normalizeTyp(typ))) {
    throw new errors.JWTClaimValidationFailed('unexpected "typ" JWT header value', {}, 'typ', 'check_failed');
  }
  // The signature is good: jose checks the claims (exp, nbf, iat, iss, aud, required claims…) exactly as
  // jwtVerify would, with the same error classes.
  const { payload } = UnsecuredJWT.decode(`${NONE_HEADER}.${parts[1]}.`, claimOptions);
  return { payload, protectedHeader: header };
}

/** @param {string} typ */
function normalizeTyp(typ) {
  return typ.toLowerCase().replace(/^application\//, '');
}

/**
 * Strict base64url (RFC 7515 §2): no padding, nothing outside the alphabet, no unused bits set.
 * @param {string} value
 * @param {string} what
 */
function decodeSegment(value, what) {
  let bytes;
  try {
    if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new Error('not base64url');
    bytes = base64url.decode(value);
  } catch (cause) {
    throw new errors.JWSInvalid(`Failed to base64url decode the ${what}`, { cause });
  }
  if (base64url.encode(bytes) !== value) throw new errors.JWSInvalid(`The ${what} is not canonical base64url`);
  return bytes;
}

/** @param {unknown} value */
function decodeKeyMember(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) return undefined;
  try {
    return base64url.decode(value);
  } catch {
    return undefined;
  }
}

/**
 * Whether a JWK may verify `alg` (RFC 8725 §3.1: the key decides, not the token).
 * @param {Record<string, any>} jwk
 * @param {string} alg
 */
function keyFitsAlg(jwk, alg) {
  if (alg === 'ES256K') return jwk.kty === 'EC' && jwk.crv === 'secp256k1' && (jwk.alg === undefined || jwk.alg === alg);
  if (alg === 'EdDSA') return jwk.kty === 'OKP' && (jwk.crv === 'Ed25519' || jwk.crv === 'Ed448') && (jwk.alg === undefined || jwk.alg === alg);
  // An AKP key is bound to one algorithm (RFC 9964 §3): its alg is required and must match.
  return jwk.kty === 'AKP' && jwk.alg === alg && typeof jwk.pub === 'string';
}

/**
 * The JWK Set's keys that can verify this token: by kid when it has one, by key type, curve and alg, and by
 * use / key_ops. Loads the set when it is not loaded or stale, and reloads once on a miss unless jose's
 * cooldown says the set was fetched a moment ago, as jose's own remote set does.
 * @param {any} keySource
 * @param {Record<string, any>} header
 */
async function selectKeys(keySource, header) {
  if (typeof keySource?.jwks !== 'function') throw new TypeError('The key source must be a jose JSON Web Key Set');
  const { alg, kid } = header;
  if (kid !== undefined && typeof kid !== 'string') throw new errors.JWSInvalid('"kid" must be a string');
  const remote = typeof keySource.reload === 'function';
  /** @param {Record<string, any>} jwk */
  const usable = (jwk) => jwk && typeof jwk === 'object'
    && keyFitsAlg(jwk, alg)
    && (kid === undefined || jwk.kid === kid)
    && (jwk.use === undefined || jwk.use === 'sig')
    && (jwk.key_ops === undefined || (Array.isArray(jwk.key_ops) && jwk.key_ops.includes('verify')));
  const find = () => (keySource.jwks()?.keys ?? []).filter(usable);
  if (remote && (!keySource.jwks() || !keySource.fresh)) await keySource.reload();
  let found = find();
  if (!found.length && remote && !keySource.coolingDown) {
    await keySource.reload();
    found = find();
  }
  if (!found.length) throw new errors.JWKSNoMatchingKey();
  return found;
}

/**
 * Verifies a signature over arbitrary bytes with a public JWK, in the JWS algorithm's signature
 * encoding: what an RFC 9421 signature with a JWS algorithm (section 3.3.7) carries. Every algorithm
 * in `ASYMMETRIC_JWS_ALGS`; the row's provider checks the signature. Never throws: a malformed key or
 * signature is `false`.
 * @param {string} alg
 * @param {Record<string, any>} jwk
 * @param {Uint8Array} input
 * @param {Uint8Array} sig
 * @returns {Promise<boolean>}
 */
export async function verifySignatureBytes(alg, jwk, input, sig) {
  try {
    if (!jwk || typeof jwk !== 'object' || (jwk.alg !== undefined && jwk.alg !== alg)) return false;
    // Where jose does not select the key (an algorithm with an `iya` row), the key must fit it here.
    if (rowsFor(alg).length && !verifiedByStandard(alg) && !keyFitsAlg(jwk, alg)) return false;
    if (jwk.kty === 'RSA' && Math.ceil((decodeKeyMember(jwk.n)?.length ?? 0) * 8) < 2048) return false;
    const name = verifierFor(alg, jwk);
    if (!name) return false;
    return await PROVIDERS[name].verifyBytes(alg, jwk, input, sig);
  } catch {
    return false;
  }
}
