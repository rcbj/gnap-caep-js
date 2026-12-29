/**
 * Asymmetric JWS algorithms this library can verify, in browsers and Node.js: SETs and id_token assertions.
 *
 * Who verifies each one is its row in `src/crypto/algorithms.js`: jose (`standard`) verifies RS*, PS*,
 * ES256/384/512, `Ed25519`, and `EdDSA` with an Ed25519 key; the library's own code (`iya`) verifies the
 * rest, which jose or browsers' WebCrypto do not offer yet, with @noble/curves (ES256K, `EdDSA` with an Ed448
 * key) and @noble/post-quantum (ML-DSA, SLH-DSA, and the ML-DSA half of the composites), imported only when a
 * token needs them. `EdDSA` covers both curves; the key's `crv` decides.
 */
export const ASYMMETRIC_JWS_ALGS = Object.freeze([
  'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'ES256K', 'EdDSA', 'Ed25519',
  'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s',
  'ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384', 'ML-DSA-87-ES384',
  'ML-DSA-44-Ed25519', 'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448',
]);
