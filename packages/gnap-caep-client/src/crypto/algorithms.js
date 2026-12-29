/**
 * THE ONE PLACE A CRYPTOGRAPHY PROVIDER IS CHOSEN, for every JWS algorithm this library verifies or signs.
 *
 * - `standard` is panva `jose` over the platform's WebCrypto: jose parses the JWS, refuses `none`, `crit`
 *   and algorithms outside the caller's allow-list, selects the key from the JWK Set and checks the claims;
 *   jose generates and imports the client key, and WebCrypto signs the RFC 9421 signature base with it
 *   (`src/crypto/standard.js`).
 * - `iya` is this library's own code for what jose or browsers' WebCrypto do not offer yet, over the
 *   audited @noble modules (`src/crypto/iya.js`). The JWT around it is still decoded by jose
 *   (`decodeProtectedHeader`, and `UnsecuredJWT.decode` for the claims), and the checks above both
 *   providers live in `src/jws.js` and `src/keys.js`.
 *
 * A row's `verify` names who verifies the algorithm (SETs, `id_token` assertions, and
 * `verifySignatureBytes`), and its `sign` who signs a GNAP `httpsig` key proof with it (`null`: not
 * offered for signing). `EdDSA` has one row per curve, because the key's `crv` decides the curve. An `iya`
 * row's `awaiting` names the RELEASED library or platform support that would let it move to `standard`;
 * `test/crypto-providers.test.js` lists every one, so moving a row later is that test's checklist plus this
 * line. Only released library features count: a draft algorithm whose wire format the library pins itself
 * stays `iya` even when a library offers it behind an experimental flag.
 *
 * The table is frozen when the module loads and never changes afterwards, so concurrent verifications
 * cannot see it change under them.
 */

/** @typedef {'standard'|'iya'} ProviderName */

/**
 * @typedef {object} AlgorithmRow
 * @property {string} alg the JWS `alg`
 * @property {string} [crv] the key's curve, for `EdDSA` only
 * @property {ProviderName} verify
 * @property {ProviderName|null} sign
 * @property {string} [awaiting] for an `iya` row: what would let it move to `standard`
 */

const STANDARD = 'standard';
const IYA = 'iya';

const NO_SECP256K1 = 'jose: ES256K (jose 6.3.1 has none, and WebCrypto has no secp256k1 in any browser)';
const NO_ED448 = 'jose: EdDSA with Ed448 (jose 6.3.1 verifies EdDSA with Ed25519 only), and Ed448 in Chromium\'s WebCrypto';
const NO_ML_DSA = 'browsers\' WebCrypto: jose ^6.3.1 verifies and signs ML-DSA with AKP keys, but only where WebCrypto has ML-DSA (Chromium 155+); moves when Firefox and Safari ship it';
const NO_SLH_DSA = 'jose: SLH-DSA (FIPS 205; jose 6.3.1 has none), and SLH-DSA in browsers\' WebCrypto';
const NO_COMPOSITE = 'jose: draft-ietf-jose-pq-composite-sigs, once it is an RFC and a released jose implements it (jose 6.3.1 has none; the library pins the -07 and -03 encodings itself)';

/** @param {string} alg @param {Omit<AlgorithmRow, 'alg'>} rest @returns {AlgorithmRow} */
const row = (alg, rest) => Object.freeze({ alg, ...rest });

/** @type {readonly AlgorithmRow[]} */
export const JWS_ALGORITHMS = Object.freeze([
  row('RS256', { verify: STANDARD, sign: STANDARD }),
  row('RS384', { verify: STANDARD, sign: STANDARD }),
  row('RS512', { verify: STANDARD, sign: STANDARD }),
  row('PS256', { verify: STANDARD, sign: STANDARD }),
  row('PS384', { verify: STANDARD, sign: STANDARD }),
  row('PS512', { verify: STANDARD, sign: STANDARD }),
  row('ES256', { verify: STANDARD, sign: STANDARD }),
  row('ES384', { verify: STANDARD, sign: STANDARD }),
  row('ES512', { verify: STANDARD, sign: STANDARD }),
  row('ES256K', { verify: IYA, sign: IYA, awaiting: NO_SECP256K1 }),
  row('EdDSA', { crv: 'Ed25519', verify: STANDARD, sign: STANDARD }),
  row('EdDSA', { crv: 'Ed448', verify: IYA, sign: null, awaiting: NO_ED448 }),
  row('Ed25519', { verify: STANDARD, sign: null }),
  row('ML-DSA-44', { verify: IYA, sign: IYA, awaiting: NO_ML_DSA }),
  row('ML-DSA-65', { verify: IYA, sign: IYA, awaiting: NO_ML_DSA }),
  row('ML-DSA-87', { verify: IYA, sign: IYA, awaiting: NO_ML_DSA }),
  row('SLH-DSA-SHA2-128s', { verify: IYA, sign: IYA, awaiting: NO_SLH_DSA }),
  row('SLH-DSA-SHAKE-128s', { verify: IYA, sign: IYA, awaiting: NO_SLH_DSA }),
  row('ML-DSA-44-ES256', { verify: IYA, sign: IYA, awaiting: NO_COMPOSITE }),
  row('ML-DSA-65-ES256', { verify: IYA, sign: IYA, awaiting: NO_COMPOSITE }),
  row('ML-DSA-65-ES384', { verify: IYA, sign: IYA, awaiting: NO_COMPOSITE }),
  row('ML-DSA-87-ES384', { verify: IYA, sign: IYA, awaiting: NO_COMPOSITE }),
  row('ML-DSA-44-Ed25519', { verify: IYA, sign: IYA, awaiting: NO_COMPOSITE }),
  row('ML-DSA-65-Ed25519', { verify: IYA, sign: IYA, awaiting: NO_COMPOSITE }),
  row('ML-DSA-87-Ed448', { verify: IYA, sign: IYA, awaiting: NO_COMPOSITE }),
]);

/**
 * The rows of one `alg` (two for `EdDSA`, one per curve; none for an algorithm the library does not know).
 * @param {unknown} alg
 * @returns {AlgorithmRow[]}
 */
export function rowsFor(alg) {
  return JWS_ALGORITHMS.filter((r) => r.alg === alg);
}

/**
 * The row that applies to `alg` with this key (the key's `crv` picks the `EdDSA` row).
 * @param {unknown} alg
 * @param {{ crv?: unknown }} [jwk]
 * @returns {AlgorithmRow|undefined}
 */
export function rowFor(alg, jwk) {
  const rows = rowsFor(alg);
  if (rows.length < 2) return rows[0];
  return rows.find((r) => r.crv === jwk?.crv);
}

/**
 * Who verifies `alg` with this key. Undefined when the library has no row for it.
 * @param {unknown} alg
 * @param {{ crv?: unknown }} [jwk]
 * @returns {ProviderName|undefined}
 */
export function verifierFor(alg, jwk) {
  return rowFor(alg, jwk)?.verify;
}

/**
 * Who signs with a client key of `alg` (`EdDSA` keys are Ed25519). Undefined when it is not offered.
 * @param {string} alg
 * @returns {ProviderName|undefined}
 */
export function signerFor(alg) {
  return rowFor(alg, { crv: 'Ed25519' })?.sign ?? undefined;
}

/** Whether every row of `alg` is verified by jose (a token in it goes to jose's `jwtVerify` whole). */
export function verifiedByStandard(/** @type {unknown} */ alg) {
  const rows = rowsFor(alg);
  return rows.length > 0 && rows.every((r) => r.verify === STANDARD);
}
