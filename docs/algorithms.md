---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Providers

Every JWS algorithm has one row in `src/crypto/algorithms.js`, and that row is the only place the library chooses who does its cryptography:

- **`standard`**: [`jose`](https://github.com/panva/jose) 6.3.1 or later over the platform's WebCrypto. A token in such an algorithm goes to jose's `jwtVerify` whole: jose parses it, applies the allow-list, refuses `none` and `crit`, picks the key from the JWK Set and checks the claims. A client key is generated, imported and exported by jose; jose has no detached signing primitive, so WebCrypto's `sign()` signs the RFC 9421 signature base with that key.
- **`iya`**: the library's own code (`src/crypto/iya-verify.js`, `src/crypto/iya-sign.js`) over the audited @noble modules, for what jose or browsers' WebCrypto do not offer yet. jose has no plugin interface, so `src/jws.js` dispatches on the header's `alg` before calling jose. It then does what jose would: jose decodes the header, the same allow-list applies, `crit` and `b64` are refused, keys are selected by `kid` from the JWK Set and must fit the algorithm, the row's provider checks the signature, and jose's `UnsecuredJWT.decode` checks the claims with the same options and error classes.

Each `iya` row names the released support it is waiting for. `test/crypto-providers.test.js` lists every one of them, so moving a row to `standard` is one line in the table once that release exists. Only released library features count. A draft algorithm whose wire format the library pins itself (the composites) stays `iya`. ML-DSA stays `iya` although jose 6.3.1 has it: jose runs ML-DSA only where WebCrypto has it, and among browsers that is Chromium 155 and later only. The policy above both providers is the same whichever runs. The library decrypts nothing, so the table has no JWE rows.


## Signature algorithms

### Verified

Security Event Tokens and `id_token` subject assertions are verified with any of these JWS algorithms (`ASYMMETRIC_JWS_ALGS`; `idToken.algorithms` narrows the list for assertions). The verifier chooses the algorithm from its allow-list and the key, never from the token alone (RFC 8725 §3.1).

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5 | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Provider `standard` (jose, WebCrypto). |
| `RS384` | RSA PKCS#1 v1.5 | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Provider `standard` (jose, WebCrypto). |
| `RS512` | RSA PKCS#1 v1.5 | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Provider `standard` (jose, WebCrypto). |
| `PS256` | RSA-PSS | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Provider `standard` (jose, WebCrypto). |
| `PS384` | RSA-PSS | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Provider `standard` (jose, WebCrypto). |
| `PS512` | RSA-PSS | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Provider `standard` (jose, WebCrypto). |
| `ES256` | ECDSA P-256 | SETs, `id_token` assertions | RFC 7518. Provider `standard` (jose, WebCrypto). |
| `ES384` | ECDSA P-384 | SETs, `id_token` assertions | RFC 7518. Provider `standard` (jose, WebCrypto). |
| `ES512` | ECDSA P-521 | SETs, `id_token` assertions | RFC 7518. Provider `standard` (jose, WebCrypto). |
| `ES256K` | ECDSA secp256k1 | SETs, `id_token` assertions | RFC 8812. Provider `iya` (@noble/curves). |
| `EdDSA` | EdDSA (Ed25519 and Ed448) | SETs, `id_token` assertions | RFC 8037; the key's `crv` decides the curve, and must be the key actually used. Provider `standard` (jose, WebCrypto) for an Ed25519 key; `iya` (@noble/curves) for an Ed448 key. |
| `Ed25519` | EdDSA Ed25519 | SETs, `id_token` assertions | RFC 9864. Provider `standard` (jose, WebCrypto). |
| `ML-DSA-44` | ML-DSA (post-quantum) | SETs, `id_token` assertions | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Provider `iya` (@noble/post-quantum). |
| `ML-DSA-65` | ML-DSA (post-quantum) | SETs, `id_token` assertions | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Provider `iya` (@noble/post-quantum). |
| `ML-DSA-87` | ML-DSA (post-quantum) | SETs, `id_token` assertions | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Provider `iya` (@noble/post-quantum). |
| `SLH-DSA-SHA2-128s` | SLH-DSA (post-quantum) | SETs, `id_token` assertions | FIPS 205. Provider `iya` (@noble/post-quantum). |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (post-quantum) | SETs, `id_token` assertions | FIPS 205. Provider `iya` (@noble/post-quantum). |
| `ML-DSA-44-ES256` | Composite ML-DSA + ECDSA P-256 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Provider `iya` (@noble/post-quantum, WebCrypto). |
| `ML-DSA-65-ES256` | Composite ML-DSA + ECDSA P-256 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Provider `iya` (@noble/post-quantum, WebCrypto). |
| `ML-DSA-65-ES384` | Composite ML-DSA + ECDSA P-384 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Provider `iya` (@noble/post-quantum, WebCrypto). |
| `ML-DSA-87-ES384` | Composite ML-DSA + ECDSA P-384 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Provider `iya` (@noble/post-quantum, WebCrypto). |
| `ML-DSA-44-Ed25519` | Composite ML-DSA + Ed25519 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-07. Provider `iya` (@noble/post-quantum, WebCrypto). |
| `ML-DSA-65-Ed25519` | Composite ML-DSA + Ed25519 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-03 name. Provider `iya` (@noble/post-quantum, WebCrypto). |
| `ML-DSA-87-Ed448` | Composite ML-DSA + Ed448 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-03 name; SHAKE256 pre-hash (@noble/hashes). Provider `iya` (@noble/post-quantum, @noble/curves). |

**Composites.** Both the draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are accepted for the ECDSA composites: -07 (`0x04 || x || y` key, DER signature) and -03 (`x || y`, `r || s`). A composite signature is valid only when both its ML-DSA half and its traditional half verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964); the composite names are draft names and may change.

**Keys.** The key is chosen by `kid` (when the token names one) from the provider's or transmitter's JWKS and must fit the algorithm: an EC key on the algorithm's curve, an OKP key whose `crv` the algorithm uses, an `AKP` key whose `alg` is the token's. A key whose `use` is not `sig`, or whose `key_ops` lacks `verify`, is not used. RSA keys under 2048 bits are refused. Base64url is decoded strictly, above both providers: each of a token's three segments, and every `x`, `y`, `n`, `e` and `pub` member of a key, must use the URL-safe alphabet without padding, have a possible length, and be exactly what its own octets encode to. A token that fails is refused, and a key that fails is not used.

**Refused.** `none`, and `HS256`/`HS384`/`HS512`: a public client has no secret to check a MAC with. A `crit` header is refused.

**Runtime.** jose 6.3 verifies what WebCrypto offers in every browser (RSA, ECDSA P-256/384/521, Ed25519). Browsers' WebCrypto has no ML-DSA, SLH-DSA, Ed448 or secp256k1, so those are verified in JavaScript by the audited, MIT-licensed [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) 0.8, [`@noble/curves`](https://github.com/paulmillr/noble-curves) 2.5 and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) 2.5, imported the first time a token needs them (see [Installing](#installing) for the import map). Under Node.js (tests, tools, the demo server) the library needs Node.js 24.22.1 or later (`engines`): Node.js 24.8 is the oldest whose `node:crypto` has every one of these algorithms, and 24.22.1 is the release that fixes HTTP2Shell (CVE-2026-111497). Continuous integration runs the suite on Node.js 24.22.1 and 26.13.1.

**Interop.** Every algorithm is checked against vectors produced by iya-sts's own signer (`test/fixtures/sig-interop`): each valid one verifies and each altered one is refused through the SET receiver (`SSFReceiver`), and `id_token` assertions in those algorithms are tested in the same file. `test/signature-algorithms.test.js` fails if any algorithm on `ASYMMETRIC_JWS_ALGS` has no passing vector.

The noble modules are loaded with dynamic `import()` the first time a token needs them: a bundler puts them in separate chunks, and a page whose provider signs with RS256 or ES256 never downloads them. Measured with esbuild (minified, gzipped): ML-DSA about 28 KB (10 KB), SLH-DSA 36 KB (12 KB), Ed448 38 KB (14 KB), secp256k1 46 KB (17 KB), SHAKE256 11 KB (4 KB); they share @noble/hashes, so loading several costs less than the sum. Without a bundler, map the `@noble/*` prefixes in the import map (see [Installing](#installing)). An ML-DSA signature takes a few milliseconds to verify and an SLH-DSA one some tens of milliseconds.

### Signed by the library

The library signs with one key, the client key (`ClientKey` in `src/keys.js`; the `standard` provider, `src/crypto/standard.js`, for the WebCrypto algorithms and the `iya` provider, `src/crypto/iya-sign.js`, for the algorithms WebCrypto lacks): every grant, continuation, rotation and revocation request it sends to the authorization server (discovery's `OPTIONS` is not signed), and every resource request made through `resourceHeaders` or `fetchResource` with a key-bound token, carries an `httpsig` key proof. `mtls`, `jwsd` and `jws` key proofs are not offered.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| GNAP key proof `httpsig`: an HTTP message signature (RFC 9421, as RFC 9635 section 7.3.1 profiles it; `signRequest` in `src/httpsig.js`, `ClientKey.sign`) on grant, continuation, rotation and revocation requests, and on resource requests with a key-bound token | `CLIENT_KEY_ALGS`: `ES256`, `ES384`, `ES512` (raw `r` then `s`), `PS256`, `PS384`, `PS512` (salt = hash length), `RS256`, `RS384`, `RS512`, `EdDSA` (Ed25519), `ES256K`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448`. Each is the JWS algorithm with its JWS signature encoding (RFC 9421 section 3.3.7). **No `alg` parameter is sent**: the authorization server takes the algorithm from the registered JWK's `alg`. That is the only way to name `PS256` and the other JWS-only algorithms, which have no RFC 9421 name (RFC 9421 names only `rsa-pss-sha512`, `rsa-v1_5-sha256`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `ed25519`). **iya-sts advertises the post-quantum ones for GNAP but refuses them until rcbj/iya-sts#2709** (`GNAP_PENDING_ALGS`); they work with an authorization server that accepts them | `ES256` | **`standard`: WebCrypto** (keys generated by `jose`): EC P-256/384/521, RSA **3072** bits (iya-sts's product floor for a peer RSA key), Ed25519; non-extractable, except with `WebStorageKeyStore`. **`iya`: held as bytes** in the page (`@noble/curves`, `@noble/post-quantum`): secp256k1, ML-DSA (32-octet seed), SLH-DSA (64-octet secret key), the composites (ML-DSA seed then the traditional key; the ECDSA half DER-encoded, draft-ietf-jose-pq-composite-sigs-07). These are **always extractable** | `alg` (one of `CLIENT_KEY_ALGS`; anything else fails), `keyStore`, or `key` (a ready `ClientKey`). Covered components: `@method`, `@target-uri`, `content-digest` (RFC 9530 `sha-256`) when there is a body, `authorization` when a token is presented. Parameters: `created`, `nonce` (16 random bytes), `keyid` (the JWK thumbprint), `tag="gnap"`; label `sig1`. The authorization server must list `httpsig` in `key_proofs_supported` |

**Key extractability.** `ClientKey.extractable` says whether script in the page can read the private key. A WebCrypto key in `IndexedDBKeyStore` or `MemoryKeyStore` is non-extractable: it can sign while the page is open but cannot be read out. A key in `WebStorageKeyStore` is extractable, because Web Storage holds strings. An `ES256K`, ML-DSA, SLH-DSA or composite key is always extractable, whatever the store, because WebCrypto has none of these algorithms and the key is held as bytes. Keep the default `ES256` (or another WebCrypto algorithm) when a non-extractable key matters more than a post-quantum one. EdDSA with Ed448 is not offered for signing: browsers' WebCrypto has no Ed448.

A token issued with the `bearer` flag is presented without a signature, and is refused unless `requireBoundTokens` is turned off. ML-DSA signing takes a few milliseconds; SLH-DSA signing takes hundreds of milliseconds to seconds per request in a browser.

## Encryption algorithms

This library performs no encryption or decryption. GNAP access tokens are opaque to it, and it does not decrypt an encrypted `id_token` assertion. Grants, transactions and the client key are kept unencrypted in the store the application picks (memory, `sessionStorage` or IndexedDB); a key-bound token is useless without the key. TLS is the browser's (or Node.js's), not the library's.

**Other cryptography:** the interaction finish hash (RFC 9635 section 4.2.3, `interactionHash` in `src/gnap-client.js`), `sha-256` by default or `sha-512` (`hashMethod`), compared in constant time (`timingSafeEqual` in `src/util.js`, both sides SHA-256-hashed first); the interaction nonce, 32 random bytes, and the signature nonce, 16, from `crypto.getRandomValues`; `Content-Digest` `sha-256`; the RFC 7638 SHA-256 JWK thumbprint, computed by jose's `calculateJwkThumbprint` (`alg kty pub` for an `AKP` key), which is the key's `kid` and `keyid`; an account's id, SHA-256 of its issuer and subject.

**Interop.** `test/outbound.test.js` signs a grant request with every algorithm of `CLIENT_KEY_ALGS`, verifies it with the library's own verifier (`verifySignatureBytes` in `src/jws.js`), runs whole grants against the test authorization server with several of them, and fails if `CLIENT_KEY_ALGS` differs from what iya-sts accepts. With `OUTBOUND_ARTIFACTS_DIR` set it writes the signed requests for iya-sts's verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`), which accepted all 11 classical ones in development mode and all but `ES256K` (a development-only curve there) in product mode, and refused the 12 post-quantum ones as rcbj/iya-sts#2709 describes.
