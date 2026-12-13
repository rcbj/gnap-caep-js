# gnap-caep-client

A **GNAP** ([RFC 9635](https://www.rfc-editor.org/rfc/rfc9635)) client for browser single-page apps, written in JavaScript with TypeScript declarations, and a demo app built on it. The client instance runs in the page: it is identified by a key generated in the browser, signs every request with HTTP message signatures, signs people in through a grant they approve at the authorization server, and receives CAEP security events through the Shared Signals Framework.

It is the GNAP counterpart of [`oidc-caep-client`](https://github.com/rcbj/oidc-caep-client), and it is built and tested against [iya-sts](https://rcbj.github.io/iya-sts/gnap.html)'s GNAP authorization server.

**Documentation:** <https://rcbj.github.io/gnap-caep-js/>

| Path | |
|---|---|
| [`packages/gnap-caep-client`](packages/gnap-caep-client) | The library, published to npm as [`gnap-caep-client`](https://www.npmjs.com/package/gnap-caep-client). |
| [`demo`](demo) | A demo single-page app, run in one container. |
| [`scripts/configure-iya-sts.mjs`](scripts/configure-iya-sts.mjs) | Registers the demo as a GNAP client on a running iya-sts. |

## Install

```sh
npm install gnap-caep-client
```

See the [package README](packages/gnap-caep-client/README.md) for the reference and the [SPA guide](packages/gnap-caep-client/docs/spa-guide.md) for a walkthrough.

## Signature algorithms

### Verified

Security Event Tokens and `id_token` subject assertions are verified with any of these JWS algorithms (`ASYMMETRIC_JWS_ALGS`; `idToken.algorithms` narrows the list for assertions). The verifier chooses the algorithm from its allow-list and the key, never from the token alone (RFC 8725 §3.1).

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5 | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `RS384` | RSA PKCS#1 v1.5 | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `RS512` | RSA PKCS#1 v1.5 | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `PS256` | RSA-PSS | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `PS384` | RSA-PSS | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `PS512` | RSA-PSS | SETs, `id_token` assertions | RFC 7518; RSA key of 2048 bits or more. Verified by jose, WebCrypto. |
| `ES256` | ECDSA P-256 | SETs, `id_token` assertions | RFC 7518. Verified by jose, WebCrypto. |
| `ES384` | ECDSA P-384 | SETs, `id_token` assertions | RFC 7518. Verified by jose, WebCrypto. |
| `ES512` | ECDSA P-521 | SETs, `id_token` assertions | RFC 7518. Verified by jose, WebCrypto. |
| `ES256K` | ECDSA secp256k1 | SETs, `id_token` assertions | RFC 8812. Verified by @noble/curves. |
| `EdDSA` | EdDSA (Ed25519 and Ed448) | SETs, `id_token` assertions | RFC 8037; the key's `crv` decides the curve, and must be the key actually used. Verified by jose, WebCrypto (Ed25519); @noble/curves (Ed448). |
| `Ed25519` | EdDSA Ed25519 | SETs, `id_token` assertions | RFC 9864. Verified by jose, WebCrypto. |
| `ML-DSA-44` | ML-DSA (post-quantum) | SETs, `id_token` assertions | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Verified by @noble/post-quantum. |
| `ML-DSA-65` | ML-DSA (post-quantum) | SETs, `id_token` assertions | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Verified by @noble/post-quantum. |
| `ML-DSA-87` | ML-DSA (post-quantum) | SETs, `id_token` assertions | FIPS 204, RFC 9964 (`AKP` key bound to the `alg`). Verified by @noble/post-quantum. |
| `SLH-DSA-SHA2-128s` | SLH-DSA (post-quantum) | SETs, `id_token` assertions | FIPS 205. Verified by @noble/post-quantum. |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (post-quantum) | SETs, `id_token` assertions | FIPS 205. Verified by @noble/post-quantum. |
| `ML-DSA-44-ES256` | Composite ML-DSA + ECDSA P-256 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-65-ES256` | Composite ML-DSA + ECDSA P-256 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-65-ES384` | Composite ML-DSA + ECDSA P-384 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-87-ES384` | Composite ML-DSA + ECDSA P-384 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-07 (-03 encoding accepted). Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-44-Ed25519` | Composite ML-DSA + Ed25519 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-07. Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-65-Ed25519` | Composite ML-DSA + Ed25519 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-03 name. Verified by @noble/post-quantum, WebCrypto. |
| `ML-DSA-87-Ed448` | Composite ML-DSA + Ed448 | SETs, `id_token` assertions | draft-ietf-jose-pq-composite-sigs-03 name; SHAKE256 pre-hash (@noble/hashes). Verified by @noble/post-quantum, @noble/curves. |

**Composites.** Both the draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are accepted for the ECDSA composites: -07 (`0x04 || x || y` key, DER signature) and -03 (`x || y`, `r || s`). A composite signature is valid only when both its ML-DSA half and its traditional half verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964); the composite names are draft names and may change.

**Keys.** The key is chosen by `kid` (when the token names one) from the provider's or transmitter's JWKS and must fit the algorithm: an EC key on the algorithm's curve, an OKP key whose `crv` the algorithm uses, an `AKP` key whose `alg` is the token's. A key whose `use` is not `sig`, or whose `key_ops` lacks `verify`, is not used. RSA keys under 2048 bits are refused.

**Refused.** `none`, and `HS256`/`HS384`/`HS512`: a public client has no secret to check a MAC with. A `crit` header is refused.

**Runtime.** jose 6.2 verifies what WebCrypto offers in every browser (RSA, ECDSA P-256/384/521, Ed25519). Browsers' WebCrypto has no ML-DSA, SLH-DSA, Ed448 or secp256k1, so those are verified in JavaScript by the audited, MIT-licensed [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) 0.8, [`@noble/curves`](https://github.com/paulmillr/noble-curves) 2.5 and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) 2.5, imported the first time a token needs them (see [Installing](https://rcbj.github.io/gnap-caep-js/reference.html#installing) for the import map). Under Node.js (tests, tools, the demo server) the library needs Node.js 24.22.1 or later (`engines`): Node.js 24.8 is the oldest whose `node:crypto` has every one of these algorithms, and 24.22.1 is the release that fixes HTTP2Shell (CVE-2026-111497). Continuous integration runs the suite on Node.js 24.22.1 and 26.13.1.

**Interop.** Every algorithm is checked against vectors produced by iya-sts's own signer (`packages/gnap-caep-client/test/fixtures/sig-interop`): each valid one verifies and each altered one is refused through the SET receiver (`SSFReceiver`), and `id_token` assertions in those algorithms are tested in the same file. `packages/gnap-caep-client/test/signature-algorithms.test.js` fails if any algorithm on `ASYMMETRIC_JWS_ALGS` has no passing vector.

### Signed by the library

The library signs with one key, the client key (`ClientKey` in `src/keys.js`; `src/signer.js` for the algorithms WebCrypto lacks): every grant, continuation, rotation and revocation request it sends to the authorization server (discovery's `OPTIONS` is not signed), and every resource request made through `resourceHeaders` or `fetchResource` with a key-bound token, carries an `httpsig` key proof. `mtls`, `jwsd` and `jws` key proofs are not offered.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| GNAP key proof `httpsig`: an HTTP message signature (RFC 9421, as RFC 9635 section 7.3.1 profiles it; `signRequest` in `src/httpsig.js`, `ClientKey.sign`) on grant, continuation, rotation and revocation requests, and on resource requests with a key-bound token | `CLIENT_KEY_ALGS`: `ES256`, `ES384`, `ES512` (raw `r` then `s`), `PS256`, `PS384`, `PS512` (salt = hash length), `RS256`, `RS384`, `RS512`, `EdDSA` (Ed25519), `ES256K`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448`. Each is the JWS algorithm with its JWS signature encoding (RFC 9421 section 3.3.7). **No `alg` parameter is sent**: the authorization server takes the algorithm from the registered JWK's `alg`. That is the only way to name `PS256` and the other JWS-only algorithms, which have no RFC 9421 name (RFC 9421 names only `rsa-pss-sha512`, `rsa-v1_5-sha256`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `ed25519`). **iya-sts advertises the post-quantum ones for GNAP but refuses them until rcbj/iya-sts#2709** (`GNAP_PENDING_ALGS`); they work with an authorization server that accepts them | `ES256` | **WebCrypto** (`jose`): EC P-256/384/521, RSA **3072** bits (iya-sts's product floor for a peer RSA key), Ed25519; non-extractable, except with `WebStorageKeyStore`. **Held as bytes** in the page (`@noble/curves`, `@noble/post-quantum`): secp256k1, ML-DSA (32-octet seed), SLH-DSA (64-octet secret key), the composites (ML-DSA seed then the traditional key; the ECDSA half DER-encoded, draft-ietf-jose-pq-composite-sigs-07). These are **always extractable** | `alg` (one of `CLIENT_KEY_ALGS`; anything else fails), `keyStore`, or `key` (a ready `ClientKey`). Covered components: `@method`, `@target-uri`, `content-digest` (RFC 9530 `sha-256`) when there is a body, `authorization` when a token is presented. Parameters: `created`, `nonce` (16 random bytes), `keyid` (the JWK thumbprint), `tag="gnap"`; label `sig1`. The authorization server must list `httpsig` in `key_proofs_supported` |

**Key extractability.** `ClientKey.extractable` says whether script in the page can read the private key. A WebCrypto key in `IndexedDBKeyStore` or `MemoryKeyStore` is non-extractable: it can sign while the page is open but cannot be read out. A key in `WebStorageKeyStore` is extractable, because Web Storage holds strings. An `ES256K`, ML-DSA, SLH-DSA or composite key is always extractable, whatever the store, because WebCrypto has none of these algorithms and the key is held as bytes. Keep the default `ES256` (or another WebCrypto algorithm) when a non-extractable key matters more than a post-quantum one. EdDSA with Ed448 is not offered for signing: browsers' WebCrypto has no Ed448.

A token issued with the `bearer` flag is presented without a signature, and is refused unless `requireBoundTokens` is turned off. ML-DSA signing takes a few milliseconds; SLH-DSA signing takes hundreds of milliseconds to seconds per request in a browser.

## Encryption algorithms

This library performs no encryption or decryption. GNAP access tokens are opaque to it, and it does not decrypt an encrypted `id_token` assertion. Grants, transactions and the client key are kept unencrypted in the store the application picks (memory, `sessionStorage` or IndexedDB); a key-bound token is useless without the key. TLS is the browser's (or Node.js's), not the library's.

**Other cryptography:** the interaction finish hash (RFC 9635 section 4.2.3, `interactionHash` in `src/gnap-client.js`), `sha-256` by default or `sha-512` (`hashMethod`), compared in constant time (`timingSafeEqual` in `src/util.js`, both sides SHA-256-hashed first); the interaction nonce, 32 random bytes, and the signature nonce, 16, from `crypto.getRandomValues`; `Content-Digest` `sha-256`; the RFC 7638 SHA-256 JWK thumbprint (`alg kty pub` for an `AKP` key), which is the key's `kid` and `keyid`; an account's id, SHA-256 of its issuer and subject.

**Interop.** `test/outbound.test.js` signs a grant request with every algorithm of `CLIENT_KEY_ALGS`, verifies it with the library's own verifier (`verifySignatureBytes` in `src/jws.js`), runs whole grants against the test authorization server with several of them, and fails if `CLIENT_KEY_ALGS` differs from what iya-sts accepts. With `OUTBOUND_ARTIFACTS_DIR` set it writes the signed requests for iya-sts's verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`), which accepted all 11 classical ones in development mode and all but `ES256K` (a development-only curve there) in product mode, and refused the 12 post-quantum ones as rcbj/iya-sts#2709 describes.

## Run the demo

```sh
docker compose up --build
```

Register the demo application on iya-sts once (no client key: each browser's key is an instance of the application, named by `class_id`):

```sh
ADMIN_API_CLIENT_SECRET=… npm run configure-iya-sts
```

Open <http://localhost:3000> and sign in. See [Running the demo](docs/demo.md).

## Develop

```sh
npm install
npm test
npm run test:types
```

### Live test against iya-sts

```sh
python3 scripts/live_iya_sts.py
```

It starts a fresh iya-sts from its `main` branch (memory mode, no persistence or clustering), registers the demo's GNAP application, and signs in through the demo in headless Chromium (Playwright's official container image): the SPA starts a grant, iya-sts shows its sign-in screen and its GNAP approval page, every right is approved, and the browser comes back to the SPA's finish URI. It then emits a CAEP `credential-change` and a `session-revoked`, and requires the page to show the first while still signed in and to be signed out after the second. It needs only Docker and the host's Python 3; Node and the browser run in containers. `IYA_STS_IMAGE` starts the fresh container from an image you already have, `IYA_STS_URL` uses a running iya-sts, and `LIVE_STS_PORT` / `LIVE_DEMO_PORT` (default 18505 and 18605) choose the ports. The `Nightly` workflow runs the unit suite and this test every day at 06:19 UTC.

Branch from `develop`. See [Development and releases](docs/development.md).

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).
