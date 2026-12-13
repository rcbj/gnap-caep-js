# gnap-caep-client

A **GNAP** client library for **browser apps** ([RFC 9635](https://www.rfc-editor.org/rfc/rfc9635), the Grant Negotiation and Authorization Protocol), usable from JavaScript and TypeScript, configured from the authorization server's discovery document. It covers:

- signing users in: a grant the person approves at the authorization server (AS), whose subject information says who they are;
- caching access tokens and rotating them before they expire;
- subscribing to **CAEP** events through the OpenID Shared Signals Framework, with **one handler per CAEP event**.

In GNAP the client is its **key**. There is no `client_id` and no secret: the library generates a key in the browser (by default a non-extractable WebCrypto ES256 key; see [Key extractability](#signed-by-the-library)), presents it in the first request, and signs every request with it using HTTP message signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)). Every access token is bound to that key.

It uses Web APIs only (`fetch`, WebCrypto, `URL`, Web Storage, IndexedDB), so it runs in browsers and in Node.js 24.22.1 or later (the release that fixes HTTP2Shell, CVE-2026-111497). Its dependencies are [`jose`](https://github.com/panva/jose) and, for the signature algorithms WebCrypto lacks, the audited pure-JavaScript [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), [`@noble/curves`](https://github.com/paulmillr/noble-curves) and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) (all MIT).

**New to the library?** [Building a browser single-page app](docs/spa-guide.md) walks through it step by step. This README is the reference.

## Installing

```sh
npm install gnap-caep-client
```

```json
{
  "dependencies": {
    "gnap-caep-client": "^0.1.0"
  }
}
```

**Versions** are ordinary semver: `^0.1.0` takes every later 0.1 release and nothing from 0.2. **Release channels:** `latest` (the default) is built from `main`; `next` holds pre-releases such as `0.1.1-next.3`, published by hand from `main` when one is needed (`npm install gnap-caep-client@next`).

**TypeScript.** The package ships declarations generated from the source's JSDoc. Use `"module": "NodeNext"` (or a bundler's resolution) so TypeScript reads the package's `exports`. The exported types include `GNAPClientConfig`, `GrantSet`, `SSFReceiverConfig`, `SecurityEvent`, `SecurityEventHandler`, `SSFErrorContext`, `Account`, `AccountManagerOptions`, `TokenStore` and `KeyStore`.

**Loading it in the browser.** With a bundler, `import { GNAPClient } from 'gnap-caep-client'`. Without one, serve `node_modules/gnap-caep-client/src/`, `jose`'s browser build (`node_modules/jose/dist/webapi/`) and the three `@noble/*` package directories, and map them in an import map, as the demo does. The `@noble/*` modules are fetched only when a token uses an algorithm WebCrypto lacks ([Signature algorithms](#signature-algorithms)):

```html
<script type="importmap">{"imports":{"jose":"/vendor/jose/index.js","gnap-caep-client":"/lib/index.js","@noble/post-quantum/":"/vendor/noble-post-quantum/","@noble/curves/":"/vendor/noble-curves/","@noble/hashes/":"/vendor/noble-hashes/"}}</script>
```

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

**Runtime.** jose 6.2 verifies what WebCrypto offers in every browser (RSA, ECDSA P-256/384/521, Ed25519). Browsers' WebCrypto has no ML-DSA, SLH-DSA, Ed448 or secp256k1, so those are verified in JavaScript by the audited, MIT-licensed [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) 0.8, [`@noble/curves`](https://github.com/paulmillr/noble-curves) 2.5 and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) 2.5, imported the first time a token needs them (see [Installing](#installing) for the import map). Under Node.js (tests, tools, the demo server) the library needs Node.js 24.22.1 or later (`engines`): Node.js 24.8 is the oldest whose `node:crypto` has every one of these algorithms, and 24.22.1 is the release that fixes HTTP2Shell (CVE-2026-111497). Continuous integration runs the suite on Node.js 24.22.1 and 26.13.1.

**Interop.** Every algorithm is checked against vectors produced by iya-sts's own signer (`test/fixtures/sig-interop`): each valid one verifies and each altered one is refused through the SET receiver (`SSFReceiver`), and `id_token` assertions in those algorithms are tested in the same file. `test/signature-algorithms.test.js` fails if any algorithm on `ASYMMETRIC_JWS_ALGS` has no passing vector.

The noble modules are loaded with dynamic `import()` the first time a token needs them: a bundler puts them in separate chunks, and a page whose provider signs with RS256 or ES256 never downloads them. Measured with esbuild (minified, gzipped): ML-DSA about 28 KB (10 KB), SLH-DSA 36 KB (12 KB), Ed448 38 KB (14 KB), secp256k1 46 KB (17 KB), SHAKE256 11 KB (4 KB); they share @noble/hashes, so loading several costs less than the sum. Without a bundler, map the `@noble/*` prefixes in the import map (see [Installing](#installing)). An ML-DSA signature takes a few milliseconds to verify and an SLH-DSA one some tens of milliseconds.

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

## Security features

| Protection | What the library does |
|---|---|
| **The key is the client** | A key pair generated with WebCrypto, **non-extractable** by default (ES256; the ES256K, ML-DSA, SLH-DSA and composite keys are held as bytes and are extractable): script in the page can ask it to sign but can never read it out. `IndexedDBKeyStore` keeps it across page loads; `WebStorageKeyStore` keeps an extractable copy per tab. The JWK's `kid` is its RFC 7638 thumbprint. |
| **Every request signed** (`httpsig`, RFC 9635 section 7.3.1) | An RFC 9421 HTTP message signature over `@method`, `@target-uri`, `content-digest` (RFC 9530, SHA-256) when there is content, and `authorization` when a token is presented, with `created`, a fresh `nonce`, `keyid` and the `gnap` tag. An AS that does not list `httpsig` in `key_proofs_supported` is refused. |
| **Key-bound access tokens** | Tokens are presented as `Authorization: GNAP <token>` with a signature. A token issued with the `bearer` flag is refused (`requireBoundTokens`, default on), and a key-bound token is never rotated into a bearer one. |
| **Interaction hash** (section 4.2.3) | The redirect finish carries `hash` and `interact_ref`, never a token. The hash is recomputed from the client's nonce, the AS's nonce, `interact_ref` and the grant endpoint, and compared in constant time. It is how the client recognises its grant: each pending grant is **single use**, **expires** after `transactionTtlSec` (default 10 minutes) and is bound to the grant endpoint and key that started it. |
| **Finish hygiene** | Refuses tokens in the finish redirect (`access_token`, `value`, ... including in the fragment) and repeated parameters. |
| **Mix-up defence** (section 11.12) | The discovery document must name the configured grant endpoint, and the interaction hash covers it. |
| **Continuation and management URIs** | The AS's `continue.uri` and `manage.uri` receive tokens, so they must use TLS and be on the grant endpoint's origin. |
| **Subject information** (section 3.4) | Asks only for the `sub_id_formats` and `assertion_formats` the AS supports. `iss_sub` gives the person's `iss` and `sub`; `opaque` gives `sub` with the grant endpoint as `iss`. An `id_token` assertion is verified when `idToken` is configured (signature in one of the [signature algorithms](#signature-algorithms), `iss`, `aud`, `exp`) and must name the same `sub`; otherwise it is kept as received and **never decoded** into `claims`. |
| **Account binding** | `expectedSub` (and `AccountManager.reauthenticate()`) refuses a grant approved by anybody else (`account_mismatch`) and revokes it. |
| **TLS** | The grant endpoint, the finish URI, the interaction URI, the JWKS and every SSF URL must use `https`; loopback `http` is allowed for development. |
| **Rotation** | Concurrent rotations are merged into one request, and across tabs a Web Lock ensures a management token is never presented twice. A deletion waits for a rotation in flight. |
| **Token storage** | A `GrantSet`'s `claims` come only from the client's own validation; the response cannot set its prototype, methods, `claims` or expiry. |

**Not included:**

- Key proofs other than `httpsig` (`mtls`, `jwsd`, `jws`).
- Interaction start modes other than `redirect` (`app`, `user_code`, `user_code_uri`), and the `push` finish, which a browser cannot receive.
- Several access tokens in one grant, and tokens bound to a key other than the client's.
- A grant that waits for a person elsewhere (the AS answering with neither an interaction nor a token).
- CAEP push delivery, which a browser can't receive.

Your page also needs strict HTTP headers: a CSP with no inline script, `Referrer-Policy: no-referrer` (the interaction reference arrives in the URL) and `frame-ancestors 'none'`.

## Signing in

```js
import { GNAPClient, IndexedDBKeyStore, TokenManager } from 'gnap-caep-client';

const client = await GNAPClient.discover({
  grantEndpoint: 'https://as.example.com/gnap',       // OPTIONS here is the discovery request
  finishUri: `${location.origin}/callback`,
  access: ['ssf.read', { type: 'photo-api', actions: ['read'] }],
  subject: { subIdFormats: ['iss_sub'], assertionFormats: ['id_token'] },
  idToken: { issuer: 'https://as.example.com' },       // verify the id_token assertion
  classId: 'my-spa',                                   // the registered application this key is an instance of
  keyStore: new IndexedDBKeyStore(),                    // one non-extractable key for this browser
});
const tokens = new TokenManager(client);               // in memory, auto-rotating

// 1. Start: the client's nonce and the continuation wait in sessionStorage.
const { url } = await client.createGrantRequest();
location.assign(url);

// 2. On /callback: the hash finds the grant (once), then the continuation returns the token.
const grant = await client.callback(location.href);
history.replaceState(null, '', '/');
console.log(grant.claims.sub);                          // who approved it
await tokens.set('user', grant);

// 3. Call APIs: Authorization: GNAP <token>, signed with the client key.
const res = await client.fetchResource(await tokens.getTokenSet('user'), 'https://api.example.com/me');

// 4. Sign out: revoke the grant (section 5.4); iya-sts then sends CAEP session-revoked for it.
await tokens.delete('user', { revoke: true });
```

A trusted client the AS issues tokens to with nobody asked gets `{ grantSet }` from `createGrantRequest()` instead of `{ url }`.

**No key registration.** In GNAP the AS knows a client by its key, and every browser makes its own. Register the **application** once (its finish URI, CORS origin and allowed rights) and pass its identifier as `classId`: the request sends it as `client.class_id`, and an AS that accepts unregistered instances of a registered client accepts each browser's key as an instance of it. iya-sts does so by default (`gnap.unregisteredInstances`), never lets such an instance skip the approval page, and sends the interaction only to the application's registered finish URI. An AS that requires every key to be registered refuses an unknown key `invalid_client`; `client.key.keyObject()` is then what to register.

## The grant after sign-in

| Method | RFC 9635 | What it does |
|---|---|---|
| `rotate(grantSet)` | 6.1 | A new access token; the old one stops working. The continuation and subject carry over. |
| `revokeToken(grantSet)` | 6.2 | Revokes the access token. |
| `modifyGrant(grantSet, { access })` | 5.3 | Moves the grant onto other access. Throws `interaction_required` if the AS needs the person again. |
| `revokeGrant(grantSet)` | 5.4 | Ends the whole grant: every token under it stops working. |

A continuation answered `too_fast` is retried after its `wait`, within `maxWaitSec` (default 10).

`GrantSet` fields: `access_token` (the value), `token_type` (`"GNAP"`), `bearer`, `flags`, `access`, `manage`, `continue`, `grant_id`, `instance_id`, `grant_endpoint`, `key_thumbprint`, `subject` (as the AS sent it), `claims` (as the client validated it), `expires_at`, `issued_at`. Methods: `isExpired(skew)`, `expiresIn()`, `canRotate()`, `sessionIds()`, `toJSON()`, `GrantSet.from(json)`.

`sessionIds()` answers `gnap-grant:<grant id>` and, for a JWT access token, `gnap-token:<jti>`: the sessions iya-sts names in a CAEP `session-revoked` when the grant or the token is revoked.

## Several accounts in one browser

`AccountManager` keeps several people signed in to one browser, with **one active account per tab**: only its grant is reachable (`getTokenSet()` takes no account) and only its token is rotated in the background. The others are dormant. The cache is shared by the tabs (IndexedDB by default).

```js
import { AccountManager } from 'gnap-caep-client';

const accounts = await new AccountManager(client, {
  onActivate: async (account, { getTokenSet }) => { /* receiver.start({ catchUp: true }) */ },
  onDeactivate: (account) => { /* stop polling */ },
  onLeave: async (account, { getTokenSet }) => { /* signed out or ended */ },
}).init();

location.assign((await accounts.signIn()).url);
const { account, added } = await accounts.handleCallback(location.href);
await accounts.activate(otherKey);
const grant = await accounts.getTokenSet();            // the ACTIVE account's
await accounts.signOut(key);                           // revokes that account's grant
```

- `reauthenticate(key)` names the person in the request's `user` (`sub_ids: [iss_sub]`) and refuses a grant approved by anybody else (`account_mismatch`, with `err.account`).
- A grant with no subject information signs nobody in: it is revoked and `no_subject` thrown.
- `identity(key)` answers `{ iss, sub, sid, email, email_verified, ... }` with `sid` the account's grant and token session ids, so `accountsForSubject(sub_id)` routes a CAEP event about a revoked grant to the account that held it.
- Statuses: `signed-in`, `tokens-missing`, `signed-out`, `ended`. Past `maxAccounts` (default 10) the account that left longest ago is forgotten.
- Events: `added`, `updated`, `activated`, `rotated`, `signed-out`, `ended`, `forgotten`, `activation_error`, `change`.

## CAEP: one handler per event

**Turning CAEP and RISC off.** `signals` defaults to on. `"signals": false` drops `ssf.read` and `ssf.manage` from the grant (a string is removed after trimming; an object is removed when its `type` is exactly one of those). Other rights stay, and the subject request is unchanged. Sign-in does not read transmitter metadata. Do not start a receiver, and do not contact a transmitter. If those two rights were the only ones in `access`, set `access` to a right the authorization server grants. The library does not invent a replacement. `SSFReceiver` stays available for a client that leaves `signals` on.

```js
import { SSFReceiver } from 'gnap-caep-client';

const caep = new SSFReceiver({
  transmitterIssuer: 'https://as.example.com',          // reads /.well-known/ssf-configuration
  // Every call carries the GNAP token, signed over the method, URI, token and body digest.
  authorizationHeaders: async (req) => client.resourceHeaders(await tokens.getTokenSet('user'), req),
});

caep
  .onSessionRevoked(async (evt) => { /* evt.subject.session.id: gnap-grant:<id> or gnap-token:<jti> */ })
  .onTokenClaimsChange(async (evt) => { /* evt.payload.claims.access: the grant was modified */ })
  .onCredentialChange(async (evt) => { /* evt.payload.credential_type, change_type */ })
  .onAssuranceLevelChange(async (evt) => { /* evt.payload.change_direction */ })
  .onDeviceComplianceChange(async (evt) => { /* evt.payload.current_status */ })
  .onSessionEstablished(async (evt) => {})
  .onSessionPresented(async (evt) => {})
  .onRiskLevelChange(async (evt) => { /* evt.payload.current_level */ })
  .onError((err, ctx) => console.warn(ctx.phase, err));

await caep.start({ catchUp: true });                    // discover, create or reuse the stream, poll
```

**A GNAP web application's stream belongs to the application.** On iya-sts the access token's rights must include `ssf.read` (read, list, poll) or `ssf.manage` (also create, change, delete, verify), the application must declare them in `oauthAllowedScope`, and the stream hears only about people who approved a grant to the application. So one stream serves every account; route each event with `accounts.accountsForSubject(evt.subject)`.

| CAEP event | Method | `handlers` key | Notable `payload` fields |
|---|---|---|---|
| session-revoked | `onSessionRevoked` | `sessionRevoked` | — |
| token-claims-change | `onTokenClaimsChange` | `tokenClaimsChange` | `claims` |
| credential-change | `onCredentialChange` | `credentialChange` | `credential_type`, `change_type` |
| assurance-level-change | `onAssuranceLevelChange` | `assuranceLevelChange` | `current_level`, `previous_level`, `change_direction` |
| device-compliance-change | `onDeviceComplianceChange` | `deviceComplianceChange` | `previous_status`, `current_status` |
| session-established | `onSessionEstablished` | `sessionEstablished` | `fp_ua`, `acr`, `amr` |
| session-presented | `onSessionPresented` | `sessionPresented` | `fp_ua` |
| risk-level-change | `onRiskLevelChange` | `riskLevelChange` | `current_level`, `risk_reason` |
| SSF verification | `onVerification` | `verification` | `state` |
| SSF stream-updated | `onStreamUpdated` | `streamUpdated` | `status`, `reason` |

`onEventReceived` runs once for every accepted event, before the typed handlers; the default, `logEventReceived`, prints the event's name and `jti` only. `onEvent(uri, fn)`, `onAnyEvent(fn)` and `onUnhandledEvent(fn)` handle anything else, RISC included.

**SET validation:** a compact JWS with `typ` `secevent+jwt` and one of the [signature algorithms](#signature-algorithms), verified against the transmitter's JWKS; `iss` the transmitter; `aud` the stream's (fails closed without one); `jti`, `iat` and exactly one event; `iat` not in the future; a stream event about this stream; a replayed `jti` dropped. **Acknowledgement:** only after the handlers ran without throwing, up to `maxDeliveryAttempts` (default 5); only a definitely invalid SET is reported as an error; polls never overlap; `stop()` sends the acknowledgements still owed, and a handler may await it on its own receiver (it then returns at once, and the poll sends them when it ends); the poll endpoint must be on the transmitter's origin.

## API summary

**`GNAPClient`**: `discover(config)`, `init()`, `createGrantRequest(opts)` → `{ url }` or `{ grantSet }`, `callback(url)`, `completeGrant(url)` → `{ grantSet, context }`, `rotate`, `revokeToken`, `modifyGrant`, `revokeGrant`, `resourceHeaders(token, { method, url, body })`, `fetchResource(token, url, init)`, `securityFeatures`, `key`, `metadata`.

| Option | Default |
|---|---|
| `grantEndpoint` or `metadata` | one is required |
| `finishUri` | — (required for the redirect interaction) |
| `access` | — (required per request if not set here) |
| `signals` | `true` (omitted is on). `false` turns CAEP and RISC off |
| `subject` | `{ subIdFormats: ['iss_sub', 'opaque'] }`; `false` asks for none |
| `display` | — |
| `classId` | — (the registered application's identifier, sent as `class_id`) |
| `key`, `keyStore`, `alg` | a new non-extractable `ES256` key in memory; `alg` is one of `CLIENT_KEY_ALGS` |
| `requireBoundTokens` | `true` |
| `useInstanceId`, `instanceStore` | `false`, memory |
| `hashMethod` | `'sha-256'` (or `'sha-512'`) |
| `idToken` | — (`{ issuer, jwksUri?, audience?, algorithms? }`) |
| `transactionStore`, `transactionTtlSec` | sessionStorage, 600 |
| `maxWaitSec` | 10 |
| `allowInsecureRequests` | `false` |
| `clockToleranceSec`, `httpTimeoutMs`, `discoveryCacheTtlMs`, `fetch` | 30, 10000, 1 hour, global `fetch` |

**`TokenManager(client, { store, refreshSkewSec, autoRefresh })`**: `set`, `get`, `getTokenSet`, `rotate`, `schedule`, `unschedule`, `delete(key, { revoke: true | 'grant' | 'token' })`, `close`. Events: `rotated`, `rotation_error`, `expired`, `removed`.

**`AccountManager(client, opts)`**: `init`, `list`, `get`, `active`, `activeKey`, `identity`, `accountsForSubject`, `signIn`, `addAccount`, `reauthenticate`, `handleCallback`, `activate`, `getTokenSet`, `rotate`, `signOut`, `signOutAll`, `end`, `forget`, `close`.

**Keys and stores:** `ClientKey`, `IndexedDBKeyStore`, `WebStorageKeyStore`, `MemoryKeyStore`, `MemoryTokenStore`, `WebStorageTokenStore`, `IndexedDBTokenStore`, `TransactionStore`. **Low level:** `signRequest`, `contentDigest`, `interactionHash`, `discoverGrantServer`, `validateGrantServerMetadata`, `discoverSSFTransmitter`. **Errors:** `GNAPClientError` (with `code`), `GNAPError` (the AS's error, `error` and `error_description`), `ValidationError`, `SETValidationError`, `SSFError`.

## Tests

```sh
npm test   # from the repo root: node:test against a strict in-memory GNAP AS stub injected via `fetch`
```

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).
