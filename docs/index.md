---
title: gnap-caep-client
---

# gnap-caep-client

A **GNAP** ([RFC 9635](https://www.rfc-editor.org/rfc/rfc9635)) client library for **browser single-page apps**. It runs entirely in the page, with no server holding tokens, keys or secrets. It covers:

- **The client is a key:** generated in the browser (non-extractable with the default ES256), and proved on every request with an HTTP message signature (RFC 9421).
- **Signing in:** a grant the person approves at the authorization server through a redirect interaction, checked with the interaction hash, whose subject information (and a verified `id_token` assertion) says who they are.
- **Tokens:** key-bound access tokens, cached and rotated before they expire, safely across tabs.
- **Several accounts:** several people signed in to one browser, with one active account per tab.
- **CAEP:** the application's Shared Signals stream, with one handler per CAEP event and a hook for your own logic. `signals` defaults to on. `"signals": false` turns CAEP and RISC off: the grant drops `ssf.read` and `ssf.manage`, and the page does not start a receiver or contact a transmitter. If those were the only rights, set `access` to a right the authorization server grants.

It uses Web APIs only and depends on [`jose`](https://github.com/panva/jose) and, for the signature algorithms WebCrypto lacks, the audited pure-JavaScript [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), [`@noble/curves`](https://github.com/paulmillr/noble-curves) and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) (all MIT). The JWS algorithms it verifies, every one by name, with the runtime each needs, are in [Signature algorithms](reference.md#signature-algorithms); the noble code is loaded only when a token needs it. Under Node.js it needs Node.js 24.22.1 or later. It is the GNAP counterpart of [oidc-caep-client](https://rcbj.github.io/oidc-caep-client/), built against [iya-sts](https://rcbj.github.io/iya-sts/gnap.html).

## Install

```sh
npm install gnap-caep-client
```

## Signature algorithms

The JWS algorithms the library verifies are in [Signature algorithms](reference.md#signature-algorithms).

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

## Where to read

- **[Configuring the module](configure.md):** the authorization server's application and settings, every client option, where keys and grants are kept, the CAEP receiver and the page's headers.
- **[Building a browser SPA](spa-guide.md):** the walkthrough, from registering the client key to signing out.
- **[API reference](reference.md):** the security features, every option, method and event.
- **Generated references:** the **[TypeScript API](api/)** (TypeDoc) and the **[JavaScript API](jsdoc/)** (JSDoc).
- **[Running the demo](demo.md):** a complete app, and how to register it on iya-sts.
- **[Development and releases](development.md):** tests, CI, branches and versioning.

## Quick look

**JavaScript**

```js
import { GNAPClient, IndexedDBKeyStore, SSFReceiver, TokenManager } from 'gnap-caep-client';

const client = await GNAPClient.discover({
  grantEndpoint: 'https://as.example.com/gnap',
  finishUri: `${location.origin}/callback`,
  access: ['ssf.read', 'ssf.manage'],
  subject: { subIdFormats: ['iss_sub'], assertionFormats: ['id_token'] },
  keyStore: new IndexedDBKeyStore(),
});
const tokens = new TokenManager(client);

// Start a grant, then on /callback:
const grant = await client.callback(location.href);
await tokens.set('user', grant);
console.log('signed in:', grant.claims.sub);

const caep = new SSFReceiver({
  transmitterIssuer: 'https://as.example.com',
  authorizationHeaders: async (req) => client.resourceHeaders(await tokens.getTokenSet('user'), req),
});
caep
  .onSessionRevoked(() => signOutLocally('Your grant was revoked.'))
  .onTokenClaimsChange(() => tokens.rotate('user'))
  .onError((err, ctx) => console.warn('CAEP', ctx.phase, err.message));
await caep.start({ catchUp: true });
```

**TypeScript**

```ts
import {
  GNAPClient, IndexedDBKeyStore, SSFReceiver, subjectMatches, TokenManager,
  type GrantSet, type SecurityEvent, type SSFErrorContext,
} from 'gnap-caep-client';

declare function signOutLocally(reason: string): Promise<void>;

const client: GNAPClient = await GNAPClient.discover({
  grantEndpoint: 'https://as.example.com/gnap',
  finishUri: `${location.origin}/callback`,
  access: ['ssf.read', 'ssf.manage'],
  subject: { subIdFormats: ['iss_sub'], assertionFormats: ['id_token'] },
  keyStore: new IndexedDBKeyStore(),
});
const tokens = new TokenManager(client);

const grant: GrantSet = await client.callback(location.href);
await tokens.set('user', grant);

const caep = new SSFReceiver({
  transmitterIssuer: 'https://as.example.com',
  authorizationHeaders: async (req) => client.resourceHeaders(await tokens.getTokenSet('user'), req),
});
caep
  .onSessionRevoked(async (evt: SecurityEvent) => {
    const me = { iss: String(grant.claims?.iss), sub: String(grant.claims?.sub), sid: grant.sessionIds() };
    if (subjectMatches(evt.subject ?? {}, me)) await signOutLocally('Your grant was revoked.');
  })
  .onError((err: Error & { code?: string }, ctx: SSFErrorContext) => console.warn('CAEP', ctx.phase, err.code));
await caep.start({ catchUp: true });
```

MIT licensed. © 2026 Iya CyberSecurity Solutions, LLC.
