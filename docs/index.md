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

It uses Web APIs only and depends on [`jose`](https://github.com/panva/jose) 6.3.1 or later and, for the signature algorithms jose or WebCrypto lack, the audited pure-JavaScript [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), [`@noble/curves`](https://github.com/paulmillr/noble-curves) and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) (all MIT). The JWS algorithms it verifies, every one by name, with the runtime each needs and whether jose or the library's own code does it, are in [Signature algorithms](algorithms.md#signature-algorithms); the noble code is loaded only when a token needs it. Under Node.js it needs Node.js 24.22.1 or later. It is the GNAP counterpart of [oidc-caep-client](https://rcbj.github.io/oidc-caep-client/), built against [iya-sts](https://rcbj.github.io/iya-sts/gnap.html).

## Install

```sh
npm install gnap-caep-client
```

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](algorithms.md).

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
  .onError((err, ctx) => console.warn('CAEP', ctx.phase, err.message))
  // A 401: polling has stopped. Rotate once and resume, or the grant is over.
  .onUnauthorized(async (err, { consecutive }) => {
    if (consecutive === 1) {
      try { await tokens.rotate('user'); caep.resume(); return; } catch { /* refused: the grant ended */ }
    }
    await signOutLocally('Your grant was revoked.');
  });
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
