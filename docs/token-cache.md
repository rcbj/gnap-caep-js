---
title: The token cache
---

# The token cache

`TokenManager` and `AccountManager` keep each signed-in person's grant (the access token, the management and continuation tokens, the subject's claims) in a token store. This page describes how those entries are protected, every option, and every default. Nothing here needs anything outside the browser: no key service, no server-side store, no Shared Signals transmitter. A fresh install with only `GNAPClient`'s own configuration works as before.

* TOC
{:toc}

## Defaults

| Feature | Default | Option |
|---|---|---|
| Encrypted entries, library stores | **On.** `MemoryTokenStore`: a non-extractable AES-256-GCM key generated for that store, in memory. `IndexedDBTokenStore`, `WebStorageTokenStore`: a non-extractable key kept in IndexedDB, or in memory where IndexedDB is missing or fails | `cacheKeyProvider` replaces it |
| Encrypted entries, a store of the application's own | **Off**: kept unencrypted as before, with one console warning naming `cacheKeyProvider` | `cacheKeyProvider` |
| Hashed slot names | **On** | — |
| Pending grants sealed, under a random id of their own | **On** where IndexedDB works; unsealed as before where it does not | `transactionKeyProvider` (on `GNAPClient`) |
| Idle timeout | **24 hours** | `idleTimeout` (milliseconds, `0` = off) |
| Absolute lifetime | **30 days** after sign-in | `absoluteLifetime` (milliseconds, `0` = off) |
| Single-flight rotation, compare-and-set write-back | **On** | — |
| Revocation on Shared Signals | **Off** until the application calls `accounts.attachReceiver(receiver)`; then only the session-ending events (`DEFAULT_ENDING_EVENTS`) | `attachReceiver(receiver, { endOn })` |
| Re-applied events: sign-ins after the SET's `iat` that are still ended | **60 seconds** of clock skew | `retryClockSkewMs` (on `AccountManager`, `0` = off) |
| Redaction of tokens and keys | **On** | — |
| Key-bound tokens | **On**, as before: GNAP access tokens are bound to the client key, and `requireBoundTokens` (default `true`) refuses a bearer token | `requireBoundTokens` (unchanged) |

What is cached does not change: the grant, its tokens and the subject's claims stay, because applications need them.

## Encrypted entries

Every entry is an envelope:

```json
{ "v": 1, "kid": "…", "nonce": "…", "ct": "…", "version": "Xb3…Q.4" }
```

`ct` is the AES-256-GCM ciphertext and tag (WebCrypto `AES-GCM`) of the entry: the value, its `version`, `createdAt` and `lastUsedAt`. `nonce` is 12 random bytes, fresh for every write. The additional authenticated data is the length-prefixed (4-byte big-endian length, then the UTF-8 bytes) concatenation of `iya-token-cache/v1`, the cache's namespace, the slot name and `kid`, so an envelope copied to another slot, another cache or another key id does not decrypt. `version` is repeated outside the ciphertext for compare-and-set and must match the sealed one. It is a random 96-bit generation and a counter: every new entry (a sign-in) starts a new generation, and each rewrite of it counts one on. So a rotation that read an entry before a sign-out and a new sign-in can never compare-and-set over the new entry.

What a read does with an entry it cannot use:

| The entry | The read | The entry |
|---|---|---|
| fails authentication (altered, copied to another slot), or is malformed, or was written in clear before this version | no entry: the person signs in again | **deleted** |
| is under a `kid` this page's provider does not know (yet) | no entry | **kept**: during a rolling rotation another page may know the key |
| cannot be read because the provider failed (threw, rejected, an outage, something that is not an AES-GCM key) | throws `GNAPClientError` with `code: 'cache_key_unavailable'` | **kept**, and found again once the provider works |

The application sees an error only in the last case.

### Keys

The keys are WebCrypto `CryptoKey`s and are **non-extractable**: script in the page can ask them to encrypt and decrypt while the page is open, but cannot read them out, so a copy of the stored entries is useless elsewhere.

- **`MemoryTokenStore`** generates its key (`RandomCacheKeyProvider`) when first used. Every `TokenManager` and `AccountManager` over the same store instance shares it. It is gone with the page, which for a memory store is the point.
- **`IndexedDBTokenStore` and `WebStorageTokenStore`** use `IndexedDBCacheKeyProvider.shared()`: one key generated once and stored in the IndexedDB database `gnap-caep-client-cache-key` as a `CryptoKey` (structured clone, never exported). Every tab of the origin reads the same key; two tabs starting at once agree on one in a single readwrite transaction. **Where IndexedDB is missing, blocked (some private-browsing modes) or fails in any way, the provider falls back silently to a key in memory**: the cache still works, and a reload then means signing in again.
- **A store of the application's own** (one shared with a service worker, say) is encrypted only when `cacheKeyProvider` is given. Without it, its entries are kept unencrypted, as before, and the library prints one warning naming `cacheKeyProvider`.

### `cacheKeyProvider`

```js
import { AccountManager, StaticCacheKeyProvider } from 'gnap-caep-client';

const accounts = new AccountManager(client, {
  store: myStore,
  cacheKeyProvider: new StaticCacheKeyProvider({
    keys: { '2026-12': aesKey },          // CryptoKey (AES-GCM) or 32 raw bytes, imported non-extractable
    currentKid: '2026-12',
    indexKey: hmacKey,                    // CryptoKey (HMAC SHA-256) or at least 32 raw bytes
  }),
});
```

A provider is any object with three methods, each of which may return a promise:

| Method | Returns |
|---|---|
| `current()` | `{ kid, key }`: the AES-GCM key new entries are written with |
| `byId(kid)` | the key an entry written under `kid` is read with, or `undefined` |
| `indexKey()` | the HMAC-SHA-256 key slot names are made with; keep it for as long as the entries should be found |

So a key service is a callback, not a dependency: `current()` and `byId()` can ask it to unwrap a data key. **Rotation:** add the new key under a new `kid` and make it `currentKid`. New entries are written with it, older ones are still read with theirs, and the old key can go once its entries have expired (`absoluteLifetime`).

`TokenManager` takes the same `cacheKeyProvider`, `idleTimeout` and `absoluteLifetime` options, and also accepts a `CacheStore` as its `store`.

## Hashed slot names

A store is never keyed by the raw account key or the account list's name. The slot is `base64url(HMAC-SHA-256(indexKey, namespace + "\n" + id))`, or `base64url(SHA-256(…))` for an application store with no provider. The namespace is `gnap-caep-client:<storeKey>` for `AccountManager` (default `gnap-caep-client:accounts`) and `gnap-caep-client:tokens` for a `TokenManager` of its own.

**Upgrading changes every slot name**, so grants cached by an earlier version are not found: each person signs in once again. The first time `AccountManager.init()` runs, it deletes the account list an earlier version kept in clear and every grant that version kept in clear under an account key (`acct-…`), whether the list still names it or not, so no token stays behind in clear. The built-in stores can list their keys for this; an application's own store is searched the same way if it has a `keys()` method, and otherwise only the grants the old list names are found.

**A `TokenManager` used on its own is not reached by that clean-up.** With it, the application chose the keys (`tokens.set('user', …)`). An earlier version kept each grant in clear under exactly that key in the store, and there is no account list to find those keys by. After the upgrade, those entries are never read, and the person signs in once again. In a store that persists (`WebStorageTokenStore`, `IndexedDBTokenStore`, or one of the application's own), they also stay where they are, in clear, until the application removes them. To remove them, delete each key the application used, once, on the backing store itself, not through the `TokenManager`, whose slots are hashed now:

```js
const store = new IndexedDBTokenStore();
await store.delete('user');                       // the earlier version's entry, kept in clear
const tokens = new TokenManager(client, { store });
```

A `MemoryTokenStore` holds nothing across page loads, so it needs nothing.

## Lifetimes, checked at read

Each entry carries `createdAt` (the sign-in) and `lastUsedAt`. A read finds it expired when `idleTimeout` milliseconds have passed since `lastUsedAt` (default 24 hours) or `absoluteLifetime` since `createdAt` (default 30 days); `0` turns either off. An expired entry is deleted and reported as no session: `TokenManager` emits `expired`, and `AccountManager` ends the account (status `ended`; `reauthenticate()` signs the person in again). A rotation keeps `createdAt`; a new sign-in starts it again.

There are no timers for this. `lastUsedAt` is written back at most once a minute, by compare-and-set and under the same Web Lock rotations hold. It is skipped while that lock is taken, so reads stay cheap and never race a rotation. A dormant account (one no tab has active) is not read, so it reaches its idle timeout after a day unused.

## The size bound

`AccountManager`'s `maxAccounts` (default 10) is the cache's size bound. Making room reads only the account list, one entry holding no token, and forgets the account that left longest ago: no grant is decrypted to choose it.

## Rotation

- **Single flight.** Concurrent rotations of one grant in a page share one request; across the origin's tabs a Web Lock makes the others wait and reuse the token the first obtained.
- **Compare-and-set.** The new grant is written back only over the entry the rotation started from (`compareAndSet(slot, expectedVersion, value)`). A grant deleted meanwhile (signed out, or ended by a security event, in any tab) stays deleted, and the new token is revoked at the AS rather than left valid.
- **Recovery.** When the AS refuses the management token just sent (`invalid_rotation`), the store is read once more: if another tab or process has already rotated the grant, its token is used; otherwise the grant is dropped.

The library's stores implement `compareAndSet` (`MemoryTokenStore` and `WebStorageTokenStore` synchronously, `IndexedDBTokenStore` in one readwrite transaction). A store of the application's own may add it, `compareAndSet(key, expectedVersion, value) → boolean`, replacing the value only if the held value's `version` (a string) is `expectedVersion`. Without it the library reads, checks and writes, which is not atomic between processes that do not share the Web Lock. They also implement `compareAndDelete(key, expectedVersion) → boolean`, which deletes the value only if one is held at `expectedVersion`; a store without it is read, checked and deleted, likewise not atomic.

**A row of an earlier format**, with no valid `version`, has no sign-in marker. Where the library removes such a row without reading it, it identifies the row by its exact content, and its compare-and-delete expects a row with no `version`.

## Revocation on Shared Signals

```js
const receiver = new SSFReceiver({ /* … */ });
const detach = accounts.attachReceiver(receiver);                       // DEFAULT_ENDING_EVENTS
// or: accounts.attachReceiver(receiver, { endOn: REVOKING_EVENTS });    // the opt-in events too
```

`attachReceiver()` registers handlers that end, through the shared cache (so every tab sees it), the accounts the events in `endOn` name:

| Event | In the default `endOn` | Ends |
|---|---|---|
| CAEP `session-revoked` | yes | the account holding the grant or token named (`gnap-grant:<id>`, `gnap-token:<jti>` in a complex subject's `session`); for a subject naming only the person, each of that person's accounts; for the AS's own sign-on session, the accounts of the `user` named |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | yes | the person's accounts; a complex subject is matched on its `user` alone, whatever `session` it also names |
| CAEP `credential-change`, `token-claims-change`, RISC `identifier-changed` | **no**: only when named in `endOn` | the person's accounts (the next use signs in again), matched on the `user` as above |

**Ending accounts on CAEP `credential-change`, `token-claims-change` or RISC `identifier-changed` is opt-in.** These events do not always mean the grant is gone, and an application may prefer to rotate the token or ask the person again. By default `attachReceiver()` does nothing for them, and the receiver's own handlers still run. To act on them, name them in `endOn` together with the defaults:

```js
import { CAEP, DEFAULT_ENDING_EVENTS, RISC } from 'gnap-caep-client';

accounts.attachReceiver(receiver, {
  endOn: [...DEFAULT_ENDING_EVENTS, CAEP.CREDENTIAL_CHANGE, CAEP.TOKEN_CLAIMS_CHANGE, RISC.IDENTIFIER_CHANGED],
});
```

Ending an account is how its cached tokens are removed: its grant is deleted from the shared cache, and the account stays listed as `ended` until `reauthenticate()` signs the person in again. No option removes the tokens and leaves the account signed in.

`DEFAULT_ENDING_EVENTS` is the default list and `REVOKING_EVENTS` every event it can act on. An event whose subject names only a session (a complex subject with only `session`, naming one of an account's `sessionIds()`) ends the account holding that session, with every session it has, whatever the event. A bare `opaque` subject is matched as the person's subject identifier (`sub`) only, never as a session. An event about nobody signed in here changes nothing, and the receiver's other handlers still run. `accounts.revokeForEvent(event)` ends the accounts any event names, for a SET received another way. When a removal cannot be made (the account list or a grant cannot be read with this page's keys, or the store fails), the handler rejects, so the receiver does not acknowledge the SET and the transmitter sends it again, for `retryWindowMs` (15 minutes by default) from its first failure, and never past that long after its `iat`. After that the receiver reports it in `setErrs` and re-runs the handler itself, from its retry list, at the start of every later poll until it succeeds, at most 100 entries or 2 seconds per poll (`retryBudget`, default 100; `retryBudgetMs`, default 2000), each call starting where the last stopped. The receiver remembers the first failures of up to `failureTrackSize` SETs (default 10000); one pushed out of that record counts as past its window when it fails again. A re-run ends only the accounts signed in at or before the SET's `iat` (or the time the SET first failed here, if that is earlier), plus `retryClockSkewMs` (60 seconds by default, `0` = off; the sign-in time is taken in whole seconds, as `iat` is): a person who signed in again later than that is not signed out by it. The tolerance is there because the transmitter's clock and the browser's can differ, and signing a fresh sign-in out once more is the safer error than missing a revocation. **A grant this page cannot read** (a key it does not have, the key provider failing, an entry that does not open) is not removed while the event is within the receiver's retry window: the event fails, so it is delivered again, and the grants it could not read are recorded with their sign-in marker, the generation part of the entry's clear `version`, which a sign-in sets and every later write to the entry (a touch, a rotation, a re-seal under another key) keeps. When the receiver re-applies the event past its window, it removes, by compare-and-delete and without reading them, only those recorded grants that still carry the same marker; a grant written by a newer sign-in, or one that was not recorded although the account list was read, is kept without failing the event, and a grant that changes between the read and the delete is left for the next attempt. If the account list itself could not be read at the first failure, nothing is recorded: the event stays pending, delivery after delivery, until the list can be read, and that first reading is what is recorded (its unreadable grants are removed by marker on a later re-application, and grants written after it are kept). A pending event leaves the receiver's retry list when it succeeds, when it is pushed out of the bounded list (`retryListSize`, logged as `retry_list_full`), or at its deadline: its first failure + `retryWindowMs` + the token cache's absolute lifetime (the receiver's `absoluteLifetime`, 30 days by default; 30 days when the cache has none) + 60 seconds, by which time no grant it could be about is still in the cache. Entries past their deadline are dropped unapplied at the start of a pass, with one `retry_deadline_passed` line for the pass. Set the receiver's `absoluteLifetime` to the cache's when you change it. An event that names several accounts ends every one it can, even past one it cannot (each emits `ended` as it goes), and then rejects once. Applying an event a second time changes nothing. Nothing is attached unless the application calls `attachReceiver()`.

**What is recorded is kept per tab, in memory**: the receiver's retry list and first failures, and the account manager's record of the grants each event could not read. A reload loses them. After a reload, a SET that was pending and not acknowledged is delivered again by the transmitter, and is handled as a new delivery: a new window from its new first failure (unless its `iat` is already older than the window), and the grants it cannot read are recorded afresh from the first listing read. A SET already refused in `setErrs` is not sent again, so what the reloaded tab had on its retry list for it is not re-applied there; the grants it names expire with the cache's lifetimes.

## Pending grants

Between the redirect to the AS and the finish, `GNAPClient` keeps each pending grant in its `transactionStore` (sessionStorage by default). The pending id is a random value of its own (32 bytes, base64url). The pending grant is sealed the same way as a cache entry, with `transactionKeyProvider`. By default that is the non-extractable key kept in IndexedDB. The finish is still recognised by its interaction hash, and each pending grant is single use.

**When it is kept unsealed.** With the default provider, the pending grant is kept unsealed, exactly as before this version, in these cases:

- the page has no usable IndexedDB (missing, blocked as in some private-browsing modes, or failing);
- the code runs under Node.js, which has no IndexedDB.

The reason is the redirect. The pending grant has to be read again after the browser comes back from the AS, on a new page load. Without IndexedDB the only key available is one held in memory, and that key is gone once the page navigates away. Sealing with it would make every finish fail. So the default keeps the pending grant readable, and sign-in still works. An unsealed pending grant holds the client nonce, the AS's nonce and the continuation, in sessionStorage for this tab.

**How to have it sealed anyway.** Pass `GNAPClient` a `transactionKeyProvider` that gives the same key on the page load that handles the finish. One example is a `StaticCacheKeyProvider` built from a key the application fetches from its own server on each load; another is a provider of the application's own over some storage that outlives the page. A provider without an `inMemory()` method is always used to seal. Do not pass a `RandomCacheKeyProvider`: its key lives only in memory, so the finish would match no pending grant.

## Redaction

`GrantSet#toString()` and `util.inspect` leave out the access token, the management and continuation tokens and the subject's assertions, so printing a grant leaks none; `GrantSet#redacted()` is the same view as an object, for a log line. `GrantSet#toJSON()` is unchanged and keeps every field, because applications persist grants with `JSON.stringify`: never log its output. `serialize()` is the same full form, and `GrantSet.from()` reads either back. The key providers, the stores and `CacheStore` print only their class name. An error's `response` (the AS's response body) is still readable as `err.response` but left out of `JSON.stringify(err)` and `util.inspect(err)`. The library's own console lines name no token.

## What JavaScript cannot do

JavaScript gives no way to wipe a string or to stop the engine from copying one, so the library cannot erase tokens from memory after use, and a heap snapshot of the page can show them. The cache keys are non-extractable `CryptoKey`s, whose bytes script never sees. Keep the page's attack surface small: a strict Content Security Policy with no inline script, and no third-party script in the page that holds the tokens.
