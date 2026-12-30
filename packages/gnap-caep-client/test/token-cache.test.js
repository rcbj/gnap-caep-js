// The token cache's protection at rest (docs/token-cache.md): encrypted entries, HMAC-named slots, key
// providers, lifetimes checked at read, rotation written back by compare-and-set, revocation on Shared
// Signals, and redaction.
import assert from 'node:assert/strict';
import { inspect } from 'node:util';
import { IDBFactory } from 'fake-indexeddb';
import { afterEach, beforeEach, describe, it } from 'node:test';
import {
  AccountManager, CacheStore, CAEP, clearDiscoveryCache, GNAPClient, GNAPClientError, GNAPError, GrantSet,
  DEFAULT_ENDING_EVENTS, IndexedDBCacheKeyProvider, MemoryTokenStore, RandomCacheKeyProvider, REVOKING_EVENTS, RISC, StaticCacheKeyProvider,
  IndexedDBTokenStore, SSFReceiver, Subject, TokenManager, TransactionStore, WebStorageTokenStore,
} from '../src/index.js';
import { resetPlaintextWarning } from '../src/cache.js';
import { withLock } from '../src/util.js';
import { createStubAS } from './stub-as.js';

const SECRET_AT = 'at-SECRET-access-token-value';
const SECRET_MT = 'mt-SECRET-management-token';
const SECRET_CT = 'ct-SECRET-continuation-token';
// A JWT starts with the base64url of {"alg", eyJhbGci; a bare "eyJ" turns up in random ciphertext by chance.
const SECRETS = /SECRET|eyJhbGci/;

let counter = 0;
/** A grant as a GNAP rotation would give it, with recognisable token values. */
function grant(extra = {}) {
  counter++;
  return new GrantSet({
    access_token: `${SECRET_AT}-${counter}`, expires_in: 600, grant_id: `g-${extra.grant ?? 1}`,
    manage: { uri: 'https://as.test/gnap/token/h', access_token: { value: `${SECRET_MT}-${counter}` } },
    continue: { uri: 'https://as.test/gnap/continue/g', access_token: { value: SECRET_CT } },
    subject: { sub_ids: [{ format: 'opaque', id: 'u1' }], assertions: [{ format: 'id_token', value: 'eyJhbGciOi.x.y' }] },
    ...extra.fields,
  }, { iss: 'https://as.test', sub: 'alice' });
}

/** A client that only rotates and revokes, as TokenManager uses one; `rotateHook` runs inside a rotation. */
function fakeClient({ rotateHook } = {}) {
  const client = {
    rotations: 0, revoked: [], gate: undefined,
    async rotate(ts) {
      client.rotations++;
      if (client.gate) await client.gate;
      if (rotateHook) await rotateHook(ts);
      return grant({ grant: ts.grant_id?.slice(2) });
    },
    async revokeToken(ts) { client.revoked.push(ts.access_token); },
    async revokeGrant() { return true; },
  };
  return client;
}

/** A plain Map-backed store with no compareAndSet: what an application might supply. */
function appStore() {
  const map = new Map();
  return { map, get: (k) => map.get(k), set: (k, v) => { map.set(k, v); }, delete: (k) => { map.delete(k); } };
}

/** A Web Storage stand-in, for WebStorageTokenStore. */
function fakeStorage() {
  const m = new Map();
  return {
    m,
    get length() { return m.size; },
    key: (i) => [...m.keys()][i] ?? null,
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => { m.set(k, String(v)); },
    removeItem: (k) => { m.delete(k); },
  };
}

/** Starts every caller at once, after all of them are ready. */
async function barrier(n, fn) {
  let release;
  const gate = new Promise((r) => { release = r; });
  const runs = Array.from({ length: n }, (_, i) => gate.then(() => fn(i)));
  release();
  return Promise.allSettled(runs);
}

const rawBytes = (n, fill) => new Uint8Array(n).fill(fill);

describe('encrypted entries and hashed slots', () => {
  it('keeps the library memory store\'s entries as AES-GCM envelopes at HMAC-named slots', async () => {
    const backing = new MemoryTokenStore();
    const tm = new TokenManager(fakeClient(), { store: backing, autoRefresh: false });
    const ts = await tm.set('acct-alice', grant());
    assert.equal(tm.cache.encrypted, true);
    const slots = backing.keys();
    assert.equal(slots.length, 1);
    assert.notEqual(slots[0], 'acct-alice', 'never the raw id');
    assert.match(slots[0], /^[A-Za-z0-9_-]{43}$/, 'base64url HMAC-SHA-256');
    const env = backing.get(slots[0]);
    assert.deepEqual(Object.keys(env).sort(), ['ct', 'kid', 'nonce', 'v', 'version']);
    assert.equal(env.v, 1);
    assert.doesNotMatch(JSON.stringify(env), SECRETS, 'no token at rest');
    assert.equal((await tm.get('acct-alice')).access_token, ts.access_token);
  });

  it('uses a fresh nonce for every write', async () => {
    const backing = new MemoryTokenStore();
    const cache = new CacheStore(backing);
    const nonces = new Set();
    for (let i = 0; i < 20; i++) {
      await cache.set('k', { n: i });
      nonces.add(backing.get(backing.keys()[0]).nonce);
    }
    assert.equal(nonces.size, 20);
  });

  it('reads an envelope moved to another slot, namespace or altered as no entry, and deletes it', async () => {
    const backing = new MemoryTokenStore();
    const cache = new CacheStore(backing);
    await cache.set('a', { who: 'a' });
    await cache.set('b', { who: 'b' });
    const [sa, sb] = [await cache.slot('a'), await cache.slot('b')];
    backing.set(sb, backing.get(sa));
    assert.equal(await cache.get('b'), undefined, 'bound to its slot');
    assert.equal(backing.get(sb), undefined, 'and deleted');

    const other = new CacheStore(backing, { namespace: 'elsewhere' });
    const so = await other.slot('a');
    backing.set(so, backing.get(sa));
    assert.equal(await other.get('a'), undefined, 'bound to its namespace');

    const env = backing.get(sa);
    const ct = env.ct.slice(0, -2) + (env.ct.endsWith('AA') ? 'AB' : 'AA');
    backing.set(sa, { ...env, ct });
    assert.equal(await cache.get('a'), undefined, 'authenticated');
    assert.equal(backing.get(sa), undefined);

    await cache.set('a', { who: 'a' });
    backing.set(sa, { ...backing.get(sa), version: 1 });
    assert.equal(await cache.get('a'), undefined, 'the clear version must be the sealed one');
  });

  it('treats a plaintext (legacy) entry as no session when a key is configured, and deletes it', async () => {
    const backing = new MemoryTokenStore();
    const cache = new CacheStore(backing);
    const slot = await cache.slot('acct-x');
    backing.set(slot, grant().serialize());
    assert.equal(await cache.get('acct-x'), undefined);
    assert.equal(backing.get(slot), undefined);
    backing.set(slot, { v: 0, version: 1, createdAt: Date.now(), lastUsedAt: Date.now(), value: { a: 1 } });
    assert.equal(await cache.get('acct-x'), undefined, 'a plaintext envelope too');
  });

  it('shares one key between every manager over one memory store, and none with another store', async () => {
    const backing = new MemoryTokenStore();
    const a = new TokenManager(fakeClient(), { store: backing, autoRefresh: false });
    const b = new TokenManager(fakeClient(), { store: backing, autoRefresh: false });
    const ts = await a.set('k', grant());
    assert.equal((await b.get('k')).access_token, ts.access_token);
    const elsewhere = new MemoryTokenStore();
    for (const s of backing.keys()) elsewhere.set(s, backing.get(s));
    const c = new TokenManager(fakeClient(), { store: elsewhere, autoRefresh: false });
    assert.equal(await c.get('k'), undefined, 'another store\'s key cannot read it');
  });

  it('encrypts WebStorageTokenStore entries with the IndexedDB-held key, in memory where IndexedDB is missing', async () => {
    const storage = fakeStorage();
    const store = new WebStorageTokenStore({ storage });
    const tm = new TokenManager(fakeClient(), { store, autoRefresh: false });
    const ts = await tm.set('acct', grant());
    assert.equal(tm.cache.encrypted, true);
    for (const v of storage.m.values()) assert.doesNotMatch(v, SECRETS);
    for (const k of storage.m.keys()) assert.doesNotMatch(k, /acct/);
    assert.equal((await tm.get('acct')).access_token, ts.access_token);
    assert.equal(await IndexedDBCacheKeyProvider.shared().inMemory(), true, 'Node.js has no IndexedDB here');
  });
});

describe('key providers', () => {
  let warnings;
  let warn;
  beforeEach(() => {
    resetPlaintextWarning();
    warnings = [];
    warn = console.warn;
    console.warn = (...a) => warnings.push(a.join(' '));
  });
  afterEach(() => { console.warn = warn; });

  it('keeps an application store\'s entries as before (unencrypted) with no provider, warning once', async () => {
    const s = appStore();
    const tm = new TokenManager(fakeClient(), { store: s, autoRefresh: false });
    const ts = await tm.set('k', grant());
    new TokenManager(fakeClient(), { store: appStore(), autoRefresh: false });
    assert.equal(tm.cache.encrypted, false);
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /cacheKeyProvider/);
    const [slot, held] = [...s.map][0];
    assert.notEqual(slot, 'k', 'the slot is still a hash');
    assert.equal(held.v, 0);
    assert.equal((await tm.get('k')).access_token, ts.access_token, 'the default path works with no provider');
  });

  it('encrypts an application store with a static key, and reads entries of an older key after rotation', async () => {
    const s = appStore();
    const k1 = new StaticCacheKeyProvider({ keys: { k1: rawBytes(32, 1) }, currentKid: 'k1', indexKey: rawBytes(32, 9) });
    const old = new TokenManager(fakeClient(), { store: s, cacheKeyProvider: k1, autoRefresh: false });
    const first = await old.set('a', grant());
    assert.equal(warnings.length, 0);
    assert.doesNotMatch(JSON.stringify([...s.map]), SECRETS);

    const k2 = new StaticCacheKeyProvider({ keys: { k1: rawBytes(32, 1), k2: rawBytes(32, 2) }, currentKid: 'k2', indexKey: rawBytes(32, 9) });
    const rotated = new TokenManager(fakeClient(), { store: s, cacheKeyProvider: k2, autoRefresh: false });
    assert.equal((await rotated.get('a')).access_token, first.access_token, 'k1 entries still readable');
    await rotated.set('b', grant());
    const kids = [...s.map.values()].map((e) => e.kid).sort();
    assert.deepEqual(kids, ['k1', 'k2']);

    const retired = new StaticCacheKeyProvider({ keys: { k2: rawBytes(32, 2) }, currentKid: 'k2', indexKey: rawBytes(32, 9) });
    const later = new TokenManager(fakeClient(), { store: s, cacheKeyProvider: retired, autoRefresh: false });
    assert.equal(await later.get('a'), undefined, 'an entry under a key id this instance does not know is a miss');
    assert.equal(s.map.size, 2, 'and is kept: another instance may still know its key');
    assert.equal((await rotated.get('a')).access_token, first.access_token, 'which still reads it');
  });

  it('accepts a provider of the application\'s own (a key service callback)', async () => {
    let unwraps = 0;
    const aes = await crypto.subtle.importKey('raw', rawBytes(32, 5), 'AES-GCM', false, ['encrypt', 'decrypt']);
    const hmac = await crypto.subtle.importKey('raw', rawBytes(32, 6), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const kms = {
      current: async () => { unwraps++; return { kid: 'kms-1', key: aes }; },
      byId: async (kid) => (kid === 'kms-1' ? aes : undefined),
      indexKey: () => hmac,
    };
    const s = appStore();
    const tm = new TokenManager(fakeClient(), { store: s, cacheKeyProvider: kms, autoRefresh: false });
    const ts = await tm.set('k', grant());
    assert.equal(unwraps, 1);
    assert.equal([...s.map.values()][0].kid, 'kms-1');
    assert.equal((await tm.get('k')).access_token, ts.access_token);
  });

  it('refuses a static key that is not 32 bytes', async () => {
    const p = new StaticCacheKeyProvider({ keys: { a: rawBytes(16, 1) }, currentKid: 'a', indexKey: rawBytes(32, 1) });
    await assert.rejects(p.current(), /32 bytes/);
    assert.throws(() => new StaticCacheKeyProvider({ keys: {}, currentKid: 'a', indexKey: rawBytes(32, 1) }), /currentKid/);
  });

  it('falls back silently to a key in memory when IndexedDB is missing, blocked or broken', async () => {
    const saved = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
    try {
      for (const broken of [
        { open() { throw new Error('SecurityError'); } },
        { open() { const r = {}; queueMicrotask(() => { r.error = new Error('denied'); r.onerror?.(); }); return r; } },
        { open() { const r = {}; queueMicrotask(() => r.onblocked?.()); return r; } },
      ]) {
        Object.defineProperty(globalThis, 'indexedDB', { value: broken, configurable: true, writable: true });
        const p = new IndexedDBCacheKeyProvider({ database: `t-${Math.random()}` });
        assert.equal(await p.inMemory(), true);
        const s = new MemoryTokenStore();
        const cache = new CacheStore(s, { cacheKeyProvider: p });
        await cache.set('k', { ok: 1 });
        assert.deepEqual(await cache.get('k'), { ok: 1 });
      }
      assert.equal(warnings.length, 0, 'silently');
    } finally {
      if (saved) Object.defineProperty(globalThis, 'indexedDB', saved);
      else delete globalThis.indexedDB;
    }
  });

  it('keeps the key in IndexedDB as a non-extractable CryptoKey, and two tabs agree on one', async () => {
    // A minimal IndexedDB: one database of one object store, structured-clone semantics not needed here.
    const data = new Map();
    const fakeIDB = {
      open() {
        const req = {};
        queueMicrotask(() => {
          const db = {
            close() {},
            transaction() {
              const tx = {};
              tx.objectStore = () => ({
                get(k) {
                  const r = {};
                  queueMicrotask(() => { r.result = data.get(k); r.onsuccess?.(); queueMicrotask(() => tx.oncomplete?.()); });
                  return r;
                },
                put(v, k) { if (!data.has(k)) data.set(k, v); },
              });
              return tx;
            },
          };
          req.result = db;
          req.onsuccess?.();
        });
        return req;
      },
    };
    const saved = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
    Object.defineProperty(globalThis, 'indexedDB', { value: fakeIDB, configurable: true, writable: true });
    try {
      const one = new IndexedDBCacheKeyProvider({ database: 'x' });
      const two = new IndexedDBCacheKeyProvider({ database: 'x' });
      const [a, b] = await Promise.all([one.current(), two.current()]);
      assert.equal(await one.inMemory(), false);
      assert.equal(a.kid, (await two.current()).kid);
      assert.equal(a.key.extractable, false);
      assert.equal((await one.indexKey()).extractable, false);
      await assert.rejects(crypto.subtle.exportKey('raw', a.key));
      assert.ok(b.key);
    } finally {
      if (saved) Object.defineProperty(globalThis, 'indexedDB', saved);
      else delete globalThis.indexedDB;
    }
  });
});

describe('lifetimes checked at read', () => {
  const clock = () => {
    const c = { t: 1_000_000_000_000 };
    c.now = () => c.t;
    return c;
  };

  it('drops an entry idle for idleTimeout, and reports it as expired', async () => {
    const c = clock();
    const backing = new MemoryTokenStore();
    const cache = new CacheStore(backing, { now: c.now, idleTimeout: 10 * 60_000 });
    const tm = new TokenManager(fakeClient(), { store: cache, autoRefresh: false });
    await tm.set('k', grant());
    const expired = [];
    tm.on('expired', (k) => expired.push(k));
    c.t += 9 * 60_000;
    assert.ok(await tm.get('k'), 'used within the timeout');
    c.t += 9 * 60_000;
    assert.ok(await tm.get('k'), 'the read moved lastUsedAt');
    c.t += 10 * 60_000;
    assert.equal(await tm.get('k'), undefined);
    assert.deepEqual(expired, ['k']);
    assert.equal(backing.keys().length, 0, 'deleted');
    await assert.rejects(tm.getTokenSet('k'), (e) => e.code === 'no_tokens');
  });

  it('drops an entry absoluteLifetime after sign-in however often it is used, and a rotation keeps createdAt', async () => {
    const c = clock();
    const cache = new CacheStore(new MemoryTokenStore(), { now: c.now, absoluteLifetime: 60 * 60_000 });
    const tm = new TokenManager(fakeClient(), { store: cache, autoRefresh: false });
    await tm.set('k', grant());
    for (let i = 0; i < 5; i++) {
      c.t += 11 * 60_000;
      await tm.rotate('k');
    }
    c.t += 6 * 60_000;
    assert.equal(await tm.get('k'), undefined);
  });

  it('turns either lifetime off with 0', async () => {
    const c = clock();
    const cache = new CacheStore(new MemoryTokenStore(), { now: c.now, idleTimeout: 0, absoluteLifetime: 0 });
    await cache.set('k', { a: 1 });
    c.t += 400 * 86_400_000;
    assert.deepEqual(await cache.get('k'), { a: 1 });
    assert.throws(() => new CacheStore(new MemoryTokenStore(), { idleTimeout: -1 }), /idleTimeout/);
  });

  it('defaults to 24 hours idle and 30 days absolute', async () => {
    const c = clock();
    const cache = new CacheStore(new MemoryTokenStore(), { now: c.now });
    await cache.set('k', { a: 1 });
    c.t += 23 * 3_600_000;
    assert.ok(await cache.get('k'));
    c.t += 24 * 3_600_000 + 1;
    assert.equal(await cache.get('k'), undefined);
    await cache.set('j', { a: 1 });
    for (let d = 0; d < 29; d++) {
      c.t += 86_400_000 - 1000;
      assert.ok(await cache.get('j'), `day ${d}`);
    }
    c.t += 2 * 86_400_000;
    assert.equal(await cache.get('j'), undefined);
  });

  it('writes lastUsedAt back at most once a minute', async () => {
    const c = clock();
    const backing = new MemoryTokenStore();
    const cache = new CacheStore(backing, { now: c.now });
    await cache.set('k', { a: 1 });
    const slot = await cache.slot('k');
    const v0 = backing.get(slot).version;
    const [gen, n] = v0.split('.');
    for (let i = 0; i < 30; i++) {
      c.t += 1000;
      await cache.get('k');
    }
    assert.equal(backing.get(slot).version, v0, 'no write within the minute');
    c.t += 31_000;
    await cache.get('k');
    assert.equal(backing.get(slot).version, `${gen}.${Number(n) + 1}`, 'the same generation, one on');
  });
});

describe('rotation written back safely', () => {
  it('is single-flight: many callers at once, one rotation per round, across two managers over one store', async () => {
    const backing = new MemoryTokenStore();
    const client = fakeClient();
    const a = new TokenManager(client, { store: backing, autoRefresh: false });
    const b = new TokenManager(client, { store: backing, autoRefresh: false });
    for (let round = 1; round <= 20; round++) {
      // An expired grant: every caller wants a rotation, and one that reads after it finds a fresh token.
      await a.set('k', grant({ fields: { expires_in: undefined, expires_at: Math.floor(Date.now() / 1000) - 1 } }));
      const results = await barrier(16, (i) => (i % 2 ? a : b).getTokenSet('k'));
      assert.ok(results.every((r) => r.status === 'fulfilled'), 'every caller got a token');
      const tokens = new Set(results.map((r) => /** @type {any} */ (r).value.access_token));
      assert.equal(tokens.size, 1, 'one token for the round');
      assert.equal(client.rotations, round, 'one rotation for the round');
    }
  });

  it('never writes a rotation back over a grant signed out while it ran, and revokes the new token', async () => {
    for (let round = 0; round < 10; round++) {
      const backing = new MemoryTokenStore();
      let release;
      const client = fakeClient();
      client.gate = new Promise((r) => { release = r; });
      const tm = new TokenManager(client, { store: backing, autoRefresh: false });
      const other = new CacheStore(backing, { namespace: 'gnap-caep-client:tokens' });
      await tm.set('k', grant());
      const rotation = tm.rotate('k');
      while (client.rotations === 0) await new Promise((r) => setTimeout(r, 1));
      // Another tab, not holding this lock (another origin's lock manager, or a store of the app's own).
      await other.delete('k');
      release();
      await assert.rejects(rotation, (e) => e.code === 'no_tokens');
      assert.equal(backing.keys().length, 0, 'not resurrected');
      assert.equal(client.revoked.length, 1, 'the new token revoked');
    }
  });

  it('a sign-out racing many refreshes always ends signed out', async () => {
    for (let round = 0; round < 10; round++) {
      const backing = new MemoryTokenStore();
      const tm = new TokenManager(fakeClient(), { store: backing, autoRefresh: false });
      await tm.set('k', grant());
      await barrier(8, (i) => (i === 4 ? tm.delete('k') : tm.getTokenSet('k', { forceRefresh: true })));
      assert.equal(await tm.get('k'), undefined, `round ${round}`);
      assert.equal(backing.keys().length, 0);
    }
  });

  it('uses the grant another process rotated first when the AS refuses the token it sent', async () => {
    const backing = new MemoryTokenStore();
    const other = new CacheStore(backing, { namespace: 'gnap-caep-client:tokens' });
    const theirs = grant();
    const client = fakeClient({
      rotateHook: async () => {
        await other.set('k', theirs.serialize());
        throw new GNAPError({ error: 'invalid_rotation', status: 401 });
      },
    });
    const tm = new TokenManager(client, { store: backing, autoRefresh: false });
    await tm.set('k', grant());
    const got = await tm.rotate('k');
    assert.equal(got.access_token, theirs.access_token);
    assert.equal((await tm.get('k')).access_token, theirs.access_token, 'kept, not dropped');
  });

  it('drops the grant when the AS refuses the token and nobody rotated it', async () => {
    const client = fakeClient({ rotateHook: async () => { throw new GNAPError({ error: 'invalid_rotation', status: 401 }); } });
    const tm = new TokenManager(client, { store: new MemoryTokenStore(), autoRefresh: false });
    await tm.set('k', grant());
    await assert.rejects(tm.rotate('k'), (e) => e.error === 'invalid_rotation');
    assert.equal(await tm.get('k'), undefined);
  });

  it('works over an application store without compareAndSet (get, check, set)', async () => {
    const warn = console.warn;
    console.warn = () => {};
    try {
      const client = fakeClient();
      const tm = new TokenManager(client, { store: appStore(), autoRefresh: false });
      await tm.set('k', grant());
      const results = await barrier(8, () => tm.getTokenSet('k', { forceRefresh: true }));
      assert.ok(results.every((r) => r.status === 'fulfilled'));
      assert.equal(client.rotations, 1);
    } finally {
      console.warn = warn;
    }
  });
});

describe('provider failures, unknown key ids, versions, shared keys, eviction', () => {
  const rawKeys = async () => ({
    aes: await crypto.subtle.importKey('raw', rawBytes(32, 3), 'AES-GCM', false, ['encrypt', 'decrypt']),
    hmac: await crypto.subtle.importKey('raw', rawBytes(32, 4), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
  });

  it('C1: a provider that fails keeps the entry and reports the read; once it works the entry is found', async () => {
    const { aes, hmac } = await rawKeys();
    let fail = 0;
    const flaky = {
      current: () => ({ kid: 'k', key: aes }),
      byId: async () => {
        if (fail-- > 0) throw new Error('key service unavailable');
        return aes;
      },
      indexKey: () => hmac,
    };
    const s = appStore();
    const cache = new CacheStore(s, { cacheKeyProvider: flaky });
    await cache.set('k', { ok: 1 });
    fail = 1;
    await assert.rejects(cache.get('k'), (e) => e.code === 'cache_key_unavailable');
    assert.equal(s.map.size, 1, 'kept');
    assert.deepEqual(await cache.get('k'), { ok: 1 }, 'found once the provider works');

    const wrongKind = { ...flaky, byId: () => hmac }; // not an AES-GCM key: the provider's fault
    await assert.rejects(new CacheStore(s, { cacheKeyProvider: wrongKind }).get('k'), (e) => e.code === 'cache_key_unavailable');
    assert.equal(s.map.size, 1, 'kept');

    const deadIndex = { ...flaky, indexKey: () => { throw new Error('down'); } };
    await assert.rejects(new CacheStore(s, { cacheKeyProvider: deadIndex }).get('k'), (e) => e.code === 'cache_key_unavailable');
    assert.equal(s.map.size, 1);
  });

  it('C2: an unknown kid is a miss that keeps the entry; the instance that knows it still reads it', async () => {
    const s = appStore();
    const A = new CacheStore(s, { cacheKeyProvider: new StaticCacheKeyProvider({ keys: { k1: rawBytes(32, 1), k2: rawBytes(32, 2) }, currentKid: 'k2', indexKey: rawBytes(32, 9) }) });
    const B = new CacheStore(s, { cacheKeyProvider: new StaticCacheKeyProvider({ keys: { k1: rawBytes(32, 1) }, currentKid: 'k1', indexKey: rawBytes(32, 9) }) });
    await A.set('x', { by: 'A' });
    assert.equal([...s.map.values()][0].kid, 'k2');
    assert.equal(await B.get('x'), undefined, 'B misses');
    assert.equal(s.map.size, 1, 'the entry survives');
    assert.deepEqual(await A.get('x'), { by: 'A' }, 'A still reads it');
  });

  it('C1/C2: only a failed tag or a malformed envelope is deleted', async () => {
    const backing = new MemoryTokenStore();
    const cache = new CacheStore(backing);
    for (const bad of [{ v: 1 }, { v: 1, kid: 'x', nonce: '!!', ct: 'AAAA', version: 'AAAAAAAAAAAAAAAA.1' }, 'text', { v: 9 }]) {
      const slot = await cache.slot('m');
      backing.set(slot, bad);
      assert.equal(await cache.get('m'), undefined);
      assert.equal(backing.get(slot), undefined, JSON.stringify(bad));
    }
  });

  it('C3: a compare-and-set that read an entry since deleted and created again never matches the new one', async () => {
    for (const make of [() => new MemoryTokenStore(), () => new WebStorageTokenStore({ storage: fakeStorage() }), () => appStore()]) {
      const backing = make();
      const warn = console.warn;
      console.warn = () => {};
      // Two tabs: two caches over one backing store.
      const tabA = new CacheStore(backing, { cacheKeyProvider: undefined });
      const tabB = new CacheStore(backing);
      console.warn = warn;
      await tabA.set('k', { tokens: 'old' });
      const read = await tabA.read('k');
      await tabB.delete('k');                 // signed out in tab B
      await tabB.set('k', { tokens: 'new' }); // and signed in again
      assert.equal(await tabA.compareAndSet('k', /** @type {any} */ (read), { tokens: 'revoked-come-back' }), false);
      assert.deepEqual(await tabB.get('k'), { tokens: 'new' }, 'the new entry is untouched');
      const fresh = /** @type {any} */ (await tabB.read('k'));
      assert.notEqual(fresh.version.split('.')[0], read.version.split('.')[0], 'a new generation');
    }
    // Generations are random: many creations never repeat one.
    const cache = new CacheStore(new MemoryTokenStore());
    const gens = new Set();
    for (let i = 0; i < 200; i++) {
      await cache.set('g', i);
      gens.add(/** @type {any} */ (await cache.read('g')).version.split('.')[0]);
    }
    assert.equal(gens.size, 200);
  });

  it('C3: a rotation that read a grant before a sign-out and a new sign-in in another tab never writes over the new grant', async () => {
    const backing = new MemoryTokenStore();
    let release;
    const client = fakeClient();
    client.gate = new Promise((r) => { release = r; });
    const tm = new TokenManager(client, { store: backing, autoRefresh: false });
    const otherTab = new TokenManager(fakeClient(), { store: backing, autoRefresh: false });
    await tm.set('k', grant());
    const rotation = tm.rotate('k');
    while (client.rotations === 0) await new Promise((r) => setTimeout(r, 1));
    await otherTab.cache.delete('k');
    const signedInAgain = await otherTab.set('k', grant());
    release();
    const got = await rotation;
    assert.equal(got.access_token, signedInAgain.access_token, 'the new sign-in wins');
    assert.equal((await otherTab.get('k')).access_token, signedInAgain.access_token);
    assert.equal(client.revoked.length, 1, 'the rotated token is revoked');
  });

  it('C4: the memory store\'s key belongs to the store: two clients and two account managers over one store share it', async () => {
    const backing = new MemoryTokenStore();
    const one = new TokenManager(fakeClient(), { store: backing, autoRefresh: false });
    const two = new TokenManager(fakeClient(), { store: backing, autoRefresh: false });
    await one.set('a', grant());
    await two.set('b', grant());
    assert.ok(await two.get('a'));
    assert.ok(await one.get('b'));
    assert.equal(backing.defaultCacheKeyProvider, backing.defaultCacheKeyProvider, 'one provider per store');
    assert.notEqual(new MemoryTokenStore().defaultCacheKeyProvider, backing.defaultCacheKeyProvider);
  });

  it('C5: making room for an account decrypts no grant: it reads only the account list', async () => {
    clearDiscoveryCache();
    const as = await createStubAS();
    const newClient = () => GNAPClient.discover({
      grantEndpoint: as.grantEndpoint, finishUri: 'https://app.test/callback', access: ['ssf.read'], fetch: as.fetch,
      transactionStore: new TransactionStore({ storage: null }),
    });
    const add = async (m, sub) => {
      const { url } = await m.addAccount();
      return (await m.handleCallback(as.approve(url, sub))).account;
    };
    const counts = [];
    for (const n of [3, 8]) {
      const m = new AccountManager(await newClient(), { store: new MemoryTokenStore(), tabStore: new MemoryTokenStore(), broadcast: false, maxAccounts: n });
      await m.init();
      const subs = Array.from({ length: n }, (_, i) => `p${i}`);
      for (const sub of subs) await add(m, sub);
      await m.signOut(m.list()[0].key, { revoke: false });
      const decrypt = crypto.subtle.decrypt;
      let calls = 0;
      crypto.subtle.decrypt = function (...args) { calls++; return decrypt.apply(this, args); };
      try {
        await add(m, 'newcomer'); // past maxAccounts: the signed-out account is forgotten
      } finally {
        crypto.subtle.decrypt = decrypt;
      }
      assert.equal(m.list().length, n);
      counts.push(calls);
      m.close();
    }
    assert.equal(counts[0], counts[1], 'the same number of decrypts with 3 accounts as with 8: none per entry');
  });
});

describe('review fixes', () => {
  /** Two pages over one application store, during a key rotation: A knows k1 and k2 (writes k2), B only k1. */
  const rotationPair = () => ({
    A: new StaticCacheKeyProvider({ keys: { k1: rawBytes(32, 1), k2: rawBytes(32, 2) }, currentKid: 'k2', indexKey: rawBytes(32, 9) }),
    B: new StaticCacheKeyProvider({ keys: { k1: rawBytes(32, 1) }, currentKid: 'k1', indexKey: rawBytes(32, 9) }),
  });
  const stubWorld = async () => {
    clearDiscoveryCache();
    const as = await createStubAS();
    const managers = [];
    const manager = async (store, opts = {}) => {
      const client = await GNAPClient.discover({
        grantEndpoint: as.grantEndpoint, finishUri: 'https://app.test/callback', access: ['ssf.read'], fetch: as.fetch,
        transactionStore: new TransactionStore({ storage: null }),
      });
      const m = new AccountManager(client, { store, tabStore: new MemoryTokenStore(), broadcast: false, ...opts });
      managers.push(m);
      return m;
    };
    const add = async (m, sub) => {
      const { url } = await m.addAccount();
      return (await m.handleCallback(as.approve(url, sub))).account;
    };
    return { as, manager, add, close: () => managers.forEach((m) => m.close()) };
  };
  const quiet = async (fn) => {
    const warn = console.warn;
    console.warn = () => {};
    try {
      return await fn();
    } finally {
      console.warn = warn;
    }
  };

  /** A real receiver on the stub's stream, polled by hand: the SETs left in the queue are the unacknowledged ones. */
  const streamFor = async (w, opts = {}) => {
    const client = await GNAPClient.discover({
      grantEndpoint: w.as.grantEndpoint, finishUri: 'https://app.test/callback', access: ['ssf.read'], fetch: w.as.fetch,
      transactionStore: new TransactionStore({ storage: null }),
    });
    const { url } = await client.createGrantRequest();
    const grant = await client.callback(w.as.approve(url, 'receiver-owner'));
    const r = new SSFReceiver({
      transmitterIssuer: w.as.issuer, authorizationHeaders: (req) => client.resourceHeaders(grant, req), fetch: w.as.fetch,
      pollIntervalMs: 60_000, onEventReceived: null, ...opts,
    });
    r.onError(() => {});
    await r.start();
    const stream = w.as.state.streams.get(r.stream.stream_id);
    return { r, stream, queue: (type, subject) => w.as.makeSet(stream, type, {}, subject).then((set) => stream.queue.set(`j-${Math.random()}`, set)) };
  };

  it('S1: a removal that fails is not acknowledged, and is applied when the SET comes again', async () => {
    const w = await stubWorld();
    try {
      const backing = new MemoryTokenStore();
      let failDeletes = 0;
      const flaky = {
        get: (k) => backing.get(k), set: (k, v) => backing.set(k, v),
        compareAndSet: (k, e, v) => backing.compareAndSet(k, e, v),
        delete: (k) => {
          if (failDeletes-- > 0) throw new Error('store unavailable');
          backing.delete(k);
        },
        defaultCacheKeyProvider: backing.defaultCacheKeyProvider,
      };
      const m = await (await w.manager(flaky)).init();
      const alice = await w.add(m, 'alice');
      const { r, stream, queue } = await streamFor(w);
      m.attachReceiver(r);
      await queue(CAEP.SESSION_REVOKED, Subject.issSub(alice.iss, 'alice'));
      failDeletes = 1;
      await r.poll();
      await r.poll();
      assert.equal(stream.queue.size, 1, 'not acknowledged: the grant is still cached');
      await r.poll();
      await r.poll();
      assert.equal(stream.queue.size, 0, 'acknowledged once applied');
      await m.init();
      assert.equal(m.get(alice.key).status, 'ended');
      assert.equal(await new TokenManager(fakeClient(), { store: flaky, namespace: 'gnap-caep-client:accounts', autoRefresh: false }).get(alice.key), undefined);
      const again = await m.revokeForEvent({ type: CAEP.SESSION_REVOKED, name: 'session-revoked', subject: Subject.issSub(alice.iss, 'alice'), jti: 'same' });
      assert.deepEqual(again, [], 'a redelivery of an applied event changes nothing');
      await r.stop();
    } finally {
      w.close();
    }
  });

  it('S1: a page that holds only k1 does not acknowledge an event about entries under k2; one holding both does', async () => {
    const w = await stubWorld();
    try {
      const keys = rotationPair();
      const shared = appStore();
      const a = await (await w.manager(shared, { cacheKeyProvider: keys.A })).init();
      const alice = await w.add(a, 'alice');
      const b = await w.manager(shared, { cacheKeyProvider: keys.B });
      const { r, stream, queue } = await streamFor(w);
      const detachB = b.attachReceiver(r);
      await queue(CAEP.SESSION_REVOKED, Subject.issSub(alice.iss, 'alice'));
      await r.poll();
      await r.poll();
      assert.equal(stream.queue.size, 1, 'B does not acknowledge');
      await a.init();
      assert.equal(a.get(alice.key).status, 'signed-in', 'and changed nothing');
      detachB();
      a.attachReceiver(r);
      await r.poll();
      await r.poll();
      assert.equal(stream.queue.size, 0, 'A applies and acknowledges it');
      await a.init();
      assert.equal(a.get(alice.key).status, 'ended');
      await r.stop();
    } finally {
      w.close();
    }
  });

  it('an event whose subject names only a session ends the account holding it; a bare opaque id is a subject identifier only', async () => {
    const w = await stubWorld();
    try {
      const m = await (await w.manager(new MemoryTokenStore())).init();
      const alice = await w.add(m, 'alice');
      const bob = await w.add(m, 'bob');
      const ask = async (subject) => (await m.revokeForEvent({ type: RISC.ACCOUNT_DISABLED, name: 'account-disabled', subject, jti: `j-${Math.random()}` }))
        .map((a) => a.sub);
      const [s, t] = m.get(alice.key).sessions;
      assert.ok(s && t, 'alice holds two sessions: her grant and its token');
      assert.deepEqual(await ask(Subject.opaque(s)), [], 'a bare opaque id equal to a session id ends nothing');
      assert.equal(m.get(alice.key).status, 'signed-in');
      assert.deepEqual(await ask(Subject.complex({ session: Subject.opaque('a-session-nobody-holds') })), [], 'an unknown session ends nothing');
      assert.deepEqual(await ask(Subject.complex({ session: Subject.opaque(s) })), ['alice'], 'a complex subject naming only her session ends her account');
      assert.equal(m.get(alice.key).status, 'ended', 'with every session it has');
      assert.equal(m.get(bob.key).status, 'signed-in', 'and nobody else');
      await w.add(m, 'alice');
      assert.deepEqual(await ask(Subject.opaque(alice.sub)), ['alice'], 'a bare opaque id equal to her sub ends her account');
      assert.equal(m.get(bob.key).status, 'signed-in');
    } finally {
      w.close();
    }
  });

  /** Two people over one store; bob's grant is put under a key id this page does not have. */
  const unreadableWorld = async (w, backing = new MemoryTokenStore()) => {
    const m = await (await w.manager(backing)).init();
    const alice = await w.add(m, 'alice');
    const bob = await w.add(m, 'bob');
    const slots = new CacheStore(backing, { namespace: 'gnap-caep-client:accounts' });
    const slotOf = (key) => slots.slot(key);
    const foreign = async (key, change = (raw) => raw) => {
      const slot = await slotOf(key);
      backing.set(slot, change({ ...backing.get(slot), kid: 'a-key-this-page-does-not-have' }));
    };
    await foreign(bob.key);
    const both = { format: 'aliases', identifiers: [Subject.issSub(alice.iss, 'alice'), Subject.issSub(bob.iss, 'bob')] };
    const event = (jti, extra = {}) => ({ type: RISC.ACCOUNT_DISABLED, name: 'account-disabled', subject: both, jti, iat: Math.floor(Date.now() / 1000) + 5, ...extra });
    return { m, alice, bob, backing, slotOf, foreign, both, event };
  };
  const nextGen = (raw) => ({ ...raw, version: raw.version.replace(/\.(\d+)$/, (_, n) => `.${Number(n) + 1}`) });

  it('uncaptured, past the bound: with the listing read at the first failure (even with nothing captured), a newer unreadable grant is kept and the event settles', async () => {
    const w = await stubWorld();
    try {
      const inner = new MemoryTokenStore();
      let failDelete = false;
      const store = {
        get: (k) => inner.get(k), set: (k, v) => inner.set(k, v),
        delete: (k) => {
          if (failDelete) throw new Error('store unavailable');
          inner.delete(k);
        },
        compareAndSet: (k, e, v) => inner.compareAndSet(k, e, v),
        compareAndDelete: (k, e) => inner.compareAndDelete(k, e),
        defaultCacheKeyProvider: inner.defaultCacheKeyProvider,
      };
      const m = await (await w.manager(store)).init();
      const alice = await w.add(m, 'alice');
      const bob = await w.add(m, 'bob');
      const slots = new CacheStore(inner, { namespace: 'gnap-caep-client:accounts' });
      const both = { format: 'aliases', identifiers: [Subject.issSub(alice.iss, 'alice'), Subject.issSub(bob.iss, 'bob')] };
      const event = (extra = {}) => ({ type: RISC.ACCOUNT_DISABLED, name: 'account-disabled', subject: both, jti: 'a1', iat: Math.floor(Date.now() / 1000) + 5, ...extra });
      failDelete = true;
      await assert.rejects(m.revokeForEvent(event()), /store unavailable/); // read fine, nothing unreadable: an empty capture
      failDelete = false;
      const slot = await slots.slot(bob.key);
      inner.set(slot, { ...inner.get(slot), version: 'NEWSIGNINxxxxxxx.1', kid: 'a-key-this-page-does-not-have' });
      const ended = await m.revokeForEvent(event({ reapplied: true }));
      assert.deepEqual(ended.map((a) => a.sub), ['alice'], 'settles: the readable one ended');
      assert.ok(inner.get(slot), 'the newer unreadable grant is kept');
    } finally {
      w.close();
    }
  });

  it('uncaptured, past the bound: an account list unreadable at the first failure keeps the event pending until a listing is read, which becomes the capture', async () => {
    const w = await stubWorld();
    try {
      const backing = new MemoryTokenStore();
      const m = await (await w.manager(backing)).init();
      const alice = await w.add(m, 'alice');
      const bob = await w.add(m, 'bob');
      const slots = new CacheStore(backing, { namespace: 'gnap-caep-client:accounts' });
      const foreign = async (slot) => backing.set(slot, { ...backing.get(slot), kid: 'a-key-this-page-does-not-have' });
      const listSlot = await slots.slot('accounts');
      const bobSlot = await slots.slot(bob.key);
      await foreign(bobSlot);
      const list = backing.get(listSlot);
      await foreign(listSlot);
      const ids = [Subject.issSub(alice.iss, 'alice'), Subject.issSub(bob.iss, 'bob'), Subject.issSub(alice.iss, 'carol')];
      const event = (extra = {}) => ({ type: RISC.ACCOUNT_DISABLED, name: 'account-disabled', subject: { format: 'aliases', identifiers: ids },
        jti: 'b1', iat: Math.floor(Date.now() / 1000) + 30, ...extra });
      await assert.rejects(m.revokeForEvent(event()), /key this page does not have/);
      await assert.rejects(m.revokeForEvent(event({ reapplied: true })), /key this page does not have/, 'pending while the list is unreadable');
      backing.set(listSlot, list);
      await assert.rejects(m.revokeForEvent(event({ reapplied: true })), /cannot be read/, 'the first readable listing: captured, still pending');
      assert.ok(backing.get(bobSlot), 'not deleted by the listing that captured it');
      const carol = await w.add(m, 'carol'); // after that listing
      const carolSlot = await slots.slot(carol.key);
      await foreign(carolSlot);
      const ended = await m.revokeForEvent(event({ reapplied: true }));
      assert.deepEqual(ended.map((a) => a.sub), ['bob'], 'the captured grant is removed by its marker');
      assert.equal(backing.get(bobSlot), undefined);
      assert.ok(backing.get(carolSlot), 'one created after the listing is kept');
    } finally {
      w.close();
    }
  });

  it('IndexedDBTokenStore compare-and-delete: at the version, at a stale one, and a row of an earlier format', async () => {
    const saved = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
    Object.defineProperty(globalThis, 'indexedDB', { value: new IDBFactory(), configurable: true, writable: true });
    try {
      const store = new IndexedDBTokenStore({ database: 'cad' });
      await store.set('k', { v: 1, version: 'AAAAAAAAAAAAAAAA.2' });
      assert.equal(await store.compareAndDelete('k', 'AAAAAAAAAAAAAAAA.1'), false, 'a stale version');
      assert.deepEqual(await store.get('k'), { v: 1, version: 'AAAAAAAAAAAAAAAA.2' }, 'kept');
      assert.equal(await store.compareAndDelete('k', 'AAAAAAAAAAAAAAAA.2'), true, 'at the version');
      assert.equal(await store.get('k'), undefined, 'removed');
      assert.equal(await store.compareAndDelete('none', undefined), false, 'nothing held: nothing deleted');
      // An earlier format: no version. Deleted only when "no version" is expected (docs/token-cache.md).
      await store.set('old', { access_token: 'x' });
      assert.equal(await store.compareAndDelete('old', 'AAAAAAAAAAAAAAAA.1'), false);
      assert.ok(await store.get('old'));
      assert.equal(await store.compareAndDelete('old', undefined), true);
      assert.equal(await store.get('old'), undefined);
    } finally {
      if (saved) Object.defineProperty(globalThis, 'indexedDB', saved);
      else delete globalThis.indexedDB;
    }
  });

  it('compare-and-delete in the stores, and a row of an earlier format identified by its content', async () => {
    for (const store of [new MemoryTokenStore(), new WebStorageTokenStore({ storage: fakeStorage() })]) {
      store.set('k', { v: 1, version: 'AAAAAAAAAAAAAAAA.2' });
      assert.equal(store.compareAndDelete('k', 'AAAAAAAAAAAAAAAA.1'), false);
      assert.equal(store.compareAndDelete('none', undefined), false, 'nothing held: nothing deleted');
      assert.equal(store.compareAndDelete('k', 'AAAAAAAAAAAAAAAA.2'), true);
      assert.equal(store.get('k'), undefined);
    }
    const backing = new MemoryTokenStore();
    const cache = new CacheStore(backing, { namespace: 'n' });
    const slot = await cache.slot('old');
    backing.set(slot, { access_token: 'x' });
    const seen = await cache.inspect('old');
    assert.equal(seen.state, 'unreadable');
    backing.set(slot, { access_token: 'y' });
    assert.equal(await cache.deleteIfMarker('old', seen.marker), 'kept', 'a different row is kept');
    backing.set(slot, { access_token: 'x' });
    assert.equal(await cache.deleteIfMarker('old', seen.marker), 'deleted');
  });

  it('unreadable grants, within the bound: kept, the event fails and is delivered again, the others ended', async () => {
    const w = await stubWorld();
    try {
      const { m, alice, bob, backing, slotOf, both } = await unreadableWorld(w);
      const ended = [];
      m.on('ended', (a) => ended.push(a.sub));
      const { r, stream, queue } = await streamFor(w);
      m.attachReceiver(r);
      await queue(RISC.ACCOUNT_DISABLED, both);
      await r.poll();
      await r.poll();
      assert.equal(stream.queue.size, 1, 'not acknowledged');
      assert.ok(backing.get(await slotOf(bob.key)), 'the unreadable grant is kept');
      assert.deepEqual(ended, ['alice'], 'the readable one is ended and reported');
      await m.init();
      assert.equal(m.get(alice.key).status, 'ended');
      assert.notEqual(m.get(bob.key).status, 'ended', 'and bob is not ended while his grant is kept');
      await r.stop();
    } finally {
      w.close();
    }
  });

  it('unreadable grants, past the bound: the captured one is removed by its marker, after a touch and a re-seal', async () => {
    const w = await stubWorld();
    try {
      const { m, bob, backing, slotOf, foreign, event } = await unreadableWorld(w);
      await assert.rejects(m.revokeForEvent(event('b1')), /cannot be read/);
      assert.ok(backing.get(await slotOf(bob.key)), 'kept within the bound');
      const slot = await slotOf(bob.key);
      backing.set(slot, nextGen(backing.get(slot))); // a touch: the same sign-in, a later version
      await foreign(bob.key, (raw) => ({ ...raw, kid: 'another-key', nonce: 'AAAAAAAAAAAAAAAA', ct: 'B'.repeat(43) })); // a re-seal
      const ended = await m.revokeForEvent(event('b1', { reapplied: true }));
      assert.deepEqual(ended.map((a) => a.sub), ['bob']);
      assert.equal(backing.get(slot), undefined, 'removed');
      assert.equal(m.get(bob.key).status, 'ended');
    } finally {
      w.close();
    }
  });

  it('unreadable grants, past the bound: a newer sign-in, or a grant not captured, is kept', async () => {
    const w = await stubWorld();
    try {
      const { m, alice, bob, backing, slotOf, foreign, event } = await unreadableWorld(w);
      await assert.rejects(m.revokeForEvent(event('c1')), /cannot be read/);
      await w.add(m, 'bob'); // a new sign-in after the first failure: same slot, a new marker
      await foreign(bob.key);
      await foreign(alice.key); // alice's grant: readable at the first failure (and so ended), now unreadable and not captured
      await w.add(m, 'alice');
      await foreign(alice.key);
      const ended = await m.revokeForEvent(event('c1', { reapplied: true, iat: Math.floor(Date.now() / 1000) + 5 }));
      assert.deepEqual(ended, []);
      assert.ok(backing.get(await slotOf(bob.key)), "bob's newer grant is kept");
      assert.ok(backing.get(await slotOf(alice.key)), "a grant that was not captured is kept");
      await m.init();
      assert.equal(m.get(bob.key).status, 'signed-in');
    } finally {
      w.close();
    }
  });

  it('unreadable grants, past the bound: a grant that changes between the read and the delete is not deleted', async () => {
    const w = await stubWorld();
    try {
      const inner = new MemoryTokenStore();
      let interfere;
      const store = {
        get: (k) => inner.get(k), set: (k, v) => inner.set(k, v), delete: (k) => inner.delete(k),
        compareAndSet: (k, e, v) => inner.compareAndSet(k, e, v),
        compareAndDelete: (k, e) => {
          interfere?.(k);
          return inner.compareAndDelete(k, e);
        },
        defaultCacheKeyProvider: inner.defaultCacheKeyProvider,
      };
      const { m, bob, slotOf, event } = await unreadableWorld(w, store);
      await assert.rejects(m.revokeForEvent(event('d1')), /cannot be read/);
      const slot = await slotOf(bob.key);
      interfere = (k) => {
        if (k === slot) inner.set(k, nextGen(inner.get(k))); // somebody writes the same sign-in meanwhile
      };
      await assert.rejects(m.revokeForEvent(event('d1', { reapplied: true })), /changed while/);
      assert.ok(inner.get(slot), 'not deleted blindly');
      interfere = undefined;
      assert.deepEqual((await m.revokeForEvent(event('d1', { reapplied: true }))).map((a) => a.sub), ['bob'], 'removed on the next try');
    } finally {
      w.close();
    }
  });

  it('S2: an account-wide event with a complex subject matches on its user; only session-revoked narrows by session', async () => {
    const w = await stubWorld();
    try {
      const m = await (await w.manager(new MemoryTokenStore())).init();
      const alice = await w.add(m, 'alice');
      const bob = await w.add(m, 'bob');
      const aboutAnother = (sub) => Subject.complex({ user: Subject.issSub(alice.iss, sub), session: Subject.opaque('gnap-grant:some-other-grant') });
      assert.deepEqual(await m.revokeForEvent({ type: CAEP.SESSION_REVOKED, name: 'session-revoked', subject: aboutAnother('alice'), jti: '1' }), [],
        'session-revoked about a grant not held here ends nothing');
      const ended = await m.revokeForEvent({ type: RISC.CREDENTIAL_COMPROMISE, name: 'credential-compromise', subject: aboutAnother('alice'), jti: '2' });
      assert.deepEqual(ended.map((x) => x.sub), ['alice'], 'credential-compromise ends the person, whatever session it names');
      assert.equal(m.get(bob.key).status, 'signed-in');
      const ended2 = await m.revokeForEvent({ type: RISC.ACCOUNT_DISABLED, name: 'account-disabled', subject: aboutAnother('bob'), jti: '3' });
      assert.deepEqual(ended2.map((x) => x.sub), ['bob']);
    } finally {
      w.close();
    }
  });

  it('a sign-in whose account-list write fails leaves no grant behind', async () => {
    const w = await stubWorld();
    try {
      const backing = new MemoryTokenStore();
      const listSlot = await new CacheStore(backing, { namespace: 'gnap-caep-client:accounts' }).slot('accounts');
      let failList = false;
      const store = {
        get: (k) => backing.get(k), delete: (k) => backing.delete(k),
        compareAndSet: (k, e, v) => backing.compareAndSet(k, e, v),
        set: (k, v) => {
          if (failList && k === listSlot) throw new Error('quota exceeded');
          backing.set(k, v);
        },
        defaultCacheKeyProvider: backing.defaultCacheKeyProvider,
      };
      const m = await (await w.manager(store)).init();
      assert.deepEqual(backing.keys(), [listSlot]);
      failList = true;
      await assert.rejects(w.add(m, 'alice'), /quota exceeded/);
      assert.deepEqual(backing.keys(), [listSlot], 'no grant without its account');
      failList = false;
      await m.init();
      assert.deepEqual(m.list(), []);
    } finally {
      w.close();
    }
  });

  it('writes lastUsedAt back only under the lock a rotation holds, and skips it while the lock is taken', async () => {
    const c = { t: 1_000_000_000_000 };
    const backing = new MemoryTokenStore();
    const cache = new CacheStore(backing, { now: () => c.t });
    await cache.set('k', { a: 1 });
    const slot = await cache.slot('k');
    const v0 = backing.get(slot).version;
    c.t += 2 * 60_000;
    let release;
    const held = withLock('gnap-caep-client:rotate:k', () => new Promise((r) => { release = r; }));
    await new Promise((r) => setTimeout(r, 5));
    assert.deepEqual(await cache.get('k'), { a: 1 }, 'the read is answered');
    assert.equal(backing.get(slot).version, v0, 'no write-back while a rotation holds the lock');
    release();
    await held;
    await cache.get('k');
    assert.notEqual(backing.get(slot).version, v0, 'written back once the lock is free');
  });

  it('IndexedDBTokenStore rejects when a transaction aborts, rather than waiting for ever', async () => {
    // An IndexedDB whose every transaction aborts (quota exceeded, the database closed under it).
    const aborting = {
      open() {
        const req = {};
        queueMicrotask(() => {
          req.result = {
            close() {},
            transaction() {
              const tx = { error: new Error('QuotaExceededError') };
              const later = () => queueMicrotask(() => tx.onabort?.());
              tx.objectStore = () => ({
                get() { later(); return {}; },
                put() { later(); return {}; },
                delete() { later(); return {}; },
              });
              return tx;
            },
          };
          req.onsuccess?.();
        });
        return req;
      },
    };
    const saved = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
    Object.defineProperty(globalThis, 'indexedDB', { value: aborting, configurable: true, writable: true });
    try {
      const store = new IndexedDBTokenStore({ database: 'aborts' });
      const within = (p) => Promise.race([p, new Promise((_, reject) => setTimeout(() => reject(new Error('still waiting')), 500))]);
      for (const call of [() => store.compareAndSet('k', 'AAAAAAAAAAAAAAAA.1', { v: 1 }), () => store.get('k'), () => store.set('k', {}), () => store.delete('k')]) {
        await assert.rejects(within(call()), /QuotaExceeded/);
      }
    } finally {
      if (saved) Object.defineProperty(globalThis, 'indexedDB', saved);
      else delete globalThis.indexedDB;
    }
  });

  it('deletes the account list and grants an earlier version kept in clear, on first load', async () => {
    const w = await stubWorld();
    try {
      const backing = new MemoryTokenStore();
      backing.set('accounts', { accounts: [{ key: 'acct-old1', iss: 'https://as.test', sub: 'old', status: 'signed-in', addedAt: 1, lastUsedAt: 1 },
        { key: 'acct-old2', iss: 'https://as.test', sub: 'old2', status: 'signed-out', addedAt: 2, lastUsedAt: 2 }] });
      backing.set('acct-old1', grant().serialize());
      backing.set('acct-old2', grant().serialize());
      backing.set('unrelated', { kept: true });
      const m = await (await w.manager(backing)).init();
      for (const k of ['accounts', 'acct-old1', 'acct-old2']) assert.equal(backing.get(k), undefined, k);
      assert.deepEqual(backing.get('unrelated'), { kept: true }, 'nothing it did not name');
      assert.doesNotMatch(JSON.stringify(backing.keys().map((k) => backing.get(k))), SECRETS, 'no token left in clear');
      assert.deepEqual(m.list(), []);
      await w.add(m, 'alice');
      await m.init();
      assert.deepEqual(m.list().map((x) => x.sub), ['alice'], 'the new list is untouched by a later load');
    } finally {
      w.close();
    }
  });

  it('deletes clear grants an earlier version left that its list no longer names, or with no list at all', async () => {
    const w = await stubWorld();
    try {
      for (const withList of [true, false]) {
        const backing = new MemoryTokenStore();
        if (withList) backing.set('accounts', { accounts: [{ key: 'acct-named', iss: 'https://as.test', sub: 'n', status: 'signed-in', addedAt: 1, lastUsedAt: 1 }] });
        backing.set('acct-named', grant().serialize());
        backing.set('acct-evicted', grant().serialize());
        backing.set('unrelated', { kept: true });
        await (await w.manager(backing)).init();
        assert.doesNotMatch(JSON.stringify(backing.keys().map((k) => backing.get(k))), SECRETS, `no token left in clear (list: ${withList})`);
        assert.deepEqual(backing.get('unrelated'), { kept: true });
      }
      const storage = fakeStorage();
      const web = new WebStorageTokenStore({ storage });
      web.set('acct-stray', grant().serialize());
      web.set('other', { kept: true });
      assert.deepEqual(web.keys().sort(), ['acct-stray', 'other']);
      await (await w.manager(web)).init();
      assert.equal(web.get('acct-stray'), undefined, 'and from Web Storage');
      assert.deepEqual(web.get('other'), { kept: true });
    } finally {
      w.close();
    }
  });

  it('a sign-in again whose account-list write fails keeps the grant the account had', async () => {
    const w = await stubWorld();
    try {
      const backing = new MemoryTokenStore();
      const listSlot = await new CacheStore(backing, { namespace: 'gnap-caep-client:accounts' }).slot('accounts');
      let failList = false;
      const store = {
        get: (k) => backing.get(k), delete: (k) => backing.delete(k),
        compareAndSet: (k, e, v) => backing.compareAndSet(k, e, v),
        set: (k, v) => {
          if (failList && k === listSlot) throw new Error('quota exceeded');
          backing.set(k, v);
        },
        defaultCacheKeyProvider: backing.defaultCacheKeyProvider,
      };
      const m = await (await w.manager(store)).init();
      const alice = await w.add(m, 'alice');
      const held = (await m.getTokenSet()).access_token;
      failList = true;
      await assert.rejects(w.add(m, 'alice'), /quota exceeded/);
      failList = false;
      const tm = new TokenManager(fakeClient(), { store, namespace: 'gnap-caep-client:accounts', autoRefresh: false });
      assert.equal((await tm.get(alice.key))?.access_token, held, 'the earlier grant is still there');
      await m.init();
      assert.equal(m.get(alice.key).status, 'signed-in');
    } finally {
      w.close();
    }
  });

  it('signOut and end reject when the grant cannot be removed, and leave the account signed in', async () => {
    const w = await stubWorld();
    try {
      const backing = new MemoryTokenStore();
      let failDeletes = false;
      const store = {
        get: (k) => backing.get(k), set: (k, v) => backing.set(k, v),
        compareAndSet: (k, e, v) => backing.compareAndSet(k, e, v),
        delete: (k) => {
          if (failDeletes) throw new Error('store unavailable');
          backing.delete(k);
        },
        defaultCacheKeyProvider: backing.defaultCacheKeyProvider,
      };
      const m = await (await w.manager(store)).init();
      const alice = await w.add(m, 'alice');
      failDeletes = true;
      await assert.rejects(m.signOut(alice.key, { revoke: false }), /store unavailable/);
      await assert.rejects(m.end(alice.key, 'ended'), /store unavailable/);
      await m.init();
      assert.equal(m.get(alice.key).status, 'signed-in', 'not shown as signed out while its grant is still cached');
      failDeletes = false;
      await m.signOut(alice.key, { revoke: false });
      assert.equal(m.get(alice.key).status, 'signed-out');
    } finally {
      w.close();
    }
  });

  it('an event re-applied from the retry list ends only sign-ins made at or before its iat', async () => {
    const w = await stubWorld();
    try {
      const backing = new MemoryTokenStore();
      let failDeletes = false;
      const store = {
        get: (k) => backing.get(k), set: (k, v) => backing.set(k, v),
        compareAndSet: (k, e, v) => backing.compareAndSet(k, e, v),
        delete: (k) => {
          if (failDeletes) throw new Error('store unavailable');
          backing.delete(k);
        },
        defaultCacheKeyProvider: backing.defaultCacheKeyProvider,
      };
      // No clock-skew tolerance here, so a sign-in a second after the iat counts as later (see the next test).
      const later = await (await w.manager(store, { storeKey: 'page-later', retryClockSkewMs: 0 })).init();
      const old = await (await w.manager(store, { storeKey: 'page-old', retryClockSkewMs: 0 })).init();
      const alice = await w.add(later, 'alice');
      await w.add(old, 'alice');
      await new Promise((res) => setTimeout(res, 1100)); // the SET's iat is in whole seconds
      const c = { t: Date.now() }; // the receiver's clock, at the time the SET is issued
      const { r, stream, queue } = await streamFor(w, { now: () => c.t, retryWindowMs: 60_000 });
      later.attachReceiver(r);
      old.attachReceiver(r);
      await queue(CAEP.SESSION_REVOKED, Subject.issSub(alice.iss, 'alice'));
      failDeletes = true;
      await r.poll();
      c.t += 120_000;
      await r.poll(); // past the window: refused, and on the retry list
      await r.poll(); // sends the refusal; the re-application still fails
      assert.equal(stream.queue.size, 0);
      failDeletes = false;
      await new Promise((res) => setTimeout(res, 1100)); // a later second than the iat
      await w.add(later, 'alice'); // a sign-in after the event was issued
      await r.poll(); // re-applied
      await later.init();
      await old.init();
      assert.equal(later.get(alice.key).status, 'signed-in', 'the sign-in made after the event survives');
      assert.equal(old.get(alice.key).status, 'ended', 'the one made before it is ended');
      await r.stop();
    } finally {
      w.close();
    }
  });

  it('a re-applied event also ends sign-ins up to retryClockSkewMs after its iat', async () => {
    const w = await stubWorld();
    try {
      const reapplied = (a, afterMs) => ({ type: CAEP.SESSION_REVOKED, name: 'session-revoked', reapplied: true, jti: `r-${afterMs}`,
        subject: Subject.issSub(a.iss, a.sub), iat: Math.floor((a.signedInAt - afterMs) / 1000) });
      const run = async (opts, afterMs) => {
        const m = await (await w.manager(new MemoryTokenStore(), opts)).init();
        const a = await w.add(m, 'alice');
        const held = m.get(a.key);
        assert.equal(typeof held.signedInAt, 'number');
        return (await m.revokeForEvent(reapplied(held, afterMs))).length;
      };
      assert.equal(await run({}, 30_000), 1, 'signed in 30 s after the iat: ended');
      assert.equal(await run({}, 90_000), 0, 'signed in 90 s after it: survives');
      assert.equal(await run({ retryClockSkewMs: 0 }, 30_000), 0, 'with the tolerance off, 30 s after survives');
      assert.equal(await run({ retryClockSkewMs: 0 }, 0), 1, 'with it off, a sign-in in the same second as the iat is ended');
    } finally {
      w.close();
    }
  });

  /** A store whose deletes fail while `fail(n)` says so, n counting the deletes made. */
  const failingStore = (fail) => {
    const backing = new MemoryTokenStore();
    let n = 0;
    return {
      get: (k) => backing.get(k), set: (k, v) => backing.set(k, v),
      compareAndSet: (k, e, v) => backing.compareAndSet(k, e, v),
      delete: (k) => {
        if (fail(++n)) throw new Error('store unavailable');
        backing.delete(k);
      },
      defaultCacheKeyProvider: backing.defaultCacheKeyProvider,
    };
  };
  const both = (a, b) => ({ format: 'aliases', identifiers: [Subject.issSub(a.iss, a.sub), Subject.issSub(b.iss, b.sub)] });

  it('partial removal: an event goes on past an account it cannot end, ends the rest, and rejects once', async () => {
    const w = await stubWorld();
    try {
      let failing = false;
      let first = true;
      const store = failingStore(() => {
        if (!failing || !first) return false;
        first = false;
        return true;
      });
      const m = await (await w.manager(store)).init();
      const alice = await w.add(m, 'alice');
      const bob = await w.add(m, 'bob');
      const ended = [];
      m.on('ended', (a) => ended.push(a.sub));
      failing = true;
      await assert.rejects(m.revokeForEvent({ type: RISC.ACCOUNT_DISABLED, name: 'account-disabled', subject: both(alice, bob), jti: 'p1' }),
        /store unavailable/);
      assert.deepEqual(ended, ['bob'], 'the second is ended in the same pass, and the application told');
      await m.init();
      assert.equal(m.get(alice.key).status, 'signed-in');
      assert.equal(m.get(bob.key).status, 'ended');
      const again = await m.revokeForEvent({ type: RISC.ACCOUNT_DISABLED, name: 'account-disabled', subject: both(alice, bob), jti: 'p1' });
      assert.deepEqual(again.map((a) => a.sub), ['alice'], 'a redelivery ends only the one left');
      assert.deepEqual(ended, ['bob', 'alice']);
    } finally {
      w.close();
    }
  });

  it('partial removal: the accounts ended before a failure are reported before the SET is redelivered', async () => {
    const w = await stubWorld();
    try {
      let failing = false;
      let deletes = 0;
      const store = failingStore(() => failing && ++deletes === 2);
      const m = await (await w.manager(store)).init();
      const alice = await w.add(m, 'alice');
      const bob = await w.add(m, 'bob');
      const ended = [];
      m.on('ended', (a) => ended.push(a.sub));
      const { r, stream, queue } = await streamFor(w);
      m.attachReceiver(r);
      failing = true;
      await queue(RISC.ACCOUNT_DISABLED, both(alice, bob));
      await r.poll();
      assert.deepEqual(ended, ['alice'], 'the first, ended, is reported at once');
      assert.equal(stream.queue.size, 1, 'and the SET is not acknowledged');
      failing = false;
      await r.poll();
      await r.poll();
      assert.deepEqual(ended, ['alice', 'bob'], 'the redelivery reports only the second');
      assert.equal(stream.queue.size, 0);
      await r.stop();
    } finally {
      w.close();
    }
  });

  it('partial removal: a re-applied event is bounded by the time it first failed when its iat is later', async () => {
    const w = await stubWorld();
    try {
      let failing = false;
      const store = failingStore(() => failing);
      const m = await (await w.manager(store, { retryClockSkewMs: 0 })).init();
      const alice = await w.add(m, 'alice');
      const pause = () => new Promise((res) => setTimeout(res, 1100));
      await pause();
      const c = { t: Date.now() }; // the SET first fails now, by the receiver's clock
      await pause();
      const bob = await w.add(m, 'bob'); // between the first failure and the SET's iat
      await pause();
      const { r, stream, queue } = await streamFor(w, { now: () => c.t, retryWindowMs: 60_000 });
      m.attachReceiver(r);
      await queue(RISC.ACCOUNT_DISABLED, both(alice, bob)); // iat: now, after both
      failing = true;
      await r.poll();
      c.t += 120_000;
      await r.poll();
      await r.poll();
      assert.equal(stream.queue.size, 0, 'refused, and on the retry list');
      failing = false;
      await r.poll();
      await m.init();
      assert.equal(m.get(alice.key).status, 'ended', 'signed in before the first failure: ended');
      assert.equal(m.get(bob.key).status, 'signed-in', 'signed in after it: survives');
      await r.stop();
    } finally {
      w.close();
    }
  });

  it('an onLeave or onDeactivate hook that throws synchronously does not stop a sign-out', async () => {
    const w = await stubWorld();
    try {
      const boom = () => {
        throw new Error('hook bug');
      };
      const m = await (await w.manager(new MemoryTokenStore(), { onLeave: boom, onDeactivate: boom })).init();
      const alice = await w.add(m, 'alice');
      const bob = await w.add(m, 'bob');
      await m.activate(alice.key);
      const warned = [];
      const warn = console.warn;
      console.warn = (msg) => warned.push(String(msg));
      try {
        await m.signOut(alice.key, { revoke: false });
        await m.end(bob.key, 'ended');
      } finally {
        console.warn = warn;
      }
      assert.equal(m.get(alice.key).status, 'signed-out');
      assert.equal(m.get(bob.key).status, 'ended');
      assert.ok(warned.some((x) => /hook failed/.test(x)), 'and the failure is logged');
      assert.ok(warned.every((x) => !/alice|bob|hook bug/.test(x)), 'with no identifier in it');
    } finally {
      w.close();
    }
  });

  it('S5: an account list under a key id this page does not know is never read as empty, nor rewritten', async () => {
    const w = await stubWorld();
    try {
      const keys = rotationPair();
      const shared = appStore();
      const a = await (await w.manager(shared, { cacheKeyProvider: keys.A })).init();
      await w.add(a, 'alice');
      const before = JSON.stringify([...shared.map]);
      const b = await w.manager(shared, { cacheKeyProvider: keys.B });
      await assert.rejects(b.init(), (e) => e.code === 'cache_key_unavailable');
      await assert.rejects(b.forget('acct-x'), (e) => e.code === 'cache_key_unavailable');
      assert.equal(JSON.stringify([...shared.map]), before, 'nothing written');
      await a.init();
      assert.deepEqual(a.list().map((x) => x.sub), ['alice'], 'A still has every account');
    } finally {
      w.close();
    }
  });

  it('S4: an envelope whose base64url is not canonical is malformed, and deleted', async () => {
    const ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const backing = new MemoryTokenStore();
    const cache = new CacheStore(backing);
    let pad = '';
    let slot;
    let env;
    for (;;) {
      await cache.set('b', { pad });
      slot = await cache.slot('b');
      env = backing.get(slot);
      if (env.ct.length % 4 !== 0) break;
      pad += 'x';
    }
    const last = env.ct.at(-1);
    const twin = ALPHA[ALPHA.indexOf(last) ^ 1]; // the same bytes, different unused bits
    backing.set(slot, { ...env, ct: env.ct.slice(0, -1) + twin });
    assert.equal(await cache.get('b'), undefined, 'non-canonical trailing bits');
    assert.equal(backing.get(slot), undefined, 'deleted');
    await cache.set('b', { pad });
    env = backing.get(slot);
    for (const ct of [env.ct.replace(/-/g, '+'), `${env.ct}=`, `${env.ct} `]) {
      if (ct === env.ct) continue;
      backing.set(slot, { ...env, ct });
      assert.equal(await cache.get('b'), undefined, ct.slice(-4));
      assert.equal(backing.get(slot), undefined);
      await cache.set('b', { pad });
      env = backing.get(slot);
    }
  });
});

describe('pending grants', () => {
  it('keeps each under a random id of its own, never the finish nonce, and shows the nonce nowhere', async () => {
    clearDiscoveryCache();
    const as = await createStubAS();
    const storage = fakeStorage();
    const transactions = new TransactionStore({ storage, prefix: 'p:' });
    for (const transactionKeyProvider of [undefined, new RandomCacheKeyProvider()]) {
      storage.m.clear();
      const client = await GNAPClient.discover({
        grantEndpoint: as.grantEndpoint, finishUri: 'https://app.test/callback', access: ['ssf.read'], fetch: as.fetch,
        transactionStore: transactions, transactionKeyProvider,
      });
      const started = await client.createGrantRequest();
      const nonce = as.state.lastGrantRequest.interact.finish.nonce;
      assert.equal(typeof nonce, 'string');
      const ids = transactions.ids();
      assert.equal(ids.length, 1);
      assert.notEqual(ids[0], nonce, 'the pending id is not the nonce');
      assert.doesNotMatch(ids[0], new RegExp(nonce.slice(0, 12)));
      assert.match(ids[0], /^[A-Za-z0-9_-]{43}$/, '32 random bytes, base64url');
      const shown = [JSON.stringify(started), String(started.url), inspect(started, { depth: 10 }), JSON.stringify(client.config),
        inspect(client, { depth: 10 }), String(client), JSON.stringify(transactions), inspect(transactions), String(transactions),
        JSON.stringify(client.securityFeatures)];
      for (const out of shown) assert.ok(!out.includes(nonce), out.slice(0, 200));
      if (transactionKeyProvider) {
        assert.ok(!JSON.stringify([...storage.m]).includes(nonce), 'sealed where it is stored');
      }
      // The finish still completes by the hash, whatever the id.
      const grant = await client.callback(as.approve(started.url, 'alice'));
      assert.equal(grant.claims.sub, 'alice');
      assert.equal(transactions.ids().length, 0, 'single use');
    }
  });
});

describe('redaction', () => {
  it('leaves every token out of a GrantSet\'s toString and util.inspect, and keeps toJSON as it was', () => {
    const ts = grant();
    for (const shown of [String(ts), `${ts}`, inspect(ts, { depth: 10 }), inspect({ nested: ts }, { depth: 10 }), JSON.stringify(ts.redacted())]) {
      assert.doesNotMatch(shown, SECRETS, shown);
    }
    assert.equal(ts.redacted().manage.uri, ts.manage.uri, 'the URIs stay');
    const persisted = GrantSet.from(JSON.parse(JSON.stringify(ts)));
    assert.equal(persisted.access_token, ts.access_token, 'JSON.stringify still persists a grant');
    assert.equal(persisted.manage.access_token.value, ts.manage.access_token.value);
    assert.deepEqual(ts.toJSON(), ts.serialize());
    const full = ts.serialize();
    assert.equal(full.access_token, ts.access_token);
    assert.equal(GrantSet.from(full).manage.access_token.value, ts.manage.access_token.value);
  });

  it('prints no key from a provider, a store or a cache', async () => {
    const providers = [new RandomCacheKeyProvider(), IndexedDBCacheKeyProvider.shared(),
      new StaticCacheKeyProvider({ keys: { a: rawBytes(32, 7) }, currentKid: 'a', indexKey: rawBytes(32, 8) })];
    const backing = new MemoryTokenStore();
    const cache = new CacheStore(backing);
    await cache.set('k', grant().serialize());
    for (const o of [...providers, backing, cache]) {
      for (const shown of [String(o), JSON.stringify(o), inspect(o, { depth: 10, showHidden: false })]) {
        assert.doesNotMatch(shown, /SECRET|CryptoKey|BwcH|"k"/, shown);
      }
    }
  });

  it('keeps a response body out of an error\'s JSON and util.inspect', () => {
    const err = new GNAPError({ error: 'invalid_request', status: 400, response: { access_token: { value: SECRET_AT } } });
    assert.doesNotMatch(JSON.stringify(err), SECRETS);
    assert.doesNotMatch(inspect(err), SECRETS);
    assert.equal(/** @type {any} */ (err.response).access_token.value, SECRET_AT, 'still readable');
    assert.ok(new GNAPClientError('x') instanceof Error);
  });
});

describe('revocation on Shared Signals', () => {
  let as;
  beforeEach(async () => {
    clearDiscoveryCache();
    as = await createStubAS();
  });
  const managers = [];
  afterEach(() => { for (const m of managers.splice(0)) m.close(); });

  const newClient = () => GNAPClient.discover({
    grantEndpoint: as.grantEndpoint, finishUri: 'https://app.test/callback', access: ['ssf.read'], fetch: as.fetch,
    transactionStore: new TransactionStore({ storage: null }),
  });
  const tab = async (shared) => {
    const m = new AccountManager(await newClient(), { store: shared, tabStore: new MemoryTokenStore(), broadcast: false });
    managers.push(m);
    return m.init();
  };
  const add = async (accounts, sub) => {
    const { url } = await accounts.addAccount();
    return (await accounts.handleCallback(as.approve(url, sub))).account;
  };
  /** A receiver stand-in: what attachReceiver needs (onEvent, off) and a way to deliver an event. */
  const fakeReceiver = () => {
    const handlers = new Map();
    return {
      handlers,
      onEvent(type, fn) { if (!handlers.has(type)) handlers.set(type, new Set()); handlers.get(type).add(fn); return this; },
      off(type, fn) { handlers.get(type)?.delete(fn); return this; },
      async deliver(type, subject, extra = {}) {
        for (const fn of handlers.get(type) ?? []) await fn({ type, name: type.slice(type.lastIndexOf('/') + 1), subject, jti: 'j', ...extra });
      },
    };
  };
  const statuses = async (accounts) => {
    await accounts.init();
    return Object.fromEntries(accounts.list().map((a) => [a.sub, a.status]));
  };

  it('changes nothing unless a receiver is attached', async () => {
    const shared = new MemoryTokenStore();
    const tab1 = await tab(shared);
    await add(tab1, 'alice');
    const r = fakeReceiver();
    await r.deliver(CAEP.SESSION_REVOKED, Subject.issSub(as.issuer, 'alice'));
    assert.deepEqual(await statuses(tab1), { alice: 'signed-in' });
    assert.equal(r.handlers.size, 0);
  });

  it('by default ends accounts only on the session-ending events, and on the others only when asked', async () => {
    assert.deepEqual(new Set(DEFAULT_ENDING_EVENTS), new Set([CAEP.SESSION_REVOKED, RISC.SESSIONS_REVOKED, RISC.ACCOUNT_DISABLED,
      RISC.ACCOUNT_PURGED, RISC.CREDENTIAL_COMPROMISE]));
    const optIn = REVOKING_EVENTS.filter((t) => !DEFAULT_ENDING_EVENTS.includes(t));
    assert.deepEqual(new Set(optIn), new Set([CAEP.CREDENTIAL_CHANGE, CAEP.TOKEN_CLAIMS_CHANGE, RISC.IDENTIFIER_CHANGED]));
    const shared = new MemoryTokenStore();
    const tab1 = await tab(shared);
    const alice = await add(tab1, 'alice');
    const r = fakeReceiver();
    tab1.attachReceiver(r);
    for (const type of optIn) await r.deliver(type, Subject.issSub(alice.iss, 'alice'));
    assert.deepEqual(await statuses(tab1), { alice: 'signed-in' }, 'not ended by default');
    assert.equal((await tab1.getTokenSet()).claims.sub, 'alice');
    const r2 = fakeReceiver();
    tab1.attachReceiver(r2, { endOn: [CAEP.CREDENTIAL_CHANGE] });
    await r2.deliver(CAEP.TOKEN_CLAIMS_CHANGE, Subject.issSub(alice.iss, 'alice'));
    assert.deepEqual(await statuses(tab1), { alice: 'signed-in' });
    await r2.deliver(CAEP.CREDENTIAL_CHANGE, Subject.issSub(alice.iss, 'alice'));
    assert.deepEqual(await statuses(tab1), { alice: 'ended' }, 'ended when opted in');
  });

  for (const type of REVOKING_EVENTS) {
    it(`${type.slice(type.lastIndexOf('/') + 1)} about a person removes exactly that person's grant, seen from another tab`, async () => {
      const shared = new MemoryTokenStore();
      const tab1 = await tab(shared);
      const tab2 = await tab(shared);
      const alice = await add(tab1, 'alice');
      const bob = await add(tab1, 'bob');
      const r = fakeReceiver();
      tab2.attachReceiver(r, { endOn: [type] });
      const before = shared.keys().length;
      await r.deliver(type, Subject.issSub(alice.iss, 'alice'));
      assert.deepEqual(await statuses(tab1), { alice: 'ended', bob: 'signed-in' });
      assert.equal(shared.keys().length, before - 1, 'only alice\'s grant entry is gone');
      await tab1.activate(bob.key);
      assert.equal((await tab1.getTokenSet()).claims.sub, 'bob');
    });
  }

  it('a session-revoked naming one grant ends only the account holding it', async () => {
    const shared = new MemoryTokenStore();
    const tab1 = await tab(shared);
    const alice = await add(tab1, 'alice');
    await add(tab1, 'bob');
    const r = fakeReceiver();
    const detach = tab1.attachReceiver(r);
    await r.deliver(CAEP.SESSION_REVOKED, Subject.complex({ user: Subject.issSub(alice.iss, 'alice'), session: Subject.opaque('gnap-grant:not-this-one') }));
    assert.deepEqual(await statuses(tab1), { alice: 'signed-in', bob: 'signed-in' }, 'a grant this page does not hold');
    await r.deliver(CAEP.SESSION_REVOKED, Subject.complex({ user: Subject.issSub(alice.iss, 'alice'), session: Subject.opaque(`gnap-grant:${alice.grantId}`) }));
    assert.deepEqual(await statuses(tab1), { alice: 'ended', bob: 'signed-in' });
    detach();
    assert.ok([...r.handlers.values()].every((s) => s.size === 0), 'detached');
  });

  it('a session-revoked about the sign-on session ends the person\'s accounts; one about somebody else nobody', async () => {
    const shared = new MemoryTokenStore();
    const tab1 = await tab(shared);
    const alice = await add(tab1, 'alice');
    await add(tab1, 'bob');
    const r = fakeReceiver();
    tab1.attachReceiver(r);
    await r.deliver(RISC.ACCOUNT_DISABLED, Subject.issSub(alice.iss, 'carol'));
    assert.deepEqual(await statuses(tab1), { alice: 'signed-in', bob: 'signed-in' });
    await r.deliver(CAEP.SESSION_REVOKED, Subject.complex({ user: Subject.issSub(alice.iss, 'bob'), session: Subject.opaque('sso-123') }));
    assert.deepEqual(await statuses(tab1), { alice: 'signed-in', bob: 'ended' });
  });

  it('an event racing a rotation leaves the account ended and its grant gone', async () => {
    for (let round = 0; round < 5; round++) {
      const shared = new MemoryTokenStore();
      const tab1 = await tab(shared);
      const tab2 = await tab(shared);
      const alice = await add(tab1, 'alice');
      const r = fakeReceiver();
      tab2.attachReceiver(r);
      await barrier(4, (i) => (i === 2 ? r.deliver(RISC.CREDENTIAL_COMPROMISE, Subject.issSub(alice.iss, 'alice')) : tab1.rotate()));
      assert.deepEqual(await statuses(tab1), { alice: 'ended' }, `round ${round}`);
      await assert.rejects(tab1.getTokenSet(), (e) => e.code === 'no_tokens');
      const live = await new TokenManager(await newClient(), { store: tab1Cache(shared), autoRefresh: false }).get(alice.key);
      assert.equal(live, undefined);
    }
  });

  /** The cache AccountManager keeps grants in, read from outside it. */
  const tab1Cache = (shared) => new CacheStore(shared, { namespace: 'gnap-caep-client:accounts' });
});
