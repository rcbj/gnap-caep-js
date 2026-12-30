import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { createLocalJWKSet } from 'jose';
import { ASYMMETRIC_JWS_ALGS, CLIENT_KEY_ALGS, ClientKey } from '../src/index.js';
import { JWS_ALGORITHMS, rowFor, signerFor, verifiedByStandard, verifierFor } from '../src/crypto/algorithms.js';
import { PROVIDERS } from '../src/crypto/providers.js';
import { canonicalSetBuilds, verifyJwt, verifySignatureBytes } from '../src/jws.js';

/**
 * The provider table (src/crypto/algorithms.js): it covers exactly what the library verifies and signs,
 * every `iya` row is on the migration checklist below, and verification and signing stay correct when
 * `standard` and `iya` algorithms run at the same time.
 */

/**
 * THE MIGRATION CHECKLIST: every row still on the library's own code, with the released library (or
 * platform) support that lets it move to `standard`. Moving a row is: the release ships, this entry is
 * deleted, the row's `verify`/`sign` becomes `standard`, and the interop vectors still pass. The test fails
 * if this list and the table's `iya` rows differ, so neither can change without the other.
 */
const IYA_CHECKLIST = {
  ES256K: 'a jose release after 6.3.1 with ES256K, on a WebCrypto with secp256k1 (no browser has one)',
  'EdDSA/Ed448': 'a jose release after 6.3.1 with Ed448, and Ed448 in Chromium\'s WebCrypto',
  'ML-DSA-44': 'jose 6.3.1 already has it; moves when Firefox and Safari ship ML-DSA in WebCrypto',
  'ML-DSA-65': 'jose 6.3.1 already has it; moves when Firefox and Safari ship ML-DSA in WebCrypto',
  'ML-DSA-87': 'jose 6.3.1 already has it; moves when Firefox and Safari ship ML-DSA in WebCrypto',
  'SLH-DSA-SHA2-128s': 'a jose release after 6.3.1 with SLH-DSA, and SLH-DSA in browsers\' WebCrypto',
  'SLH-DSA-SHAKE-128s': 'a jose release after 6.3.1 with SLH-DSA, and SLH-DSA in browsers\' WebCrypto',
  'ML-DSA-44-ES256': 'draft-ietf-jose-pq-composite-sigs as an RFC, in a jose release after 6.3.1',
  'ML-DSA-65-ES256': 'draft-ietf-jose-pq-composite-sigs as an RFC, in a jose release after 6.3.1',
  'ML-DSA-65-ES384': 'draft-ietf-jose-pq-composite-sigs as an RFC, in a jose release after 6.3.1',
  'ML-DSA-87-ES384': 'draft-ietf-jose-pq-composite-sigs as an RFC, in a jose release after 6.3.1',
  'ML-DSA-44-Ed25519': 'draft-ietf-jose-pq-composite-sigs as an RFC, in a jose release after 6.3.1',
  'ML-DSA-65-Ed25519': 'draft-ietf-jose-pq-composite-sigs as an RFC, in a jose release after 6.3.1',
  'ML-DSA-87-Ed448': 'draft-ietf-jose-pq-composite-sigs as an RFC, in a jose release after 6.3.1',
};

const rowName = (r) => (r.crv ? `${r.alg}/${r.crv}` : r.alg);

const FIXTURES = new URL('./fixtures/sig-interop/', import.meta.url);
const index = JSON.parse(readFileSync(new URL('index.json', FIXTURES), 'utf8'));
const vectors = index.vectors
  .filter((v) => v.kind === 'jws' && !v.alg.startsWith('HS'))
  .map((v) => ({ ...v, data: JSON.parse(readFileSync(new URL(v.file, FIXTURES), 'utf8')) }));

describe('the provider table', () => {
  it('has one row per algorithm (and per curve for EdDSA), frozen', () => {
    const names = JWS_ALGORITHMS.map(rowName);
    assert.equal(new Set(names).size, names.length);
    assert.ok(Object.isFrozen(JWS_ALGORITHMS));
    for (const r of JWS_ALGORITHMS) {
      assert.ok(Object.isFrozen(r));
      assert.ok(['standard', 'iya'].includes(r.verify), rowName(r));
      assert.ok([null, 'standard', 'iya'].includes(r.sign), rowName(r));
    }
    assert.ok(Object.isFrozen(PROVIDERS) && Object.isFrozen(PROVIDERS.standard) && Object.isFrozen(PROVIDERS.iya));
  });

  it('verifies exactly ASYMMETRIC_JWS_ALGS and signs exactly CLIENT_KEY_ALGS', () => {
    assert.deepEqual([...new Set(JWS_ALGORITHMS.map((r) => r.alg))].sort(), [...ASYMMETRIC_JWS_ALGS].sort());
    assert.deepEqual(JWS_ALGORITHMS.filter((r) => r.sign).map((r) => r.alg).sort(), [...CLIENT_KEY_ALGS].sort());
    for (const alg of CLIENT_KEY_ALGS) assert.ok(signerFor(alg), alg);
    assert.equal(signerFor('Ed25519'), undefined);
    assert.equal(rowFor('EdDSA', { crv: 'Ed448' }).sign, null);
  });

  it('the migration checklist is every iya row, with what it waits for; no standard row waits', () => {
    const iyaRows = JWS_ALGORITHMS.filter((r) => r.verify === 'iya' || r.sign === 'iya');
    assert.deepEqual(iyaRows.map(rowName).sort(), Object.keys(IYA_CHECKLIST).sort());
    for (const r of iyaRows) assert.ok(typeof r.awaiting === 'string' && r.awaiting.length > 0, rowName(r));
    for (const r of JWS_ALGORITHMS.filter((x) => !iyaRows.includes(x))) assert.equal(r.awaiting, undefined, rowName(r));
  });

  it('routes classic algorithms to jose and the rest to the library\'s own code', () => {
    for (const alg of ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'Ed25519']) {
      assert.equal(verifierFor(alg), 'standard', alg);
      assert.ok(verifiedByStandard(alg), alg);
    }
    assert.equal(verifierFor('EdDSA', { crv: 'Ed25519' }), 'standard');
    assert.equal(verifierFor('EdDSA', { crv: 'Ed448' }), 'iya');
    assert.equal(verifierFor('EdDSA', { crv: 'X25519' }), undefined);
    assert.equal(verifiedByStandard('EdDSA'), false);
    for (const alg of ['ES256K', 'ML-DSA-44', 'SLH-DSA-SHAKE-128s', 'ML-DSA-87-Ed448']) assert.equal(verifierFor(alg), 'iya', alg);
    for (const alg of ['none', 'HS256', 'RSA1_5', undefined]) assert.equal(verifierFor(alg), undefined, String(alg));
    assert.equal(PROVIDERS.iya.verifyJwt, undefined, 'the iya provider never parses a JWT itself');
  });
});

describe('standard and iya providers at the same time', () => {
  it('verifies valid and refuses altered vectors of every algorithm concurrently, started together', async () => {
    const chosen = vectors.filter((v) => v.expect === 'valid' || v.case === 'sig-flipped' || v.case === 'wrong-key');
    const algs = new Set(chosen.map((v) => v.alg));
    assert.ok(['RS256', 'ES256', 'ES256K', 'ML-DSA-44', 'SLH-DSA-SHA2-128s', 'ML-DSA-65-ES256'].every((a) => algs.has(a)));
    const ROUNDS = 3;
    /** @type {() => void} */
    let release = () => {};
    const barrier = new Promise((resolve) => { release = resolve; });
    let ready = 0;
    const runs = [];
    for (let round = 0; round < ROUNDS; round++) {
      for (const v of chosen) {
        runs.push((async () => {
          const jwks = createLocalJWKSet(v.data.jwks);
          ready += 1;
          await barrier;
          try {
            const { payload } = await verifyJwt(v.data.token, jwks, { algorithms: ASYMMETRIC_JWS_ALGS });
            return { v, ok: true, jti: payload.jti };
          } catch (err) {
            return { v, ok: false, err };
          }
        })());
      }
    }
    // Every task has reached the barrier before any verifies.
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(ready, runs.length);
    release();
    const results = await Promise.all(runs);
    for (const r of results) {
      if (r.v.expect === 'valid') {
        assert.ok(r.ok, `${r.v.file}: ${r.err?.message}`);
        assert.equal(r.jti, r.v.data.payload.jti);
      } else {
        assert.equal(r.ok, false, `${r.v.file} verified`);
      }
    }
  });

  it('signs and verifies request bytes with standard and iya keys concurrently, started together', async () => {
    const algs = ['ES256', 'PS256', 'RS256', 'EdDSA', 'ES256K', 'ML-DSA-44', 'ML-DSA-65-ES256', 'ML-DSA-44-Ed25519'];
    // Two keys per algorithm: a signature must verify under its own key and not under the other one.
    const keys = await Promise.all(algs.flatMap((alg) => [ClientKey.create({ alg }), ClientKey.create({ alg })]));
    /** @type {() => void} */
    let release = () => {};
    const barrier = new Promise((resolve) => { release = resolve; });
    const runs = keys.flatMap((key) => [0, 1, 2].map(async (i) => {
      const data = new TextEncoder().encode(`"@method": POST\n"@signature-params": ("@method");created=${i};keyid="${key.thumbprint}"`);
      await barrier;
      const sig = await key.sign(data);
      const good = await verifySignatureBytes(key.alg, key.publicJwk, data, sig);
      const other = /** @type {ClientKey} */ (keys.find((k) => k !== key && k.alg === key.alg));
      const crossed = await verifySignatureBytes(key.alg, other.publicJwk, data, sig);
      return { alg: key.alg, good, crossed };
    }));
    release();
    for (const r of await Promise.all(runs)) {
      assert.equal(r.good, true, r.alg);
      assert.equal(r.crossed, false, r.alg);
    }
  });
});

describe('base64url segments are decoded strictly', () => {
  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  /** The same octets with the last character's lowest unused bit set: a non-canonical spelling. */
  const nonCanonical = (s) => {
    assert.notEqual(s.length % 4, 0, 'a value whose last character has unused bits');
    const t = s.slice(0, -1) + ALPHABET[ALPHABET.indexOf(s.at(-1)) ^ 1];
    assert.deepEqual(Buffer.from(t, 'base64url'), Buffer.from(s, 'base64url'), 'a lenient decoder reads the same octets');
    return t;
  };
  const vector = (name) => vectors.find((v) => v.file === `jws/${name}.json`).data;
  const verify = (token, jwks) => verifyJwt(token, createLocalJWKSet(jwks), { algorithms: ASYMMETRIC_JWS_ALGS });
  const withSegment = (token, i, f) => token.split('.').map((s, j) => (j === i ? f(s) : s)).join('.');

  // standard: ES256, EdDSA with Ed25519; iya: ES256K, ML-DSA-44, SLH-DSA, a composite.
  const cases = [
    ['ES256', 'standard', 2], ['EdDSA-ed25519', 'standard', 2], ['EdDSA-ed25519', 'standard', 0], ['ES256', 'standard', 1],
    ['ES256K', 'iya', 2], ['ML-DSA-44', 'iya', 2], ['SLH-DSA-SHA2-128s', 'iya', 2], ['ML-DSA-44-ES256-draft07', 'iya', 2],
    ['ES256K', 'iya', 0], ['ML-DSA-44', 'iya', 1],
  ];
  const SEGMENT = ['protected header', 'payload', 'signature'];
  for (const [name, provider, i] of cases) {
    it(`${name} (${provider}): a ${SEGMENT[i]} with non-zero unused bits is refused`, async () => {
      const v = vector(name);
      assert.equal((await verify(v.token, v.jwks)).payload.jti, v.payload.jti);
      await assert.rejects(verify(withSegment(v.token, i, nonCanonical), v.jwks));
    });
  }

  for (const [name, provider] of [['ES256', 'standard'], ['ML-DSA-44', 'iya']]) {
    it(`${name} (${provider}): padding, a character outside the alphabet and an impossible length are refused in every segment`, async () => {
      const v = vector(name);
      for (const i of [0, 1, 2]) {
        await assert.rejects(verify(withSegment(v.token, i, (s) => `${s}=`), v.jwks), errorsLike);
        await assert.rejects(verify(withSegment(v.token, i, (s) => `${s.slice(0, 4)}+${s.slice(5)}`), v.jwks), errorsLike);
        await assert.rejects(verify(withSegment(v.token, i, (s) => s + 'A'.repeat((5 - (s.length % 4)) % 4 || 4)), v.jwks), errorsLike);
      }
    });
  }

  for (const [name, provider, member] of [['ES256', 'standard', 'x'], ['ES256', 'standard', 'y'], ['EdDSA-ed25519', 'standard', 'x'], ['ES256K', 'iya', 'y'], ['ML-DSA-44', 'iya', 'pub']]) {
    it(`${name} (${provider}): a key whose "${member}" is not canonical is not used`, async () => {
      const v = vector(name);
      const key = v.jwks.keys[0];
      const jwks = { keys: [{ ...key, [member]: nonCanonical(key[member]) }] };
      await assert.rejects(verify(v.token, jwks), (e) => e.code === 'ERR_JWKS_NO_MATCHING_KEY');
      // A canonical copy of the same key, published beside it, is still used.
      assert.equal((await verify(v.token, { keys: [...jwks.keys, key] })).payload.jti, v.payload.jti);
    });
  }

  it('verifySignatureBytes refuses a key whose members are not canonical, standard and iya', async () => {
    for (const alg of ['ES256', 'ML-DSA-44']) {
      const key = await ClientKey.create({ alg });
      const data = new TextEncoder().encode('"@method": POST');
      const sig = await key.sign(data);
      assert.equal(await verifySignatureBytes(alg, key.publicJwk, data, sig), true, alg);
      const member = alg === 'ES256' ? 'x' : 'pub';
      if (key.publicJwk[member].length % 4 === 0) continue;
      const bent = { ...key.publicJwk, [member]: nonCanonical(key.publicJwk[member]) };
      assert.equal(await verifySignatureBytes(alg, bent, data, sig), false, alg);
    }
  });
});

/** @param {any} e */
function errorsLike(e) {
  return typeof e?.code === 'string' && e.code.startsWith('ERR_J');
}

describe('the canonical key set is kept per key source', () => {
  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const bend = (s) => s.slice(0, -1) + ALPHABET[ALPHABET.indexOf(s.at(-1)) ^ 1];
  const es256 = vectors.find((v) => v.file === 'jws/ES256.json').data;
  const es384 = vectors.find((v) => v.file === 'jws/ES384.json').data;
  const good = es256.jwks.keys[0];
  // A copy of the token's key under the same kid whose `x` is not canonical: jose's own pick is ambiguous,
  // so the canonical keys decide, and the canonical set is what is used.
  const bent = { ...good, x: bend(good.x) };

  /** A JWK Set shaped like jose's remote one: `jwks()` hands out a fresh copy, and `refresh` replaces it. */
  function keySource(keys) {
    let current = { keys };
    let select = createLocalJWKSet(current);
    const source = (header, token) => select(header, token);
    source.jwks = () => structuredClone(current);
    source.refresh = (next) => {
      current = { keys: next };
      select = createLocalJWKSet(current);
    };
    return source;
  }
  const verifyWith = (source) => verifyJwt(es256.token, source, { algorithms: ASYMMETRIC_JWS_ALGS });

  it('builds it once per set content, again after a refresh changes the set, and never serves a stale one', async () => {
    const source = keySource([bent, good]);
    const start = canonicalSetBuilds();
    for (let i = 0; i < 5; i++) assert.equal((await verifyWith(source)).payload.jti, es256.payload.jti);
    assert.equal(canonicalSetBuilds() - start, 1);

    source.refresh([bent, good, es384.jwks.keys[0]]);
    assert.equal((await verifyWith(source)).payload.jti, es256.payload.jti);
    assert.equal((await verifyWith(source)).payload.jti, es256.payload.jti);
    assert.equal(canonicalSetBuilds() - start, 2);

    // The token's key is gone after this refresh; a kept set would still verify it.
    source.refresh([bent, es384.jwks.keys[0]]);
    await assert.rejects(verifyWith(source));
    assert.equal(canonicalSetBuilds() - start, 3);
  });

  it('a set whose candidate keys are all canonical needs no canonical set', async () => {
    const source = keySource([good, { ...es384.jwks.keys[0], x: bend(es384.jwks.keys[0].x) }]);
    const start = canonicalSetBuilds();
    assert.equal((await verifyWith(source)).payload.jti, es256.payload.jti);
    assert.equal(canonicalSetBuilds() - start, 0);
  });

  it('concurrent verifications started together all verify, and the set is kept for the next', async () => {
    const source = keySource([bent, good]);
    const start = canonicalSetBuilds();
    /** @type {() => void} */
    let release = () => {};
    const barrier = new Promise((resolve) => { release = resolve; });
    const runs = Array.from({ length: 20 }, async () => {
      await barrier;
      return (await verifyWith(source)).payload.jti;
    });
    release();
    for (const jti of await Promise.all(runs)) assert.equal(jti, es256.payload.jti);
    const built = canonicalSetBuilds() - start;
    assert.ok(built >= 1 && built <= 20, String(built));
    assert.equal((await verifyWith(source)).payload.jti, es256.payload.jti);
    assert.equal(canonicalSetBuilds() - start, built);
  });
});
