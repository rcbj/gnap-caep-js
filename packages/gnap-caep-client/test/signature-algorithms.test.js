import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, describe, it } from 'node:test';
import { ASYMMETRIC_JWS_ALGS, clearDiscoveryCache, GNAPClient, SETValidationError, SSFReceiver, TransactionStore, ValidationError } from '../src/index.js';
import { createStubAS } from './stub-as.js';
import { testSigner } from './support/test-signers.js';

/**
 * Every signature algorithm iya-sts can put on a Security Event Token or an id_token
 * assertion, through the library's public verification paths: `SSFReceiver.validateSet` for the interop
 * vectors in fixtures/sig-interop (made by iya-sts's signer), and a grant whose subject carries an id_token
 * assertion signed by the tests (GNAPClient with `idToken`).
 */

const FIXTURES = new URL('./fixtures/sig-interop/', import.meta.url);
const index = JSON.parse(readFileSync(new URL('index.json', FIXTURES), 'utf8'));
const vectors = index.vectors.filter((v) => v.kind === 'jws').map((entry) => ({
  ...entry,
  name: entry.file.replace(/^jws\/|\.json$/g, ''),
  data: JSON.parse(readFileSync(new URL(entry.file, FIXTURES), 'utf8')),
}));

const json = (body) => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });

/** A transmitter that serves only its SSF configuration and the given JWK Set. */
function transmitterFetch(issuer, jwks) {
  return async (input) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    if (url.pathname.includes('/.well-known/ssf-configuration')) {
      return json({ spec_version: '1_0', issuer, jwks_uri: 'https://keys.example.test/jwks', delivery_methods_supported: ['urn:ietf:rfc:8936'] });
    }
    if (url.href === 'https://keys.example.test/jwks') return json(jwks);
    return new Response(null, { status: 404 });
  };
}

function vectorReceiver(data, jwks = data.jwks) {
  clearDiscoveryCache();
  return new SSFReceiver({
    transmitterIssuer: data.payload.iss,
    audience: data.payload.aud,
    fetch: transmitterFetch(data.payload.iss, jwks),
    onEventReceived: null,
  });
}

describe('signature algorithms: iya-sts interop vectors through SSFReceiver.validateSet', () => {
  const passed = new Set();

  it('has the vectors', () => {
    assert.ok(vectors.filter((v) => v.expect === 'valid').length >= 30);
    assert.ok(vectors.filter((v) => v.expect === 'invalid').length >= 100);
  });

  for (const v of vectors) {
    const { alg } = v.data;
    if (alg.startsWith('HS')) {
      it(`${v.name}: refused, a public client verifies no HMAC`, async () => {
        assert.ok(!ASYMMETRIC_JWS_ALGS.includes(alg));
        await assert.rejects(vectorReceiver(v.data).validateSet(v.data.token), (e) => e instanceof SETValidationError && e.code === 'invalid_key');
      });
      continue;
    }
    if (v.expect === 'valid') {
      it(`${v.name}: verifies`, async () => {
        const events = await vectorReceiver(v.data).validateSet(v.data.token);
        assert.equal(events.length, 1);
        assert.equal(events[0].jti, v.data.payload.jti);
        passed.add(alg);
      });
    } else {
      it(`${v.name}: rejected`, async () => {
        await assert.rejects(vectorReceiver(v.data).validateSet(v.data.token), (e) => e instanceof SETValidationError && e.code === 'invalid_key' && !e.retryable);
      });
    }
  }

  it('EdDSA: the key\'s crv decides, and a key that claims the other curve does not verify', async () => {
    const ed448 = vectors.find((v) => v.name === 'EdDSA-ed448').data;
    const ed25519 = vectors.find((v) => v.name === 'EdDSA-ed25519').data;
    const relabel = (data, crv) => ({ keys: data.jwks.keys.map((k) => ({ ...k, crv })) });
    // An Ed448 signature under a key published as Ed25519 (wrong length for that curve), and the reverse.
    await assert.rejects(vectorReceiver(ed448, relabel(ed448, 'Ed25519')).validateSet(ed448.token), SETValidationError);
    await assert.rejects(vectorReceiver(ed25519, relabel(ed25519, 'Ed448')).validateSet(ed25519.token), SETValidationError);
    // Both curves published at once, under their own kids: each token picks its key by kid.
    const both = { keys: [...ed448.jwks.keys, ...ed25519.jwks.keys] };
    assert.equal((await vectorReceiver(ed448, both).validateSet(ed448.token)).length, 1);
    assert.equal((await vectorReceiver(ed25519, both).validateSet(ed25519.token)).length, 1);
  });

  it('an AKP key bound to another algorithm is not used', async () => {
    const v = vectors.find((x) => x.name === 'ML-DSA-65').data;
    const jwks = { keys: v.jwks.keys.map((k) => ({ ...k, alg: 'ML-DSA-44' })) };
    await assert.rejects(vectorReceiver(v, jwks).validateSet(v.token), (e) => e instanceof SETValidationError && e.code === 'invalid_key');
  });

  it('a composite token whose signature or key has the wrong length is rejected', async () => {
    const v = vectors.find((x) => x.name === 'ML-DSA-44-ES256-draft07').data;
    const [h, p, s] = v.token.split('.');
    const short = `${h}.${p}.${Buffer.from(s, 'base64url').subarray(0, 2420 + 7).toString('base64url')}`;
    await assert.rejects(vectorReceiver(v).validateSet(short), SETValidationError);
    const truncated = { keys: v.jwks.keys.map((k) => ({ ...k, pub: Buffer.from(k.pub, 'base64url').subarray(0, 1312 + 63).toString('base64url') })) };
    await assert.rejects(vectorReceiver(v, truncated).validateSet(v.token), SETValidationError);
  });

  it('claims are still checked on the algorithms jose does not verify itself', async () => {
    const v = vectors.find((x) => x.name === 'ML-DSA-44').data;
    clearDiscoveryCache();
    const r = new SSFReceiver({ transmitterIssuer: v.payload.iss, audience: 'https://someone-else.test', fetch: transmitterFetch(v.payload.iss, v.jwks), onEventReceived: null });
    await assert.rejects(r.validateSet(v.token), (e) => e.code === 'invalid_audience');
  });

  it('every algorithm on the allow-list has a passing vector or signed token', async () => {
    // Ed25519 (RFC 9864) is not a name iya-sts uses in JOSE, so it has no vector: the test signs one.
    const signer = await testSigner('Ed25519', 'fully-specified');
    const sample = vectors.find((x) => x.name === 'ES256').data;
    const token = await signer.sign({ typ: 'secevent+jwt' }, sample.payload);
    assert.equal((await vectorReceiver(sample, { keys: [signer.jwk] }).validateSet(token)).length, 1);
    passed.add('Ed25519');
    const missing = ASYMMETRIC_JWS_ALGS.filter((alg) => !passed.has(alg));
    assert.deepEqual(missing, [], `listed but not proven to verify: ${missing.join(', ')}`);
  });
});

describe('signature algorithms: id_token assertions in a grant', () => {
  const memoryStore = () => new TransactionStore({ storage: null });
  // EdDSA is signed on both curves: the same alg, the key's crv decides.
  const cases = ASYMMETRIC_JWS_ALGS.flatMap((alg) => (alg === 'EdDSA' ? ['EdDSA', 'EdDSA-Ed448'] : [alg]));
  after(() => clearDiscoveryCache());

  async function signInWith(signer, idTokenOptions = {}) {
    clearDiscoveryCache();
    const as = await createStubAS({ idTokenSigner: signer });
    const client = await GNAPClient.discover({
      grantEndpoint: as.grantEndpoint, finishUri: 'https://app.test/callback', access: ['ssf.read'], fetch: as.fetch,
      transactionStore: memoryStore(), display: { name: 'Test app' },
      subject: { subIdFormats: ['iss_sub'], assertionFormats: ['id_token'] },
      idToken: { issuer: as.issuer, audience: 'demo-client', ...idTokenOptions },
    });
    const { url } = await client.createGrantRequest();
    return client.callback(as.approve(url, 'carol'));
  }

  for (const name of cases) {
    it(`${name}: an id_token assertion verifies, and a forged one does not`, async () => {
      const signer = await testSigner(name, `kid-${name}`);
      const grant = await signInWith(signer);
      assert.equal(grant.claims.sub, 'carol');
      assert.equal(grant.claims.assertion_verified, true);

      const forged = {
        ...signer,
        sign: async (header, claims) => {
          const [h, p, s] = (await signer.sign(header, claims)).split('.');
          const sig = Buffer.from(s, 'base64url');
          sig[sig.length >> 1] ^= 1;
          return `${h}.${p}.${sig.toString('base64url')}`;
        },
      };
      await assert.rejects(signInWith(forged), (e) => e instanceof ValidationError && e.code === 'invalid_assertion');
    });
  }

  it('an assertion outside idToken.algorithms is refused', async () => {
    const signer = await testSigner('ML-DSA-44', 'kid-pinned');
    await assert.rejects(signInWith(signer, { algorithms: ['ML-DSA-65'] }), (e) => e.code === 'invalid_assertion');
  });

  it('no HMAC: a public client has no secret', () => {
    assert.ok(!ASYMMETRIC_JWS_ALGS.some((alg) => alg.startsWith('HS')));
  });
});
