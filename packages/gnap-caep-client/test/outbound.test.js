// What this library signs and sends to iya-sts (sig-interop-vectors/OUTBOUND_SPEC.md): the GNAP
// `httpsig` key proof (RFC 9421 as RFC 9635 section 7.3.1 profiles it), with every client key
// algorithm. Each proof is verified with the library's own verifier (verifySignatureBytes), and a whole
// grant runs against the stub AS with each. iya-sts refuses post-quantum GNAP key proofs until
// rcbj/iya-sts#2709 (GNAP_PENDING_ALGS); with OUTBOUND_ARTIFACTS_DIR set, every proof is written in the
// iya-sts harness input format (sig-interop-vectors/outbound/tools/sts-verify.mjs), those marked as
// that known defect.
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { CLIENT_KEY_ALGS, ClientKey, GNAP_PENDING_ALGS, GNAPClient, MemoryKeyStore, TransactionStore, WebStorageKeyStore } from '../src/index.js';
import { signRequest } from '../src/httpsig.js';
import { verifySignatureBytes } from '../src/jws.js';
import { signerFor } from '../src/crypto/algorithms.js';
import { createStubAS } from './stub-as.js';

const IYA_STS_ASYMMETRIC = [
  'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'ES256K', 'EdDSA',
  'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s',
  'ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384', 'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519', 'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448',
];
const D2 = 'rcbj/iya-sts#2709: iya-sts refuses post-quantum GNAP key proofs (httpsig, jwsd, jws)';
const TARGET = 'https://as.example.test/gnap';

const artifacts = process.env.OUTBOUND_ARTIFACTS_DIR;
if (artifacts) mkdirSync(artifacts, { recursive: true });
function artifact(name, body) {
  if (!artifacts) return;
  if (GNAP_PENDING_ALGS.includes(body.alg)) body.known_defect = D2;
  if (body.alg === 'ES256K') {
    delete body.expect;
    body.expect_by_mode = { development: 'accepted', product: 'refused' };
  }
  writeFileSync(join(artifacts, `${name}.json`), JSON.stringify(body, null, 2));
}

describe('GNAP httpsig key proofs in every algorithm', () => {
  it('guard: CLIENT_KEY_ALGS is every asymmetric algorithm iya-sts accepts; the PQ ones are pending iya-sts#2709; ES256 is the default', async () => {
    assert.deepEqual([...CLIENT_KEY_ALGS].sort(), [...IYA_STS_ASYMMETRIC].sort());
    assert.deepEqual([...GNAP_PENDING_ALGS].sort(), IYA_STS_ASYMMETRIC.filter((a) => /^(ML|SLH)-/.test(a)).sort());
    assert.equal((await ClientKey.create()).alg, 'ES256');
  });

  for (const alg of CLIENT_KEY_ALGS) {
    it(`${alg}: signs a grant request the library's verifier accepts, with no alg parameter`, async () => {
      const key = await ClientKey.create({ alg });
      assert.equal(key.extractable, signerFor(alg) === 'iya');
      const clientKey = key.keyObject();
      assert.equal(clientKey.jwk.alg, alg);
      assert.equal(clientKey.jwk.kid, key.thumbprint);
      for (const m of ['d', 'p', 'q', 'priv']) assert.equal(clientKey.jwk[m], undefined);
      if (/^(RS|PS)/.test(alg)) assert.equal(Buffer.from(clientKey.jwk.n, 'base64url').length * 8, 3072);
      const body = JSON.stringify({ access_token: { access: ['read'] }, client: { key: clientKey } });
      const headers = { 'content-type': 'application/json' };
      const signed = await signRequest({ method: 'POST', url: TARGET, headers, body, key });
      // RFC 9421 has no name for PS256 (or any JWS-only algorithm); the AS takes the algorithm from the JWK's alg.
      assert.doesNotMatch(signed['signature-input'], /;alg=/);
      const params = signed['signature-input'].replace(/^sig1=/, '');
      const base = `"@method": POST\n"@target-uri": ${TARGET}\n"content-digest": ${signed['content-digest']}\n"@signature-params": ${params}`;
      const sig = Buffer.from(/^sig1=:(.*):$/.exec(signed.signature)[1], 'base64');
      assert.equal(await verifySignatureBytes(alg, clientKey.jwk, Buffer.from(base), sig), true);
      const bad = Buffer.from(sig);
      bad[5] ^= 1;
      assert.equal(await verifySignatureBytes(alg, clientKey.jwk, Buffer.from(base), bad), false);
      artifact(`gnap--httpsig--${alg}`, {
        kind: 'gnap', alg, proof: 'httpsig', method: 'POST', target_uri: TARGET,
        headers: { ...headers, host: 'as.example.test', ...signed }, body, client_key: clientKey, signature_base: base, expect: 'accepted',
      });
    });
  }

  for (const alg of ['ES512', 'PS384', 'EdDSA', 'ES256K', 'ML-DSA-65', 'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519']) {
    it(`runs a whole grant (request, continuation, a bound resource request) with a ${alg} key`, async () => {
      const as = await createStubAS();
      const client = await GNAPClient.discover({
        grantEndpoint: as.grantEndpoint, finishUri: 'https://app.test/callback', access: ['ssf.read'], fetch: as.fetch,
        transactionStore: new TransactionStore({ storage: null }), display: { name: 'Test app' }, alg,
      });
      assert.equal(client.key.alg, alg);
      const { url } = await client.createGrantRequest();
      const grant = await client.callback(as.approve(url, 'alice'));
      assert.ok(grant);
      assert.ok(as.state.signatureAlgs.length >= 2);
      assert.ok(as.state.signatureAlgs.every((a) => a === alg));
    });
  }

  it('keeps a byte-held key (ML-DSA-44) in Web Storage and reloads the same thumbprint', async () => {
    const data = new Map();
    const storage = { getItem: (k) => data.get(k) ?? null, setItem: (k, v) => data.set(k, v), removeItem: (k) => data.delete(k) };
    const key = await ClientKey.loadOrCreate(new WebStorageKeyStore({ storage, key: 'k' }), { alg: 'ML-DSA-44' });
    const again = await ClientKey.loadOrCreate(new WebStorageKeyStore({ storage, key: 'k' }), { alg: 'ML-DSA-44' });
    assert.equal(again.thumbprint, key.thumbprint);
    const mem = new MemoryKeyStore();
    const k2 = await ClientKey.loadOrCreate(mem, { alg: 'SLH-DSA-SHA2-128s' });
    assert.equal((await ClientKey.loadOrCreate(mem, { alg: 'SLH-DSA-SHA2-128s' })).thumbprint, k2.thumbprint);
  });

  it('refuses an algorithm it cannot sign with', async () => {
    await assert.rejects(ClientKey.create({ alg: 'HS256' }), /Unsupported client key alg/);
    await assert.rejects(ClientKey.create({ alg: 'Ed448' }), /Ed448/);
  });
});
