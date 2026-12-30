// A SET whose handlers fail is never acknowledged by a delivery count: it is left for the transmitter for
// `retryWindowMs`, then reported in setErrs and kept on a bounded retry list the receiver re-applies.
import assert from 'node:assert/strict';
import { beforeEach, describe, it } from 'node:test';
import { CAEP, clearDiscoveryCache, GNAPClient, SSFReceiver, Subject, TransactionStore } from '../src/index.js';
import { createStubAS } from './stub-as.js';

let as;
beforeEach(async () => {
  clearDiscoveryCache();
  as = await createStubAS();
});

const MIN = 60_000;

async function receiver(opts = {}) {
  const client = await GNAPClient.discover({
    grantEndpoint: as.grantEndpoint, finishUri: 'https://app.test/callback', access: ['ssf.read'], fetch: as.fetch,
    transactionStore: new TransactionStore({ storage: null }),
  });
  const { url } = await client.createGrantRequest();
  const grant = await client.callback(as.approve(url, 'alice'));
  const r = new SSFReceiver({
    transmitterIssuer: as.issuer, authorizationHeaders: (req) => client.resourceHeaders(grant, req), fetch: as.fetch,
    pollIntervalMs: 60 * MIN, onEventReceived: null, ...opts,
  });
  const errors = [];
  r.onError((err) => errors.push(err));
  await r.start();
  const stream = as.state.streams.get(r.stream.stream_id);
  // start() may have queued a verification; let it be acknowledged.
  await r.poll();
  await r.poll();
  stream.queue.clear();
  const queue = async (jti) => stream.queue.set(jti, await as.makeSet(stream, CAEP.SESSION_REVOKED, {}, Subject.issSub(as.issuer, 'alice')));
  return { r, stream, errors, queue };
}

describe('bounded redelivery of a SET whose handlers fail', () => {
  it('leaves it unacknowledged for the window, whatever the number of deliveries, then refuses and retries it itself', async () => {
    const c = { t: 1_000_000_000_000 };
    const { r, stream, errors, queue } = await receiver({ now: () => c.t, retryWindowMs: 15 * MIN });
    let fail = true;
    let calls = 0;
    r.onSessionRevoked(() => {
      calls += 1;
      if (fail) throw new Error('store unavailable');
    });
    await queue('j1');
    for (let i = 0; i < 10; i++) {
      await r.poll();
      c.t += MIN;
    }
    assert.equal(calls, 10, 'delivered ten times');
    assert.ok(stream.queue.has('j1'), 'never acknowledged by a delivery count');
    assert.equal(stream.errs?.j1, undefined, 'nor refused within the window');

    c.t += 6 * MIN;
    await r.poll(); // past the window: refused, and kept on the retry list
    await r.poll(); // sends the refusal
    assert.equal(stream.queue.has('j1'), false);
    assert.ok(stream.errs?.j1, 'reported in setErrs');
    const deferred = () => errors.filter((e) => e.code === 'handler_deferred');
    assert.equal(deferred().length, 1, 'one log line for the SET');
    assert.doesNotMatch(deferred()[0].message, /j1|alice/, 'with no identifier in it');

    const before = calls;
    await r.poll();
    assert.equal(calls, before + 1, 're-applied at the start of a later poll');
    fail = false;
    await r.poll();
    const after = calls;
    await r.poll();
    assert.equal(calls, after, 'and gone from the list once it succeeds');
    assert.equal(deferred().length, 1, 'still one log line');
    await r.stop();
  });

  it('bounds the retry list, dropping the oldest and saying so', async () => {
    const c = { t: 1_000_000_000_000 };
    const { r, errors, queue } = await receiver({ now: () => c.t, retryWindowMs: MIN, retryListSize: 3 });
    let fail = true;
    const seen = [];
    r.onSessionRevoked((evt) => {
      if (fail) throw new Error('down');
      seen.push(evt.jti);
    });
    for (const j of ['a', 'b', 'c', 'd']) await queue(j);
    await r.poll();
    c.t += 2 * MIN;
    await r.poll();
    assert.equal(errors.filter((e) => e.code === 'retry_list_full').length, 1);
    fail = false;
    await r.poll();
    assert.equal(seen.length, 3, 'the three newest are re-applied');
    await r.stop();
  });

  it('receiveSet rejects (retryable) within the window, accepts the same SET again, and defers after it', async () => {
    const c = { t: 1_000_000_000_000 };
    const { r, stream, errors } = await receiver({ now: () => c.t, retryWindowMs: 15 * MIN });
    let fail = true;
    let calls = 0;
    r.onSessionRevoked(() => {
      calls += 1;
      if (fail) throw new Error('down');
    });
    const token = await as.makeSet(stream, CAEP.SESSION_REVOKED, {}, Subject.issSub(as.issuer, 'alice'));
    await assert.rejects(r.receiveSet(token), (e) => e.retryable === true && e.code === 'handler_failed');
    await assert.rejects(r.receiveSet(token), (e) => e.retryable === true, 'not taken for a replay');
    assert.equal(calls, 2);
    c.t += 16 * MIN;
    const events = await r.receiveSet(token);
    assert.equal(events.length, 1, 'deferred: accepted, and kept for retry');
    assert.equal(errors.filter((e) => e.code === 'handler_deferred').length, 1);
    fail = false;
    const other = await as.makeSet(stream, CAEP.SESSION_REVOKED, {}, Subject.issSub(as.issuer, 'bob'));
    await r.receiveSet(other);
    assert.equal(calls, 5, 'the deferred one re-applied first, then the new one');
    await r.receiveSet(await as.makeSet(stream, CAEP.SESSION_REVOKED, {}, Subject.issSub(as.issuer, 'carol')));
    assert.equal(calls, 6, 'and not again');
    await r.stop();
  });

  it('a SET whose first failure was evicted from the bounded map is past its window, not given a new one', async () => {
    const c = { t: 1_000_000_000_000 };
    const { r, stream, errors, queue } = await receiver({ now: () => c.t, retryWindowMs: 15 * MIN, failureTrackSize: 1 });
    r.onSessionRevoked(() => {
      throw new Error('down');
    });
    await queue('A');
    await r.poll(); // A fails: its first failure recorded
    stream.queue.delete('A');
    await queue('B');
    await r.poll(); // B fails, and evicts A's first failure
    stream.queue.delete('B');
    c.t += MIN; // well inside any window
    await queue('A');
    await r.poll(); // A again: refused and retry-listed at once
    await r.poll();
    assert.ok(stream.errs?.A, 'A is refused without a new window');
    assert.equal(stream.errs?.B, undefined, 'B, still in its window, is not');
    assert.equal(errors.filter((e) => e.code === 'handler_deferred').length, 1);
    await r.stop();
  });

  it('re-applies the retry list within a budget per call, from a rotating cursor, and says so once', async () => {
    const c = { t: 1_000_000_000_000 };
    const { r, errors, queue } = await receiver({ now: () => c.t, retryWindowMs: MIN, retryBudget: 3 });
    let fail = true;
    const tried = [];
    r.onSessionRevoked((evt) => {
      if (!fail) tried.push(evt.jti);
      if (fail) throw new Error('down');
    });
    for (const j of ['a', 'b', 'c', 'd', 'e']) await queue(j);
    await r.poll();
    c.t += 2 * MIN;
    await r.poll(); // all five past the window: on the retry list
    fail = false;
    await r.poll();
    assert.equal(tried.length, 3, 'one call tries exactly the budget');
    await r.poll();
    assert.equal(tried.length, 5, 'the next call starts after them');
    assert.equal(new Set(tried).size, 5);
    assert.equal(errors.filter((e) => e.code === 'retry_budget_exhausted').length, 1, 'logged once');
    await r.stop();
  });

  it('a SET issued longer ago than the window is refused and retry-listed at its first failure', async () => {
    const c = { t: Date.now() + 20 * MIN }; // the receiver's clock: the SET's iat is 20 minutes old
    const { r, stream, errors, queue } = await receiver({ now: () => c.t, retryWindowMs: 15 * MIN });
    let fail = true;
    let applied = 0;
    r.onSessionRevoked(() => {
      if (fail) throw new Error('down');
      applied += 1;
    });
    await queue('old');
    await r.poll(); // never seen before, fails: past the bound already
    await r.poll(); // sends the refusal
    assert.ok(stream.errs?.old, 'refused at once, with no window of its own');
    assert.equal(errors.filter((e) => e.code === 'handler_deferred').length, 1);
    fail = false;
    await r.poll();
    assert.equal(applied, 1, 'and applied later from the retry list');
    await r.stop();
  });

  it('a pending retry item past its end of life (pushed out of the bounded list) is dropped, logged once, and not run again', async () => {
    const c = { t: 1_000_000_000_000 };
    const { r, errors, queue } = await receiver({ now: () => c.t, retryWindowMs: MIN, retryListSize: 1 });
    let fail = true;
    const applied = [];
    r.onSessionRevoked((evt) => {
      if (fail) throw new Error('down');
      applied.push(evt.jti);
    });
    await queue('first');
    await r.poll();
    c.t += 2 * MIN;
    await r.poll(); // past the window: on the list
    await queue('second');
    await r.poll();
    c.t += 2 * MIN;
    await r.poll(); // the second past its window too: the first is pushed out
    const full = errors.filter((e) => e.code === 'retry_list_full');
    assert.equal(full.length, 1, 'logged once');
    assert.doesNotMatch(full[0].message, /first|second/);
    fail = false;
    await r.poll();
    await r.poll();
    assert.equal(applied.length, 1, 'only the item still on the list is run again');
    await r.stop();
  });

  it('drops a retry-list entry past its deadline unapplied, with one line, and applies one just inside it', async () => {
    const c = { t: 1_000_000_000_000 };
    const DAY = 24 * 60 * MIN;
    const { r, errors, queue } = await receiver({ now: () => c.t, retryWindowMs: MIN, absoluteLifetime: DAY });
    let fail = true;
    const applied = [];
    r.onSessionRevoked((evt) => {
      if (fail) throw new Error('down');
      applied.push(evt.jti);
    });
    await queue('old');
    await r.poll(); // old: first failure at t0
    c.t += 30_000;
    await queue('young');
    await r.poll(); // young: first failure at t0 + 30 s
    c.t += 2 * MIN;
    await r.poll(); // both past the window: on the list (deadlines t0 + window + a day + 60 s, and 30 s later)
    await r.poll();
    fail = false;
    c.t = 1_000_000_000_000 + MIN + DAY + 60_000 + 10_000; // past old's deadline, inside young's
    await r.poll();
    const dropped = errors.filter((e) => e.code === 'retry_deadline_passed');
    assert.equal(dropped.length, 1, 'one line for the pass');
    assert.doesNotMatch(dropped[0].message, /old|young/);
    assert.equal(applied.length, 1, 'only the entry inside its deadline is applied');
    await r.poll();
    assert.equal(applied.length, 1, 'and the dropped one never is');
    assert.equal(errors.filter((e) => e.code === 'retry_deadline_passed').length, 1);
    await r.stop();
  });
});
