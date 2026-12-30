import { CacheStore } from './cache.js';
import { CAEP, RISC } from './caep/constants.js';
import { subjectMatches } from './caep/subjects.js';
import { GNAPClientError } from './errors.js';
import { GrantSet } from './grant-set.js';
import { IndexedDBTokenStore, MemoryTokenStore, WebStorageTokenStore } from './stores.js';
import { TokenManager } from './token-manager.js';
import { base64url, digest, Emitter, withLock } from './util.js';

/** Identity claims an account record keeps, for display and for matching security events. No tokens. */
const PROFILE_CLAIMS = ['iss', 'sub', 'uid', 'account', 'name', 'given_name', 'family_name', 'preferred_username', 'email',
  'email_verified', 'phone_number', 'phone_number_verified', 'picture', 'acr', 'amr', 'auth_time'];

/**
 * @typedef {object} Account  One person signed in through this client in this browser. Holds no token.
 * @property {string} key          Stable id derived from `iss` and `sub`.
 * @property {string} iss
 * @property {string} sub
 * @property {string[]} [sessions] The session ids iya-sts names this account's grant by in a CAEP event:
 *           `gnap-grant:<id>` and `gnap-token:<jti>`.
 * @property {string} [grantId]
 * @property {string} [uid]        The person's username at the AS, from an `account` subject identifier.
 * @property {string} [name]
 * @property {string} [email]
 * @property {string} [preferred_username]
 * @property {'signed-in'|'tokens-missing'|'signed-out'|'ended'} status
 *           `signed-in`: its grant is in the cache. `tokens-missing`: not signed out, but its access token
 *           expired and could not be rotated; `reauthenticate()` asks for a new grant. `ended`: ended by
 *           the AS, a security event or a refused rotation; see `endedReason`.
 * @property {string} [endedReason]
 * @property {number} addedAt
 * @property {number} [signedInAt]  When the grant held now was written (milliseconds).
 * @property {number} lastUsedAt
 * @property {number} [changedAt]  When the status last left `signed-in`.
 */

/**
 * @callback AccountHook
 * @param {Account} account
 * @param {{ getTokenSet: (opts?: { forceRefresh?: boolean }) => Promise<GrantSet> }} access
 *        Reaches this account's grant during the hook (and, for `onActivate`, for as long as it stays active).
 * @returns {unknown} Anything; a promise is awaited.
 */

/**
 * @typedef {object} AccountManagerOptions
 * @property {import('./stores.js').TokenStore} [store]  The cache shared by every tab: the account list and
 *           each account's grant. Default: IndexedDB (`IndexedDBTokenStore`) when tokens are key-bound
 *           (`requireBoundTokens`, the default), else memory.
 * @property {import('./stores.js').TokenStore} [tabStore]  Where this tab remembers its active account.
 *           Default: sessionStorage where it exists, else memory.
 * @property {string} [storeKey]                Default "accounts".
 * @property {number} [refreshSkewSec]          Default 60.
 * @property {number} [maxAccounts]             Default 10.
 * @property {number} [rememberSignedOutDays]   How long a signed-out account stays listed. Default 30.
 * @property {AccountHook} [onActivate]  Runs when an account is about to become this tab's active account,
 *           after its token is rotated if due and before "activated" is emitted — e.g. to poll its CAEP
 *           stream and act on the signals queued while it was dormant. Throwing aborts the activation.
 * @property {(account: Account) => void|Promise<void>} [onDeactivate]  Runs when an account stops being
 *           this tab's active account (e.g. to stop polling its stream).
 * @property {AccountHook} [onLeave]  Runs before an account's grant is dropped by `signOut()` or `end()`
 *           (e.g. to delete its CAEP stream while its token still works).
 * @property {boolean} [broadcast]  Tell this origin's other tabs about changes (BroadcastChannel). Default true.
 * @property {import('./cache.js').CacheKeyProvider} [cacheKeyProvider]  The keys a `store` of the application's
 *           own is encrypted with. The library's stores bring a non-extractable key of their own, so this is
 *           needed only for a store that is not one of them; without it such a store's entries stay
 *           unencrypted and one warning says so.
 * @property {number} [idleTimeout]       Milliseconds a grant may go unread before it is dropped. Default 24 h; 0 off.
 * @property {number} [absoluteLifetime]  Milliseconds after sign-in a grant is dropped. Default 30 days; 0 off.
 * @property {number} [retryClockSkewMs]  When a receiver re-applies an event from its retry list, it ends the
 *           accounts signed in up to this long after the SET's `iat` as well (the transmitter's clock and
 *           this browser's can differ; signing a fresh sign-in out once more is the safer error than missing
 *           a revocation). Default 60000; 0 off.
 */

/**
 * The Shared Signals events `attachReceiver()` ends the accounts of BY DEFAULT: each says the grant, or the
 * account itself, has ended. CAEP `session-revoked`; RISC `sessions-revoked`, `account-disabled`,
 * `account-purged`, `credential-compromise`.
 */
export const DEFAULT_ENDING_EVENTS = Object.freeze([
  CAEP.SESSION_REVOKED,
  RISC.SESSIONS_REVOKED, RISC.ACCOUNT_DISABLED, RISC.ACCOUNT_PURGED, RISC.CREDENTIAL_COMPROMISE,
]);

/**
 * Every event `attachReceiver()` can end accounts on: the defaults, and CAEP `credential-change` and
 * `token-claims-change` and RISC `identifier-changed`, which end accounts only when named in `endOn`
 * (they do not always mean the grant is gone, and an application may rotate or ask again instead).
 */
export const REVOKING_EVENTS = Object.freeze([
  ...DEFAULT_ENDING_EVENTS, CAEP.CREDENTIAL_CHANGE, CAEP.TOKEN_CLAIMS_CHANGE, RISC.IDENTIFIER_CHANGED,
]);

/** A hook that threw or rejected: the sign-out goes on. Fixed text, naming no account. */
function hookFailed(name) {
  console.warn(`[gnap-caep-client] AccountManager: an ${name} hook failed; carrying on`);
}

/** The capture of an event whose first failure could not read the account list. */
const MISSING_CAPTURE = Symbol('missing capture');

/**
 * Every person signed in through one GNAP client in this browser, with ONE active account per tab.
 *
 * - **One cache, shared by every tab.** Each account's grant (access token, management and continuation)
 *   is kept until the account is signed out or its grant ends, so any tab can make any signed-in account
 *   active with no trip to the AS.
 * - **One active account per tab.** Only its token is reachable (`getTokenSet()`), and only its token is
 *   rotated in the background. The others are dormant. `activate(key)` rotates a dormant account's token
 *   if due and runs `onActivate` before it becomes active.
 * - Rotations hold a lock shared by the tabs (Web Locks); sign-outs and ended grants are announced to the
 *   other tabs (BroadcastChannel).
 *
 * Signing in: `signIn()` / `addAccount()` start a grant the AS decides on (its account picker when several
 * people are signed in there). `reauthenticate(key)` names the person in the request's `user` and refuses
 * a grant approved by anybody else. `signOut(key)` revokes that account's grant at the AS.
 *
 * Events: "added" (account), "updated" (account), "activated" (account|undefined, previous|undefined),
 * "rotated" (account) for the active account, "signed-out" (account), "ended" (account, reason),
 * "forgotten" (account), "activation_error" (account, error), and "change" after any of them, including
 * changes made in another tab.
 */
export class AccountManager extends Emitter {
  #client;
  #tokens;
  /** @type {CacheStore} */
  #store;
  #tabStore;
  #storeKey;
  #opts;
  /** @type {Map<string, Account>} */
  #accounts = new Map();
  #active;
  #activating;
  /**
   * Per SET (`jti`): the grants an event could not read at its first failure here, with each one's sign-in
   * marker. Only these may be removed, unread, when the receiver re-applies the event past its window.
   * Bounded (oldest dropped). Kept per tab, in memory: a reload loses it, like the receiver's retry list.
   * A SET still unacknowledged then comes again and is recorded afresh from the first listing read; one
   * already refused is not re-applied in the reloaded tab (docs/token-cache.md).
   */
  #captured = new Map();
  #mutating;
  #channel;

  /**
   * @param {import('./gnap-client.js').GNAPClient} client
   * @param {AccountManagerOptions} [opts]
   */
  constructor(client, {
    store, tabStore, storeKey = 'accounts', refreshSkewSec = 60, maxAccounts = 10, rememberSignedOutDays = 30,
    onActivate, onDeactivate, onLeave, broadcast = true, cacheKeyProvider, idleTimeout, absoluteLifetime,
    retryClockSkewMs = 60_000,
  } = {}) {
    super();
    this.#client = client;
    // Tokens at rest need a sender constraint. GNAP tokens are bound to the client key unless the AS issued
    // a bearer token, which `requireBoundTokens` (the default) refuses.
    const bound = client.config?.requireBoundTokens !== false;
    const backing = store ?? (bound && typeof indexedDB !== 'undefined' ? new IndexedDBTokenStore() : new MemoryTokenStore());
    // One CacheStore for the account list and every grant: encrypted, with HMAC-named slots (cache.js).
    this.#store = new CacheStore(backing, { cacheKeyProvider, idleTimeout, absoluteLifetime, namespace: `gnap-caep-client:${storeKey}` });
    if (store && !bound && !(store instanceof MemoryTokenStore)) {
      console.warn('[gnap-caep-client] AccountManager: bearer tokens may be kept in persistent browser storage. '
        + 'Any script in the page can read them and use them anywhere; keep requireBoundTokens on or use MemoryTokenStore.');
    }
    this.#tabStore = tabStore ?? (globalThis.sessionStorage ? new WebStorageTokenStore({ prefix: 'gnap-caep-client:tab:' }) : new MemoryTokenStore());
    this.#storeKey = storeKey;
    this.#opts = { maxAccounts, rememberSignedOutDays, refreshSkewSec, onActivate, onDeactivate, onLeave, retryClockSkewMs };
    this.#tokens = new TokenManager(client, { store: this.#store, refreshSkewSec });
    this.#tokens.on('rotated', (key, ts) => { this.#onRotated(key, ts).catch(() => {}); });
    this.#tokens.on('expired', (key) => { this.end(key, 'Its access token could not be renewed.').catch(() => {}); });
    if (broadcast && typeof BroadcastChannel !== 'undefined') {
      this.#channel = new BroadcastChannel(`gnap-caep-client:${storeKey}`);
      this.#channel.onmessage = () => { this.#onRemoteChange().catch(() => {}); };
      this.#channel.unref?.();
    }
  }

  /**
   * Loads the shared account list and reactivates the account this tab had active. A failed reactivation
   * leaves the tab with no active account and is emitted as "activation_error".
   */
  async init() {
    await this.#dropLegacy();
    const forgetBefore = Date.now() - this.#opts.rememberSignedOutDays * 86_400_000;
    await this.#mutate(() => {
      for (const a of [...this.#accounts.values()]) {
        if (a.status === 'signed-out' && (a.changedAt ?? 0) < forgetBefore) this.#accounts.delete(a.key);
      }
    });
    const remembered = await this.#tabStore.get(this.#tabKey());
    if (remembered && this.#accounts.has(remembered)) {
      try {
        await this.#activate(remembered);
      } catch (err) {
        this.emit('activation_error', this.get(remembered), err);
      }
    }
    return this;
  }

  /** @returns {Account[]} Every account in this browser, in the order added. */
  list() {
    return [...this.#accounts.values()].sort((a, b) => a.addedAt - b.addedAt).map((a) => ({ ...a }));
  }

  /** @param {string} key @returns {Account|undefined} */
  get(key) {
    const a = this.#accounts.get(key);
    return a && { ...a };
  }

  /** @returns {Account|undefined} This tab's active account (whatever its status). */
  get active() { return this.get(this.#active); }
  get activeKey() { return this.#active; }

  /**
   * The identity `subjectMatches()` compares a security event's subject with: `iss`, `sub`, the grant's
   * session ids as `sid`, and a verified email or phone number.
   * @param {string} key
   * @returns {{ iss: string, sub: string, sid?: string[], email?: string, email_verified?: boolean,
   *   phone_number?: string, phone_number_verified?: boolean }|undefined}
   */
  identity(key) {
    const a = this.#accounts.get(key);
    return a && { iss: a.iss, sub: a.sub, sid: a.sessions, email: a.email, email_verified: a.email_verified,
      phone_number: a.phone_number, phone_number_verified: a.phone_number_verified };
  }

  /**
   * The accounts a security event's subject (`sub_id`) is about. A subject naming a session (iya-sts:
   * `gnap-grant:<id>` or `gnap-token:<jti>`) matches only the account holding that grant or token.
   * @param {object} subId
   * @returns {Account[]}
   */
  accountsForSubject(subId) {
    return this.list().filter((a) => subjectMatches(subId, this.identity(a.key)));
  }

  // ---------------------------------------------------------------------------
  // The active account's grant: the only one reachable
  // ---------------------------------------------------------------------------

  /**
   * The active account's grant, its token rotated first when (nearly) expired.
   * @param {{ forceRefresh?: boolean }} [opts]
   * @returns {Promise<GrantSet>}
   */
  getTokenSet(opts) {
    return this.#tokensFor(this.#active, opts);
  }

  /**
   * Rotates the active account's access token now.
   * @returns {Promise<GrantSet>}
   */
  rotate() {
    return this.#tokensFor(this.#active, { forceRefresh: true });
  }

  async #tokensFor(key, opts) {
    if (!key || (key !== this.#active && key !== this.#activating)) {
      throw new GNAPClientError('Only the active account\'s tokens can be used; activate the account first', { code: 'not_active' });
    }
    if (this.#accounts.get(key)?.status !== 'signed-in') {
      throw new GNAPClientError('The active account is not signed in', { code: 'no_tokens' });
    }
    return this.#tokens.getTokenSet(key, opts);
  }

  // ---------------------------------------------------------------------------
  // Signing in
  // ---------------------------------------------------------------------------

  /**
   * Starts a grant the AS decides on. Resolves `{ url }` to send the browser to; or, when the AS issued
   * the grant with nobody asked, the signed-in account (`{ account, grantSet, intent, added }`).
   * @param {Parameters<import('./gnap-client.js').GNAPClient['createGrantRequest']>[0]} [opts]
   */
  signIn(opts = {}) {
    return this.#start({ ...opts, context: { intent: 'sign-in' } });
  }

  /**
   * Starts a grant for another person, added as a further account.
   * @param {Parameters<import('./gnap-client.js').GNAPClient['createGrantRequest']>[0]} [opts]
   */
  addAccount(opts = {}) {
    return this.#start({ ...opts, context: { intent: 'add' } });
  }

  /**
   * Starts a grant for this account's person again: the request names them in `user` (RFC 9635 section
   * 2.4), and a grant approved by anybody else is refused at the callback (`account_mismatch`).
   * @param {string} key
   * @param {Parameters<import('./gnap-client.js').GNAPClient['createGrantRequest']>[0]} [opts]
   */
  reauthenticate(key, opts = {}) {
    const a = this.#mustGet(key);
    return this.#start({
      user: { sub_ids: [{ format: 'iss_sub', iss: a.iss, sub: a.sub }] },
      ...opts,
      expectedSub: a.sub,
      context: { intent: 'reauth', key },
    });
  }

  async #start(opts) {
    const result = await this.#client.createGrantRequest(opts);
    if (result.grantSet) return this.#record(result.grantSet, opts.context);
    return { url: /** @type {string} */ (result.url) };
  }

  /**
   * Completes a grant from the finish redirect. The person it is about is added to the cache (or, when
   * already listed, signed in again) and becomes this tab's active account.
   *
   * An error is thrown with `err.context` (`{ intent, key? }`) and, for `reauth`, `err.account`.
   * @param {URLSearchParams|Record<string,string>|string} response
   * @returns {Promise<{ account: Account, grantSet: GrantSet, intent: string, added: boolean }>}
   */
  async handleCallback(response) {
    let result;
    try {
      result = await this.#client.completeGrant(response);
    } catch (err) {
      if (err.context?.key) {
        await this.#load();
        err.account = this.get(err.context.key);
      }
      throw err;
    }
    return this.#record(result.grantSet, result.context);
  }

  async #record(grantSet, context) {
    const claims = grantSet.claims;
    if (!claims?.sub) {
      await this.#client.revokeGrant(grantSet).catch(() => {});
      throw new GNAPClientError('The grant carries no subject information, so nobody can be signed in: ask for sub_id formats the AS supports',
        { code: 'no_subject' });
    }
    const key = await accountKey(claims.iss, claims.sub);
    let added = false;
    let grantWritten = false;
    let previous;
    try {
      await this.#mutate(async () => {
        let account = this.#accounts.get(key);
        added = !account;
        if (added) {
          this.#makeRoom(grantSet);
          account = /** @type {Account} */ ({ key, addedAt: Date.now() });
          this.#accounts.set(key, account);
        }
        for (const c of PROFILE_CLAIMS) delete account[c];
        Object.assign(account, pick(claims, PROFILE_CLAIMS), {
          status: 'signed-in', lastUsedAt: Date.now(), signedInAt: Date.now(), sessions: grantSet.sessionIds(), grantId: grantSet.grant_id,
        });
        delete account.endedReason;
        delete account.changedAt;
        previous = await this.#store.snapshot(key);
        await this.#tokens.set(key, grantSet, { schedule: false });
        grantWritten = true;
      });
    } catch (err) {
      // The grant was cached but the account list naming it could not be written: the new grant is
      // undone (and revoked), and the entry the account had before — its earlier grant, or none — is put
      // back, so the list and the grants still agree.
      if (grantWritten) {
        await this.#store.restore(key, previous).catch(() => {});
        await this.#client.revokeGrant(grantSet).catch(() => {});
      }
      throw err;
    }
    this.emit(added ? 'added' : 'updated', this.get(key));
    await this.#activate(key);
    return { account: /** @type {Account} */ (this.get(key)), grantSet, intent: context?.intent ?? 'sign-in', added };
  }

  // ---------------------------------------------------------------------------
  // Activating
  // ---------------------------------------------------------------------------

  /**
   * Makes a listed account this tab's active account; the previous one becomes dormant. Nothing is sent to
   * the AS unless the account's token is due for rotation. When the rotation or `onActivate` fails, the
   * previously active account is reactivated and the error thrown.
   * @param {string} key
   * @returns {Promise<Account|undefined>}
   */
  async activate(key) {
    this.#mustGet(key);
    const previous = this.#active;
    try {
      await this.#activate(key);
    } catch (err) {
      if (previous && previous !== key && this.#active !== previous) await this.#activate(previous).catch(() => {});
      throw err;
    }
    return this.active;
  }

  async #activate(key) {
    await this.#load();
    const previous = this.#active;
    if (previous && previous !== key) await this.#deactivate();
    this.#mustGet(key);
    if (this.#accounts.get(key).status === 'signed-in') {
      let ts = await this.#tokens.get(key);
      const held = !!ts;
      if (ts?.isExpired(this.#opts.refreshSkewSec)) {
        ts = ts.canRotate() ? await this.#tokens.rotate(key) : (ts.isExpired() ? undefined : ts);
      }
      if (!ts) {
        // Deleted only when it was there and has expired: an entry this page cannot read (a key id it
        // does not know yet) is left for the pages that can.
        if (held) await this.#tokens.delete(key).catch(() => {});
        await this.#mutate(() => this.#setStatus(key, 'tokens-missing'));
      } else if (this.#opts.onActivate) {
        this.#activating = key;
        try {
          await this.#opts.onActivate(this.get(key), { getTokenSet: (opts) => this.#tokensFor(key, opts) });
        } finally {
          this.#activating = undefined;
        }
        await this.#load(); // a signal acted on during onActivate may have ended the account
      }
    }
    this.#active = key;
    await this.#tabStore.set(this.#tabKey(), key);
    if (this.#accounts.get(key)?.status === 'signed-in') {
      await this.#mutate(() => { const a = this.#accounts.get(key); if (a) a.lastUsedAt = Date.now(); });
      await this.#tokens.schedule(key);
    }
    if (previous !== key) this.emit('activated', this.get(key), this.get(previous));
    this.emit('change');
  }

  async #deactivate() {
    const key = this.#active;
    if (!key) return;
    this.#tokens.unschedule(key);
    this.#active = undefined;
    await this.#tabStore.delete(this.#tabKey());
    const a = this.get(key);
    // Through a promise, so a hook that throws synchronously is caught as well as one that rejects.
    if (a && this.#opts.onDeactivate) {
      await Promise.resolve().then(() => this.#opts.onDeactivate(a)).catch(() => hookFailed('onDeactivate'));
    }
  }

  // ---------------------------------------------------------------------------
  // Signing out, ending, forgetting
  // ---------------------------------------------------------------------------

  /**
   * Signs one account out of this browser: `onLeave` runs, its grant is revoked at the AS (with `revoke`,
   * the default) and removed from the cache, and it stays listed as `signed-out`. GNAP has no front-channel
   * logout: revoking the grant is what ends it, and iya-sts then sends CAEP `session-revoked` for it.
   * @param {string} [key]  Default: the active account.
   * @param {{ revoke?: boolean }} [opts]
   * @returns {Promise<Account|undefined>}
   */
  async signOut(key = this.#active, { revoke = true } = {}) {
    if (!key) return undefined;
    const { account } = await this.#leave(key, 'signed-out', { revoke });
    await this.#afterLeaving(key);
    this.emit('signed-out', account);
    this.emit('change');
    return this.get(key);
  }

  /**
   * Signs every account out of this browser, revoking each grant.
   * @param {{ revoke?: boolean }} [opts]
   */
  async signOutAll({ revoke = true } = {}) {
    await this.#load();
    const previous = this.active;
    for (const a of this.list().filter((x) => x.status === 'signed-in' || x.status === 'tokens-missing')) {
      const { account } = await this.#leave(a.key, 'signed-out', { revoke });
      this.emit('signed-out', account);
    }
    if (this.#active) await this.#deactivate();
    if (previous) this.emit('activated', undefined, this.get(previous.key));
    this.emit('change');
  }

  /**
   * Ends an account's session in this browser because the AS or a security event says its grant has
   * ended: `onLeave` runs, its grant is removed from the cache (not revoked: the AS already knows), and it
   * stays listed as `ended` with the reason. Does nothing for an account that is not signed in.
   * @param {string} key
   * @param {string} [reason]
   * @returns {Promise<Account|undefined>}
   */
  async end(key, reason) {
    return this.#end(key, reason);
  }

  async #end(key, reason, { tokensGone = false } = {}) {
    await this.#load();
    const a = this.#accounts.get(key);
    if (!a || (a.status !== 'signed-in' && a.status !== 'tokens-missing')) return a && { ...a };
    const { account } = await this.#leave(key, 'ended', { revoke: false, reason, tokensGone });
    if (this.#activating !== key) await this.#afterLeaving(key);
    this.emit('ended', account, reason);
    this.emit('change');
    return this.get(key);
  }

  /**
   * Removes an account that is not signed in from the list.
   * @param {string} key
   * @returns {Promise<void>}
   */
  async forget(key) {
    let removed;
    await this.#mutate(() => {
      const a = this.#mustGet(key);
      if (a.status === 'signed-in') throw new GNAPClientError('Sign the account out before forgetting it', { code: 'account_signed_in' });
      this.#accounts.delete(key);
      removed = a;
    });
    await this.#tokens.delete(key).catch(() => {});
    if (this.#active === key) {
      this.#active = undefined;
      await this.#tabStore.delete(this.#tabKey());
      this.emit('activated', undefined, removed);
    }
    this.emit('forgotten', removed);
    this.emit('change');
  }

  /**
   * Ends, through the shared cache (so every tab sees it), the accounts a Shared Signals event on
   * `receiver` names, for each event in `endOn`. By default (`DEFAULT_ENDING_EVENTS`) that is CAEP
   * `session-revoked` and RISC `sessions-revoked`, `account-disabled`, `account-purged` and
   * `credential-compromise`; add CAEP `credential-change`, `token-claims-change` or RISC
   * `identifier-changed` (or all of `REVOKING_EVENTS`) to end accounts on those too. A `session-revoked` naming a grant or token
   * (`gnap-grant:` / `gnap-token:` in a complex subject's `session`) ends only the account holding it; every
   * other event is about the person, and a complex subject is matched on its `user` alone; one
   * naming only the person ends each of that person's accounts; a `session-revoked` about the authorization
   * server's own sign-on session (a session this page never learns) ends the accounts of the `user` it
   * names. An event naming nobody signed in here changes nothing.
   *
   * Nothing is attached unless this is called. The receiver's other handlers still run. Returns a function
   * that detaches the handlers again.
   * @param {import('./caep/ssf-receiver.js').SSFReceiver} receiver
   * @param {{ endOn?: string[] }} [opts]  Default `DEFAULT_ENDING_EVENTS`.
   * @returns {() => void}
   */
  attachReceiver(receiver, { endOn = DEFAULT_ENDING_EVENTS } = {}) {
    const events = [...new Set(endOn)];
    const handler = (evt) => this.revokeForEvent(evt);
    for (const type of events) receiver.onEvent(type, handler);
    return () => {
      for (const type of events) receiver.off(type, handler);
    };
  }

  /**
   * Ends the accounts a security event names, as `attachReceiver()` does; for SETs received another way.
   *
   * Rejects when a removal cannot be made — the account list or a grant cannot be read with this page's
   * keys, or the store fails — so a receiver does not acknowledge the SET and the transmitter sends it
   * again. It goes on past an account it cannot end, ends every other one (each emits `ended`), and
   * rejects once, at the end. Applying an event twice is harmless: an account already ended is left alone. An event the
   * receiver re-applies from its retry list (`evt.reapplied`) ends only accounts signed in at or before
   * the SET's `iat` plus `retryClockSkewMs`: a sign-in made later than that is not ended by it.
   * @param {import('./caep/ssf-receiver.js').SecurityEvent} evt
   * @returns {Promise<Account[]>} The accounts ended.
   */
  async revokeForEvent(evt) {
    const jti = typeof evt?.jti === 'string' ? evt.jti : undefined;
    try {
      await this.#load();
    } catch (err) {
      // The account list could not be read: nothing was captured. Recorded as missing, so a later
      // re-application captures from the first listing it can read rather than taking an empty one.
      if (jti !== undefined && !(this.#captured.get(jti) instanceof Map)) this.#remember(jti, MISSING_CAPTURE);
      throw err;
    }
    const live = (a) => a.status === 'signed-in' || a.status === 'tokens-missing';
    const subject = evt?.subject;
    // Only a session-revoked is about one session. Every other event is about the person, so a complex
    // subject is matched on its user alone: the session it also names does not narrow it.
    const about = subject && evt.type !== CAEP.SESSION_REVOKED && subject.format === 'complex' && subject.user ? subject.user : subject;
    let targets = about ? this.accountsForSubject(about).filter(live) : [];
    if (!targets.length && evt?.type === CAEP.SESSION_REVOKED && subject?.format === 'complex' && subject.user
      && subject.session?.format === 'opaque' && !/^gnap-(grant|token):/.test(String(subject.session.id ?? ''))) {
      targets = this.accountsForSubject(subject.user).filter(live);
    }
    if (evt?.reapplied && Number.isFinite(evt.iat)) {
      const issued = evt.iat * 1000 + Math.max(0, Number(this.#opts.retryClockSkewMs) || 0);
      // iat is in whole seconds: a sign-in in the same second as the event counts as at it.
      const second = (ms) => Math.floor(ms / 1000) * 1000;
      targets = targets.filter((a) => second(a.signedInAt ?? a.addedAt ?? 0) <= issued);
    }
    // Every account that can be ended is, even past one that cannot: the application hears of each one
    // ended ('ended') as it is, and the event rejects once, at the end, so the receiver delivers it again.
    // The redelivery finds only the accounts still live.
    // A grant this page cannot read (a key it does not have, the key provider failing, an entry that
    // does not open) is never removed on the event's first deliveries: the event fails, so the receiver
    // delivers it again, and the grants that were unreadable are captured with their sign-in markers.
    // When the receiver re-applies the event past its window (`evt.reapplied`), only a captured grant
    // still carrying the same marker is removed, by compare-and-delete, without reading it; a grant a
    // newer sign-in wrote, or one not captured, is kept.
    // The capture is taken at the first delivery whose listing could be read: the first failure, or, if
    // the list could not be read then (or nothing was recorded), the first listing read since. Until a
    // capture exists, an unreadable grant fails the event, whatever the window, and is captured.
    const record = jti !== undefined ? this.#captured.get(jti) : undefined;
    const capture = jti !== undefined && !(record instanceof Map) ? new Map() : undefined;
    const held = record instanceof Map ? record : undefined;
    const ended = [];
    let failure;
    for (const a of targets) {
      const reason = evt.reasonUser?.en ?? `Ended by a ${evt.name ?? 'security'} event.`;
      try {
        const grant = await this.#store.inspect(a.key);
        if (grant.state === 'unreadable') {
          if (!evt?.reapplied || capture) {
            capture?.set(a.key, grant.marker);
            failure ??= new GNAPClientError('A grant named by a security event cannot be read here; it is kept for now',
              { code: 'cache_key_unavailable' });
            continue;
          }
          // Not captured, though the listing was read at the capture: a newer sign-in. Kept, and no failure.
          const marker = held?.get(a.key);
          if (marker === undefined || marker !== grant.marker) continue;
          const outcome = await this.#store.deleteIfMarker(a.key, marker);
          if (outcome === 'changed') {
            failure ??= new GNAPClientError('A grant named by a security event changed while it was being removed',
              { code: 'cache_key_unavailable' });
            continue;
          }
          if (outcome === 'kept') continue;
          const after = await this.#end(a.key, reason, { tokensGone: true });
          if (after) ended.push(after);
          continue;
        }
        const after = await this.#end(a.key, reason);
        if (after) ended.push(after);
      } catch (err) {
        failure ??= err;
      }
    }
    // Recorded even when empty: the listing was read, so an unreadable grant not on it is a newer sign-in.
    if (capture) this.#remember(jti, capture);
    if (failure) throw failure;
    if (jti !== undefined) this.#captured.delete(jti);
    return ended;
  }

  /** Records an event's capture (or that it is missing), bounded: the oldest is dropped. */
  #remember(jti, value) {
    this.#captured.delete(jti);
    this.#captured.set(jti, value);
    if (this.#captured.size > 10_000) this.#captured.delete(this.#captured.keys().next().value);
  }

  /** Cancels rotation timers and stops listening to other tabs (call on shutdown). */
  close() {
    this.#tokens.close();
    this.#channel?.close();
  }

  // ---------------------------------------------------------------------------
  // Internals
  // ---------------------------------------------------------------------------

  #tabKey() { return `active:${this.#storeKey}`; }

  /**
   * An earlier version kept the account list in clear at the raw `storeKey`, and each grant in clear at
   * the raw account key (`acct-…`). Those entries are never read again (the slots are HMAC-named now), so
   * they are deleted, under the list's lock, the first time a page loads: the people they name sign in
   * again. Every such grant goes, not only those the old list names: one whose account was dropped from
   * the list (or whose list is gone) could be left behind by that version. A store that can list its keys
   * (`keys()`, as the built-in stores can) is searched for them; one that cannot loses those it names.
   */
  async #dropLegacy() {
    const backing = this.#store.backing;
    const isLegacyList = (v) => !!v && typeof v === 'object' && !('v' in v) && Array.isArray(v.accounts);
    const isLegacyGrant = (v) => !!v && typeof v === 'object' && !('v' in v);
    const accountKey = (k) => typeof k === 'string' && /^acct-[A-Za-z0-9_-]+$/.test(k);
    const candidates = async () => {
      const list = await backing.get(this.#storeKey);
      const named = isLegacyList(list) ? list.accounts.map((a) => a?.key) : [];
      const listed = typeof backing.keys === 'function' ? await backing.keys() : [];
      return { list: isLegacyList(list), keys: [...new Set([...named, ...listed])].filter(accountKey) };
    };
    const first = await candidates();
    if (!first.list && !first.keys.length) return;
    await withLock(`gnap-caep-client:${this.#storeKey}`, async () => {
      const now = await candidates();
      for (const k of now.keys) {
        if (isLegacyGrant(await backing.get(k))) await backing.delete(k);
      }
      if (now.list) await backing.delete(this.#storeKey);
    });
  }

  #mustGet(key) {
    const a = this.#accounts.get(key);
    if (!a) throw new GNAPClientError(`No account ${key}`, { code: 'no_account' });
    return a;
  }

  /**
   * Removes an account's grant, then records its new status. A grant that cannot be removed (the store
   * fails) is thrown, never swallowed: the account is not shown as signed out or ended while its grant is
   * still cached.
   */
  async #leave(key, status, { revoke, reason, tokensGone = false }) {
    await this.#load();
    const a = this.#mustGet(key);
    let cached;
    try {
      cached = await this.#tokens.get(key);
    } catch {
      // Unreadable with this page's keys: there is no grant to hand onLeave, and it is removed all the same.
      cached = undefined;
    }
    if (cached && this.#opts.onLeave) {
      const account = this.get(key);
      await Promise.resolve()
        .then(() => this.#opts.onLeave(account, { getTokenSet: (opts) => this.#tokens.getTokenSet(key, opts) }))
        .catch(() => hookFailed('onLeave'));
    }
    // tokensGone: the grant was already removed, by marker, and a sign-in since may have written a new one.
    if (!tokensGone) await this.#tokens.delete(key, { revoke });
    await this.#mutate(() => {
      this.#setStatus(key, status);
      const x = this.#accounts.get(key);
      if (x && reason !== undefined) x.endedReason = reason;
    });
    return { account: this.get(key) ?? { ...a, status } };
  }

  async #afterLeaving(key) {
    if (this.#active !== key) return;
    await this.#deactivate();
    const next = [...this.#accounts.values()].filter((a) => a.status === 'signed-in').sort((a, b) => b.addedAt - a.addedAt)[0];
    if (next) {
      await this.#activate(next.key).catch((err) => this.emit('activation_error', this.get(next.key), err));
    } else {
      this.emit('activated', undefined, this.get(key));
    }
  }

  #setStatus(key, status) {
    const a = this.#accounts.get(key);
    if (!a) return;
    a.status = status;
    a.changedAt = Date.now();
    if (status !== 'ended') delete a.endedReason;
  }

  #makeRoom(grantSet) {
    if (this.#accounts.size < this.#opts.maxAccounts) return;
    const droppable = [...this.#accounts.values()].filter((a) => a.status !== 'signed-in')
      .sort((a, b) => (a.changedAt ?? a.lastUsedAt) - (b.changedAt ?? b.lastUsedAt));
    if (!droppable.length) {
      void this.#client.revokeGrant(grantSet).catch(() => {});
      throw new GNAPClientError(`${this.#opts.maxAccounts} accounts are signed in already; sign one out first`, { code: 'too_many_accounts' });
    }
    this.#accounts.delete(droppable[0].key);
    this.#tokens.delete(droppable[0].key).catch(() => {});
    this.emit('forgotten', droppable[0]);
  }

  async #onRotated(key, ts) {
    await this.#mutate(() => {
      const a = this.#accounts.get(key);
      if (a) a.sessions = GrantSet.from(ts).sessionIds();
    });
    if (key === this.#active) this.emit('rotated', this.get(key));
    this.emit('change');
  }

  async #onRemoteChange() {
    await this.#load();
    const key = this.#active;
    if (key && this.#accounts.get(key)?.status !== 'signed-in') this.#tokens.unschedule(key);
    if (key && !this.#accounts.has(key)) {
      this.#active = undefined;
      await this.#tabStore.delete(this.#tabKey());
      this.emit('activated', undefined, undefined);
    }
    this.emit('change');
  }

  /** Re-reads the shared list, after any change this tab is making. Never call it inside a #mutate callback. */
  async #load() {
    while (this.#mutating) await this.#mutating.catch(() => {});
    await this.#read();
  }

  async #read() {
    // Strict: a list this page cannot read (a key id it does not have) is an error, never an empty list —
    // read as empty, the next write would replace every account with none.
    const saved = await this.#store.get(this.#storeKey, { lifetimes: false, strict: true });
    this.#accounts = new Map((saved?.accounts ?? []).map((a) => [a.key, a]));
  }

  /** Read-modify-write of the shared list, under a lock shared by the tabs; then tells the other tabs. */
  async #mutate(fn) {
    while (this.#mutating) await this.#mutating.catch(() => {});
    const run = withLock(`gnap-caep-client:${this.#storeKey}`, async () => {
      await this.#read();
      await fn();
      await this.#store.set(this.#storeKey, { accounts: [...this.#accounts.values()] });
    });
    this.#mutating = run;
    try {
      await run;
    } finally {
      if (this.#mutating === run) this.#mutating = undefined;
    }
    this.#channel?.postMessage({ type: 'change' });
  }
}

/**
 * The account key for an `iss` and `sub`: stable, opaque, and safe in a storage key or a URL.
 * @param {string} iss
 * @param {string} sub
 * @returns {Promise<string>}
 */
export async function accountKey(iss, sub) {
  return `acct-${base64url(await digest(`${iss}\n${sub}`)).slice(0, 22)}`;
}

function pick(obj, keys) {
  const out = {};
  for (const k of keys) if (obj[k] !== undefined) out[k] = obj[k];
  return out;
}
