import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import workerDefault, { AuremOwnerControlDO } from './worker.js';
import {
  renderOverview,
  readStoredSession,
  saveStoredSession,
  clearStoredSession,
  STORAGE_SESSION_KEY
} from '../owner-dashboard/app.js';

const TOKENS = new Map();
const origFetch = globalThis.fetch;

globalThis.fetch = async (input, init) => {
  const url = typeof input === 'string' ? input : input.url;
  if (url.startsWith('https://oauth2.googleapis.com/tokeninfo?id_token=')) {
    const tok = decodeURIComponent(url.split('id_token=')[1]);
    const claims = TOKENS.get(tok);
    if (!claims) return new Response(JSON.stringify({ error_description: 'Invalid' }), { status: 400 });
    return new Response(JSON.stringify(claims), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }
  return origFetch(input, init);
};

class MemoryStorage {
  constructor(initial = undefined) {
    this.map = new Map();
    if (initial !== undefined) this.map.set('control_state', structuredClone(initial));
  }
  async get(k) { return this.map.has(k) ? structuredClone(this.map.get(k)) : undefined; }
  async put(k, v) { this.map.set(k, structuredClone(v)); }
}

function makeEnv(initialState = undefined) {
  const storage = new MemoryStorage(initialState);
  const env = {
    ALLOWED_CLIENT_IDS: '119004603451-bnmu5tolkta41d5fgas0geueekpmf8bj.apps.googleusercontent.com',
    OWNER_EMAILS: 'mindforge8953@gmail.com',
    DASHBOARD_ALLOWED_ORIGINS: 'https://trusted-owner.pages.dev'
  };
  const inst = new AuremOwnerControlDO({ storage }, env);
  env.OWNER_CONTROL_DO = {
    idFromName: () => 'singleton',
    get: () => ({
      fetch: (input, init) => inst.fetch(input instanceof Request ? input : new Request(input, init))
    })
  };
  return { env, storage };
}

function registerToken(name, overrides = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const claims = {
    aud: '119004603451-bnmu5tolkta41d5fgas0geueekpmf8bj.apps.googleusercontent.com',
    iss: 'https://accounts.google.com',
    exp: nowSec + 3600,
    iat: nowSec - 2,
    auth_time: nowSec - 2,
    email_verified: true,
    sub: `sub-${name}`,
    email: `${name}@gmail.com`,
    name: name.toUpperCase(),
    ...overrides
  };
  const h = Buffer.from('{"alg":"RS256"}').toString('base64url');
  const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const tok = `${h}.${p}.${Math.random().toString(36).slice(2)}`;
  TOKENS.set(tok, claims);
  return { tok, claims };
}

function createKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  return {
    spkiB64,
    sign: txt => crypto.sign('sha256', Buffer.from(txt, 'utf8'), privateKey).toString('base64')
  };
}

async function authorize(env, { deviceId, installId, key, idToken = '', clientSessionToken = '', deviceLabel = 'Phone' }) {
  const ts = Math.floor(Date.now() / 1000);
  const nonce = crypto.randomBytes(8).toString('hex');
  const sig = key.sign(`${deviceId}:${installId}:${ts}:${nonce}`);
  const res = await workerDefault.fetch(new Request('https://owner.workers.dev/api/client/authorize', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      deviceId, installId, publicKeySpki: key.spkiB64, signature: sig,
      timestampSec: ts, nonce, deviceLabel, appVersion: '4.1.2', trigger: 'test',
      idToken, clientSessionToken
    })
  }), env);
  return { status: res.status, data: await res.json() };
}

async function admin(env, path, { method = 'GET', token = '', body = null } = {}) {
  const res = await workerDefault.fetch(new Request(`https://owner.workers.dev${path}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      'Origin': 'https://trusted-owner.pages.dev',
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    body: body ? JSON.stringify(body) : undefined
  }), env);
  return { status: res.status, data: await res.json() };
}

function setupMockDashboardDom() {
  const ids = [
    'workerUrlInput', 'clientIdInput', 'statusNotice', 'dashboardContent', 'refreshOverviewBtn',
    'globalPill', 'globalMetaText', 'cntTotal', 'cntApproved', 'cntPermanent', 'cntPending', 'cntBarcodePending', 'cntDisabled', 'cntRestricted',
    'policyRevisionTag', 'pendingTag', 'approvedTag', 'permanentTag', 'barcodePermissionsTag', 'disabledTag', 'restrictedAccountsTag',
    'pendingList', 'approvedList', 'permanentList', 'barcodePermissionsList', 'disabledList', 'restrictedAccountsList',
    'recentActivityPreview', 'historyTag', 'historyList', 'historyFilterSelect'
  ];
  const elements = {};
  for (const id of ids) {
    const classes = new Set();
    elements[id] = {
      id,
      value: '',
      textContent: '',
      innerHTML: '',
      className: '',
      classList: {
        add: c => classes.add(c),
        remove: c => classes.delete(c),
        contains: c => classes.has(c)
      }
    };
  }
  globalThis.document = { getElementById: id => elements[id] || null };
  return elements;
}

test('APPROVED phone with accounts A & B preserves A & B across reinstall -> PENDING -> sign-in attempt C -> explicit cascade only affects A & B', async () => {
  const { env } = makeEnv();
  const owner = registerToken('mindforge8953');
  const acctA = registerToken('acct_a');
  const acctB = registerToken('acct_b');
  const acctC = registerToken('acct_c');
  const acctFreshPending = registerToken('acct_fresh');

  const phone1Id = '1'.repeat(64);
  const phone2Id = '2'.repeat(64);
  const freshPendingId = '9'.repeat(64);

  const k1Old = createKey();
  const k1New = createKey();
  const k2 = createKey();
  const kFresh = createKey();

  // Control Phone 2 (APPROVED) to observe whether A, B, or C become restricted across devices
  await authorize(env, { deviceId: phone2Id, installId: 'p2-1', key: k2, idToken: acctA.tok, deviceLabel: 'Phone 2' });
  await admin(env, '/api/admin/device/action', { method: 'POST', token: owner.tok, body: { deviceId: phone2Id, action: 'APPROVE' } });

  // Requirement 1: Brand-new PENDING device must NOT create linked accounts
  await authorize(env, { deviceId: freshPendingId, installId: 'fp-1', key: kFresh, idToken: acctFreshPending.tok, deviceLabel: 'BrandNewPending' });

  // Phone 1 registers, is APPROVED, and links accounts A and B while APPROVED
  await authorize(env, { deviceId: phone1Id, installId: 'p1-1', key: k1Old, idToken: acctA.tok, deviceLabel: 'Phone 1' });
  await admin(env, '/api/admin/device/action', { method: 'POST', token: owner.tok, body: { deviceId: phone1Id, action: 'APPROVE' } });
  assert.equal((await authorize(env, { deviceId: phone1Id, installId: 'p1-1', key: k1Old, idToken: acctA.tok })).data.decision, 'ALLOW');
  assert.equal((await authorize(env, { deviceId: phone1Id, installId: 'p1-1', key: k1Old, idToken: acctB.tok })).data.decision, 'ALLOW');

  // Reinstall Phone 1 with new Keystore key -> moves to PENDING
  const reinstallAuth = await authorize(env, { deviceId: phone1Id, installId: 'p1-2', key: k1New, idToken: acctA.tok, deviceLabel: 'Phone 1' });
  assert.equal(reinstallAuth.data.decision, 'PENDING');

  // Requirement 6: No automatic restrictions upon reinstall (A and B still ALLOW on approved Phone 2)
  assert.equal((await authorize(env, { deviceId: phone2Id, installId: 'p2-1', key: k2, idToken: acctA.tok })).data.decision, 'ALLOW');
  assert.equal((await authorize(env, { deviceId: phone2Id, installId: 'p2-1', key: k2, idToken: acctB.tok })).data.decision, 'ALLOW');

  // Sign-in attempt on reinstalled PENDING Phone 1 using account C (also forces a fresh loadData() read)
  const attemptC = await authorize(env, { deviceId: phone1Id, installId: 'p1-2', key: k1New, idToken: acctC.tok, deviceLabel: 'Phone 1' });
  assert.equal(attemptC.data.decision, 'PENDING');

  // Verify overview after multiple loadData() cycles:
  // - Brand-new PENDING phone has 0 linkedAccounts
  // - Reinstalled PENDING Phone 1 retains A and B in linkedAccounts, wasEverApproved=true
  // - Account C is NOT added to linkedAccounts, only recorded in lastAttemptAccount
  const ov = await admin(env, '/api/admin/overview', { token: owner.tok });
  assert.equal(ov.status, 200);
  assert.equal(ov.data.counts.restrictedAccounts, 0);

  const brandNewView = ov.data.devices.find(d => d.deviceId === freshPendingId);
  assert.equal(brandNewView.status, 'PENDING');
  assert.equal(brandNewView.wasEverApproved, false);
  assert.equal(brandNewView.linkedAccounts.length, 0);
  assert.equal(brandNewView.lastAttemptAccount.email, 'acct_fresh@gmail.com');

  const phone1View = ov.data.devices.find(d => d.deviceId === phone1Id);
  assert.equal(phone1View.status, 'PENDING');
  assert.equal(phone1View.wasEverApproved, true);
  assert.deepEqual(
    phone1View.linkedAccounts.map(a => a.sub).sort(),
    [acctA.claims.sub, acctB.claims.sub].sort()
  );
  assert.equal(phone1View.linkedAccounts.some(a => a.sub === acctC.claims.sub), false);
  assert.equal(phone1View.lastAttemptAccount.email, 'acct_c@gmail.com');

  // Dashboard renders distinct historical verified accounts vs unapproved attempt & cascade action
  const dom = setupMockDashboardDom();
  assert.equal(renderOverview(ov.data), true);
  assert.ok(dom.pendingList.innerHTML.includes('Historical Verified Accounts (Previously Approved)'));
  assert.ok(dom.pendingList.innerHTML.includes('acct_a@gmail.com'));
  assert.ok(dom.pendingList.innerHTML.includes('acct_b@gmail.com'));
  assert.ok(dom.pendingList.innerHTML.includes('Unapproved Sign-In Attempt (PENDING)'));
  assert.ok(dom.pendingList.innerHTML.includes('acct_c@gmail.com (not added to linked accounts)'));
  assert.ok(dom.pendingList.innerHTML.includes('Revoke Device + Historical Accounts'));

  // Requirement 5: Without confirmed matching snapshot, REVOKE_CASCADE cannot proceed
  const badSnap1 = await admin(env, '/api/admin/device/action', {
    method: 'POST', token: owner.tok, body: { deviceId: phone1Id, action: 'REVOKE_CASCADE', expectedLinkedSubs: [acctA.claims.sub] }
  });
  assert.equal(badSnap1.status, 409);

  const badSnapWithC = await admin(env, '/api/admin/device/action', {
    method: 'POST', token: owner.tok, body: { deviceId: phone1Id, action: 'REVOKE_CASCADE', expectedLinkedSubs: [acctA.claims.sub, acctB.claims.sub, acctC.claims.sub] }
  });
  assert.equal(badSnapWithC.status, 409);

  // Explicit owner cascade restriction after confirming snapshot [A, B]
  const cascadeRes = await admin(env, '/api/admin/device/action', {
    method: 'POST',
    token: owner.tok,
    body: {
      deviceId: phone1Id,
      action: 'REVOKE_CASCADE',
      reason: 'Confirmed stolen after reinstall',
      expectedLinkedSubs: [acctA.claims.sub, acctB.claims.sub]
    }
  });
  assert.equal(cascadeRes.status, 200);
  assert.equal(cascadeRes.data.counts.restrictedAccounts, 2);

  // A and B are restricted across Phone 2; C is NOT affected
  assert.equal((await authorize(env, { deviceId: phone2Id, installId: 'p2-1', key: k2, idToken: acctA.tok })).data.decision, 'ACCOUNT_RESTRICTED');
  assert.equal((await authorize(env, { deviceId: phone2Id, installId: 'p2-1', key: k2, idToken: acctB.tok })).data.decision, 'ACCOUNT_RESTRICTED');
  assert.equal((await authorize(env, { deviceId: phone2Id, installId: 'p2-1', key: k2, idToken: acctC.tok })).data.decision, 'ALLOW');
});

test('Legacy unapproved PENDING/REJECTED records stay unlinked while historical history is preserved', async () => {
  const legacyPendingId = 'a'.repeat(64);
  const legacyApprovedPendingReinstallId = 'b'.repeat(64);
  const owner = registerToken('mindforge8953');

  const { env } = makeEnv({
    globalDisabled: false,
    policyRevision: 3,
    devices: {
      [legacyPendingId]: {
        deviceId: legacyPendingId,
        deviceIdShort: 'aaaaaaaaaaaa',
        status: 'PENDING',
        accounts: [{ sub: 'sub-never-approved', email: 'never@gmail.com' }],
        firstSeenAt: '2026-11-18T10:00:00Z',
        lastSeenAt: '2026-11-18T10:00:00Z'
      },
      [legacyApprovedPendingReinstallId]: {
        deviceId: legacyApprovedPendingReinstallId,
        deviceIdShort: 'bbbbbbbbbbbb',
        status: 'PENDING',
        lastSuccessfulAuthAt: '2026-11-18T11:00:00Z',
        accounts: [{ sub: 'sub-real-a', email: 'reala@gmail.com' }],
        firstSeenAt: '2026-11-18T10:30:00Z',
        lastSeenAt: '2026-11-18T11:05:00Z'
      }
    },
    restrictedAccounts: {},
    history: [{ id: 'evt-preserve-1', type: 'DEVICE_APPROVED', deviceIdShort: 'bbbbbbbbbbbb', at: '2026-11-18T10:35:00Z', detail: 'Kept' }]
  });

  const ov = await admin(env, '/api/admin/overview', { token: owner.tok });
  assert.equal(ov.status, 200);
  const neverView = ov.data.devices.find(d => d.deviceId === legacyPendingId);
  const reinstalledView = ov.data.devices.find(d => d.deviceId === legacyApprovedPendingReinstallId);

  assert.equal(neverView.linkedAccounts.length, 0);
  assert.equal(neverView.lastAttemptAccount.email, 'never@gmail.com');
  assert.equal(reinstalledView.linkedAccounts.length, 1);
  assert.equal(reinstalledView.linkedAccounts[0].sub, 'sub-real-a');
  assert.equal(ov.data.history[0].id, 'evt-preserve-1');
});

test('Fix 04: 7-day Worker session hashes secret in DO, slides renewal, expires properly, revokes on logout, and NEVER bypasses DISABLE_ALL reauth', async () => {
  const { env, storage } = makeEnv();
  const owner = registerToken('mindforge8953');
  const intruder = registerToken('grnpatan8953');

  // Non-owner cannot mint a Worker session
  const intruderRes = await admin(env, '/api/admin/session', { method: 'POST', token: intruder.tok, body: {} });
  assert.equal(intruderRes.status, 403);

  // Authorized owner exchanges Google ID token for 7-day opaque Worker session
  const sessionRes = await admin(env, '/api/admin/session', { method: 'POST', token: owner.tok, body: {} });
  assert.equal(sessionRes.status, 200);
  assert.ok(sessionRes.data.sessionToken.startsWith('aurem_sess_'));
  assert.ok(sessionRes.data.expiresAtMs > Date.now() + 6 * 24 * 60 * 60 * 1000);
  assert.equal(sessionRes.data.owner.email, 'mindforge8953@gmail.com');

  // Verify DO storage does NOT contain raw sessionToken plaintext (hashed only)
  const storedSessions = await storage.get('owner_sessions');
  const expectedHash = crypto.createHash('sha256').update(sessionRes.data.sessionToken).digest('hex');
  assert.ok(storedSessions[expectedHash]);
  assert.equal(JSON.stringify(storedSessions).includes(sessionRes.data.sessionToken), false);

  // Dashboard client storage rejects Google JWTs and persists Worker session safely
  const mockStore = new Map();
  const mockLocalStorage = {
    getItem: k => (mockStore.has(k) ? mockStore.get(k) : null),
    setItem: (k, v) => mockStore.set(k, String(v)),
    removeItem: k => mockStore.delete(k)
  };
  saveStoredSession({ sessionToken: owner.tok, expiresAtMs: Date.now() + 999999 }, mockLocalStorage);
  assert.equal(mockStore.has(STORAGE_SESSION_KEY), false);
  saveStoredSession({
    sessionToken: sessionRes.data.sessionToken,
    expiresAtMs: sessionRes.data.expiresAtMs,
    workerBase: 'https://owner.workers.dev',
    ownerEmail: 'mindforge8953@gmail.com'
  }, mockLocalStorage);
  const restored = readStoredSession(mockLocalStorage, Date.now());
  assert.equal(restored.sessionToken, sessionRes.data.sessionToken);
  assert.equal(readStoredSession(mockLocalStorage, sessionRes.data.expiresAtMs + 10), null);

  // Session authenticates admin endpoints and exposes X-Aurem-Session-Expires-At header
  const ovRaw = await workerDefault.fetch(new Request('https://owner.workers.dev/api/admin/overview', {
    method: 'GET',
    headers: {
      'Origin': 'https://trusted-owner.pages.dev',
      'Authorization': `Bearer ${sessionRes.data.sessionToken}`
    }
  }), env);
  assert.equal(ovRaw.status, 200);
  assert.ok(Number(ovRaw.headers.get('X-Aurem-Session-Expires-At')) > 0);

  // Sliding renewal extends expiration by 7 days on active verification
  const doInst = new AuremOwnerControlDO({ storage }, env);
  const twoDaysLater = Date.now() + 2 * 24 * 60 * 60 * 1000;
  const slideVerify = await doInst.handleVerifySession(sessionRes.data.sessionToken, twoDaysLater);
  assert.equal(slideVerify.status, 200);
  assert.ok(slideVerify.payload.expiresAtMs >= twoDaysLater + 7 * 24 * 60 * 60 * 1000 - 1000);

  // Session fails after 7 days of inactivity
  const eightDaysAfterSlide = slideVerify.payload.expiresAtMs + 1000;
  const expiredVerify = await doInst.handleVerifySession(sessionRes.data.sessionToken, eightDaysAfterSlide);
  assert.equal(expiredVerify.status, 401);
  assert.equal(expiredVerify.payload.code, 'SESSION_EXPIRED');

  // Re-create active session and verify DISABLE_ALL STILL blocks without fresh Google reauthIdToken
  const freshSess = (await admin(env, '/api/admin/session', { method: 'POST', token: owner.tok, body: {} })).data.sessionToken;
  const chalRes = await admin(env, '/api/admin/reauth-challenge', { method: 'POST', token: freshSess, body: {} });
  assert.equal(chalRes.status, 200);

  const disableAttemptWithSess = await admin(env, '/api/admin/global', {
    method: 'POST',
    token: freshSess,
    body: {
      action: 'DISABLE_ALL',
      confirmText: 'DISABLE ALL DEVICES',
      challengeId: chalRes.data.challengeId,
      reauthIdToken: freshSess
    }
  });
  assert.equal(disableAttemptWithSess.status, 403);
  assert.equal(disableAttemptWithSess.data.code, 'REAUTH_REQUIRED');

  const disableAttemptWithFreshGoogle = await admin(env, '/api/admin/global', {
    method: 'POST',
    token: freshSess,
    body: {
      action: 'DISABLE_ALL',
      confirmText: 'DISABLE ALL DEVICES',
      challengeId: chalRes.data.challengeId,
      reauthIdToken: registerToken('mindforge8953', { nonce: chalRes.data.nonce }).tok
    }
  });
  assert.equal(disableAttemptWithFreshGoogle.status, 200);
  assert.equal(disableAttemptWithFreshGoogle.data.globalDisabled, true);

  // Server-side logout revokes persistent session immediately
  const logoutRes = await admin(env, '/api/admin/logout', { method: 'POST', token: freshSess, body: {} });
  assert.equal(logoutRes.status, 200);
  const afterLogoutOv = await admin(env, '/api/admin/overview', { token: freshSess });
  assert.equal(afterLogoutOv.status, 401);
  clearStoredSession(mockLocalStorage);
});

test('Part 4: Approved Android device maintains Keystore-bound client session across 1h Google JWT expiry while enforcing reinstall, revocation, account restrictions, and logout', async () => {
  const { env, storage } = makeEnv();
  const owner = registerToken('mindforge8953');
  const staff = registerToken('staff_user');
  const expiredStaff = registerToken('staff_user', { exp: Math.floor(Date.now() / 1000) - 3600 });

  const devId = 'c'.repeat(64);
  const keyOriginal = createKey();
  const keyReinstalled = createKey();

  // 1. Brand-new PENDING device does NOT receive a clientSessionToken
  const pendingRes = await authorize(env, { deviceId: devId, installId: 'inst-1', key: keyOriginal, idToken: staff.tok });
  assert.equal(pendingRes.data.decision, 'PENDING');
  assert.equal(Boolean(pendingRes.data.clientSessionToken), false);

  // 2. Owner approves device -> ALLOW issues Keystore-bound clientSessionToken
  await admin(env, '/api/admin/device/action', { method: 'POST', token: owner.tok, body: { deviceId: devId, action: 'APPROVE' } });
  const allowRes = await authorize(env, { deviceId: devId, installId: 'inst-1', key: keyOriginal, idToken: staff.tok });
  assert.equal(allowRes.status, 200);
  assert.equal(allowRes.data.decision, 'ALLOW');
  const devToken = allowRes.data.clientSessionToken;
  assert.ok(devToken && devToken.startsWith('aurem_dev_'));
  assert.ok(allowRes.data.clientSessionExpiresAtMs > Date.now() + 20 * 24 * 60 * 60 * 1000);

  // Verify DO stores only SHA-256 hash of clientSessionToken, never plaintext
  const storedClientSessions = await storage.get('client_sessions');
  const expectedDevHash = crypto.createHash('sha256').update(devToken).digest('hex');
  assert.ok(storedClientSessions[expectedDevHash]);
  assert.equal(JSON.stringify(storedClientSessions).includes(devToken), false);

  // Verify clientSessionToken CANNOT access /api/admin/*
  const adminAttempt = await admin(env, '/api/admin/overview', { token: devToken });
  assert.equal(adminAttempt.status, 401);

  // 3. Reopen later with expired OR missing Google idToken + valid ECDSA challenge + clientSessionToken -> ALLOW seamlessly
  const reopenExpiredJwt = await authorize(env, { deviceId: devId, installId: 'inst-1', key: keyOriginal, idToken: expiredStaff.tok, clientSessionToken: devToken });
  assert.equal(reopenExpiredJwt.status, 200);
  assert.equal(reopenExpiredJwt.data.decision, 'ALLOW');

  const reopenNoJwt = await authorize(env, { deviceId: devId, installId: 'inst-1', key: keyOriginal, idToken: '', clientSessionToken: devToken });
  assert.equal(reopenNoJwt.status, 200);
  assert.equal(reopenNoJwt.data.decision, 'ALLOW');

  // 4. Reinstall (different Keystore publicKeySpki) rejects old clientSessionToken immediately
  const reinstallAttempt = await authorize(env, { deviceId: devId, installId: 'inst-2', key: keyReinstalled, idToken: '', clientSessionToken: devToken });
  assert.equal(reinstallAttempt.status, 401);
  assert.equal(reinstallAttempt.data.decision, 'AUTH_REQUIRED');
  assert.equal(reinstallAttempt.data.clientSessionRevoked, true);

  // Re-approve with fresh Keystore key and test owner account restriction & global disable & logout
  await authorize(env, { deviceId: devId, installId: 'inst-2', key: keyReinstalled, idToken: staff.tok });
  await admin(env, '/api/admin/device/action', { method: 'POST', token: owner.tok, body: { deviceId: devId, action: 'APPROVE' } });
  const allow2 = await authorize(env, { deviceId: devId, installId: 'inst-2', key: keyReinstalled, idToken: staff.tok });
  const devToken2 = allow2.data.clientSessionToken;
  assert.ok(devToken2);

  // Account restriction immediately blocks clientSessionToken too
  await admin(env, '/api/admin/account/action', { method: 'POST', token: owner.tok, body: { action: 'RESTRICT_ACCOUNT', email: 'staff_user@gmail.com', reason: 'Staff left' } });
  const blockedAcct = await authorize(env, { deviceId: devId, installId: 'inst-2', key: keyReinstalled, clientSessionToken: devToken2 });
  assert.equal(blockedAcct.status, 200);
  assert.equal(blockedAcct.data.decision, 'ACCOUNT_RESTRICTED');
  assert.equal(blockedAcct.data.clientSessionRevoked, true);

  // Re-issue after restoring account, then test explicit /api/client/logout
  await admin(env, '/api/admin/account/action', { method: 'POST', token: owner.tok, body: { action: 'RESTORE_ACCOUNT', email: 'staff_user@gmail.com', clearAllSources: true } });
  const allow3 = await authorize(env, { deviceId: devId, installId: 'inst-2', key: keyReinstalled, idToken: staff.tok });
  const devToken3 = allow3.data.clientSessionToken;
  const logoutClient = await workerDefault.fetch(new Request('https://owner.workers.dev/api/client/logout', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ clientSessionToken: devToken3 })
  }), env);
  assert.equal(logoutClient.status, 200);
  const afterClientLogout = await authorize(env, { deviceId: devId, installId: 'inst-2', key: keyReinstalled, clientSessionToken: devToken3 });
  assert.equal(afterClientLogout.status, 401);
  assert.equal(afterClientLogout.data.decision, 'AUTH_REQUIRED');
});

test('GODZILLA 2.0: Permanent trust, Reject vs Revoke, Owner auto Barcode & Employee Barcode permission workflow', async () => {
  const { env } = makeEnv();
  const owner = registerToken('mindforge8953');
  const staff = registerToken('billing_staff');
  const rejectedUser = registerToken('stranger_user');

  const ownerDevId = 'd'.repeat(64);
  const staffDevId = 'e'.repeat(64);
  const rejectDevId = 'f'.repeat(64);
  const kOwner = createKey();
  const kStaffOld = createKey();
  const kStaffNew = createKey();
  const kReject = createKey();

  // 1. REJECT pending device -> decision REJECTED, zero linkedAccounts, zero restrictedAccounts
  await authorize(env, { deviceId: rejectDevId, installId: 'rj-1', key: kReject, idToken: rejectedUser.tok, deviceLabel: 'Unknown Phone' });
  const rejRes = await admin(env, '/api/admin/device/action', {
    method: 'POST', token: owner.tok, body: { deviceId: rejectDevId, action: 'REJECT', reason: 'Not store phone' }
  });
  assert.equal(rejRes.status, 200);
  assert.equal(rejRes.data.counts.restrictedAccounts, 0);
  const afterRejectAuth = await authorize(env, { deviceId: rejectDevId, installId: 'rj-1', key: kReject, idToken: rejectedUser.tok });
  assert.equal(afterRejectAuth.data.decision, 'REJECTED');

  // 2. Owner device with APPROVE -> owner account mindforge8953@gmail.com automatically gets Barcode Generator access
  await authorize(env, { deviceId: ownerDevId, installId: 'ow-1', key: kOwner, idToken: owner.tok, deviceLabel: 'Owner Phone' });
  await admin(env, '/api/admin/device/action', { method: 'POST', token: owner.tok, body: { deviceId: ownerDevId, action: 'APPROVE' } });
  const ownerAuth = await authorize(env, { deviceId: ownerDevId, installId: 'ow-1', key: kOwner, idToken: owner.tok });
  assert.equal(ownerAuth.data.decision, 'ALLOW');
  assert.equal(ownerAuth.data.barcodePermission.allowed, true);
  assert.equal(ownerAuth.data.barcodePermission.autoOwner, true);
  assert.equal(ownerAuth.data.barcodePermission.status, 'OWNER_AUTO');

  const ownerBcRes = await workerDefault.fetch(new Request('https://owner.workers.dev/api/client/barcode/authorize', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      deviceId: ownerDevId,
      installId: 'ow-1',
      publicKeySpki: kOwner.spkiB64,
      signature: kOwner.sign(`${ownerDevId}:ow-1:${Math.floor(Date.now() / 1000)}:bcowner01`),
      timestampSec: Math.floor(Date.now() / 1000),
      nonce: 'bcowner01',
      idToken: owner.tok
    })
  }), env);
  assert.equal(ownerBcRes.status, 200);
  assert.equal((await ownerBcRes.json()).barcodePermission.allowed, true);

  // 3. Employee device with APPROVE_PERMANENT -> Permanent trustLevel survives repeated auth, resets on REVOKE or reinstall
  await authorize(env, { deviceId: staffDevId, installId: 'st-1', key: kStaffOld, idToken: staff.tok, deviceLabel: 'Billing Counter 1' });
  const permApprove = await admin(env, '/api/admin/device/action', {
    method: 'POST', token: owner.tok, body: { deviceId: staffDevId, action: 'APPROVE_PERMANENT' }
  });
  assert.equal(permApprove.status, 200);
  assert.equal(permApprove.data.counts.permanent, 1);

  const staffAuth = await authorize(env, { deviceId: staffDevId, installId: 'st-1', key: kStaffOld, idToken: staff.tok });
  assert.equal(staffAuth.data.decision, 'ALLOW');
  assert.equal(staffAuth.data.trustLevel, 'PERMANENT');
  // Employee denied Barcode Generator by default, canRequest=true
  assert.equal(staffAuth.data.barcodePermission.allowed, false);
  assert.equal(staffAuth.data.barcodePermission.canRequest, true);
  assert.equal(staffAuth.data.barcodePermission.autoOwner, false);

  // Employee submits Barcode Generator request
  const reqTs = Math.floor(Date.now() / 1000);
  const reqNonce = 'reqnonce123';
  const reqBcRes = await workerDefault.fetch(new Request('https://owner.workers.dev/api/client/barcode/request', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      deviceId: staffDevId,
      installId: 'st-1',
      publicKeySpki: kStaffOld.spkiB64,
      signature: kStaffOld.sign(`${staffDevId}:st-1:${reqTs}:${reqNonce}`),
      timestampSec: reqTs,
      nonce: reqNonce,
      note: 'Shelf printing',
      idToken: staff.tok
    })
  }), env);
  const reqBcJson = await reqBcRes.json();
  assert.equal(reqBcRes.status, 200);
  assert.equal(reqBcJson.ok, true);
  assert.equal(reqBcJson.barcodePermission.status, 'PENDING');
  assert.equal(reqBcJson.barcodePermission.canRequest, false);

  // Dashboard sees Permanent Device and Pending Barcode Request
  const ovPending = await admin(env, '/api/admin/overview', { token: owner.tok });
  const dom = setupMockDashboardDom();
  assert.equal(renderOverview(ovPending.data), true);
  assert.ok(dom.permanentList.innerHTML.includes('PERMANENT TRUST'));
  assert.ok(dom.barcodePermissionsList.innerHTML.includes('billing_staff@gmail.com'));
  assert.ok(dom.barcodePermissionsList.innerHTML.includes('Approve Barcode'));
  assert.ok(dom.barcodePermissionsList.innerHTML.includes('Approve Permanently'));
  assert.ok(dom.barcodePermissionsList.innerHTML.includes('Revoke Barcode Only'));

  // Owner approves Barcode Permanently -> employee allowed; then revokes Barcode -> employee denied Barcode while AUREM remains ALLOW!
  const approveBcPerm = await admin(env, '/api/admin/barcode/action', {
    method: 'POST',
    token: owner.tok,
    body: { deviceId: staffDevId, accountSub: staff.claims.sub, accountEmail: staff.claims.email, action: 'APPROVE_BARCODE_PERMANENT' }
  });
  assert.equal(approveBcPerm.status, 200);
  const afterApproveBc = await authorize(env, { deviceId: staffDevId, installId: 'st-1', key: kStaffOld, idToken: staff.tok });
  assert.equal(afterApproveBc.data.barcodePermission.allowed, true);
  assert.equal(afterApproveBc.data.barcodePermission.status, 'PERMANENT');

  const revokeBc = await admin(env, '/api/admin/barcode/action', {
    method: 'POST',
    token: owner.tok,
    body: { deviceId: staffDevId, accountSub: staff.claims.sub, accountEmail: staff.claims.email, action: 'REVOKE_BARCODE' }
  });
  assert.equal(revokeBc.status, 200);
  const afterRevokeBc = await authorize(env, { deviceId: staffDevId, installId: 'st-1', key: kStaffOld, idToken: staff.tok });
  assert.equal(afterRevokeBc.data.decision, 'ALLOW');
  assert.equal(afterRevokeBc.data.barcodePermission.allowed, false);
  assert.equal(afterRevokeBc.data.barcodePermission.status, 'REVOKED');

  // Reinstall resets Permanent trust -> STANDARD & PENDING
  const staffReinstall = await authorize(env, { deviceId: staffDevId, installId: 'st-2', key: kStaffNew, idToken: staff.tok });
  assert.equal(staffReinstall.data.decision, 'PENDING');
  assert.equal(staffReinstall.data.trustLevel, 'STANDARD');
});

test('GODZILLA 2.0: Worker FCM token registration, OAuth2 JWT assertion + FCM HTTP v1 dispatch, UNREGISTERED cleanup, and ACK tracking', async () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pkcs8Pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const { env } = makeEnv();
  env.FCM_SERVICE_ACCOUNT_JSON = JSON.stringify({
    project_id: 'aurem-test-proj',
    client_email: 'firebase-adminsdk@aurem-test-proj.iam.gserviceaccount.com',
    private_key: pkcs8Pem
  });

  const fcmCalls = [];
  let nextFcmResponseMode = 'OK';
  env.__FCM_FETCH = async (url, init) => {
    fcmCalls.push({ url, init });
    if (url === 'https://oauth2.googleapis.com/token') {
      return new Response(JSON.stringify({ access_token: 'mock-fcm-access-token', expires_in: 3600 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    if (url.includes('https://fcm.googleapis.com/v1/projects/aurem-test-proj/messages:send')) {
      if (nextFcmResponseMode === 'UNREGISTERED') {
        return new Response(JSON.stringify({ error: { status: 'NOT_FOUND', message: 'Requested entity was not found.', details: [{ errorCode: 'UNREGISTERED' }] } }), {
          status: 404,
          headers: { 'Content-Type': 'application/json' }
        });
      }
      return new Response(JSON.stringify({ name: 'projects/aurem-test-proj/messages/msg-123' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    return new Response('{}', { status: 404 });
  };

  const owner = registerToken('mindforge8953');
  const staff = registerToken('fcm_staff');
  const devId = '0'.repeat(64);
  const kDev = createKey();

  await authorize(env, { deviceId: devId, installId: 'fcm-1', key: kDev, idToken: staff.tok, deviceLabel: 'FCM Phone' });
  await admin(env, '/api/admin/device/action', { method: 'POST', token: owner.tok, body: { deviceId: devId, action: 'APPROVE' } });

  // Register device FCM token
  const ts1 = Math.floor(Date.now() / 1000);
  const fcmReg = await workerDefault.fetch(new Request('https://owner.workers.dev/api/client/fcm-token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      deviceId: devId,
      installId: 'fcm-1',
      publicKeySpki: kDev.spkiB64,
      signature: kDev.sign(`${devId}:fcm-1:${ts1}:fcmnonce01`),
      timestampSec: ts1,
      nonce: 'fcmnonce01',
      fcmToken: 'fcm-token-abc-1234567890',
      idToken: staff.tok
    })
  }), env);
  assert.equal(fcmReg.status, 200);

  // Trigger Barcode permission action -> Worker mints OAuth2 token and sends high-priority FCM data push
  const pushRes = await admin(env, '/api/admin/barcode/action', {
    method: 'POST',
    token: owner.tok,
    body: { deviceId: devId, accountSub: staff.claims.sub, accountEmail: staff.claims.email, action: 'APPROVE_BARCODE' }
  });
  assert.equal(pushRes.status, 200);
  assert.ok(fcmCalls.some(c => c.url === 'https://oauth2.googleapis.com/token'));
  const pushCall = fcmCalls.find(c => c.url.includes('messages:send'));
  assert.ok(pushCall);
  const parsedPush = JSON.parse(pushCall.init.body);
  assert.equal(parsedPush.message.token, 'fcm-token-abc-1234567890');
  assert.equal(parsedPush.message.data.type, 'AUREM_POLICY_UPDATE');
  assert.equal(parsedPush.message.android.priority, 'HIGH');

  const ov1 = await admin(env, '/api/admin/overview', { token: owner.tok });
  const devView1 = ov1.data.devices.find(d => d.deviceId === devId);
  assert.equal(devView1.lastNotifyStatus, 'ACCEPTED_BY_FIREBASE');
  assert.equal(devView1.hasFcmToken, true);

  // Device acknowledges policy revision
  const ts2 = Math.floor(Date.now() / 1000);
  const ackRes = await workerDefault.fetch(new Request('https://owner.workers.dev/api/client/ack', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      deviceId: devId,
      installId: 'fcm-1',
      publicKeySpki: kDev.spkiB64,
      signature: kDev.sign(`${devId}:fcm-1:${ts2}:acknonce01`),
      timestampSec: ts2,
      nonce: 'acknonce01',
      eventType: 'BARCODE_PERMISSION_APPROVED',
      policyRevision: ov1.data.policyRevision,
      idToken: staff.tok
    })
  }), env);
  assert.equal(ackRes.status, 200);

  // UNREGISTERED response from FCM clears stale token cleanly
  nextFcmResponseMode = 'UNREGISTERED';
  const ovUnreg = await admin(env, '/api/admin/device/action', {
    method: 'POST',
    token: owner.tok,
    body: { deviceId: devId, action: 'REVOKE_DEVICE_ONLY', reason: 'Test UNREGISTERED cleanup' }
  });
  const devView2 = ovUnreg.data.devices.find(d => d.deviceId === devId);
  assert.equal(devView2.lastNotifyStatus, 'UNREGISTERED');
  assert.equal(devView2.hasFcmToken, false);
});

test('Security Fix 1: Commit before notify guarantees immediate device recheck sees NEW decision and async telemetry never overwrites newer decisions', async () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pkcs8Pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const { env } = makeEnv();
  env.FCM_SERVICE_ACCOUNT_JSON = JSON.stringify({
    project_id: 'aurem-test-proj',
    client_email: 'firebase-adminsdk@aurem-test-proj.iam.gserviceaccount.com',
    private_key: pkcs8Pem
  });

  const owner = registerToken('mindforge8953');
  const staff = registerToken('recheck_staff');
  const devId = '1'.repeat(64);
  const kDev = createKey();

  // Register device, approve it, and register its FCM token
  await authorize(env, { deviceId: devId, installId: 'cbn-1', key: kDev, idToken: staff.tok, deviceLabel: 'CBN Phone' });
  await admin(env, '/api/admin/device/action', { method: 'POST', token: owner.tok, body: { deviceId: devId, action: 'APPROVE' } });

  const tsReg = Math.floor(Date.now() / 1000);
  await workerDefault.fetch(new Request('https://owner.workers.dev/api/client/fcm-token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      deviceId: devId,
      installId: 'cbn-1',
      publicKeySpki: kDev.spkiB64,
      signature: kDev.sign(`${devId}:cbn-1:${tsReg}:cbnreg01`),
      timestampSec: tsReg,
      nonce: 'cbnreg01',
      fcmToken: 'fcm-cbn-token-1234567890',
      idToken: staff.tok
    })
  }), env);

  const observedRechecks = [];
  let triggerConcurrentRevokeOnApproveBarcode = false;

  env.__FCM_FETCH = async (url, init) => {
    if (url === 'https://oauth2.googleapis.com/token') {
      return new Response(JSON.stringify({ access_token: 'mock-access', expires_in: 3600 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    if (url.includes('/messages:send')) {
      const parsed = JSON.parse(init.body);
      const evt = parsed.message.data.eventType;
      const pushRev = Number(parsed.message.data.policyRevision);
      // Device IMMEDIATELY calls /api/client/authorize the instant FCM leaves the Worker:
      const immediateAuth = await authorize(env, {
        deviceId: devId,
        installId: 'cbn-1',
        key: kDev,
        idToken: staff.tok
      });
      observedRechecks.push({ evt, pushRev, authData: immediateAuth.data });

      // While APPROVE_BARCODE's slow FCM HTTP call is still in-flight, owner immediately issues REVOKE_BARCODE!
      if (triggerConcurrentRevokeOnApproveBarcode && evt === 'BARCODE_PERMISSION_APPROVED') {
        triggerConcurrentRevokeOnApproveBarcode = false;
        await admin(env, '/api/admin/barcode/action', {
          method: 'POST',
          token: owner.tok,
          body: {
            deviceId: devId,
            accountSub: staff.claims.sub,
            accountEmail: staff.claims.email,
            action: 'REVOKE_BARCODE',
            reason: 'Concurrent newer revocation'
          }
        });
      }

      return new Response(JSON.stringify({ name: `projects/aurem-test-proj/messages/${evt}-${pushRev}` }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    return new Response('{}', { status: 404 });
  };

  // 1. Revoke device: immediate recheck inside __FCM_FETCH MUST already see REVOKED & new revision
  await admin(env, '/api/admin/device/action', {
    method: 'POST',
    token: owner.tok,
    body: { deviceId: devId, action: 'REVOKE_DEVICE_ONLY', reason: 'Immediate commit test' }
  });
  const revCheck = observedRechecks.find(x => x.evt === 'REVOKE_DEVICE_ONLY');
  assert.ok(revCheck);
  assert.equal(revCheck.authData.decision, 'REVOKED');
  assert.equal(revCheck.authData.policyRevision, revCheck.pushRev);

  // 2. Restore device: immediate recheck inside __FCM_FETCH MUST already see ALLOW
  await admin(env, '/api/admin/device/action', {
    method: 'POST',
    token: owner.tok,
    body: { deviceId: devId, action: 'RESTORE_DEVICE_ONLY' }
  });
  const restCheck = observedRechecks.find(x => x.evt === 'RESTORE_DEVICE_ONLY');
  assert.ok(restCheck);
  assert.equal(restCheck.authData.decision, 'ALLOW');
  assert.equal(restCheck.authData.policyRevision, restCheck.pushRev);

  // 3. Global disable & enable: immediate recheck inside __FCM_FETCH sees GLOBAL_DISABLED then ALLOW
  const chal = await admin(env, '/api/admin/reauth-challenge', { method: 'POST', token: owner.tok, body: {} });
  await admin(env, '/api/admin/global', {
    method: 'POST',
    token: owner.tok,
    body: {
      action: 'DISABLE_ALL',
      confirmText: 'DISABLE ALL DEVICES',
      challengeId: chal.data.challengeId,
      reauthIdToken: registerToken('mindforge8953', { nonce: chal.data.nonce }).tok
    }
  });
  const gdCheck = observedRechecks.find(x => x.evt === 'GLOBAL_DISABLED');
  assert.ok(gdCheck);
  assert.equal(gdCheck.authData.decision, 'GLOBAL_DISABLED');

  await admin(env, '/api/admin/global', {
    method: 'POST',
    token: owner.tok,
    body: { action: 'ENABLE_ALL' }
  });
  const geCheck = observedRechecks.find(x => x.evt === 'GLOBAL_ENABLED');
  assert.ok(geCheck);
  assert.equal(geCheck.authData.decision, 'ALLOW');

  // 4. Concurrent newer decision during older in-flight FCM fetch:
  // APPROVE_BARCODE dispatches FCM -> while in flight, owner issues REVOKE_BARCODE ->
  // older APPROVE_BARCODE telemetry MUST NOT overwrite newer REVOKE_BARCODE decision or telemetry!
  triggerConcurrentRevokeOnApproveBarcode = true;
  await admin(env, '/api/admin/barcode/action', {
    method: 'POST',
    token: owner.tok,
    body: { deviceId: devId, accountSub: staff.claims.sub, accountEmail: staff.claims.email, action: 'APPROVE_BARCODE' }
  });
  const bcApproveCheck = observedRechecks.find(x => x.evt === 'BARCODE_PERMISSION_APPROVED');
  const bcRevokeCheck = observedRechecks.find(x => x.evt === 'BARCODE_PERMISSION_REVOKED');
  assert.ok(bcApproveCheck && bcRevokeCheck);
  assert.equal(bcApproveCheck.authData.barcodePermission.allowed, true);
  assert.equal(bcRevokeCheck.authData.barcodePermission.allowed, false);

  // Final persisted state MUST reflect the newer REVOKE_BARCODE (allowed: false), NEVER overwritten by earlier APPROVE_BARCODE!
  const finalAuth = await authorize(env, { deviceId: devId, installId: 'cbn-1', key: kDev, idToken: staff.tok });
  assert.equal(finalAuth.data.decision, 'ALLOW');
  assert.equal(finalAuth.data.barcodePermission.allowed, false);
  assert.equal(finalAuth.data.barcodePermission.status, 'REVOKED');
  assert.ok(finalAuth.data.policyRevision >= bcRevokeCheck.pushRev);

  const finalOv = await admin(env, '/api/admin/overview', { token: owner.tok });
  const finalDevView = finalOv.data.devices.find(d => d.deviceId === devId);
  assert.equal(finalDevView.lastNotifyEventType, 'BARCODE_PERMISSION_REVOKED');
});

test('Security Fix 2: Keystore-bound PENDING device registers FCM strictly for approval push without granting app/barcode access; REJECTED/REVOKED blocked', async () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pkcs8Pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const { env } = makeEnv();
  env.FCM_SERVICE_ACCOUNT_JSON = JSON.stringify({
    project_id: 'aurem-test-proj',
    client_email: 'firebase-adminsdk@aurem-test-proj.iam.gserviceaccount.com',
    private_key: pkcs8Pem
  });

  let pushApprovalAuthResult = null;
  env.__FCM_FETCH = async (url, init) => {
    if (url === 'https://oauth2.googleapis.com/token') {
      return new Response(JSON.stringify({ access_token: 'mock-access', expires_in: 3600 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    if (url.includes('/messages:send')) {
      const body = JSON.parse(init.body);
      if (body.message.data.eventType === 'APPROVE') {
        pushApprovalAuthResult = await authorize(env, {
          deviceId: pendingDevId,
          installId: 'pend-1',
          key: kPending,
          idToken: pendingStaff.tok
        });
      }
      return new Response(JSON.stringify({ name: 'projects/aurem-test-proj/messages/pend-ok' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    return new Response('{}', { status: 404 });
  };

  const owner = registerToken('mindforge8953');
  const pendingStaff = registerToken('pending_staff');
  const rejectedUser = registerToken('rejected_staff');
  const revokedUser = registerToken('revoked_staff');
  const wrongKey = createKey();

  const pendingDevId = '2'.repeat(64);
  const kPending = createKey();
  const rejectDevId = '3'.repeat(64);
  const kReject = createKey();
  const revokeDevId = '4'.repeat(64);
  const kRevoke = createKey();

  async function callRegisterFcm(deviceId, installId, key, idToken, fcmToken) {
    const ts = Math.floor(Date.now() / 1000);
    const nonce = crypto.randomBytes(6).toString('hex');
    const res = await workerDefault.fetch(new Request('https://owner.workers.dev/api/client/fcm-token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        deviceId,
        installId,
        publicKeySpki: key.spkiB64,
        signature: key.sign(`${deviceId}:${installId}:${ts}:${nonce}`),
        timestampSec: ts,
        nonce,
        fcmToken,
        idToken
      })
    }), env);
    return { status: res.status, data: await res.json() };
  }

  // 1. Register PENDING device -> stays PENDING
  const initPend = await authorize(env, { deviceId: pendingDevId, installId: 'pend-1', key: kPending, idToken: pendingStaff.tok, deviceLabel: 'Pending Counter' });
  assert.equal(initPend.data.decision, 'PENDING');
  assert.equal(Boolean(initPend.data.clientSessionToken), false);

  // Wrong Keystore key MUST NOT register FCM token
  const spoofAttempt = await callRegisterFcm(pendingDevId, 'pend-1', wrongKey, pendingStaff.tok, 'fcm-spoof-token-12345678');
  assert.equal(spoofAttempt.status, 403);

  // Keystore-bound PENDING device CAN register its FCM token cleanly
  const fcmPend = await callRegisterFcm(pendingDevId, 'pend-1', kPending, pendingStaff.tok, 'fcm-pending-token-1234567890');
  assert.equal(fcmPend.status, 200);
  assert.equal(fcmPend.data.ok, true);
  assert.equal(fcmPend.data.deviceStatus, 'PENDING');
  assert.equal(Boolean(fcmPend.data.clientSessionToken), false);

  // Registering FCM token grants ZERO app access and ZERO barcode permission while PENDING
  const stillPend = await authorize(env, { deviceId: pendingDevId, installId: 'pend-1', key: kPending, idToken: pendingStaff.tok });
  assert.equal(stillPend.data.decision, 'PENDING');
  assert.equal(stillPend.data.barcodePermission.allowed, false);
  assert.equal(Boolean(stillPend.data.clientSessionToken), false);
  const tsBcReq = Math.floor(Date.now() / 1000);
  const pendingBcReq = await workerDefault.fetch(new Request('https://owner.workers.dev/api/client/barcode/request', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      deviceId: pendingDevId,
      installId: 'pend-1',
      publicKeySpki: kPending.spkiB64,
      signature: kPending.sign(`${pendingDevId}:pend-1:${tsBcReq}:pendreq01`),
      timestampSec: tsBcReq,
      nonce: 'pendreq01',
      idToken: pendingStaff.tok
    })
  }), env);
  assert.equal(pendingBcReq.status, 403);

  // 2. Owner approves pending device -> Worker commits ALLOW first, dispatches FCM push, and device immediately unlocks!
  const approveOv = await admin(env, '/api/admin/device/action', {
    method: 'POST',
    token: owner.tok,
    body: { deviceId: pendingDevId, action: 'APPROVE' }
  });
  assert.equal(approveOv.status, 200);
  assert.ok(pushApprovalAuthResult);
  assert.equal(pushApprovalAuthResult.data.decision, 'ALLOW');
  assert.ok(pushApprovalAuthResult.data.clientSessionToken);
  const pendDevView = approveOv.data.devices.find(d => d.deviceId === pendingDevId);
  assert.equal(pendDevView.lastNotifyStatus, 'ACCEPTED_BY_FIREBASE');

  // 3. REJECTED and REVOKED devices MUST NOT register FCM tokens or gain any access
  await authorize(env, { deviceId: rejectDevId, installId: 'rej-1', key: kReject, idToken: rejectedUser.tok });
  await admin(env, '/api/admin/device/action', { method: 'POST', token: owner.tok, body: { deviceId: rejectDevId, action: 'REJECT' } });
  const rejFcm = await callRegisterFcm(rejectDevId, 'rej-1', kReject, rejectedUser.tok, 'fcm-rejected-token-1234567890');
  assert.equal(rejFcm.status, 403);
  assert.equal(rejFcm.data.decision, 'REJECTED');
  assert.equal((await authorize(env, { deviceId: rejectDevId, installId: 'rej-1', key: kReject, idToken: rejectedUser.tok })).data.decision, 'REJECTED');

  await authorize(env, { deviceId: revokeDevId, installId: 'rev-1', key: kRevoke, idToken: revokedUser.tok });
  await admin(env, '/api/admin/device/action', { method: 'POST', token: owner.tok, body: { deviceId: revokeDevId, action: 'APPROVE' } });
  await admin(env, '/api/admin/device/action', { method: 'POST', token: owner.tok, body: { deviceId: revokeDevId, action: 'REVOKE_DEVICE_ONLY' } });
  const revFcm = await callRegisterFcm(revokeDevId, 'rev-1', kRevoke, revokedUser.tok, 'fcm-revoked-token-1234567890');
  assert.equal(revFcm.status, 403);
  assert.equal(revFcm.data.decision, 'REVOKED');
  assert.equal((await authorize(env, { deviceId: revokeDevId, installId: 'rev-1', key: kRevoke, idToken: revokedUser.tok })).data.decision, 'REVOKED');
});



