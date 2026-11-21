import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import workerDefault, { AuremOwnerControlDO } from './worker.js';
import { renderOverview } from '../owner-dashboard/app.js';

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

async function authorize(env, { deviceId, installId, key, idToken, deviceLabel = 'Phone' }) {
  const ts = Math.floor(Date.now() / 1000);
  const nonce = crypto.randomBytes(8).toString('hex');
  const sig = key.sign(`${deviceId}:${installId}:${ts}:${nonce}`);
  const res = await workerDefault.fetch(new Request('https://owner.workers.dev/api/client/authorize', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      deviceId, installId, publicKeySpki: key.spkiB64, signature: sig,
      timestampSec: ts, nonce, deviceLabel, appVersion: '4.1.2', trigger: 'test', idToken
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
    'globalPill', 'globalMetaText', 'cntTotal', 'cntApproved', 'cntPending', 'cntDisabled', 'cntRestricted',
    'policyRevisionTag', 'pendingTag', 'approvedTag', 'disabledTag', 'restrictedAccountsTag',
    'pendingList', 'approvedList', 'disabledList', 'restrictedAccountsList',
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
