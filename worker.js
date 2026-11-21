/**
 * AUREM Owner Control — Independent Cloudflare Worker + Durable Object
 * Completely separate from AUREM's existing AI Cloudflare Worker (/cloudflare/worker.js).
 */

const DEFAULT_ALLOWED_CLIENT_IDS = [
  '119004603451-bnmu5tolkta41d5fgas0geueekpmf8bj.apps.googleusercontent.com'
];

const DEFAULT_OWNER_EMAILS = ['mindforge8953@gmail.com'];
const MAX_CLOCK_SKEW_SEC = 300;
const MAX_SENSITIVE_TOKEN_AGE_SEC = 300;
const MAX_HISTORY_ITEMS = 500;
const NONCE_TTL_MS = 10 * 60 * 1000;

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowedOrigins = String(env.DASHBOARD_ALLOWED_ORIGINS || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  const headers = {
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin'
  };
  if (allowedOrigins.length > 0) {
    if (origin && allowedOrigins.includes(origin)) {
      headers['Access-Control-Allow-Origin'] = origin;
    }
  } else {
    headers['Access-Control-Allow-Origin'] = origin || '*';
  }
  return headers;
}

function isOriginAllowedForBrowser(request, env) {
  const origin = request.headers.get('Origin') || '';
  if (!origin) return true;
  const allowedOrigins = String(env.DASHBOARD_ALLOWED_ORIGINS || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  if (!allowedOrigins.length) return true;
  return allowedOrigins.includes(origin);
}

function jsonResponse(data, status, request, env) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...corsHeaders(request, env)
    }
  });
}

function base64ToUint8Array(b64) {
  const norm = String(b64 || '').replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  const pad = norm.length % 4 ? norm + '='.repeat(4 - (norm.length % 4)) : norm;
  const bin = atob(pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Converts Android Keystore ASN.1 DER ECDSA P-256 signature to 64-byte IEEE P1363 (r || s)
 * expected by WebCrypto subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }).
 * Also accepts already-raw 64-byte P1363 signatures cleanly.
 */
export function ecdsaDerToP1363(sigBytes) {
  if (!(sigBytes instanceof Uint8Array)) throw new Error('Signature bytes required');
  if (sigBytes.length === 64) return sigBytes;
  if (sigBytes.length < 8 || sigBytes[0] !== 0x30) {
    throw new Error('Unsupported ECDSA signature encoding');
  }
  let offset = 2;
  if (sigBytes[1] & 0x80) {
    const lenBytes = sigBytes[1] & 0x7f;
    offset = 2 + lenBytes;
  }
  if (sigBytes[offset] !== 0x02) throw new Error('Invalid DER ECDSA r tag');
  const rLen = sigBytes[offset + 1];
  const rStart = offset + 2;
  const rBytes = sigBytes.subarray(rStart, rStart + rLen);
  const sTagIdx = rStart + rLen;
  if (sigBytes[sTagIdx] !== 0x02) throw new Error('Invalid DER ECDSA s tag');
  const sLen = sigBytes[sTagIdx + 1];
  const sStart = sTagIdx + 2;
  const sBytes = sigBytes.subarray(sStart, sStart + sLen);

  const out = new Uint8Array(64);
  const copyComponent = (src, destOffset) => {
    let clean = src;
    while (clean.length > 32 && clean[0] === 0x00) clean = clean.subarray(1);
    if (clean.length > 32) throw new Error('ECDSA integer component exceeds 32 bytes');
    out.set(clean, destOffset + (32 - clean.length));
  };
  copyComponent(rBytes, 0);
  copyComponent(sBytes, 32);
  return out;
}

export async function verifyDeviceEcdsaSignature(spkiBase64, signatureBase64, payloadText) {
  if (!spkiBase64 || !signatureBase64 || !payloadText) return false;
  try {
    const spkiBytes = base64ToUint8Array(spkiBase64);
    const sigRaw = base64ToUint8Array(signatureBase64);
    const sigP1363 = ecdsaDerToP1363(sigRaw);
    const key = await crypto.subtle.importKey(
      'spki',
      spkiBytes,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const messageBytes = new TextEncoder().encode(payloadText);
    return await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      sigP1363,
      messageBytes
    );
  } catch {
    return false;
  }
}

export async function verifyGoogleIdToken(idToken, env, fetchImpl = fetch) {
  const token = String(idToken || '').trim();
  if (!token) throw Object.assign(new Error('Missing Google ID token'), { httpStatus: 401 });

  const url = `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(token)}`;
  const res = await fetchImpl(url, { method: 'GET' });
  if (!res.ok) {
    throw Object.assign(new Error('Invalid or expired Google ID token'), { httpStatus: 401 });
  }
  const claims = await res.json();
  const allowedClientIds = String(env?.ALLOWED_CLIENT_IDS || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  const clientPool = allowedClientIds.length ? allowedClientIds : DEFAULT_ALLOWED_CLIENT_IDS;
  if (!clientPool.includes(String(claims.aud || ''))) {
    throw Object.assign(new Error('Google token audience mismatch'), { httpStatus: 401 });
  }
  const iss = String(claims.iss || '');
  if (iss !== 'https://accounts.google.com' && iss !== 'accounts.google.com') {
    throw Object.assign(new Error('Google token issuer invalid'), { httpStatus: 401 });
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const exp = Number(claims.exp || 0);
  if (!exp || exp <= nowSec) {
    throw Object.assign(new Error('Google ID token expired'), { httpStatus: 401 });
  }
  const emailVerified = claims.email_verified === true || claims.email_verified === 'true';
  if (!emailVerified || !claims.email || !claims.sub) {
    throw Object.assign(new Error('Google account email is not verified'), { httpStatus: 403 });
  }
  return {
    sub: String(claims.sub),
    email: String(claims.email).trim().toLowerCase(),
    name: String(claims.name || ''),
    nonce: String(claims.nonce || ''),
    iat: Number(claims.iat || 0),
    authTime: Number(claims.auth_time || claims.iat || 0),
    exp
  };
}

export function isConfiguredOwner(identity, env) {
  const subs = String(env?.OWNER_SUBS || '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  const envEmails = String(env?.OWNER_EMAILS || '')
    .split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean);
  const emails = envEmails.length ? envEmails : DEFAULT_OWNER_EMAILS;

  if (!subs.length && !emails.length) return false;
  if (subs.length && subs.includes(identity.sub)) return true;
  if (emails.includes(identity.email.toLowerCase())) return true;
  return false;
}

export function assertRecentReauth(identity, maxAgeSec = MAX_SENSITIVE_TOKEN_AGE_SEC) {
  const nowSec = Math.floor(Date.now() / 1000);
  const authAt = Number(identity.authTime || identity.iat || 0);
  if (!authAt || (nowSec - authAt) > maxAgeSec) {
    throw Object.assign(
      new Error('Fresh Google Sign-In required for global disable (sign in again within last 5 minutes).'),
      { httpStatus: 403, code: 'REAUTH_REQUIRED' }
    );
  }
}

export class AuremOwnerControlDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.recentNonces = new Map();
    this.recentBlockedHistory = new Map();
  }

  wasDeviceApprovedInHistory(history, rec) {
    if (!Array.isArray(history) || !rec) return false;
    const shortId = String(rec.deviceIdShort || String(rec.deviceId || '').slice(0, 12)).trim();
    if (!shortId) return false;
    return history.some(evt =>
      evt &&
      evt.deviceIdShort === shortId &&
      (
        evt.type === 'DEVICE_APPROVED' ||
        evt.type === 'REINSTALL_REAPPROVAL_REQUIRED' ||
        evt.type === 'DEVICE_REVOKED_CASCADE' ||
        evt.type === 'DEVICE_RESTORED_ONLY' ||
        evt.type === 'DEVICE_RESTORED_CASCADE'
      )
    );
  }

  hasPriorApproval(rec, history = []) {
    if (!rec || typeof rec !== 'object') return false;
    const status = String(rec.status || '').toUpperCase();
    if (status === 'APPROVED') return true;
    if (rec.wasEverApproved === true) return true;
    if (Boolean(rec.lastSuccessfulAuthAt)) return true;
    return this.wasDeviceApprovedInHistory(history, rec);
  }

  async loadData() {
    const stored = await this.state.storage.get('control_state');
    if (stored && typeof stored === 'object') {
      const devices = stored.devices && typeof stored.devices === 'object' ? stored.devices : {};
      const history = Array.isArray(stored.history) ? stored.history : [];
      for (const rec of Object.values(devices)) {
        if (!rec || typeof rec !== 'object') continue;
        const status = String(rec.status || '').toUpperCase();
        const priorApproved = this.hasPriorApproval(rec, history);
        if (priorApproved) {
          rec.wasEverApproved = true;
        }
        if (!priorApproved) {
          // Never-approved PENDING, REJECTED, or uncertain legacy records MUST never hold verified linkedAccounts
          if (!rec.lastAttemptAccount && Array.isArray(rec.accounts) && rec.accounts.length) {
            const firstLegacy = rec.accounts.find(a => a && (a.email || a.sub));
            if (firstLegacy) {
              rec.lastAttemptAccount = {
                sub: String(firstLegacy.sub || ''),
                email: String(firstLegacy.email || '').trim().toLowerCase(),
                name: String(firstLegacy.name || ''),
                at: firstLegacy.lastUsedAt || firstLegacy.firstUsedAt || rec.lastSeenAt || rec.firstSeenAt || ''
              };
            }
          }
          rec.linkedAccounts = [];
        } else if (!Array.isArray(rec.linkedAccounts)) {
          // Previously approved device migrating from legacy `accounts` array preserves verified accounts
          rec.linkedAccounts = Array.isArray(rec.accounts)
            ? rec.accounts.filter(a => a && a.sub && a.email).map(a => ({
                sub: String(a.sub),
                email: String(a.email).trim().toLowerCase(),
                name: String(a.name || ''),
                firstUsedAt: a.firstUsedAt || a.lastUsedAt || rec.firstSeenAt || '',
                lastUsedAt: a.lastUsedAt || ''
              }))
            : [];
        } else if (!status) {
          rec.linkedAccounts = [];
        }
      }
      const nowMs = Date.now();
      const rawChallenges = stored.reauthChallenges && typeof stored.reauthChallenges === 'object' ? stored.reauthChallenges : {};
      const reauthChallenges = {};
      for (const [cid, ch] of Object.entries(rawChallenges)) {
        if (ch && Number(ch.expiresAtMs || 0) > nowMs) {
          reauthChallenges[cid] = ch;
        }
      }
      return {
        globalDisabled: !!stored.globalDisabled,
        globalUpdatedAt: stored.globalUpdatedAt || null,
        globalReason: stored.globalReason || '',
        policyRevision: Math.max(1, Number(stored.policyRevision || 1)),
        devices,
        restrictedAccounts: stored.restrictedAccounts && typeof stored.restrictedAccounts === 'object' ? stored.restrictedAccounts : {},
        reauthChallenges,
        history
      };
    }
    return {
      globalDisabled: false,
      globalUpdatedAt: null,
      globalReason: '',
      policyRevision: 1,
      devices: {},
      restrictedAccounts: {},
      reauthChallenges: {},
      history: []
    };
  }

  async saveData(data) {
    if (data.history.length > MAX_HISTORY_ITEMS) {
      data.history = data.history.slice(0, MAX_HISTORY_ITEMS);
    }
    await this.state.storage.put('control_state', data);
  }

  bumpRevision(data) {
    data.policyRevision = Math.max(1, Number(data.policyRevision || 1)) + 1;
    return data.policyRevision;
  }

  recordHistory(data, entry) {
    data.history.unshift({
      id: `evt-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`,
      at: new Date().toISOString(),
      ...entry
    });
  }

  pruneNonces(nowMs) {
    for (const [k, exp] of this.recentNonces.entries()) {
      if (exp <= nowMs) this.recentNonces.delete(k);
    }
  }

  findRestrictionSources(data, sub, email) {
    const cleanSub = String(sub || '').trim();
    const cleanEmail = String(email || '').trim().toLowerCase();
    const sources = [];
    const seen = new Set();
    const addFrom = entry => {
      if (!entry || !Array.isArray(entry.sources)) return;
      for (const s of entry.sources) {
        if (!s || !s.id || seen.has(s.id)) continue;
        seen.add(s.id);
        sources.push(s);
      }
    };
    if (cleanSub && data.restrictedAccounts[cleanSub]) {
      addFrom(data.restrictedAccounts[cleanSub]);
    }
    if (cleanEmail && data.restrictedAccounts[`email:${cleanEmail}`]) {
      addFrom(data.restrictedAccounts[`email:${cleanEmail}`]);
    }
    for (const entry of Object.values(data.restrictedAccounts)) {
      if (!entry || typeof entry !== 'object') continue;
      if (cleanSub && entry.sub === cleanSub) addFrom(entry);
      else if (cleanEmail && !entry.sub && String(entry.email || '').toLowerCase() === cleanEmail) addFrom(entry);
    }
    return sources;
  }

  addAccountRestrictionSource(data, { sub = '', email = '', source }) {
    const cleanSub = String(sub || '').trim();
    const cleanEmail = String(email || '').trim().toLowerCase();
    const key = cleanSub || (cleanEmail ? `email:${cleanEmail}` : '');
    if (!key || !source?.id) return false;
    let entry = data.restrictedAccounts[key];
    // Migrate pre-emptive email-only restriction onto immutable Google sub once verified
    if (cleanSub && cleanEmail && data.restrictedAccounts[`email:${cleanEmail}`]) {
      const legacyEmailEntry = data.restrictedAccounts[`email:${cleanEmail}`];
      if (!entry) {
        entry = {
          sub: cleanSub,
          email: cleanEmail,
          updatedAt: source.at,
          sources: Array.isArray(legacyEmailEntry.sources) ? [...legacyEmailEntry.sources] : []
        };
      } else if (Array.isArray(legacyEmailEntry.sources)) {
        for (const s of legacyEmailEntry.sources) {
          if (s?.id && !entry.sources.some(x => x.id === s.id)) entry.sources.push(s);
        }
      }
      delete data.restrictedAccounts[`email:${cleanEmail}`];
    }
    if (!entry) {
      entry = {
        sub: cleanSub,
        email: cleanEmail,
        updatedAt: source.at,
        sources: []
      };
    }
    if (cleanSub) entry.sub = cleanSub;
    if (cleanEmail) entry.email = cleanEmail;
    entry.updatedAt = source.at;
    const idx = entry.sources.findIndex(s => s.id === source.id);
    if (idx >= 0) entry.sources[idx] = source;
    else entry.sources.push(source);
    data.restrictedAccounts[key] = entry;
    return true;
  }

  resolveSubForEmail(data, email) {
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail) return '';
    for (const entry of Object.values(data.restrictedAccounts || {})) {
      if (entry?.sub && String(entry.email || '').toLowerCase() === cleanEmail) return String(entry.sub);
    }
    for (const dev of Object.values(data.devices || {})) {
      for (const acc of dev?.linkedAccounts || []) {
        if (acc?.sub && String(acc.email || '').toLowerCase() === cleanEmail) return String(acc.sub);
      }
      if (dev?.lastAttemptAccount?.sub && String(dev.lastAttemptAccount.email || '').toLowerCase() === cleanEmail) {
        return String(dev.lastAttemptAccount.sub);
      }
    }
    return '';
  }

  upsertLinkedAccount(rec, verifiedAccount, nowIso) {
    if (!rec || !verifiedAccount?.sub || !verifiedAccount?.email) return;
    if (!Array.isArray(rec.linkedAccounts)) rec.linkedAccounts = [];
    const sub = String(verifiedAccount.sub).trim();
    const email = String(verifiedAccount.email).trim().toLowerCase();
    const name = String(verifiedAccount.name || '');
    const existing = rec.linkedAccounts.find(a => a.sub === sub || (!a.sub && a.email === email));
    if (existing) {
      existing.sub = sub;
      existing.email = email;
      if (name) existing.name = name;
      existing.lastUsedAt = nowIso;
      if (!existing.firstUsedAt) existing.firstUsedAt = nowIso;
    } else {
      rec.linkedAccounts.push({
        sub,
        email,
        name,
        firstUsedAt: nowIso,
        lastUsedAt: nowIso
      });
    }
    rec.accounts = rec.linkedAccounts;
  }

  sanitizeDeviceView(d, history = []) {
    const priorApproved = this.hasPriorApproval(d, history);
    const linked = (priorApproved && Array.isArray(d.linkedAccounts)) ? d.linkedAccounts : [];
    return {
      deviceId: d.deviceId,
      deviceIdShort: d.deviceIdShort,
      label: d.label || 'Android Device',
      status: d.status,
      wasEverApproved: priorApproved,
      statusReason: d.statusReason || '',
      lastInstallId: d.lastInstallId || '',
      installCount: Array.isArray(d.installIds) ? d.installIds.length : 0,
      linkedAccounts: linked,
      accounts: linked,
      lastAttemptAccount: d.lastAttemptAccount || null,
      firstSeenAt: d.firstSeenAt,
      lastSeenAt: d.lastSeenAt,
      lastSuccessfulAuthAt: d.lastSuccessfulAuthAt || null,
      updatedAt: d.updatedAt,
      lastAppVersion: d.lastAppVersion || '',
      lastTrigger: d.lastTrigger || ''
    };
  }

  sanitizeRestrictedAccountView(key, entry) {
    return {
      key,
      sub: entry.sub || '',
      email: entry.email || '',
      updatedAt: entry.updatedAt || '',
      sources: Array.isArray(entry.sources) ? entry.sources : []
    };
  }

  async handleAuthorize(body, meta = {}) {
    const verifiedAccount = meta?.verifiedAccount;
    if (!verifiedAccount?.sub || !verifiedAccount?.email) {
      return {
        status: 401,
        payload: {
          decision: 'AUTH_REQUIRED',
          reason: 'GOOGLE_SIGN_IN_REQUIRED',
          message: 'Verified Google Sign-In required.'
        }
      };
    }

    const deviceId = String(body?.deviceId || '').trim();
    const installId = String(body?.installId || '').trim();
    const publicKeySpki = String(body?.publicKeySpki || '').trim();
    const signature = String(body?.signature || '').trim();
    const nonce = String(body?.nonce || '').trim();
    const timestampSec = Number(body?.timestampSec || 0);
    const deviceLabel = String(body?.deviceLabel || 'Android Device').slice(0, 80);
    const appVersion = String(body?.appVersion || '').slice(0, 32);
    const trigger = String(body?.trigger || 'startup').slice(0, 32);
    const accountEmail = String(verifiedAccount.email).trim().toLowerCase();
    const accountSub = String(verifiedAccount.sub).trim();
    const accountName = String(verifiedAccount.name || '');

    if (!/^[a-fA-F0-9]{32,128}$/.test(deviceId) || !installId || installId.length > 80) {
      return { status: 400, payload: { decision: 'REVOKED', reason: 'INVALID_DEVICE_IDENTITY' } };
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (!timestampSec || Math.abs(nowSec - timestampSec) > MAX_CLOCK_SKEW_SEC) {
      return { status: 401, payload: { decision: 'REVOKED', reason: 'STALE_TIMESTAMP' } };
    }
    if (!nonce || nonce.length < 8) {
      return { status: 400, payload: { decision: 'REVOKED', reason: 'MISSING_NONCE' } };
    }
    const nowMs = Date.now();
    this.pruneNonces(nowMs);
    const nonceKey = `${deviceId}:${nonce}`;
    if (this.recentNonces.has(nonceKey)) {
      const dataForReplay = await this.loadData();
      this.recordHistory(dataForReplay, {
        type: 'AUTH_REPLAY_REJECTED',
        deviceIdShort: deviceId.slice(0, 12),
        deviceLabel,
        accountEmail,
        detail: 'Duplicate authorization request nonce rejected'
      });
      await this.saveData(dataForReplay);
      return { status: 409, payload: { decision: 'REVOKED', reason: 'REPLAY_DETECTED' } };
    }
    this.recentNonces.set(nonceKey, nowMs + NONCE_TTL_MS);

    const signedString = `${deviceId}:${installId}:${timestampSec}:${nonce}`;
    const data = await this.loadData();
    const nowIso = new Date(nowMs).toISOString();
    let rec = data.devices[deviceId];

    if (!rec) {
      const sigOk = await verifyDeviceEcdsaSignature(publicKeySpki, signature, signedString);
      if (!sigOk) {
        this.recordHistory(data, {
          type: 'SIGNATURE_FAILED',
          deviceIdShort: deviceId.slice(0, 12),
          accountEmail,
          detail: `Invalid registration ECDSA signature (${deviceLabel})`
        });
        await this.saveData(data);
        return { status: 401, payload: { decision: 'REVOKED', reason: 'INVALID_SIGNATURE' } };
      }
      rec = {
        deviceId,
        deviceIdShort: deviceId.slice(0, 12),
        label: deviceLabel,
        publicKeySpki,
        status: 'PENDING',
        statusReason: 'Awaiting owner approval',
        installIds: [installId],
        lastInstallId: installId,
        // Pending/rejected devices do NOT attach accounts to linkedAccounts until APPROVED
        wasEverApproved: false,
        linkedAccounts: [],
        accounts: [],
        lastAttemptAccount: { sub: accountSub, email: accountEmail, name: accountName, at: nowIso },
        firstSeenAt: nowIso,
        lastSeenAt: nowIso,
        lastSuccessfulAuthAt: null,
        updatedAt: nowIso,
        lastAppVersion: appVersion,
        lastTrigger: trigger
      };
      data.devices[deviceId] = rec;
      this.recordHistory(data, {
        type: 'NEW_DEVICE_PENDING',
        deviceIdShort: rec.deviceIdShort,
        deviceLabel: rec.label,
        accountEmail,
        detail: 'First-time verified device registration awaiting owner approval'
      });
    } else {
      const sameKey = rec.publicKeySpki === publicKeySpki;
      const sigOk = await verifyDeviceEcdsaSignature(
        sameKey ? rec.publicKeySpki : publicKeySpki,
        signature,
        signedString
      );
      if (!sigOk) {
        this.recordHistory(data, {
          type: 'SIGNATURE_FAILED',
          deviceIdShort: rec.deviceIdShort,
          deviceLabel: rec.label,
          accountEmail,
          detail: 'Device challenge signature mismatch'
        });
        await this.saveData(data);
        return { status: 401, payload: { decision: 'REVOKED', reason: 'INVALID_SIGNATURE' } };
      }

      if (!Array.isArray(rec.installIds)) rec.installIds = [];
      if (!rec.installIds.includes(installId)) rec.installIds.push(installId);
      rec.lastInstallId = installId;
      rec.lastSeenAt = nowIso;
      if (deviceLabel) rec.label = deviceLabel;
      if (appVersion) rec.lastAppVersion = appVersion;
      rec.lastTrigger = trigger;
      rec.lastAttemptAccount = { sub: accountSub, email: accountEmail, name: accountName, at: nowIso };

      // Reinstall bypass defense:
      // 1) DISABLED or REJECTED devices ALWAYS stay revoked even if public key / installId / Google account changed.
      // 2) APPROVED devices whose public key changed (uninstall + Keystore reset) return to PENDING for owner re-approval.
      if (!sameKey && rec.status === 'APPROVED') {
        rec.wasEverApproved = true;
        rec.publicKeySpki = publicKeySpki;
        rec.status = 'PENDING';
        rec.statusReason = 'Reinstall detected (new Keystore key) — owner re-approval required';
        rec.updatedAt = nowIso;
        this.recordHistory(data, {
          type: 'REINSTALL_REAPPROVAL_REQUIRED',
          deviceIdShort: rec.deviceIdShort,
          deviceLabel: rec.label,
          accountEmail,
          detail: 'Device reinstalled with new Keystore key; moved to PENDING (historical verified accounts retained, no automatic restriction applied)'
        });
      }

      // Only record new verified accounts into linkedAccounts while device is APPROVED
      if (rec.status === 'APPROVED') {
        rec.wasEverApproved = true;
        this.upsertLinkedAccount(rec, verifiedAccount, nowIso);
      }
    }

    // Migrate any pre-emptive email-only restriction onto immutable Google sub upon verification
    const emailPreKey = `email:${accountEmail}`;
    if (data.restrictedAccounts[emailPreKey]) {
      const legacy = data.restrictedAccounts[emailPreKey];
      for (const s of legacy.sources || []) {
        this.addAccountRestrictionSource(data, { sub: accountSub, email: accountEmail, source: s });
      }
      delete data.restrictedAccounts[emailPreKey];
    }

    const activeAccountRestrictions = this.findRestrictionSources(data, accountSub, accountEmail);

    // Decision precedence:
    // 1. globalDisabled -> GLOBAL_DISABLED
    // 2. Device DISABLED/REJECTED -> REVOKED
    // 3. Device PENDING -> PENDING
    // 4. Restricted Google account -> ACCOUNT_RESTRICTED
    // 5. Device APPROVED & account unrestricted -> ALLOW
    let decision = 'PENDING';
    let reason = rec.statusReason || 'Pending owner approval';
    if (data.globalDisabled) {
      decision = 'GLOBAL_DISABLED';
      reason = data.globalReason || 'All AUREM devices temporarily disabled by owner';
    } else if (rec.status === 'DISABLED' || rec.status === 'REJECTED') {
      decision = 'REVOKED';
      reason = rec.statusReason || 'Device disabled by owner';
    } else if (rec.status === 'PENDING') {
      decision = 'PENDING';
      reason = rec.statusReason || 'Awaiting owner approval';
    } else if (activeAccountRestrictions.length > 0) {
      decision = 'ACCOUNT_RESTRICTED';
      const primary = activeAccountRestrictions[0];
      reason = primary?.reason || `Google account ${accountEmail} restricted by owner`;
    } else if (rec.status === 'APPROVED') {
      decision = 'ALLOW';
      reason = 'Device & Google account authorized';
      rec.lastSuccessfulAuthAt = nowIso;
    }

    if (decision === 'REVOKED' || decision === 'ACCOUNT_RESTRICTED' || decision === 'GLOBAL_DISABLED') {
      const throttleKey = `${rec.deviceId}:${decision}:${accountSub}`;
      const lastLogged = Number(this.recentBlockedHistory.get(throttleKey) || 0);
      if (!lastLogged || (nowMs - lastLogged) > 5 * 60 * 1000) {
        this.recentBlockedHistory.set(throttleKey, nowMs);
        this.recordHistory(data, {
          type: 'AUTHORIZATION_DENIED',
          deviceIdShort: rec.deviceIdShort,
          deviceLabel: rec.label,
          accountEmail,
          detail: `${decision}: ${reason}`
        });
      }
    }

    await this.saveData(data);

    return {
      status: 200,
      payload: {
        decision,
        reason,
        globalDisabled: data.globalDisabled,
        policyRevision: data.policyRevision,
        deviceStatus: rec.status,
        deviceIdShort: rec.deviceIdShort,
        accountEmail,
        accountSub,
        restrictionCount: activeAccountRestrictions.length,
        checkedAt: nowMs
      }
    };
  }

  async handleAdminOverview() {
    const data = await this.loadData();
    const devices = Object.values(data.devices)
      .map(d => this.sanitizeDeviceView(d, data.history))
      .sort((a, b) => String(b.lastSeenAt || '').localeCompare(String(a.lastSeenAt || '')));
    const restrictedAccounts = Object.entries(data.restrictedAccounts || {})
      .map(([key, entry]) => this.sanitizeRestrictedAccountView(key, entry))
      .filter(entry => entry.sources.length > 0)
      .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    return {
      status: 200,
      payload: {
        globalDisabled: data.globalDisabled,
        globalUpdatedAt: data.globalUpdatedAt,
        globalReason: data.globalReason,
        policyRevision: data.policyRevision,
        counts: {
          total: devices.length,
          approved: devices.filter(d => d.status === 'APPROVED').length,
          pending: devices.filter(d => d.status === 'PENDING').length,
          disabled: devices.filter(d => d.status === 'DISABLED' || d.status === 'REJECTED').length,
          restrictedAccounts: restrictedAccounts.length
        },
        devices,
        restrictedAccounts,
        history: data.history.slice(0, 150)
      }
    };
  }

  async handleAdminHistory(typeFilter = '') {
    const data = await this.loadData();
    const filter = String(typeFilter || '').trim().toUpperCase();
    const list = filter
      ? data.history.filter(h => String(h.type || '').toUpperCase().includes(filter))
      : data.history;
    return {
      status: 200,
      payload: {
        policyRevision: data.policyRevision,
        total: list.length,
        history: list.slice(0, MAX_HISTORY_ITEMS)
      }
    };
  }

  async handleCreateReauthChallenge(owner) {
    const data = await this.loadData();
    const nowMs = Date.now();
    const issuedAtSec = Math.floor(nowMs / 1000);
    const bytes = new Uint8Array(18);
    crypto.getRandomValues(bytes);
    const hex = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
    const challengeId = `reauth-${hex.slice(0, 16)}`;
    const nonce = `aurem-${hex.slice(16)}`;
    data.reauthChallenges = data.reauthChallenges || {};
    data.reauthChallenges[challengeId] = {
      nonce,
      ownerSub: owner.sub,
      ownerEmail: owner.email,
      issuedAtSec,
      expiresAtMs: nowMs + 180 * 1000
    };
    await this.saveData(data);
    return {
      status: 200,
      payload: {
        challengeId,
        nonce,
        expiresInSec: 180
      }
    };
  }

  async handleAdminGlobal(body, owner, reauthIdentity = null) {
    const action = String(body?.action || '').toUpperCase();
    const reason = String(body?.reason || '').trim().slice(0, 140);
    const confirmText = String(body?.confirmText || '').trim();
    const data = await this.loadData();
    const nowIso = new Date().toISOString();

    if (action === 'DISABLE_ALL') {
      if (confirmText !== 'DISABLE ALL DEVICES') {
        return {
          status: 400,
          payload: { error: 'Type exact confirmation text "DISABLE ALL DEVICES" to disable all installations.' }
        };
      }
      const challengeId = String(body?.challengeId || '').trim();
      const challenge = challengeId && data.reauthChallenges ? data.reauthChallenges[challengeId] : null;
      if (challengeId && data.reauthChallenges) {
        delete data.reauthChallenges[challengeId];
      }
      if (!challenge || challenge.ownerSub !== owner.sub || Number(challenge.expiresAtMs || 0) < Date.now()) {
        await this.saveData(data);
        return {
          status: 403,
          payload: {
            code: 'REAUTH_REQUIRED',
            error: 'Fresh interactive Google Sign-In challenge expired or missing. Complete fresh Google confirmation inside Disable All Devices.'
          }
        };
      }
      if (!reauthIdentity || reauthIdentity.sub !== owner.sub) {
        await this.saveData(data);
        return {
          status: 403,
          payload: {
            code: 'REAUTH_REQUIRED',
            error: 'Fresh interactive Google Sign-In must match the authorized owner account.'
          }
        };
      }
      if (!Number(reauthIdentity.iat || 0) || Number(reauthIdentity.iat || 0) < Number(challenge.issuedAtSec || 0) - 10) {
        await this.saveData(data);
        return {
          status: 403,
          payload: {
            code: 'REAUTH_REQUIRED',
            error: 'Submitted Google token was issued before the Disable All challenge window. Sign in interactively inside the dialog.'
          }
        };
      }
      const tokenNonce = String(reauthIdentity.nonce || '').trim();
      if (!tokenNonce || tokenNonce !== challenge.nonce) {
        await this.saveData(data);
        return {
          status: 403,
          payload: {
            code: 'REAUTH_REQUIRED',
            error: !tokenNonce
              ? 'Google reauthentication token is missing the signed challenge nonce. Fresh challenge-bound confirmation is required.'
              : 'Google reauthentication nonce mismatch. Request a fresh confirmation dialog and try again.'
          }
        };
      }

      data.globalDisabled = true;
      data.globalUpdatedAt = nowIso;
      data.globalReason = reason || 'Disabled globally by owner';
      this.bumpRevision(data);
      this.recordHistory(data, {
        type: 'GLOBAL_DISABLED',
        actorEmail: owner.email,
        detail: data.globalReason
      });
    } else if (action === 'ENABLE_ALL') {
      data.globalDisabled = false;
      data.globalUpdatedAt = nowIso;
      data.globalReason = reason || 'Enabled globally by owner';
      this.bumpRevision(data);
      this.recordHistory(data, {
        type: 'GLOBAL_ENABLED',
        actorEmail: owner.email,
        detail: data.globalReason
      });
    } else {
      return { status: 400, payload: { error: 'Unknown global action' } };
    }

    await this.saveData(data);
    return await this.handleAdminOverview();
  }

  async handleAdminDeviceAction(body, owner) {
    const deviceId = String(body?.deviceId || '').trim();
    const rawAction = String(body?.action || '').toUpperCase();
    const reason = String(body?.reason || '').trim().slice(0, 140);
    const data = await this.loadData();
    const rec = data.devices[deviceId];
    if (!rec) {
      return { status: 404, payload: { error: 'Device not found' } };
    }
    const nowIso = new Date().toISOString();
    const actionMap = {
      APPROVE: 'APPROVE',
      REJECT: 'REJECT',
      REVOKE_CASCADE: 'REVOKE_CASCADE',
      REVOKE_DEVICE_ONLY: 'REVOKE_DEVICE_ONLY',
      DISABLE: 'REVOKE_DEVICE_ONLY',
      RESTORE_DEVICE_ONLY: 'RESTORE_DEVICE_ONLY',
      ENABLE: 'RESTORE_DEVICE_ONLY',
      RESTORE_CASCADE: 'RESTORE_CASCADE'
    };
    const action = actionMap[rawAction];
    if (!action) {
      return { status: 400, payload: { error: 'Unsupported device action' } };
    }

    if (action === 'APPROVE') {
      rec.status = 'APPROVED';
      rec.wasEverApproved = true;
      rec.statusReason = reason || 'Approved by owner';
      rec.updatedAt = nowIso;
      if (rec.lastAttemptAccount?.sub && rec.lastAttemptAccount?.email) {
        this.upsertLinkedAccount(rec, rec.lastAttemptAccount, rec.lastAttemptAccount.at || nowIso);
      }
      this.recordHistory(data, {
        type: 'DEVICE_APPROVED',
        actorEmail: owner.email,
        deviceIdShort: rec.deviceIdShort,
        deviceLabel: rec.label,
        accountEmail: rec.lastAttemptAccount?.email || '',
        detail: rec.statusReason
      });
    } else if (action === 'REJECT') {
      rec.status = 'REJECTED';
      rec.statusReason = reason || 'Rejected by owner';
      rec.updatedAt = nowIso;
      // Rejecting a pending request NEVER adds accounts to linkedAccounts or restrictedAccounts
      this.recordHistory(data, {
        type: 'DEVICE_REJECTED',
        actorEmail: owner.email,
        deviceIdShort: rec.deviceIdShort,
        deviceLabel: rec.label,
        accountEmail: rec.lastAttemptAccount?.email || '',
        detail: rec.statusReason
      });
    } else if (action === 'REVOKE_DEVICE_ONLY') {
      rec.status = 'DISABLED';
      rec.statusReason = reason || 'Device disabled by owner';
      rec.updatedAt = nowIso;
      this.recordHistory(data, {
        type: 'DEVICE_DISABLED',
        actorEmail: owner.email,
        deviceIdShort: rec.deviceIdShort,
        deviceLabel: rec.label,
        detail: rec.statusReason
      });
    } else if (action === 'REVOKE_CASCADE') {
      if (!Array.isArray(body?.expectedLinkedSubs)) {
        return {
          status: 400,
          payload: {
            code: 'MISSING_ACCOUNT_SNAPSHOT',
            error: 'Linked account confirmation snapshot (expectedLinkedSubs array) is required before cascading revocation.'
          }
        };
      }
      const rawExpected = body.expectedLinkedSubs;
      const hasMalformedElement = rawExpected.some(x => typeof x !== 'string' || !x.trim());
      if (hasMalformedElement) {
        return {
          status: 400,
          payload: {
            code: 'INVALID_ACCOUNT_SNAPSHOT',
            error: 'Malformed linked account confirmation snapshot. Every entry must be a non-empty identifier string.'
          }
        };
      }
      const priorApproved = this.hasPriorApproval(rec, data.history);
      const linked = (priorApproved && Array.isArray(rec.linkedAccounts)) ? rec.linkedAccounts : [];
      const expected = Array.from(
        new Set(rawExpected.map(x => x.trim()).filter(Boolean))
      ).sort();
      const current = Array.from(
        new Set(
          linked
            .filter(a => a && (a.sub || a.email))
            .map(a => String(a.sub || `email:${String(a.email).trim().toLowerCase()}`).trim())
            .filter(Boolean)
        )
      ).sort();
      const changed = expected.length !== current.length || expected.some((v, idx) => v !== current[idx]);
      if (changed) {
        const overviewRes = await this.handleAdminOverview();
        return {
          status: 409,
          payload: {
            error: 'Linked Google accounts on this device changed after your preview loaded. Review the updated account list before confirming.',
            code: 'LINKED_ACCOUNTS_CHANGED',
            deviceId: rec.deviceId,
            overview: overviewRes.payload
          }
        };
      }
      rec.status = 'DISABLED';
      rec.statusReason = reason || 'Revoked with linked Google accounts';
      rec.updatedAt = nowIso;
      const affectedEmails = [];
      for (const acc of linked) {
        if (!acc?.sub && !acc?.email) continue;
        this.addAccountRestrictionSource(data, {
          sub: acc.sub,
          email: acc.email,
          source: {
            id: `cascade:${rec.deviceId}`,
            type: 'device_cascade',
            sourceDeviceId: rec.deviceId,
            sourceDeviceShort: rec.deviceIdShort,
            sourceDeviceLabel: rec.label,
            reason: rec.statusReason,
            by: owner.email,
            at: nowIso
          }
        });
        if (acc.email) affectedEmails.push(acc.email);
      }
      this.recordHistory(data, {
        type: 'DEVICE_REVOKED_CASCADE',
        actorEmail: owner.email,
        deviceIdShort: rec.deviceIdShort,
        deviceLabel: rec.label,
        accountEmail: affectedEmails.join(', '),
        detail: `${rec.statusReason}${affectedEmails.length ? ` · Restricted accounts: ${affectedEmails.join(', ')}` : ' · No verified linked accounts yet'}`
      });
    } else if (action === 'RESTORE_DEVICE_ONLY') {
      rec.status = 'APPROVED';
      rec.wasEverApproved = true;
      rec.statusReason = reason || 'Device restored only (account restrictions preserved)';
      rec.updatedAt = nowIso;
      this.recordHistory(data, {
        type: 'DEVICE_RESTORED_ONLY',
        actorEmail: owner.email,
        deviceIdShort: rec.deviceIdShort,
        deviceLabel: rec.label,
        detail: rec.statusReason
      });
    } else if (action === 'RESTORE_CASCADE') {
      rec.status = 'APPROVED';
      rec.wasEverApproved = true;
      rec.statusReason = reason || 'Device and device-cascaded accounts restored';
      rec.updatedAt = nowIso;
      const cascadeId = `cascade:${rec.deviceId}`;
      const unbanned = [];
      const stillRestricted = [];
      for (const [key, entry] of Object.entries(data.restrictedAccounts || {})) {
        if (!entry || !Array.isArray(entry.sources)) continue;
        const hadCascade = entry.sources.some(s => s.id === cascadeId || (s.type === 'device_cascade' && s.sourceDeviceId === rec.deviceId));
        if (!hadCascade) continue;
        entry.sources = entry.sources.filter(s => !(s.id === cascadeId || (s.type === 'device_cascade' && s.sourceDeviceId === rec.deviceId)));
        entry.updatedAt = nowIso;
        if (entry.sources.length === 0) {
          if (entry.email) unbanned.push(entry.email);
          delete data.restrictedAccounts[key];
        } else if (entry.email) {
          stillRestricted.push(entry.email);
        }
      }
      this.recordHistory(data, {
        type: 'DEVICE_RESTORED_CASCADE',
        actorEmail: owner.email,
        deviceIdShort: rec.deviceIdShort,
        deviceLabel: rec.label,
        accountEmail: unbanned.join(', '),
        detail: `${rec.statusReason}${unbanned.length ? ` · Restored accounts: ${unbanned.join(', ')}` : ''}${stillRestricted.length ? ` · Kept independent restrictions: ${stillRestricted.join(', ')}` : ''}`
      });
    }

    this.bumpRevision(data);
    await this.saveData(data);
    return await this.handleAdminOverview();
  }

  async handleAdminAccountAction(body, owner) {
    const action = String(body?.action || '').toUpperCase();
    const rawSub = String(body?.sub || '').trim();
    const rawEmail = String(body?.email || '').trim().toLowerCase();
    const reason = String(body?.reason || '').trim().slice(0, 140);
    const clearAllSources = !!body?.clearAllSources;
    const data = await this.loadData();
    const nowIso = new Date().toISOString();

    if (action === 'RESTRICT_ACCOUNT') {
      if (!rawSub && (!rawEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail))) {
        return { status: 400, payload: { error: 'Enter a valid Google email address or account sub ID.' } };
      }
      const resolvedSub = rawSub || this.resolveSubForEmail(data, rawEmail);
      const added = this.addAccountRestrictionSource(data, {
        sub: resolvedSub,
        email: rawEmail,
        source: {
          id: 'direct',
          type: 'direct',
          reason: reason || 'Directly restricted by owner',
          by: owner.email,
          at: nowIso
        }
      });
      if (!added) {
        return { status: 400, payload: { error: 'Unable to restrict account.' } };
      }
      this.bumpRevision(data);
      this.recordHistory(data, {
        type: 'ACCOUNT_RESTRICTED_DIRECT',
        actorEmail: owner.email,
        accountEmail: rawEmail || resolvedSub,
        detail: reason || 'Directly restricted by owner'
      });
      await this.saveData(data);
      return await this.handleAdminOverview();
    }

    if (action === 'RESTORE_ACCOUNT') {
      const targetKey = String(body?.accountKey || '').trim();
      let matchedKeys = [];
      for (const [k, entry] of Object.entries(data.restrictedAccounts || {})) {
        if (!entry) continue;
        if (
          (targetKey && k === targetKey) ||
          (rawSub && entry.sub === rawSub) ||
          (rawEmail && String(entry.email || '').toLowerCase() === rawEmail)
        ) {
          matchedKeys.push(k);
        }
      }
      if (!matchedKeys.length) {
        return { status: 404, payload: { error: 'Restricted Google account not found.' } };
      }
      let emailLabel = rawEmail;
      let remainingSourcesCount = 0;
      for (const k of matchedKeys) {
        const entry = data.restrictedAccounts[k];
        if (!emailLabel && entry.email) emailLabel = entry.email;
        if (clearAllSources) {
          delete data.restrictedAccounts[k];
        } else {
          entry.sources = (entry.sources || []).filter(s => s.type !== 'direct' && s.id !== 'direct');
          entry.updatedAt = nowIso;
          if (!entry.sources.length) {
            delete data.restrictedAccounts[k];
          } else {
            remainingSourcesCount += entry.sources.length;
          }
        }
      }
      this.bumpRevision(data);
      this.recordHistory(data, {
        type: clearAllSources ? 'ACCOUNT_RESTORED_ALL' : 'ACCOUNT_RESTORED_DIRECT',
        actorEmail: owner.email,
        accountEmail: emailLabel || targetKey,
        detail: reason || (clearAllSources
          ? 'All restriction sources cleared by owner'
          : (remainingSourcesCount ? `Direct restriction removed (${remainingSourcesCount} device-cascade restriction(s) still active)` : 'Account restored by owner'))
      });
      await this.saveData(data);
      return await this.handleAdminOverview();
    }

    return { status: 400, payload: { error: 'Unsupported account action' } };
  }

  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (request.method === 'POST' && path === '/internal/authorize') {
      const payload = await request.json();
      const res = await this.handleAuthorize(payload.body, payload.meta);
      return new Response(JSON.stringify(res.payload), { status: res.status });
    }
    if (request.method === 'GET' && path === '/internal/overview') {
      const res = await this.handleAdminOverview();
      return new Response(JSON.stringify(res.payload), { status: res.status });
    }
    if (request.method === 'GET' && path === '/internal/history') {
      const res = await this.handleAdminHistory(url.searchParams.get('type') || '');
      return new Response(JSON.stringify(res.payload), { status: res.status });
    }
    if (request.method === 'POST' && path === '/internal/reauth-challenge') {
      const payload = await request.json();
      const res = await this.handleCreateReauthChallenge(payload.owner);
      return new Response(JSON.stringify(res.payload), { status: res.status });
    }
    if (request.method === 'POST' && path === '/internal/global') {
      const payload = await request.json();
      const res = await this.handleAdminGlobal(payload.body, payload.owner, payload.reauthIdentity || null);
      return new Response(JSON.stringify(res.payload), { status: res.status });
    }
    if (request.method === 'POST' && path === '/internal/device') {
      const payload = await request.json();
      const res = await this.handleAdminDeviceAction(payload.body, payload.owner);
      return new Response(JSON.stringify(res.payload), { status: res.status });
    }
    if (request.method === 'POST' && path === '/internal/account') {
      const payload = await request.json();
      const res = await this.handleAdminAccountAction(payload.body, payload.owner);
      return new Response(JSON.stringify(res.payload), { status: res.status });
    }
    return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 });
  }
}

async function authenticateOwner(request, env, requireFresh = false, fetchImpl = fetch) {
  const authHeader = request.headers.get('Authorization') || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  const identity = await verifyGoogleIdToken(token, env, fetchImpl);
  if (!isConfiguredOwner(identity, env)) {
    throw Object.assign(new Error('Google account is not authorized as AUREM Owner.'), { httpStatus: 403 });
  }
  if (requireFresh) {
    assertRecentReauth(identity);
  }
  return { identity, token };
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      if (!isOriginAllowedForBrowser(request, env)) {
        return new Response(null, { status: 403, headers: corsHeaders(request, env) });
      }
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'GET' && path === '/health') {
      return jsonResponse({ ok: true, service: 'aurem-owner-control' }, 200, request, env);
    }

    const id = env.OWNER_CONTROL_DO.idFromName('global-aurem-control-v1');
    const stub = env.OWNER_CONTROL_DO.get(id);

    try {
      if (request.method === 'POST' && path === '/api/client/authorize') {
        const body = await request.json();
        const rawIdToken = String(body?.idToken || '').trim();
        if (!rawIdToken) {
          return jsonResponse({
            decision: 'AUTH_REQUIRED',
            reason: 'GOOGLE_SIGN_IN_REQUIRED',
            message: 'Verified Google Sign-In required.'
          }, 401, request, env);
        }
        let verifiedAccount;
        try {
          verifiedAccount = await verifyGoogleIdToken(rawIdToken, env);
        } catch (authErr) {
          return jsonResponse({
            decision: 'AUTH_REQUIRED',
            reason: 'GOOGLE_SIGN_IN_REQUIRED',
            message: authErr?.message || 'Verified Google Sign-In required.'
          }, authErr?.httpStatus || 401, request, env);
        }
        const doRes = await stub.fetch('https://do.internal/internal/authorize', {
          method: 'POST',
          body: JSON.stringify({ body, meta: { verifiedAccount } })
        });
        const data = await doRes.json();
        return jsonResponse(data, doRes.status, request, env);
      }

      if (path.startsWith('/api/admin/') && !isOriginAllowedForBrowser(request, env)) {
        return jsonResponse({ error: 'Dashboard origin is not in DASHBOARD_ALLOWED_ORIGINS.' }, 403, request, env);
      }

      if (request.method === 'GET' && path === '/api/admin/overview') {
        await authenticateOwner(request, env, false);
        const doRes = await stub.fetch('https://do.internal/internal/overview', { method: 'GET' });
        const data = await doRes.json();
        return jsonResponse(data, doRes.status, request, env);
      }

      if (request.method === 'GET' && path === '/api/admin/history') {
        await authenticateOwner(request, env, false);
        const typeParam = encodeURIComponent(url.searchParams.get('type') || '');
        const doRes = await stub.fetch(`https://do.internal/internal/history?type=${typeParam}`, { method: 'GET' });
        const data = await doRes.json();
        return jsonResponse(data, doRes.status, request, env);
      }

      if (request.method === 'POST' && path === '/api/admin/reauth-challenge') {
        const { identity: owner } = await authenticateOwner(request, env, false);
        const doRes = await stub.fetch('https://do.internal/internal/reauth-challenge', {
          method: 'POST',
          body: JSON.stringify({ owner })
        });
        const data = await doRes.json();
        return jsonResponse(data, doRes.status, request, env);
      }

      if (request.method === 'POST' && path === '/api/admin/global') {
        const { identity: owner, token: sessionToken } = await authenticateOwner(request, env, false);
        const body = await request.json();
        const isDisableAll = String(body?.action || '').toUpperCase() === 'DISABLE_ALL';
        let reauthIdentity = null;
        if (isDisableAll) {
          const reauthIdToken = String(body?.reauthIdToken || '').trim();
          if (!reauthIdToken || reauthIdToken === sessionToken) {
            throw Object.assign(
              new Error('Distinct fresh interactive Google Sign-In required inside Disable All Devices.'),
              { httpStatus: 403, code: 'REAUTH_REQUIRED' }
            );
          }
          reauthIdentity = await verifyGoogleIdToken(reauthIdToken, env);
          if (!isConfiguredOwner(reauthIdentity, env) || reauthIdentity.sub !== owner.sub) {
            throw Object.assign(
              new Error('Fresh Google Sign-In account does not match current AUREM Owner.'),
              { httpStatus: 403, code: 'REAUTH_REQUIRED' }
            );
          }
          assertRecentReauth(reauthIdentity, 180);
        }
        const doRes = await stub.fetch('https://do.internal/internal/global', {
          method: 'POST',
          body: JSON.stringify({ body, owner, reauthIdentity })
        });
        const data = await doRes.json();
        return jsonResponse(data, doRes.status, request, env);
      }

      if (request.method === 'POST' && path === '/api/admin/device/action') {
        const { identity: owner } = await authenticateOwner(request, env, false);
        const body = await request.json();
        const doRes = await stub.fetch('https://do.internal/internal/device', {
          method: 'POST',
          body: JSON.stringify({ body, owner })
        });
        const data = await doRes.json();
        return jsonResponse(data, doRes.status, request, env);
      }

      if (request.method === 'POST' && path === '/api/admin/account/action') {
        const { identity: owner } = await authenticateOwner(request, env, false);
        const body = await request.json();
        const doRes = await stub.fetch('https://do.internal/internal/account', {
          method: 'POST',
          body: JSON.stringify({ body, owner })
        });
        const data = await doRes.json();
        return jsonResponse(data, doRes.status, request, env);
      }

      return jsonResponse({ error: 'Endpoint not found' }, 404, request, env);
    } catch (err) {
      const status = Number(err?.httpStatus) || 500;
      return jsonResponse(
        { error: err?.message || 'Internal error', code: err?.code || 'ERROR' },
        status,
        request,
        env
      );
    }
  }
};
