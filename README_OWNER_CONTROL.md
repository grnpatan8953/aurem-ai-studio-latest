# AUREM Owner Control — Deployment, Rollout & Recovery Guide

This service powers **AUREM Owner Control** cleanly and independently from AUREM's existing AI Cloudflare Worker (`/cloudflare/worker.js`).

> **Important Security Notice About Pre-Phase-4 APKs:**
> Older APK builds installed before Phase 4 do **not** include `OwnerAccessManager.kt` and cannot be remotely revoked by this Owner Control service. Only Phase-4 and newer APKs containing this security verification module enforce remote owner locking and per-device authorization.

---

## 1. Architecture Summary

- **`/owner-control-worker/worker.js`**: Cloudflare Worker + `AuremOwnerControlDO` Durable Object (persistent, strongly consistent global/device/account policy state with monotonic `policyRevision`).
- **`/owner-dashboard/`**: Standalone Chrome/desktop/mobile web dashboard (never bundled inside the Android APK).
- **`OwnerAccessManager.kt`** in the Android APK:
  - Uses installation binding (`SHA-256("aurem-device:" + packageName + ":" + ANDROID_ID)`) + persisted `installId` UUID + **Android Keystore ECDSA P-256** hardware-backed keypair + **verified Google ID token** (`POST /api/client/authorize`).
  - **Fail-Closed Startup:** When `OWNER_ENFORCEMENT_ACTIVE = true`, the app starts locked (`CHECKING` / cached revocation) until live authorization passes. Unauthenticated devices prompt `SIGN IN WITH GOOGLE TO CONTINUE`.
  - **Pending / Rejected Account Protection:** Pending and rejected devices never attach Google accounts to `linkedAccounts` and rejecting a device never cascades to Google accounts. Only verified Google logins on `APPROVED` devices record into `linkedAccounts`.
  - **Cascade & Independent Attribution:** Revoking a device via `Revoke Device + Linked Accounts` places a `device_cascade` restriction source on each verified linked account's immutable Google `sub`. Restoring defaults to `Restore Device Only` (keeping account restrictions intact). `Restore Device + Linked Accounts` removes only that device's cascade source, preserving direct restrictions and other-device cascades.
  - **Safe Rollout Default**: Ships in the APK with `OWNER_ENFORCEMENT_ACTIVE = false` and `OWNER_CONTROL_ENDPOINT = ""`, so the restored AUREM app functions 100% normally until you deploy this Worker and flip enforcement on.

---

## 2. Deploy the Cloudflare Worker (No Conflicts with Existing AI Worker)

From `/owner-control-worker/`:

1. Install Wrangler (`npm install -g wrangler`) and log in (`wrangler login`).
2. Review `wrangler.toml`:
   - `OWNER_EMAILS = "mindforge8953@gmail.com"` (never auto-assigns owner to first signer).
   - `ALLOWED_CLIENT_IDS = "119004603451-bnmu5tolkta41d5fgas0geueekpmf8bj.apps.googleusercontent.com"`.
3. Optionally lock `OWNER_SUBS` via secret for double identity pinning:
   ```bash
   wrangler secret put OWNER_SUBS
   ```
4. Deploy:
   ```bash
   wrangler deploy
   ```
5. Note your deployed URL, e.g. `https://aurem-owner-control.<your-subdomain>.workers.dev`.
6. Verify `/health` returns `{"ok":true,"service":"aurem-owner-control"}`.

---

## 3. Deploy / Open the Owner Dashboard (`/owner-dashboard/`)

Never bundle `/owner-dashboard/` inside the APK. Host it privately on **Cloudflare Pages**, GitHub Pages (private), or run locally when needed (`npx serve owner-dashboard`).

1. Open `/owner-dashboard/index.html` in Chrome on any personal phone, tablet, or laptop.
2. Enter your deployed Owner Control Worker URL and Google OAuth Client ID (`119004603451-bnmu5tolkta41d5fgas0geueekpmf8bj.apps.googleusercontent.com` — ensure the dashboard's origin URL is added under **Authorized JavaScript origins** in Google Cloud Console).
3. Sign in with `mindforge8953@gmail.com`.

---

## 4. Safe Activation Sequence in Android

When you are ready to enforce Owner Control on new APK releases:

1. In `app/src/main/java/com/aurem/app/OwnerAccessManager.kt`:
   - Set `OWNER_CONTROL_ENDPOINT = "https://aurem-owner-control.<your-subdomain>.workers.dev"`
   - Set `OWNER_ENFORCEMENT_ACTIVE = true` for controlled internal test or production APK.
2. Recompile & sign the release APK.
3. On Phone A / Phone B, users sign in with Google; brand-new devices appear in **Pending Approval Requests** and stay locked until you tap **Approve Device**.

---

## 5. Physical Two-Phone Manual Test Checklist (REQUIRES PHONE TESTING)

Run these end-to-end checks on two physical Android phones after deploying the Worker:

1. **Unauthenticated Launch:** Open AUREM on Phone A without Google Sign-In -> stays locked with `SIGN IN WITH GOOGLE TO CONTINUE`.
2. **Pending Approval:** Sign into Google Account X on Phone A -> `DEVICE PENDING APPROVAL` lock appears and Phone A appears in Owner Dashboard under *Pending*; verify Account X is NOT in `linkedAccounts`.
3. **Approve Device:** Tap `Approve Device` in Dashboard -> tap `Re-check Authorization` on Phone A -> AUREM unlocks cleanly (`ALLOW`), Account X appears under Phone A's `linkedAccounts`.
4. **Revoke Device + Linked Accounts:** Tap `Revoke Device + Linked Accounts` on Phone A in Dashboard -> verify confirmation modal lists Account X -> confirm. Phone A locks with `AUREM ACCESS DISABLED`.
5. **Cross-Device Account Lock:** Sign into **Account X on Phone B** (previously approved) -> Phone B locks immediately with `AUREM ACCESS DISABLED` (`ACCOUNT_RESTRICTED`).
6. **Restore Device Only vs Restore Cascade:**
   - Tap `Restore Device Only` on Phone A -> Phone A stays locked while signed into Account X; signing into clean Account Y on Phone A works if Account Y is unrestricted.
   - Re-test direct vs cascade independence: add a direct restriction on Account X, tap `Restore Device + Linked Accounts` on Phone A -> confirm direct restriction stays active until removed explicitly.
7. **Reject Pending Isolation:** Register Phone B (reset/new phone) while signed in with Account Z (`Pending`) -> tap `Reject Device` -> confirm Account Z still works normally on an approved Phone A.

---

## 6. Emergency Owner Account Recovery

If Mahir loses access to his primary device or `mindforge8953@gmail.com`:

1. Log in to **Cloudflare Dashboard -> Workers & Pages -> `aurem-owner-control` -> Settings -> Variables**.
2. Add the backup owner Google account email/sub in `OWNER_EMAILS` / `OWNER_SUBS` and save/redeploy.
3. Sign into `/owner-dashboard/` from any browser using the recovered Google account and tap **ENABLE ALL DEVICES** or **Restore Device**.

