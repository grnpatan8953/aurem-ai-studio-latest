AUREM GODZILLA 2.0 Owner Control Worker — deployment preparation, NOT deployed.

Verified target: Worker aurem-ai-studio-latest; current live OWNER_CONTROL_DO binding seen in screenshots; DO class AuremOwnerControlDO.

Adjusted wrangler.toml from Dec 4 ZIP only to:
- Preserve DASHBOARD_ALLOWED_ORIGINS https://aurem-owner-dashboard.pages.dev
- Set keep_vars = true to avoid replacing other dashboard-managed runtime variables.

Before ANY deployment:
1) Confirm active Worker, previously active deployment ID, current Durable Object namespace and existing migration v1 (using live configuration / deployment history).
2) Keep original Git repository and existing live Worker version available as a rollback point. Back up owner records through an authenticated secure method where available. Code rollback alone does not restore DO state.
3) Verify owner recovery access, OAuth client IDs/origins, and existing secrets. Do not paste private keys into a chat.
4) Check Workers Builds Git linkage; coordinate changes in the Git source of truth before manual deploy to avoid it reverting code.
5) Run node --check worker.js and node --test owner-control.test.mjs.
6) Deploy only after resolving configuration and verifying no new namespace migration will occur. Example from this directory after Wrangler login: npx wrangler deploy. THIS COMMAND IS LIVE AND CHANGES PRODUCTION.
7) Verify /health and Owner Dashboard state; then securely configure FCM_SERVICE_ACCOUNT_JSON as encrypted Worker secret, update Dashboard Pages source, and test Android APK with matching google-services.json.

Original source of worker.js and tests: user-uploaded aurem-dec-4-2026-10-49-29-am.zip.
NOT A BACKUP OF LIVE DURABLE OBJECT DATA. NO ACTUAL CLOUD DEPLOYMENT PERFORMED.
