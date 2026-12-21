# Stage 03 — Access & monetization

Draft implementation, **sales remain closed**. No payment provider, recurring charges, or grant UI. Prices are proposed current configuration: BASE 19 USD/month; PRO 49; PERSONAL 149. All active tiers include the 16 modules; higher tiers add support. The four lifetime SKU slots (9/29/79/99 USD) are draft products, not available for sale until their actual contents and terms are confirmed. A one-time product never grants the whole subscription by default.

## Data

`entitlements` records grants independently of transactions. A monthly plan must have an explicit start and expiry set by the operator; expiration and revocation are checked on each server request. A lifetime product has no expiry but can be revoked (e.g. refund). Concurrent active tiers resolve to the highest tier; overlapping records for that tier use the latest expiry. No client can create or modify entitlements. Checkout and manual granting are next stages.

`material_assets` maps published metadata to private R2 object keys. No materials are committed to GitHub. Never enable R2 public access. Bind the private bucket as MATERIALS on the Worker. Only users with a current entitlement may fetch permitted published assets; server returns attachment downloads with no-store. There is no DRM; recipients may retain legitimately downloaded copies.

## Deployment

Stage 01 tables were created manually in the existing D1. Do not reapply 0001_auth.sql against it. Apply only 0002_access.sql on the real database after backup and review, then deploy worker and catalog modules together with the existing DB binding, APP_ORIGIN, and domain routes. No R2 bucket is provisioned yet. Until the binding is available the list does not offer downloads. No secrets in the repository. Test the deployment on the real custom HTTPS hostname and restrict public access to the temporary workers.dev URL before accepting money.

Tests: `node --test backend/tests/auth.test.mjs` (Node 24, D1 and R2 local shims).
