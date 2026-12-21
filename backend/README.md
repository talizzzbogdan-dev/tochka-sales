# TOCHKA SALES · Stage 01 — Cloudflare foundation

Isolated backend for the existing GitHub Pages site. No Supabase, public paid content, or change to the Academy program and tariffs. This is a pre-production foundation; cabinet integration and payment/access entitlements are separate stages.

## Authentication

Initial enrollment is invite-only: an operator creates an account and privately distributes a cryptographically random, single-use 30-minute login code. No passwords or email provider are required yet. Only SHA-256 token hashes are persisted. Successful exchange issues a seven-day host-only Secure/HttpOnly/SameSite=Strict cookie. D1 validates every protected request and rejects disabled accounts. Reissue a code for a new sign-in; the old unredeemed code is removed. No automatic registration, email recovery or login UI yet.

## Provisioning (not executed automatically)

1. In a trusted terminal with Node.js and access to your Cloudflare account, enter this directory. Run `npx wrangler login` and `npx wrangler d1 create tochka-sales`.
2. Replace the placeholder database_id in wrangler.toml with the real ID. Never commit credentials.
3. Run `npx wrangler d1 migrations apply DB --local` for dev, then `npx wrangler d1 migrations apply DB --remote` only after review.
4. Test with `npx wrangler dev`. For local browser tests set APP_ORIGIN to the actual local HTTPS frontend origin. Secure cookies require HTTPS in production.
5. Uncomment the `routes` example in wrangler.toml at top level (above `[vars]`) to configure the Worker custom domain `api.sales.tocchhka.pro` (same site as frontend); only then deploy with `npx wrangler deploy`. Verify HTTPS, exact CORS origin and cookie behavior on the actual frontend. No wildcard origins. Configure rate limiting on the exchange endpoint before launch. The worker has no public workers.dev URL by default.
6. For a test account, run `umask 077; node scripts/issue-code.mjs your-email@example.com > /tmp/tochka-issue.sql` then `npx wrangler d1 execute DB --remote --file=/tmp/tochka-issue.sql`; delete the SQL after use. The private code is printed to stderr, not stored in SQL. Never paste the code into GitHub or public logs. Specify `admin` only for an authorized operator; existing user role is not overwritten.
7. For integration call fetch("https://api.sales.tocchhka.pro/api/auth/exchange", {method:"POST", credentials:"include", headers:{"Content-Type":"application/json"}, body:JSON.stringify({code})}). Fetch /api/auth/me and POST /api/auth/logout with credentials included. API also exposes GET /api/health and GET /api/admin/check. Avoid storing secrets in localStorage or URLs.

## Before accepting money

Verify actual Cloudflare deployment and browser integration, code expiry and reuse, logout, disabled user, rate limits, admin access and backup/recovery. Add account recovery/issuance workflow, course entitlements enforced server-side and protected content (private R2). No paid materials in GitHub or Pages. Establish pricing, purchase terms and payment process separately. Set Cloudflare usage alerts if applicable.

## Tests

`node --test tests/auth.test.mjs` (Node 24; local SQLite D1 shim, not a deployed Worker).
