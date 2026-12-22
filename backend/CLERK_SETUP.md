# Clerk integration (staged, not enabled by default)
The existing D1 user IDs, roles, grants, existing sessions, and protected course materials remain authoritative. Clerk owns password verification, email confirmation, and password recovery. An unlinked admin must sign in once through the old admin code and use “Подключить вход по почте” with the exact same verified email. Merely registering the admin email does not grant admin access.

## Production prerequisites
1. Create a Clerk application named TOCHKA SALES. Choose email/password, require verified email, enable password recovery, personal accounts (no organizations), and disable social sign-in unless deliberately configured.
2. Create a production instance for the existing site `https://sales.tocchhka.pro`, follow Clerk's DNS instructions. Only use the DNS records provided by its dashboard; do not overwrite existing sales or API records.
3. Save the production Frontend API URL as CLERK_ISSUER (HTTPS origin with no slash), the public key as CLERK_PUBLISHABLE_KEY, and the secret key as CLERK_SECRET_KEY with Wrangler secret put. Never commit the secret. The integration validates pk_live_ and sk_live_ settings and restricts the issuer to a subdomain of tocchhka.pro.
4. Apply the additive migration `0004_clerk_auth.sql` to the existing D1 with Wrangler `d1 execute tochka-sales --remote --file migrations/0004_clerk_auth.sql --config wrangler.production.toml`. Do not reapply prior migrations; the new migration is idempotent.
5. Deploy the branch API with the existing production Wrangler config and maintain `CLERK_ENABLED=false` initially. Then publish the matching cabinet page and set CLERK_ENABLED=true only after production DNS and keys are configured. Existing code-based login remains available as rollback.
6. Verify current admin session, enrollment and new admin login; existing student retains grants; new signup has no grant; disable/revoke access; password reset and provider logout; mobile and private-page reader.
Do not enable on the commercial site using a Clerk development instance. Test production integration and verify that the Clerk session expiration configuration meets the intended student session duration. Clerk sessions can expire before the local 30-day maximum; the more restrictive expiry wins. The local session cookie is always checked against Clerk for Clerk-linked sessions.

## Rollback
Set CLERK_ENABLED=false, preserve the new tables, leave legacy login available. Legacy sessions are not modified; linked sessions fail closed until Clerk is re-enabled.
