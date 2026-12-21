# Stage 04 — Administration

Admin frontend at `/admin/`: access requires an existing authenticated admin account. Student access to all admin endpoints is denied on the server. Admin operations may only manage students; role elevation and account creation for admins are deliberately unavailable through the frontend. Initial admin via trusted terminal `scripts/issue-code.mjs <email> admin` and operator-reviewed SQL.

Admin may create students, issue a 30-minute one-time sign-in code, grant a monthly plan with an explicit period (max 31 days), issue a nonexpiring product grant, revoke grants, disable/enable accounts, and inspect recent audit actions. Disabling an account revokes sessions and outstanding login codes but preserves purchase records. Re-enabling requires a new invitation. Overlapping grants of the same SKU are rejected; other tiers may coexist, highest active tier wins. Manual grants do not record payment or initiate a charge; confirm actual payment by an approved process before granting access.

Deployment: apply 0003_admin.sql only after 0002_access.sql, then deploy worker, catalog and admin modules together. Existing production 0001 was applied manually; don't rerun it. Test all operations against a test student before sales. No secrets in the repo or browser storage; invitation code displayed once, give it privately; audit records omit raw codes. Configure endpoint rate limiting, operator account recovery, and review data retention before production launch.

No payment provider or automated renewal. Content publishing/upload controls are not yet implemented; R2 remains private and may be provisioned separately.
