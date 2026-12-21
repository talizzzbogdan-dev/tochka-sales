# Private material management

The admin page /admin/materials/ supports up to 10 MiB files: PDF, TXT, MD, DOCX, XLSX, PPTX, ZIP. Upload creates a draft; separate explicit publication makes its metadata and permitted downloads accessible to students. Unpublishing immediately prevents new downloads. Existing downloaded copies cannot be recalled. No videos, deletion or replacement operation in this version.

Create a private standard R2 bucket named tochka-sales-materials and bind it as MATERIALS. Never enable public access or custom domains on the bucket. R2 may require billing activation; operator must review terms and costs. No paid materials in GitHub. All routes under /api/admin/materials require server-verified administrator role and state-changing requests require APP_ORIGIN. File data is bounded and downloaded as attachments. The system does not scan file contents for malware; upload only reviewed trusted files. Drafts remain stored until a future authorized retention/deletion workflow.

No new migration: material_assets and admin_audit already exist from stages 03/04. Deploy worker, catalog, admin and material-admin modules together, verify admin-only upload, draft, publish, entitlement download and unpublish with test material, then publish the frontend. No payments opened.
