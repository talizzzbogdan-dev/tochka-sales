CREATE TABLE entitlements (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sku TEXT NOT NULL CHECK (sku IN ('BASE','PRO','PERSONAL','KIT_09','KIT_29','KIT_79','KIT_99')),
  starts_at INTEGER NOT NULL,
  expires_at INTEGER,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  CHECK (
    (sku IN ('BASE','PRO','PERSONAL') AND expires_at IS NOT NULL AND expires_at > starts_at)
    OR (sku IN ('KIT_09','KIT_29','KIT_79','KIT_99') AND expires_at IS NULL)
  )
);
CREATE INDEX entitlements_user ON entitlements(user_id, starts_at, expires_at);
CREATE TABLE material_assets (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  object_key TEXT NOT NULL UNIQUE,
  filename TEXT NOT NULL,
  module_no INTEGER CHECK (module_no BETWEEN 1 AND 16),
  product_sku TEXT CHECK (product_sku IN ('KIT_09','KIT_29','KIT_79','KIT_99')),
  published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0,1)),
  CHECK ((module_no IS NOT NULL AND product_sku IS NULL)
      OR (module_no IS NULL AND product_sku IS NOT NULL))
);
