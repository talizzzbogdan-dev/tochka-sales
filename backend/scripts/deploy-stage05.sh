#!/usr/bin/env bash
set -euo pipefail
umask 077

# Deploy the reviewed Stage 04 commit, never main or an arbitrary branch.
BASE="https://raw.githubusercontent.com/talizzzbogdan-dev/tochka-sales/2aec8432a3065928c8a71f36b39ee9de7dbf6742"
EXPECTED_DB="b1a034f5-a255-4875-a70e-0acb033b10a2"
DEV_API="https://tochka-sales-api.talizzzbogdan.workers.dev"
PROD_API="https://sales-api.tocchhka.pro"
WORKDIR=$(mktemp -d)
trap 'rm -rf -- "$WORKDIR"' EXIT
cd "$WORKDIR"
mkdir -p src migrations

wrangler(){ npx --yes wrangler@4.176.2 "$@"; }

echo "=== TOCHKA SALES / STAGE 05 / DEPLOY ==="
echo "Checking existing D1..."
wrangler d1 list --json > databases.json
DB_ID=$(node -e '
const dbs = require("./databases.json");
const db = dbs.find(x=>x.name==="tochka-sales");
if(!db || !(db.uuid || db.id)) process.exit(1);
console.log(db.uuid || db.id);
')
if [ "$DB_ID" != "$EXPECTED_DB" ]; then
  echo "STOP: Unexpected D1 database identity."
  exit 1
fi

for name in worker catalog admin; do
  curl -fsSL "$BASE/backend/src/$name.mjs" -o "src/$name.mjs"
  node --check "src/$name.mjs"
done
for name in 0002_access 0003_admin; do
  curl -fsSL "$BASE/backend/migrations/$name.sql" -o "migrations/$name.sql"
done

cat > wrangler.toml <<CONFIG
name = "tochka-sales-api"
main = "src/worker.mjs"
compatibility_date = "2026-12-01"
workers_dev = true
preview_urls = false

[[routes]]
pattern = "api.sales.tocchhka.pro"
custom_domain = true

[[routes]]
pattern = "sales-api.tocchhka.pro"
custom_domain = true

[vars]
APP_ORIGIN = "https://sales.tocchhka.pro"

[[d1_databases]]
binding = "DB"
database_name = "tochka-sales"
database_id = "$DB_ID"
CONFIG

tables(){
  wrangler d1 execute DB --remote --json --command "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;" > schema.json
  node -e '
const raw=require("./schema.json");
if(!Array.isArray(raw)||!raw[0]?.success||!Array.isArray(raw[0].results))throw Error("Unable to verify schema");
console.log(raw[0].results.map(x=>x.name).join("\n"));
'
}
SCHEMA=$(tables)
has(){ printf '%s\n' "$SCHEMA" | grep -Fxq "$1"; }
for name in users login_codes sessions; do
  if ! has "$name"; then echo "STOP: Stage 01 table missing: $name"; exit 1; fi
done
if has entitlements && has material_assets; then
  echo "Stage 03 tables already present; skipping migration."
elif ! has entitlements && ! has material_assets; then
  echo "Applying 0002_access..."
  wrangler d1 execute DB --remote --file=migrations/0002_access.sql
else
  echo "STOP: Stage 03 schema is partial; manual review required."
  exit 1
fi
SCHEMA=$(tables)
if ! has entitlements || ! has material_assets; then echo "STOP: Stage 03 schema verification failed."; exit 1; fi
if has admin_audit; then
  echo "Stage 04 table already present; skipping migration."
else
  echo "Applying 0003_admin..."
  wrangler d1 execute DB --remote --file=migrations/0003_admin.sql
fi
SCHEMA=$(tables)
if ! has admin_audit; then echo "STOP: Stage 04 schema verification failed."; exit 1; fi

echo "Deploying reviewed API..."
wrangler deploy

echo "Checking catalog on temporary endpoint..."
curl -fsSL "$DEV_API/api/catalog" -o catalog.json
node -e '
const data=require("./catalog.json");
if(data.sales_open!==false || data.plans.map(p=>p.amount_cents).join(",")!=="1900,4900,14900") throw Error("Unexpected catalog");
console.log("PASS: Catalog / sales closed");
'
for path in /api/admin/check /api/learning/access; do
  code=$(curl -sS -o /dev/null -w '%{http_code}' "$DEV_API$path")
  if [ "$code" != 401 ]; then echo "FAIL: $path HTTP $code"; exit 1; fi
  echo "PASS: $path authorized access required"
done
if curl -fsSL --connect-timeout 8 --max-time 12 "$PROD_API/api/catalog" -o production.json; then
  node -e 'const a=require("./production.json");if(a.sales_open!==false)throw Error("Unexpected production catalog");console.log("PASS: Custom HTTPS domain")'
else
  echo "PENDING: Custom HTTPS domain still unavailable; do not open sales."
fi
echo "=== STAGE 05 API DEPLOYMENT COMPLETE ==="
echo "No sales opened. Admin account, R2 materials and browser checks remain."
