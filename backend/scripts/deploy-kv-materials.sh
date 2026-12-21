#!/usr/bin/env bash
set -euo pipefail
umask 077
BASE="https://raw.githubusercontent.com/talizzzbogdan-dev/tochka-sales/e5547b6bd1bb3f10f191160c2e7f6150e46db503"
KV_ID="c7585915d6ad48c6ac64a5f6ef388222"
DB_ID="b1a034f5-a255-4875-a70e-0acb033b10a2"
DEV_API="https://tochka-sales-api.talizzzbogdan.workers.dev"
WORKDIR=$(mktemp -d)
trap 'rm -rf -- "$WORKDIR"' EXIT
cd "$WORKDIR"
mkdir -p src

wrangler(){ npx --yes wrangler@4.176.2 "$@"; }

echo "=== TOCHKA SALES / KV MATERIALS ==="
wrangler kv namespace list > kv.json
node -e 'const list=require("./kv.json");if(!Array.isArray(list)||!list.some(x=>x.id==="c7585915d6ad48c6ac64a5f6ef388222" && x.title==="TOCHKA_SALES_MATERIALS"))throw Error("Expected KV namespace not found");console.log("PASS: verified KV namespace")'
wrangler d1 list --json > d1.json
node -e 'const list=require("./d1.json");if(!Array.isArray(list)||!list.some(x=>x.name==="tochka-sales"&&(x.uuid||x.id)==="b1a034f5-a255-4875-a70e-0acb033b10a2"))throw Error("Expected D1 not found");console.log("PASS: verified D1 database")'

for name in worker catalog admin material-admin material-storage; do
  curl -fsSL "$BASE/backend/src/$name.mjs" -o "src/$name.mjs"
  node --check "src/$name.mjs"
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

[[kv_namespaces]]
binding = "MATERIALS_KV"
id = "$KV_ID"
CONFIG

wrangler deploy
curl -fsSL "$DEV_API/api/catalog" -o catalog.json
node -e 'const a=require("./catalog.json");if(a.sales_open!==false)throw Error("Sales not closed");console.log("PASS: catalog and sales closed")'
for path in /api/admin/materials /api/learning/access; do
  code=$(curl -sS -o /dev/null -w '%{http_code}' "$DEV_API$path")
  if [ "$code" != 401 ]; then echo "FAIL: $path HTTP $code"; exit 1; fi
  echo "PASS: $path protected"
done
echo "=== KV MATERIALS DEPLOYMENT COMPLETE ==="
echo "Verify storage and upload from the authenticated admin page before launch."
