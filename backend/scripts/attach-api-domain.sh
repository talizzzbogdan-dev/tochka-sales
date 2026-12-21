#!/usr/bin/env bash
set -euo pipefail
HOST="sales-api.tocchhka.pro"
if [ -n "$(dig @1.1.1.1 "$HOST" +short)" ]; then
  echo "STOP: $HOST already resolves. Review DNS before attaching."
  exit 1
fi
BASE="https://raw.githubusercontent.com/talizzzbogdan-dev/tochka-sales/2aec8432a3065928c8a71f36b39ee9de7dbf6742"
WORKDIR=$(mktemp -d)
trap 'rm -rf -- "$WORKDIR"' EXIT
cd "$WORKDIR"
mkdir -p src
for name in worker catalog admin; do
  curl -fsSL "$BASE/backend/src/$name.mjs" -o "src/$name.mjs"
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
database_id = "b1a034f5-a255-4875-a70e-0acb033b10a2"
CONFIG
npx --yes wrangler@4.176.2 deploy
echo "=== FIRST-LEVEL API DOMAIN ATTACHED ==="
if curl -fsSL --connect-timeout 8 --max-time 12 "https://$HOST/api/catalog" -o catalog.json; then
  node -e 'const a=require("./catalog.json");if(a.sales_open!==false||a.plans.map(p=>p.amount_cents).join(",")!=="1900,4900,14900")throw Error("unexpected catalog");console.log("PASS: New HTTPS domain and catalog")'
else
  echo "PENDING: New hostname is not ready yet."
fi
