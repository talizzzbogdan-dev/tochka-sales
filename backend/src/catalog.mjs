export const PLANS = Object.freeze([
  {sku:"BASE", amount_cents:1900, currency:"USD", billing:"monthly", rank:1},
  {sku:"PRO", amount_cents:4900, currency:"USD", billing:"monthly", rank:2},
  {sku:"PERSONAL", amount_cents:14900, currency:"USD", billing:"monthly", rank:3}
]);
export const PRODUCTS = Object.freeze([
  {sku:"KIT_09", amount_cents:900, currency:"USD", billing:"once", sale_enabled:false},
  {sku:"KIT_29", amount_cents:2900, currency:"USD", billing:"once", sale_enabled:false},
  {sku:"KIT_79", amount_cents:7900, currency:"USD", billing:"once", sale_enabled:false},
  {sku:"KIT_99", amount_cents:9900, currency:"USD", billing:"once", sale_enabled:false}
]);
export function resolveAccess(rows) {
  const active=new Set(rows.map(r=>r.sku));
  const plan=PLANS.filter(p=>active.has(p.sku)).at(-1)||null;
  const expires=plan?Math.max(...rows.filter(r=>r.sku===plan.sku).map(r=>r.expires_at)):null;
  return {plan:plan?{sku:plan.sku,expires_at:expires}:null, modules:plan?16:0, products:PRODUCTS.filter(p=>active.has(p.sku)).map(p=>p.sku), features:{community:!!plan,group_support:!!plan&&plan.rank>=2,personal_support:!!plan&&plan.rank>=3}};
}
export function canRead(access,asset) {
  return (asset.module_no!==null && Number.isInteger(asset.module_no) && asset.module_no>=1 && asset.module_no<=access.modules)
    || (asset.product_sku!==null && access.products.includes(asset.product_sku));
}
