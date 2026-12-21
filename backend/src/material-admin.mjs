import {PRODUCTS} from "./catalog.mjs";
const MAX=10*1024*1024;
const SUFFIXES=new Set(["pdf","txt","md","docx","xlsx","zip","pptx"]);
const PRODUCTS_SKU=new Set(PRODUCTS.map(p=>p.sku));
async function limitedBytes(req,max){
 if(!req.body)return null;
 const n=Number(req.headers.get("Content-Length")||0);
 if(n>max)return null;
 const reader=req.body.getReader(),chunks=[];let total=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>max){await reader.cancel();return null;}chunks.push(value);}const result=new Uint8Array(total);let offset=0;for(const c of chunks){result.set(c,offset);offset+=c.byteLength;}return result;}finally{reader.releaseLock();}
}
function audit(db,user,t,action,id){
 return db.prepare("INSERT INTO admin_audit(id,actor_id,action,target_id,created_at) VALUES (?,?,?,?,?)").bind(crypto.randomUUID(),user.id,action,id,t);
}
export async function administerMaterials({req,db,t,user,path,reply,bucket}){
 const url=new URL(req.url);
 if(req.method==="GET"&&path==="/api/admin/materials"){
  const offset=Number(url.searchParams.get("offset")||0);
  if(!Number.isSafeInteger(offset)||offset<0||offset>1000000)return reply({error:"invalid_offset"},400);
  const {results}=await db.prepare("SELECT id,title,filename,module_no,product_sku,published FROM material_assets ORDER BY module_no,id LIMIT 101 OFFSET ?").bind(offset).all();
  return reply({materials:results.slice(0,100),next_offset:results.length>100?offset+100:null,storage_connected:!!bucket,max_bytes:MAX});
 }
 if(req.method==="POST"&&path==="/api/admin/materials/upload"){
  if(!bucket)return reply({error:"storage_unavailable"},503);
  if(req.headers.get("Content-Type")?.split(";")[0].trim()!=="application/octet-stream")return reply({error:"invalid_body"},400);
  const title=(url.searchParams.get("title")||"").trim(),original=url.searchParams.get("filename")||"";
  const scope=url.searchParams.get("scope"),target=url.searchParams.get("target");
  const suffix=original.split(".").at(-1).toLowerCase();
  if(!title||title.length>160||original.length>200||!SUFFIXES.has(suffix))return reply({error:"invalid_metadata"},400);
  let moduleNo=null,productSku=null;
  if(scope==="module"&&/^(?:[1-9]|1[0-6])$/.test(target||""))moduleNo=Number(target);
  else if(scope==="product"&&PRODUCTS_SKU.has(target))productSku=target;
  else return reply({error:"invalid_scope"},400);
  const data=await limitedBytes(req,MAX);
  if(!data||!data.length)return reply({error:"empty_or_too_large"},413);
  const id=crypto.randomUUID(),objectKey="academy/"+id+"."+suffix;
  let filename=original.replace(/[^A-Za-z0-9._-]/g,"_").slice(-120);
  if(!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename)||!filename.endsWith("."+suffix))filename="material."+suffix;
  await bucket.put(objectKey,data,{httpMetadata:{contentType:"application/octet-stream"}});
  try{await db.batch([
    db.prepare("INSERT INTO material_assets(id,title,object_key,filename,module_no,product_sku,published) VALUES (?,?,?,?,?,?,0)").bind(id,title,objectKey,filename,moduleNo,productSku),
    audit(db,user,t,"material_uploaded",id)
  ]);}catch(e){try{await bucket.delete(objectKey);}catch{}throw e;}
  return reply({material:{id,title,filename,module_no:moduleNo,product_sku:productSku,published:0}},201);
 }
 const m=path.match(/^\/api\/admin\/materials\/([A-Za-z0-9_-]{1,80})\/(publish|unpublish)$/);
 if(req.method==="POST"&&m){
  const [,id,action]=m,asset=await db.prepare("SELECT id,object_key,published FROM material_assets WHERE id=?").bind(id).first();
  if(!asset)return reply({error:"not_found"},404);
  if(action==="publish"&&(!bucket||!await bucket.head(asset.object_key)))return reply({error:"storage_unavailable"},503);
  const published=action==="publish"?1:0;
  if(asset.published!==published)await db.batch([db.prepare("UPDATE material_assets SET published=? WHERE id=?").bind(published,id),audit(db,user,t,published?"material_published":"material_unpublished",id)]);
  return reply({ok:true,published});
 }
 return reply({error:"not_found"},404);
}
