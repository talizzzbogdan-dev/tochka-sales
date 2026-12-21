import { administerMaterials } from "./material-admin.mjs";
import { PLANS, PRODUCTS } from "./catalog.mjs";
const identifier=/^[A-Za-z0-9_-]{1,80}$/;
const emailPattern=/^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const uuid=()=>crypto.randomUUID();
const tiers=new Set(PLANS.map(p=>p.sku));
const products=new Set(PRODUCTS.map(p=>p.sku));
async function body(req){
  if(req.headers.get("Content-Type")?.split(";")[0].trim()!=="application/json"||!req.body)return null;
  const reader=req.body.getReader(),decoder=new TextDecoder();let size=0,text="";
  try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>4096){await reader.cancel();return null;}text+=decoder.decode(value,{stream:true});}text+=decoder.decode();const value=JSON.parse(text);return value&&typeof value==="object"&&!Array.isArray(value)?value:null;}catch{return null;}finally{reader.releaseLock();}
}
function audit(db,user,t,action,target,condition,args=[]){
  return db.prepare("INSERT INTO admin_audit(id,actor_id,action,target_id,created_at) SELECT ?,?,?,?,? WHERE "+condition).bind(uuid(),user.id,action,target,t,...args);
}
function getStudent(db,id){
  return db.prepare("SELECT id,email,active,created_at FROM users WHERE id=? AND role='student'").bind(id).first();
}
export async function administer({req,db,t,user,path,reply,randomToken,hash,bucket}){
  if(!user)return reply({error:"unauthorized"},401);
  if(user.role!=="admin")return reply({error:"forbidden"},403);
  if(path==="/api/admin/materials"||path.startsWith("/api/admin/materials/"))return await administerMaterials({req,db,t,user,path,reply,bucket});
  const post=req.method==="POST",get=req.method==="GET";
  if(get&&path==="/api/admin/check")return reply({ok:true});
  if(get&&path==="/api/admin/students"){
    const url=new URL(req.url),q=(url.searchParams.get("q")||"").trim().toLowerCase().slice(0,254),offset=Number(url.searchParams.get("offset")||0);
    if(!Number.isSafeInteger(offset)||offset<0||offset>1000000)return reply({error:"invalid_offset"},400);
    const {results}=await db.prepare("SELECT id,email,active,created_at FROM users WHERE role='student' AND instr(lower(email),?)>0 ORDER BY created_at DESC,id LIMIT 51 OFFSET ?").bind(q,offset).all();
    return reply({students:results.slice(0,50),next_offset:results.length>50?offset+50:null});
  }
  if(get&&path==="/api/admin/audit"){
    const {results}=await db.prepare("SELECT action,target_id,actor_id,created_at FROM admin_audit ORDER BY created_at DESC,id DESC LIMIT 50").all();
    return reply({events:results});
  }
  if(post&&path==="/api/admin/students"){
    const data=await body(req),email=typeof data?.email==="string"?data.email.trim().toLowerCase():"";
    if(email.length>254||!emailPattern.test(email))return reply({error:"invalid_email"},400);
    const id=uuid();
    const results=await db.batch([
      db.prepare("INSERT INTO users(id,email,role,active,created_at) VALUES (?,?,'student',1,?) ON CONFLICT(email) DO NOTHING").bind(id,email,t),
      audit(db,user,t,"student_created",id,"EXISTS (SELECT 1 FROM users WHERE id=?)",[id])
    ]);
    if(results[0].meta.changes!==1)return reply({error:"account_exists"},409);
    return reply({student:{id,email,active:1,created_at:t}},201);
  }
  const match=path.match(/^\/api\/admin\/students\/([A-Za-z0-9_-]{1,80})(?:\/(invite|grants|active))?$/);
  if(match){
    const [,id,action]=match;
    if(!identifier.test(id))return reply({error:"not_found"},404);
    const student=await getStudent(db,id);
    if(!student)return reply({error:"not_found"},404);
    if(get&&!action){
      const {results}=await db.prepare("SELECT id,sku,starts_at,expires_at,revoked_at,created_at FROM entitlements WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 100").bind(id).all();
      return reply({student,grants:results});
    }
    if(!post)return reply({error:"not_found"},404);
    const data=await body(req);
    if(!data)return reply({error:"invalid_body"},400);
    if(action==="invite"){
      if(!student.active)return reply({error:"inactive_student"},409);
      const code=randomToken(),digest=await hash(code);
      const results=await db.batch([
        db.prepare("DELETE FROM login_codes WHERE user_id=? AND used_at IS NULL AND EXISTS (SELECT 1 FROM users WHERE id=? AND role='student' AND active=1)").bind(id,id),
        db.prepare("INSERT INTO login_codes(code_hash,user_id,expires_at) SELECT ?,id,? FROM users WHERE id=? AND role='student' AND active=1").bind(digest,t+1800,id),
        audit(db,user,t,"invite_issued",id,"EXISTS (SELECT 1 FROM login_codes WHERE code_hash=?)",[digest])
      ]);
      if(results[1].meta.changes!==1)return reply({error:"inactive_student"},409);
      return reply({code,expires_at:t+1800},201);
    }
    if(action==="grants"){
      const {sku,starts_at,expires_at}=data;
      if(!tiers.has(sku)&&!products.has(sku))return reply({error:"invalid_sku"},400);
      if(!student.active)return reply({error:"inactive_student"},409);
      if(!Number.isSafeInteger(starts_at)||starts_at<t-86400||starts_at>t+366*86400)return reply({error:"invalid_start"},400);
      if(tiers.has(sku)?(!Number.isSafeInteger(expires_at)||expires_at<=starts_at||expires_at<=t||expires_at-starts_at>31*86400):expires_at!==null)return reply({error:"invalid_expiry"},400);
      const grantId=uuid();
      const results=await db.batch([
        db.prepare("INSERT INTO entitlements(id,user_id,sku,starts_at,expires_at,created_at) SELECT ?,id,?,?,?,? FROM users WHERE id=? AND role='student' AND active=1 AND NOT EXISTS (SELECT 1 FROM entitlements e WHERE e.user_id=? AND e.sku=? AND e.revoked_at IS NULL AND (e.expires_at IS NULL OR e.expires_at>?) AND (? IS NULL OR e.starts_at<?))").bind(grantId,sku,starts_at,expires_at,t,id,id,sku,starts_at,expires_at,expires_at),
        audit(db,user,t,"access_granted",id,"EXISTS (SELECT 1 FROM entitlements WHERE id=?)",[grantId])
      ]);
      if(results[0].meta.changes!==1)return reply({error:"overlapping_or_inactive",message:"Existing access overlaps or the student is inactive"},409);
      return reply({grant_id:grantId},201);
    }
    if(action==="active"){
      if(typeof data.active!=="boolean")return reply({error:"invalid_active"},400);
      const active=data.active?1:0;
      const statements=[db.prepare("UPDATE users SET active=? WHERE id=? AND role='student'").bind(active,id)];
      if(!active)statements.push(db.prepare("DELETE FROM sessions WHERE user_id=?").bind(id),db.prepare("DELETE FROM login_codes WHERE user_id=? AND used_at IS NULL").bind(id));
      statements.push(audit(db,user,t,active?"student_enabled":"student_disabled",id,"EXISTS (SELECT 1 FROM users WHERE id=? AND role='student' AND active=?)",[id,active]));
      const results=await db.batch(statements);
      if(results[0].meta.changes!==1)return reply({error:"not_found"},404);
      return reply({ok:true,active});
    }
  }
  const grantMatch=path.match(/^\/api\/admin\/grants\/([A-Za-z0-9_-]{1,80})\/revoke$/);
  if(post&&grantMatch){
    const data=await body(req);if(!data)return reply({error:"invalid_body"},400);
    const id=grantMatch[1],grant=await db.prepare("SELECT e.id,e.user_id FROM entitlements e JOIN users u ON u.id=e.user_id WHERE e.id=? AND e.revoked_at IS NULL AND u.role='student'").bind(id).first();
    if(!grant)return reply({error:"not_found"},404);
    const results=await db.batch([
      db.prepare("UPDATE entitlements SET revoked_at=? WHERE id=? AND revoked_at IS NULL AND EXISTS (SELECT 1 FROM users WHERE id=entitlements.user_id AND role='student')").bind(t,id),
      audit(db,user,t,"access_revoked",grant.user_id,"EXISTS (SELECT 1 FROM entitlements WHERE id=? AND revoked_at=?)",[id,t])
    ]);
    if(results[0].meta.changes!==1)return reply({error:"not_found"},404);
    return reply({ok:true});
  }
  return reply({error:"not_found"},404);
}
