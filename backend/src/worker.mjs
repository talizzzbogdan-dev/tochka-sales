import { clerkConfig, exchangeClerk, clerkSessionActive, revokeClerk } from "./clerk-auth.mjs";
import { materialStore } from "./material-storage.mjs";
import { administer } from "./admin.mjs";
import { PLANS, PRODUCTS, resolveAccess, canRead } from "./catalog.mjs";
const ADMIN_SESSION_TTL = 7 * 86400;
const STUDENT_SESSION_TTL = 30 * 86400;
const STUDENT_MAX_SESSION_AGE = 180 * 86400;
const STUDENT_REFRESH_THRESHOLD = 7 * 86400;
const COOKIE = "__Host-tochka_session";
const TOKEN = /^[a-f0-9]{64}$/;
const READER_PAGES = Object.freeze({"TOCHKA_SALES_CASEBOOK_STUDENT.pdf":5,"TOCHKA_SALES_MODULE_01_STUDENT.pdf":6,"TOCHKA_SALES_MODULE_02_STUDENT.pdf":6,"TOCHKA_SALES_MODULE_03_STUDENT.pdf":3,"TOCHKA_SALES_MODULE_04_STUDENT.pdf":3,"TOCHKA_SALES_MODULE_05_STUDENT.pdf":2,"TOCHKA_SALES_MODULE_06_STUDENT.pdf":3,"TOCHKA_SALES_MODULE_07_STUDENT.pdf":2,"TOCHKA_SALES_MODULE_08_STUDENT.pdf":3,"TOCHKA_SALES_MODULE_09_STUDENT.pdf":2,"TOCHKA_SALES_MODULE_10_STUDENT.pdf":2,"TOCHKA_SALES_MODULE_11_STUDENT.pdf":2,"TOCHKA_SALES_MODULE_12_STUDENT.pdf":2,"TOCHKA_SALES_MODULE_13_STUDENT.pdf":2,"TOCHKA_SALES_MODULE_14_STUDENT.pdf":2,"TOCHKA_SALES_MODULE_15_STUDENT.pdf":2,"TOCHKA_SALES_MODULE_16_STUDENT.pdf":3});
export const now = () => Math.floor(Date.now()/1000);
export const randomToken = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), x => x.toString(16).padStart(2,"0")).join("");
export async function hash(token) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token))), x=>x.toString(16).padStart(2,"0")).join("");
}
function cookie(token, ttl) { return COOKIE+"="+token+"; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age="+ttl; }
function readCookie(request) {
  const values=(request.headers.get("Cookie")||"").split(";").map(v=>v.trim()).filter(v=>v.startsWith(COOKIE+"=")).map(v=>v.slice(COOKIE.length+1));
  return values.length===1 && TOKEN.test(values[0]) ? values[0] : null;
}
function response(data,status,origin,extra={}) {
  const headers = {"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Vary":"Origin",...extra};
  if(origin) Object.assign(headers,{"Access-Control-Allow-Origin":origin,"Access-Control-Allow-Credentials":"true"});
  return new Response(JSON.stringify(data),{status,headers});
}
async function validProviderSession(env,db,digest){
  const link=await db.prepare("SELECT clerk_session_id,clerk_user_id FROM clerk_sessions WHERE token_hash=?").bind(digest).first();
  return !link||await clerkSessionActive(env,link.clerk_session_id,link.clerk_user_id);
}
async function currentUser(req,db,t,env) {
  const token=readCookie(req);
  if(!token) return null;
  const digest=await hash(token);
  const user=await db.prepare("SELECT u.id,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1").bind(digest,t).first();
  return user&&await validProviderSession(env,db,digest)?user:null;
}
async function userAccess(db,user,t) {
  const {results}=await db.prepare("SELECT sku,expires_at FROM entitlements WHERE user_id=? AND starts_at<=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)").bind(user.id,t,t).all();
  return resolveAccess(results);
}
function download(object,filename,origin){
  const safe=/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(filename)?filename:"material.bin";
  const headers={"Content-Type":"application/octet-stream","Content-Disposition":'attachment; filename="'+safe+'"',"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff","Vary":"Origin","Referrer-Policy":"no-referrer"};
  if(origin)Object.assign(headers,{"Access-Control-Allow-Origin":origin,"Access-Control-Allow-Credentials":"true"});
  return new Response(object.body,{headers});
}
// Reader images are stored privately; originals are never returned for modules.
function readerPages(asset){
  if(asset.module_no==null || !Object.hasOwn(READER_PAGES,asset.filename))return 0;
  const expected=asset.filename==="TOCHKA_SALES_CASEBOOK_STUDENT.pdf"?16:Number(asset.filename.match(/MODULE_(\d+)/)?.[1]);
  return expected===asset.module_no?READER_PAGES[asset.filename]:0;
}
async function renderReaderPage(storage,asset,page,origin){
  const object=await storage.get("reader/v1/"+asset.filename+"/"+page);
  if(!object)return null;
  const b64=await new Response(object.body).text();
  if(b64.length>1000000||!/^\/9j\/[A-Za-z0-9+/=]+$/.test(b64))return null;
  const image='<svg xmlns="http://www.w3.org/2000/svg" width="1190" height="1684" viewBox="0 0 1190 1684"><image width="1190" height="1684" href="data:image/jpeg;base64,'+b64+'"/></svg>';
  const headers={"Content-Type":"image/svg+xml; charset=utf-8","Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff","Vary":"Origin, Cookie","Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'none'; img-src data:; sandbox","X-Robots-Tag":"noindex, noarchive"};
  if(origin)Object.assign(headers,{"Access-Control-Allow-Origin":origin,"Access-Control-Allow-Credentials":"true"});
  return new Response(image,{headers});
}
async function readCode(req) {
  if(req.headers.get("Content-Type")?.split(";")[0].trim()!=="application/json" || !req.body) return null;
  const reader=req.body.getReader();
  let total=0; const decoder=new TextDecoder(); let body="";
  try {
    for(;;) { const {done,value}=await reader.read(); if(done)break; total+=value.byteLength; if(total>1024){await reader.cancel();return null;} body+=decoder.decode(value,{stream:true}); }
    body+=decoder.decode();
    const code=JSON.parse(body)?.code;
    return typeof code==="string" && TOKEN.test(code) ? code : null;
  } catch {return null;} finally {reader.releaseLock();}
}
export default {async fetch(req,env) {
  const expected=env.APP_ORIGIN;
  if(!expected || !env.DB) return response({error:"unavailable"},503,null);
  const supplied=req.headers.get("Origin");
  const origin=supplied===expected?expected:null;
  const path=new URL(req.url).pathname;
  const reply=(data,status=200,extra={})=>response(data,status,origin,extra);
  if(supplied && !origin) return reply({error:"forbidden_origin"},403);
  if(req.method==="OPTIONS") {
    if(!origin) return reply({error:"forbidden_origin"},403);
    return new Response(null,{status:204,headers:{"Access-Control-Allow-Origin":origin,"Access-Control-Allow-Credentials":"true","Access-Control-Allow-Methods":"GET, POST, OPTIONS","Access-Control-Allow-Headers":"Content-Type","Vary":"Origin","Cache-Control":"no-store"}});
  }
  if(req.method==="POST" && !origin) return reply({error:"forbidden_origin"},403);
  try {
    const db=env.DB,t=now(),storage=materialStore(env);
    if(req.method==="GET" && path==="/api/health") { await db.prepare("SELECT 1 AS ok").first(); return reply({ok:true,stage:"foundation",student_session_days:30,reader_version:2,clerk_enabled:!!clerkConfig(env)}); }
    if(req.method==="GET" && path==="/api/auth/config") return reply({clerk:clerkConfig(env)});
    if(req.method==="POST" && path==="/api/auth/clerk") return await exchangeClerk({req,env,db,t,reply,hash,randomToken,current:await currentUser(req,db,t,env),cookie,studentTTL:STUDENT_SESSION_TTL,adminTTL:ADMIN_SESSION_TTL});
    if(req.method==="POST" && path==="/api/auth/exchange") {
      const code=await readCode(req);
      if(!code) return reply({error:"invalid_code"},400);
      const codeHash=await hash(code), token=randomToken(), tokenHash=await hash(token);
      const results=await db.batch([
        db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) SELECT ?,c.user_id,CASE WHEN u.role='student' THEN ? ELSE ? END,? FROM login_codes c JOIN users u ON u.id=c.user_id WHERE c.code_hash=? AND c.used_at IS NULL AND c.expires_at>? AND u.active=1").bind(tokenHash,t+STUDENT_SESSION_TTL,t+ADMIN_SESSION_TTL,t,codeHash,t),
        db.prepare("UPDATE login_codes SET used_at=? WHERE code_hash=? AND EXISTS (SELECT 1 FROM sessions WHERE token_hash=?)").bind(t,codeHash,tokenHash)
      ]);
      if(results[0].meta.changes!==1 || results[1].meta.changes!==1) return reply({error:"invalid_or_expired_code"},401);
      const session=await db.prepare("SELECT expires_at FROM sessions WHERE token_hash=?").bind(tokenHash).first();
      if(!session)return reply({error:"unavailable"},503);
      return reply({ok:true},200,{"Set-Cookie":cookie(token,session.expires_at-t)});
    }
    if(req.method==="GET" && path==="/api/auth/me") {
      const token=readCookie(req);
      if(!token)return reply({error:"unauthorized"},401);
      const tokenHash=await hash(token);
      const session=await db.prepare("SELECT u.id,u.email,u.role,s.expires_at,s.created_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1").bind(tokenHash,t).first();
      if(!session||!await validProviderSession(env,db,tokenHash))return reply({error:"unauthorized"},401);
      const user={id:session.id,email:session.email,role:session.role};
      // Renew only authenticated student sessions from the configured application.
      // Admin sessions retain their existing seven-day limit.
      if(origin && session.role==="student" && session.expires_at-t<=STUDENT_REFRESH_THRESHOLD){
        const expiry=Math.min(t+STUDENT_SESSION_TTL,session.created_at+STUDENT_MAX_SESSION_AGE);
        if(expiry>session.expires_at){
          const result=await db.prepare("UPDATE sessions SET expires_at=? WHERE token_hash=? AND expires_at=? AND expires_at>? AND EXISTS (SELECT 1 FROM users WHERE id=sessions.user_id AND active=1 AND role='student')").bind(expiry,tokenHash,session.expires_at,t).run();
          if(result.meta.changes===1)return reply({user},200,{"Set-Cookie":cookie(token,expiry-t)});
        }
      }
      return reply({user});
    }
    if(req.method==="POST" && path==="/api/auth/logout") {
      const token=readCookie(req);
      if(token){const digest=await hash(token);const linked=await db.prepare("SELECT clerk_session_id FROM clerk_sessions WHERE token_hash=?").bind(digest).first();
        if(linked){try{await revokeClerk(env,linked.clerk_session_id);}catch{await db.prepare("DELETE FROM sessions WHERE token_hash=?").bind(digest).run();return reply({ok:true,provider_logout_pending:true},200,{"Set-Cookie":cookie("",0)});}}
        await db.prepare("DELETE FROM sessions WHERE token_hash=?").bind(digest).run();}
      return reply({ok:true},200,{"Set-Cookie":cookie("",0)});
    }
    if(req.method==="GET" && path==="/api/catalog") return reply({plans:PLANS,products:PRODUCTS,sales_open:false});
    if(req.method==="GET" && path==="/api/learning/access") {
      const user=await currentUser(req,db,t,env);
      if(!user)return reply({error:"unauthorized"},401);
      const access=await userAccess(db,user,t);
      const {results}=await db.prepare("SELECT id,title,filename,module_no,product_sku FROM material_assets WHERE published=1 ORDER BY module_no,id").all();
      const materials=storage?results.filter(a=>canRead(access,a)&&(a.module_no==null||readerPages(a)>0)).map(a=>({id:a.id,title:a.title,module_no:a.module_no,product_sku:a.product_sku,...a.module_no!=null?{reader_pages:readerPages(a)}:{}})):[];
      return reply({access,materials,payment_available:false});
    }
    const assetMatch=path.match(/^\/api\/learning\/materials\/([A-Za-z0-9_-]{1,80})(?:\/page\/([1-9][0-9]?))?$/);
    if(req.method==="GET" && assetMatch) {
      const user=await currentUser(req,db,t,env);
      if(!user)return reply({error:"unauthorized"},401);
      const access=await userAccess(db,user,t);
      const asset=await db.prepare("SELECT id,object_key,filename,module_no,product_sku FROM material_assets WHERE id=? AND published=1").bind(assetMatch[1]).first();
      if(!asset||!canRead(access,asset))return reply({error:"not_found"},404);
      if(!storage)return reply({error:"unavailable"},503);
      if(asset.module_no!=null){
        if(!assetMatch[2])return reply({error:"reader_only"},403);
        const page=Number(assetMatch[2]);
        if(page>readerPages(asset))return reply({error:"not_found"},404);
        const result=await renderReaderPage(storage,asset,page,origin);
        return result||reply({error:"page_unavailable"},503);
      }
      if(assetMatch[2])return reply({error:"not_found"},404);
      const object=await storage.get(asset.object_key);
      if(!object)return reply({error:"not_found"},404);
      return download(object,asset.filename,origin);
    }
    if(path.startsWith("/api/admin/")) {
      const user=await currentUser(req,db,t,env);
      return await administer({req,db,t,user,path,reply,randomToken,hash,bucket:storage});
    }
    return reply({error:"not_found"},404);
  } catch {return reply({error:"unavailable"},503);}
}};
