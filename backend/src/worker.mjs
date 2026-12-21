const SESSION_TTL = 7 * 86400;
const COOKIE = "__Host-tochka_session";
const TOKEN = /^[a-f0-9]{64}$/;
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
async function currentUser(req,db,t) {
  const token=readCookie(req);
  if(!token) return null;
  return db.prepare("SELECT u.id,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1").bind(await hash(token),t).first();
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
    const db=env.DB,t=now();
    if(req.method==="GET" && path==="/api/health") { await db.prepare("SELECT 1 AS ok").first(); return reply({ok:true,stage:"foundation"}); }
    if(req.method==="POST" && path==="/api/auth/exchange") {
      const code=await readCode(req);
      if(!code) return reply({error:"invalid_code"},400);
      const codeHash=await hash(code), token=randomToken(), tokenHash=await hash(token);
      const results=await db.batch([
        db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) SELECT ?,c.user_id,?,? FROM login_codes c JOIN users u ON u.id=c.user_id WHERE c.code_hash=? AND c.used_at IS NULL AND c.expires_at>? AND u.active=1").bind(tokenHash,t+SESSION_TTL,t,codeHash,t),
        db.prepare("UPDATE login_codes SET used_at=? WHERE code_hash=? AND EXISTS (SELECT 1 FROM sessions WHERE token_hash=?)").bind(t,codeHash,tokenHash)
      ]);
      if(results[0].meta.changes!==1 || results[1].meta.changes!==1) return reply({error:"invalid_or_expired_code"},401);
      return reply({ok:true},200,{"Set-Cookie":cookie(token,SESSION_TTL)});
    }
    if(req.method==="GET" && path==="/api/auth/me") {
      const user=await currentUser(req,db,t);
      return user ? reply({user}) : reply({error:"unauthorized"},401);
    }
    if(req.method==="POST" && path==="/api/auth/logout") {
      const token=readCookie(req);
      if(token) await db.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await hash(token)).run();
      return reply({ok:true},200,{"Set-Cookie":cookie("",0)});
    }
    if(req.method==="GET" && path==="/api/admin/check") {
      const user=await currentUser(req,db,t);
      if(!user)return reply({error:"unauthorized"},401);
      return user.role==="admin" ? reply({ok:true}) : reply({error:"forbidden"},403);
    }
    return reply({error:"not_found"},404);
  } catch {return reply({error:"unavailable"},503);}
}};
