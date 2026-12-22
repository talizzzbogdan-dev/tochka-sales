const idPattern=/^[A-Za-z0-9_]{5,128}$/;
const validId=value=>typeof value==="string"&&idPattern.test(value);
const emailPattern=/^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const enc=new TextEncoder();
const jsonHeaders={"Content-Type":"application/json"};
export function clerkConfig(env){
  if(env.CLERK_ENABLED!=="true"||!env.CLERK_SECRET_KEY||!env.CLERK_PUBLISHABLE_KEY||!env.CLERK_ISSUER)return null;
  try{
    const issuer=new URL(env.CLERK_ISSUER);
    if(issuer.protocol!=="https:"||issuer.origin!==env.CLERK_ISSUER||!issuer.hostname.endsWith(".tocchhka.pro"))return null;
    const pk=env.CLERK_PUBLISHABLE_KEY;
    if(!/^pk_live_[A-Za-z0-9+/=]+$/.test(pk)||atob(pk.slice(8))!==issuer.hostname+"$")return null;
    if(!env.CLERK_SECRET_KEY.startsWith("sk_live_"))return null;
    return {issuer:issuer.origin,publishable_key:pk};
  }catch{return null;}
}
function decode(s){if(!/^[A-Za-z0-9_-]+$/.test(s))throw Error("token");return Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(s.length/4)*4,"=")),c=>c.charCodeAt(0));}
function decodeJson(s){return JSON.parse(new TextDecoder().decode(decode(s)));}
async function providerFetch(url, options={}){
  const res=await fetch(url,{...options,redirect:"error",signal:AbortSignal.timeout(8000)});
  if(res.status===404||res.status===401)return null;
  if(!res.ok)throw Error("provider unavailable");
  return res.json();
}
async function backend(env,path,method="GET"){
  return providerFetch("https://api.clerk.com/v1"+path,{method,headers:{Authorization:"Bearer "+env.CLERK_SECRET_KEY,...jsonHeaders}});
}
export async function clerkSessionActive(env,sessionId,userId){
  if(!clerkConfig(env)||!validId(sessionId)||!validId(userId))return false;
  const s=await backend(env,"/sessions/"+encodeURIComponent(sessionId));
  return !!s&&s.id===sessionId&&s.user_id===userId&&s.status==="active"&&Number.isFinite(s.expire_at)&&s.expire_at>Date.now();
}
export async function revokeClerk(env,sessionId){
  if(!clerkConfig(env)||!validId(sessionId))return;
  await backend(env,"/sessions/"+encodeURIComponent(sessionId)+"/revoke","POST");
}
async function tokenClaims(env,token,now){
  const cfg=clerkConfig(env);if(!cfg||typeof token!=="string"||token.length>8192)return null;
  let parts,header,claims,sig;
  try{
    parts=token.split(".");if(parts.length!==3)return null;
    header=decodeJson(parts[0]);claims=decodeJson(parts[1]);sig=decode(parts[2]);
    if(header.alg!=="RS256"||typeof header.kid!=="string"||header.kid.length>128||claims.iss!==cfg.issuer||claims.azp!==env.APP_ORIGIN||claims.sts==="pending"||!validId(claims.sub)||!validId(claims.sid)||!Number.isSafeInteger(claims.exp)||!Number.isSafeInteger(claims.nbf)||claims.exp<=now||claims.nbf>now+5||claims.exp>now+300)return null;
  }catch{return null;}
  const jwks=await providerFetch(cfg.issuer+"/.well-known/jwks.json");
  const matches=jwks?.keys?.filter(k=>k.kid===header.kid&&k.kty==="RSA"&&(!k.alg||k.alg==="RS256")&&(!k.use||k.use==="sig"));
  if(matches?.length!==1)return null;
  try{const key=await crypto.subtle.importKey("jwk",matches[0],{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
    if(!await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,sig,enc.encode(parts[0]+"."+parts[1])))return null;
  }catch{return null;}
  return claims;
}
async function body(req){
  if(req.headers.get("Content-Type")?.split(";")[0].trim()!=="application/json"||!req.body)return null;
  const r=req.body.getReader(),d=new TextDecoder();let n=0,s="";
  try{for(;;){const {done,value}=await r.read();if(done)break;n+=value.length;if(n>10000){await r.cancel();return null;}s+=d.decode(value,{stream:true});}return JSON.parse(s+d.decode());}catch{return null;}finally{r.releaseLock();}
}
export async function exchangeClerk({req,env,db,t,reply,hash,randomToken,current,cookie,studentTTL,adminTTL}){
  if(!clerkConfig(env))return reply({error:"clerk_unavailable"},503);
  const claims=await tokenClaims(env,(await body(req))?.token,t);
  if(!claims||!await clerkSessionActive(env,claims.sid,claims.sub))return reply({error:"invalid_clerk_session"},401);
  const profile=await backend(env,"/users/"+encodeURIComponent(claims.sub));
  if(!profile||profile.id!==claims.sub||profile.banned||profile.locked)return reply({error:"invalid_clerk_user"},401);
  const primary=profile.email_addresses?.find(e=>e.id===profile.primary_email_address_id&&e.verification?.status==="verified");
  const email=typeof primary?.email_address==="string"?primary.email_address.trim().toLowerCase():"";
  if(!emailPattern.test(email)||email.length>254)return reply({error:"email_not_verified"},403);
  let link=await db.prepare("SELECT u.id,u.email,u.role,u.active FROM clerk_identities c JOIN users u ON u.id=c.user_id WHERE c.clerk_user_id=?").bind(claims.sub).first();
  if(link&&link.email.toLowerCase()!==email)return reply({error:"email_changed_contact_support"},403);
  if(!link){
    let target=await db.prepare("SELECT id,email,role,active FROM users WHERE lower(email)=?").bind(email).first();
    // An administrator must connect the new identity while already signed in as that administrator.
    if(target?.role==="admin"&&current?.id!==target.id)return reply({error:"admin_enrollment_required"},403);
    if(current&&current.email.toLowerCase()!==email)return reply({error:"account_mismatch"},409);
    if(!target){
      await db.prepare("INSERT INTO users(id,email,role,active,created_at) VALUES (?,?,'student',1,?) ON CONFLICT(email) DO NOTHING").bind(crypto.randomUUID(),email,t).run();
      target=await db.prepare("SELECT id,email,role,active FROM users WHERE lower(email)=?").bind(email).first();
    }
    if(!target?.active||(target.role==="admin"&&current?.id!==target.id))return reply({error:"account_unavailable"},403);
    await db.prepare("INSERT INTO clerk_identities(clerk_user_id,user_id,linked_at) VALUES (?,?,?) ON CONFLICT DO NOTHING").bind(claims.sub,target.id,t).run();
    link=await db.prepare("SELECT u.id,u.email,u.role,u.active FROM clerk_identities c JOIN users u ON u.id=c.user_id WHERE c.clerk_user_id=?").bind(claims.sub).first();
    if(!link||link.id!==target.id)return reply({error:"identity_already_linked"},409);
  }
  if(!link.active||link.email.toLowerCase()!==email||(current&&current.id!==link.id))return reply({error:"account_unavailable"},403);
  const token=randomToken(),digest=await hash(token),ttl=link.role==="admin"?adminTTL:studentTTL;
  const result=await db.batch([
    db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) SELECT ?,id,?,? FROM users WHERE id=? AND active=1").bind(digest,t+ttl,t,link.id),
    db.prepare("INSERT INTO clerk_sessions(token_hash,clerk_session_id,clerk_user_id) SELECT ?,?,? WHERE EXISTS (SELECT 1 FROM sessions WHERE token_hash=?)").bind(digest,claims.sid,claims.sub,digest)
  ]);
  if(result[0].meta.changes!==1||result[1].meta.changes!==1)return reply({error:"account_unavailable"},403);
  return reply({ok:true},200,{"Set-Cookie":cookie(token,ttl)});
}
