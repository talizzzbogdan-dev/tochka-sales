const enc=new TextEncoder(),dec=new TextDecoder();
const validUid=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
const validToken=v=>typeof v==="string"&&v.length>=20&&v.length<=8192&&/^[\x21-\x7e]+$/.test(v);
const normalizeEmail=v=>typeof v==="string"?v.trim().toLowerCase():"";
const validEmail=v=>v.length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const hex=v=>Uint8Array.from(v.match(/../g),x=>parseInt(x,16));
const base64=v=>btoa(String.fromCharCode(...v));
const unbase64=v=>Uint8Array.from(atob(v),c=>c.charCodeAt(0));
export function firebaseConfig(env){
  if(env.FIREBASE_ENABLED!=="true"||!/^AIza[A-Za-z0-9_-]{30,50}$/.test(env.FIREBASE_API_KEY||"")||
    !/^[a-z][a-z0-9-]{4,29}$/.test(env.FIREBASE_PROJECT_ID||"")||! /^[a-f0-9]{64}$/.test(env.FIREBASE_SESSION_KEY||""))return null;
  return {api_key:env.FIREBASE_API_KEY,project_id:env.FIREBASE_PROJECT_ID};
}
async function cipherKey(env){return crypto.subtle.importKey("raw",hex(env.FIREBASE_SESSION_KEY),"AES-GCM",false,["encrypt","decrypt"]);}
function aad(digest,uid){return enc.encode("firebase-refresh:v1:"+digest+":"+uid);}
async function seal(env,token,digest,uid){
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const data=await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:aad(digest,uid)},await cipherKey(env),enc.encode(token));
  return base64(iv)+"."+base64(new Uint8Array(data));
}
async function unseal(env,value,digest,uid){
  const [iv,data]=value.split(".");
  return dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:unbase64(iv),additionalData:aad(digest,uid)},await cipherKey(env),unbase64(data)));
}
class FirebaseServiceError extends Error {
  constructor(stage,kind){super("Firebase service unavailable");this.stage=stage;this.kind=kind;}
}
async function google(url,contentType,body){
  const stage=url.startsWith("https://securetoken.googleapis.com/")?"refresh":"lookup";
  // Use only standard fetch options; do not follow redirects with credential bodies.
  // Some runtime/proxy combinations reject AbortSignal.timeout on outbound requests.
  let timer;
  try {
    return await Promise.race([
      (async()=>{
        let res;
        try{res=await fetch(url,{method:"POST",headers:{"Content-Type":contentType},body,redirect:"manual"});}
        catch(e){
          const msg=String(e?.message||"");
          const kind=/dns|resolve|ENOTFOUND/i.test(msg)?"dns":/tls|ssl|certif/i.test(msg)?"tls":/redirect/i.test(msg)?"redirect":/abort|timeout|timed out/i.test(msg)?"timeout":/unsupported|not a function|not implemented/i.test(msg)?"runtime":"network";
          throw new FirebaseServiceError(stage,kind);
        }
        if(res.status===400||res.status===401||res.status===403)return null;
        if(!res.ok)throw new FirebaseServiceError(stage,res.status===429?"quota":res.status>=300&&res.status<400?"redirect":"upstream");
        try{return await res.json();}catch{throw new FirebaseServiceError(stage,"response");}
      })(),
      new Promise((_,reject)=>{timer=setTimeout(()=>reject(new FirebaseServiceError(stage,"timeout")),12000);})
    ]);
  }finally{clearTimeout(timer);}
}
async function verifyRefresh(env,token){
  const cfg=firebaseConfig(env);if(!cfg||!validToken(token))return null;
  const refreshed=await google("https://securetoken.googleapis.com/v1/token?key="+cfg.api_key,"application/x-www-form-urlencoded",
    new URLSearchParams({grant_type:"refresh_token",refresh_token:token}).toString());
  // This is a server-to-server exchange with Google, not client-decoded claims.
  if(!refreshed||!validUid(refreshed.user_id)||!validToken(refreshed.id_token)||!validToken(refreshed.refresh_token))return null;
  // Secure Token returns the numeric project number, not the textual project ID.
  // Exchange is bound to the configured project API key by Google's project-number matching.
  // Also check the returned JWT audience and issuer against our known Firebase project.
  let claims;try{const p=refreshed.id_token.split(".");if(p.length!==3)return null;claims=JSON.parse(dec.decode(unbase64(p[1].replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(p[1].length/4)*4,"="))));}catch{return null;}
  if(claims.aud!==cfg.project_id||claims.iss!=="https://securetoken.google.com/"+cfg.project_id||claims.sub!==refreshed.user_id||!Number.isSafeInteger(claims.exp)||claims.exp<=Math.floor(Date.now()/1000))return null;
  const account=await google("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key="+cfg.api_key,"application/json",JSON.stringify({idToken:refreshed.id_token}));
  const user=account?.users?.length===1?account.users[0]:null;
  if(!user||user.localId!==refreshed.user_id||user.disabled===true)return null;
  const email=normalizeEmail(user.email);
  return {uid:refreshed.user_id,email,verified:user.emailVerified===true&&validEmail(email),refresh:refreshed.refresh_token};
}
async function body(req){
  if(req.headers.get("Content-Type")?.split(";")[0].trim()!=="application/json"||!req.body)return null;
  const r=req.body.getReader(),d=new TextDecoder();let n=0,s="";
  try{for(;;){const {done,value}=await r.read();if(done)break;n+=value.length;if(n>10000){await r.cancel();return null;}s+=d.decode(value,{stream:true});}return JSON.parse(s+d.decode());}catch{return null;}finally{r.releaseLock();}
}
export async function firebaseSessionActive(env,db,digest,t,user){
  const link=await db.prepare("SELECT firebase_uid,encrypted_refresh,checked_at FROM firebase_sessions WHERE token_hash=?").bind(digest).first();
  if(!link)return true; // legacy sessions are unchanged
  if(!firebaseConfig(env))return false;
  // Check provider revocation on every admin operation, and within 5 minutes for students.
  if(user.role==="student"&&link.checked_at<=t&&t-link.checked_at<300)return true;
  let refresh;try{refresh=await unseal(env,link.encrypted_refresh,digest,link.firebase_uid);}catch{return false;}
  const profile=await verifyRefresh(env,refresh);
  if(!profile||!profile.verified||profile.uid!==link.firebase_uid||profile.email!==normalizeEmail(user.email)){
    // If a concurrent successful refresh rotated the token, don't invalidate the new token.
    const latest=await db.prepare("SELECT encrypted_refresh,checked_at FROM firebase_sessions WHERE token_hash=?").bind(digest).first();
    if(latest&&latest.encrypted_refresh!==link.encrypted_refresh&&latest.checked_at>=link.checked_at)return false;
    await db.prepare("DELETE FROM sessions WHERE token_hash=?").bind(digest).run();
    return false;
  }
  await db.prepare("UPDATE firebase_sessions SET encrypted_refresh=?,checked_at=? WHERE token_hash=? AND encrypted_refresh=?").bind(await seal(env,profile.refresh,digest,profile.uid),t,digest,link.encrypted_refresh).run();
  return true;
}
export async function exchangeFirebase({req,env,db,t,reply,hash,randomToken,current,cookie,studentTTL,adminTTL}){
  if(!firebaseConfig(env))return reply({error:"firebase_unavailable"},503);
  let stage="provider";
  try{
  const profile=await verifyRefresh(env,(await body(req))?.refresh_token);
  if(!profile)return reply({error:"invalid_firebase_session"},401);
  if(!profile.verified)return reply({error:"email_not_verified"},403);
  const {uid,email}=profile;
  stage="identity";
  let link=await db.prepare("SELECT u.id,u.email,u.role,u.active FROM firebase_identities f JOIN users u ON u.id=f.user_id WHERE f.firebase_uid=?").bind(uid).first();
  if(link&&normalizeEmail(link.email)!==email)return reply({error:"email_changed_contact_support"},403);
  if(!link){
    let target=await db.prepare("SELECT id,email,role,active FROM users WHERE lower(email)=?").bind(email).first();
    if(target?.role==="admin"&&current?.id!==target.id)return reply({error:"admin_enrollment_required"},403);
    if(current&&normalizeEmail(current.email)!==email)return reply({error:"account_mismatch"},409);
    if(!target){
      await db.prepare("INSERT INTO users(id,email,role,active,created_at) VALUES (?,?,'student',1,?) ON CONFLICT(email) DO NOTHING").bind(crypto.randomUUID(),email,t).run();
      target=await db.prepare("SELECT id,email,role,active FROM users WHERE lower(email)=?").bind(email).first();
    }
    if(!target?.active||(target.role==="admin"&&current?.id!==target.id))return reply({error:"account_unavailable"},403);
    await db.prepare("INSERT INTO firebase_identities(firebase_uid,user_id,linked_at) VALUES (?,?,?) ON CONFLICT DO NOTHING").bind(uid,target.id,t).run();
    link=await db.prepare("SELECT u.id,u.email,u.role,u.active FROM firebase_identities f JOIN users u ON u.id=f.user_id WHERE f.firebase_uid=?").bind(uid).first();
    if(!link||link.id!==target.id)return reply({error:"identity_already_linked"},409);
  }
  if(!link.active||normalizeEmail(link.email)!==email||(current&&current.id!==link.id))return reply({error:"account_unavailable"},403);
  stage="crypto";
  const token=randomToken(),digest=await hash(token),ttl=link.role==="admin"?adminTTL:studentTTL;
  const encrypted=await seal(env,profile.refresh,digest,uid);
  stage="session";
  const result=await db.batch([
    db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) SELECT ?,id,?,? FROM users WHERE id=? AND active=1").bind(digest,t+ttl,t,link.id),
    db.prepare("INSERT INTO firebase_sessions(token_hash,firebase_uid,encrypted_refresh,checked_at) SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM sessions WHERE token_hash=?)").bind(digest,uid,encrypted,t,digest)
  ]);
  if(result[0].meta.changes!==1||result[1].meta.changes!==1)return reply({error:"account_unavailable"},403);
  return reply({ok:true},200,{"Set-Cookie":cookie(token,ttl)});
  }catch(e){
    // Public diagnostic categories only. Do not emit tokens, email, SQL or exception messages.
    const diagnostic=e instanceof FirebaseServiceError?e.stage+"_"+e.kind:stage;
    return reply({error:"unavailable",diagnostic},503);
  }
}
