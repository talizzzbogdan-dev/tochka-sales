import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import worker,{hash,randomToken,now} from "../src/worker.mjs";
const ORIGIN="https://sales.tocchhka.pro";
function setup(){
 const sqlite=new DatabaseSync(":memory:");sqlite.exec(readFileSync(new URL("../migrations/0001_auth.sql",import.meta.url),"utf8"));sqlite.exec(readFileSync(new URL("../migrations/0002_access.sql",import.meta.url),"utf8"));sqlite.exec(readFileSync(new URL("../migrations/0003_admin.sql",import.meta.url),"utf8"));
 sqlite.exec(readFileSync(new URL("../migrations/0004_firebase_auth.sql",import.meta.url),"utf8"));
 const db={prepare(sql){return {bind(...args){return {first:async()=>sqlite.prepare(sql).get(...args)||null,all:async()=>({results:sqlite.prepare(sql).all(...args)}),run:async()=>({meta:{changes:Number(sqlite.prepare(sql).run(...args).changes)}}),sql,args}},first:async()=>sqlite.prepare(sql).get()||null,all:async()=>({results:sqlite.prepare(sql).all()})}},async batch(stmts){sqlite.exec("BEGIN");try{const results=stmts.map(s=>({meta:{changes:Number(sqlite.prepare(s.sql).run(...s.args).changes)}}));sqlite.exec("COMMIT");return results;}catch(e){sqlite.exec("ROLLBACK");throw e;}}};
 return {sqlite,env:{DB:db,APP_ORIGIN:ORIGIN}};
}
async function issue(sqlite,id,role="student",expired=false){
 const code=randomToken();sqlite.prepare("INSERT OR IGNORE INTO users VALUES (?,?,?,?,?)").run(id,id+"@example.com",role,1,now());
 sqlite.prepare("INSERT INTO login_codes VALUES (?,?,?,NULL)").run(await hash(code),id,now()+(expired?-1:1000));return code;
}
function call(env,path,opts={}){
 const headers={Origin:opts.origin??ORIGIN,...opts.cookie&&{Cookie:opts.cookie},...opts.code&&{"Content-Type":"application/json"}};
 return worker.fetch(new Request("https://api.sales.tocchhka.pro"+path,{method:opts.method||"GET",headers,...opts.code&&{body:JSON.stringify({code:opts.code})}}),env);
}
test("login, cookie, identity, replay, logout",async()=>{
 const {env,sqlite}=setup();const code=await issue(sqlite,"student");
 assert.equal((await call(env,"/api/auth/me")).status,401);
 const login=await call(env,"/api/auth/exchange",{method:"POST",code});assert.equal(login.status,200);
 const header=login.headers.get("Set-Cookie");assert.match(header,/HttpOnly; Secure; SameSite=Strict/);const cookie=header.split(";")[0];
 assert.equal((await (await call(env,"/api/auth/me",{cookie})).json()).user.email,"student@example.com");
 assert.equal((await call(env,"/api/admin/check",{cookie})).status,403);
 assert.equal((await call(env,"/api/auth/exchange",{method:"POST",code})).status,401);
 assert.equal((await call(env,"/api/auth/logout",{method:"POST",cookie})).status,200);
 assert.equal((await call(env,"/api/auth/me",{cookie})).status,401);
 assert.equal((await call(env,"/api/auth/exchange",{method:"POST",code})).status,401);
});
test("expired code and origin rejected; admin and disabled user",async()=>{
 const {env,sqlite}=setup();const expired=await issue(sqlite,"expired","student",true);
 const code=await issue(sqlite,"admin","admin");
 assert.equal((await call(env,"/api/auth/exchange",{method:"POST",code:expired})).status,401);
 assert.equal((await call(env,"/api/auth/exchange",{method:"POST",code,origin:"https://evil.example"})).status,403);
 const login=await call(env,"/api/auth/exchange",{method:"POST",code});assert.equal(login.status,200);
 const cookie=login.headers.get("Set-Cookie").split(";")[0];
 assert.equal((await call(env,"/api/admin/check",{cookie})).status,200);
 sqlite.prepare("UPDATE users SET active=0 WHERE id=?").run("admin");
 assert.equal((await call(env,"/api/auth/me",{cookie})).status,401);
});
test("preflight and session expiration",async()=>{
 const {env,sqlite}=setup();const code=await issue(sqlite,"student");
 const pre=await call(env,"/api/auth/exchange",{method:"OPTIONS"});assert.equal(pre.status,204);assert.equal(pre.headers.get("Access-Control-Allow-Origin"),ORIGIN);
 const login=await call(env,"/api/auth/exchange",{method:"POST",code});const cookie=login.headers.get("Set-Cookie").split(";")[0];
 sqlite.prepare("UPDATE sessions SET expires_at=?").run(now()-1);
 assert.equal((await call(env,"/api/auth/me",{cookie})).status,401);
});

async function signIn(env,sqlite,id){
 const code=await issue(sqlite,id);
 const r=await call(env,"/api/auth/exchange",{method:"POST",code});
 assert.equal(r.status,200);return r.headers.get("Set-Cookie").split(";")[0];
}
function grant(sqlite,id,user,sku,start,expiry,revoked=null){
 sqlite.prepare("INSERT INTO entitlements VALUES (?,?,?,?,?,?,?)").run(id,user,sku,start,expiry,revoked,now());
}
test("catalog and server-side expiry, revocation and tier hierarchy",async()=>{
 const {env,sqlite}=setup();
 const catalog=await (await call(env,"/api/catalog")).json();
 assert.deepEqual(catalog.plans.map(p=>p.amount_cents),[1900,4900,14900]);
 assert.equal(catalog.sales_open,false);
 assert.equal((await call(env,"/api/learning/access")).status,401);
 const cookie=await signIn(env,sqlite,"buyer"),t=now();
 const access=async()=> (await (await call(env,"/api/learning/access",{cookie})).json()).access;
 assert.equal((await access()).modules,0);
 grant(sqlite,"base","buyer","BASE",t-30,t+500);
 grant(sqlite,"expired","buyer","PERSONAL",t-300,t-1);
 grant(sqlite,"future","buyer","PERSONAL",t+500,t+1000);
 grant(sqlite,"revoked","buyer","PERSONAL",t-100,t+500,t);
 assert.equal((await access()).plan.sku,"BASE");
 grant(sqlite,"pro","buyer","PRO",t-10,t+1000);
 assert.equal((await access()).plan.sku,"PRO");
 assert.equal((await access()).features.group_support,true);
 assert.equal((await access()).features.personal_support,false);
 sqlite.prepare("UPDATE entitlements SET revoked_at=? WHERE id=?").run(t,"pro");
 assert.equal((await access()).plan.sku,"BASE");
});
test("lifetime purchase, private assets and cross-account denial",async()=>{
 const {env,sqlite}=setup(),t=now();
 const cookie=await signIn(env,sqlite,"buyer");
 const outsider=await signIn(env,sqlite,"outsider");
 let reads=0;
 env.MATERIALS={get:async key=>{reads++;return key==="private/kit.pdf"?{body:"private contents"}:null}};
 sqlite.prepare("INSERT INTO material_assets VALUES (?,?,?,?,?,?,?)").run("kit","Template","private/kit.pdf","kit.pdf",null,"KIT_09",1);
 sqlite.prepare("INSERT INTO material_assets VALUES (?,?,?,?,?,?,?)").run("module","Module","private/module.pdf","module.pdf",1,null,1);
 sqlite.prepare("INSERT INTO material_assets VALUES (?,?,?,?,?,?,?)").run("draft","Draft","private/draft.pdf","draft.pdf",null,"KIT_09",0);
 grant(sqlite,"lifetime","buyer","KIT_09",t-30,null);
 const access=await (await call(env,"/api/learning/access",{cookie})).json();
 assert.deepEqual(access.access.products,["KIT_09"]);assert.equal(access.access.modules,0);
 assert.deepEqual(access.materials.map(m=>m.id),["kit"]);assert.equal("object_key" in access.materials[0],false);
 for(const [id,c] of [["kit",outsider],["module",cookie],["draft",cookie]])assert.equal((await call(env,"/api/learning/materials/"+id,{cookie:c})).status,404);
 assert.equal(reads,0);
 const file=await call(env,"/api/learning/materials/kit",{cookie});assert.equal(file.status,200);assert.equal(await file.text(),"private contents");assert.equal(file.headers.get("Cache-Control"),"private, no-store");assert.equal(reads,1);
 sqlite.prepare("UPDATE entitlements SET revoked_at=? WHERE id=?").run(t,"lifetime");
 assert.equal((await call(env,"/api/learning/materials/kit",{cookie})).status,404);
 assert.equal(reads,1);
});
test("database rejects nonexpiring subscriptions and expiring lifetime products",async()=>{
 const {sqlite}=setup();const t=now();await issue(sqlite,"buyer");
 assert.throws(()=>grant(sqlite,"wrong","buyer","BASE",t,null));
 assert.throws(()=>grant(sqlite,"wrong2","buyer","KIT_09",t,t+100));
});

function adminPost(env,path,cookie,data={},origin=ORIGIN){
 return worker.fetch(new Request("https://api.sales.tocchhka.pro"+path,{method:"POST",headers:{Origin:origin,Cookie:cookie,"Content-Type":"application/json"},body:JSON.stringify(data)}),env);
}
async function adminLogin(env,sqlite){
 const code=await issue(sqlite,"owner","admin");
 const r=await call(env,"/api/auth/exchange",{method:"POST",code});
 assert.equal(r.status,200);return r.headers.get("Set-Cookie").split(";")[0];
}
test("admin only: student creation, duplicate and role escalation prevention",async()=>{
 const {env,sqlite}=setup(),admin=await adminLogin(env,sqlite),student=await signIn(env,sqlite,"student");
 assert.equal((await adminPost(env,"/api/admin/students",student,{email:"new@example.com"})).status,403);
 assert.equal((await adminPost(env,"/api/admin/students",admin,{email:"new@example.com"},"https://wrong.example")).status,403);
 const r=await adminPost(env,"/api/admin/students",admin,{email:"NEW@example.com",role:"admin"});assert.equal(r.status,201);
 const {student:created}=await r.json();assert.equal(sqlite.prepare("SELECT role FROM users WHERE id=?").get(created.id).role,"student");
 assert.equal((await adminPost(env,"/api/admin/students",admin,{email:"NEW@example.com"})).status,409);
 assert.equal((await adminPost(env,"/api/admin/students/owner/invite",admin)).status,404);
 const list=await (await call(env,"/api/admin/students?q=new@",{cookie:admin})).json();
 assert.equal(list.students.length,1);assert.equal(list.students[0].id,created.id);
 assert.equal((await call(env,"/api/admin/audit",{cookie:student})).status,403);
});
test("admin invitation, grants, revocation and disabling",async()=>{
 const {env,sqlite}=setup(),admin=await adminLogin(env,sqlite);
 const creation=await adminPost(env,"/api/admin/students",admin,{email:"buyer@example.com"});
 const {student:{id}}=await creation.json(),base="/api/admin/students/"+id;
 const old=await (await adminPost(env,base+"/invite",admin)).json();
 const invite=await (await adminPost(env,base+"/invite",admin)).json();
 assert.equal((await call(env,"/api/auth/exchange",{method:"POST",code:old.code})).status,401);
 const login=await call(env,"/api/auth/exchange",{method:"POST",code:invite.code});assert.equal(login.status,200);
 const cookie=login.headers.get("Set-Cookie").split(";")[0],t=now();
 assert.equal((await adminPost(env,base+"/grants",admin,{sku:"BASE",starts_at:t,expires_at:null})).status,400);
 const g=await adminPost(env,base+"/grants",admin,{sku:"BASE",starts_at:t,expires_at:t+86400});assert.equal(g.status,201);
 assert.equal((await adminPost(env,base+"/grants",admin,{sku:"BASE",starts_at:t,expires_at:t+86400})).status,409);
 const {grant_id}=await g.json();
 const access=await (await call(env,"/api/learning/access",{cookie})).json();assert.equal(access.access.plan.sku,"BASE");
 assert.equal((await adminPost(env,"/api/admin/grants/"+grant_id+"/revoke",admin)).status,200);
 assert.equal((await (await call(env,"/api/learning/access",{cookie})).json()).access.modules,0);
 assert.equal((await adminPost(env,base+"/active",admin,{active:false})).status,200);
 assert.equal((await call(env,"/api/auth/me",{cookie})).status,401);
 assert.equal((await adminPost(env,base+"/invite",admin)).status,409);
 assert.equal((await adminPost(env,base+"/active",admin,{active:true})).status,200);
 assert.equal((await call(env,"/api/auth/me",{cookie})).status,401);
 const events=await (await call(env,"/api/admin/audit",{cookie:admin})).json();
 assert.ok(events.events.some(e=>e.action==="access_revoked"));assert.ok(events.events.every(e=>!("code" in e)));
});

test("admin upload draft, publish, private entitlement enforcement, unpublish",async()=>{
 const {env,sqlite}=setup(),admin=await adminLogin(env,sqlite),student=await signIn(env,sqlite,"student");
 const objects=new Map();
 env.MATERIALS={put:async(k,v)=>objects.set(k,v),delete:async k=>objects.delete(k),head:async k=>objects.has(k)?{}:null,get:async k=>objects.has(k)?{body:objects.get(k)}:null};
 const upload=(cookie,filename="lesson.txt")=>worker.fetch(new Request("https://api.sales.tocchhka.pro/api/admin/materials/upload?scope=module&target=1&title=Test&filename="+filename,{method:"POST",headers:{Origin:ORIGIN,Cookie:cookie,"Content-Type":"application/octet-stream"},body:"Test material"}),env);
 assert.equal((await upload(student)).status,403);
 assert.equal((await upload(admin,"file.exe")).status,400);
 const r=await upload(admin);assert.equal(r.status,201);const {material}=await r.json();assert.equal(material.published,0);assert.equal(objects.size,1);
 const t=now();grant(sqlite,"base","student","BASE",t-10,t+1000);
 const file="/api/learning/materials/"+material.id;
 assert.equal((await call(env,file,{cookie:student})).status,404);
 assert.equal((await adminPost(env,"/api/admin/materials/"+material.id+"/publish",student)).status,403);
 assert.equal((await adminPost(env,"/api/admin/materials/"+material.id+"/publish",admin)).status,200);
 assert.equal((await call(env,file,{cookie:student})).status,403);
 assert.equal((await call(env,file+"/page/1",{cookie:student})).status,404);
 const listing=await (await call(env,"/api/admin/materials",{cookie:admin})).json();
 assert.equal(listing.materials.length,1);assert.equal("object_key" in listing.materials[0],false);
 assert.equal((await adminPost(env,"/api/admin/materials/"+material.id+"/unpublish",admin)).status,200);
 assert.equal((await call(env,file,{cookie:student})).status,404);
});

test("Workers KV backend adapter: upload, publication, original download blocked and revocation",async()=>{
 const {env,sqlite}=setup(),admin=await adminLogin(env,sqlite),student=await signIn(env,sqlite,"student");
 const kv=new Map();
 env.MATERIALS_KV={put:async(k,v)=>{assert.ok(v instanceof ArrayBuffer);kv.set(k,v)},get:async(k,options)=>{assert.equal(options.type,"stream");return kv.has(k)?new Response(kv.get(k)).body:null;},delete:async k=>kv.delete(k)};
 const bytes=Uint8Array.from([0,1,2,255]);
 const response=await worker.fetch(new Request("https://sales-api.tocchhka.pro/api/admin/materials/upload?scope=module&target=1&title=Binary%20test&filename=sample.pdf",{method:"POST",headers:{Origin:ORIGIN,Cookie:admin,"Content-Type":"application/octet-stream"},body:bytes}),env);
 assert.equal(response.status,201);const {material}=await response.json();
 assert.equal(kv.size,1);const t=now();grant(sqlite,"base","student","BASE",t-10,t+1000);
 assert.equal((await adminPost(env,"/api/admin/materials/"+material.id+"/publish",admin)).status,200);
 const downloaded=await call(env,"/api/learning/materials/"+material.id,{cookie:student});
 assert.equal(downloaded.status,403);assert.equal((await downloaded.json()).error,"reader_only");
 assert.equal((await adminPost(env,"/api/admin/materials/"+material.id+"/unpublish",admin)).status,200);
 assert.equal((await call(env,"/api/learning/materials/"+material.id,{cookie:student})).status,404);
 assert.equal(kv.size,1);
});

test("student session lasts thirty days, renews near expiry, admin stays seven days",async()=>{
 const {env,sqlite}=setup();
 const student=await issue(sqlite,"rolling");
 const login=await call(env,"/api/auth/exchange",{method:"POST",code:student});
 assert.equal(login.status,200);
 assert.match(login.headers.get("Set-Cookie"),/Max-Age=2592000$/);
 const cookie=login.headers.get("Set-Cookie").split(";")[0];
 assert.equal((await call(env,"/api/auth/me",{cookie})).headers.get("Set-Cookie"),null);
 sqlite.prepare("UPDATE sessions SET expires_at=? WHERE user_id=?").run(now()+86400,"rolling");
 const refresh=await call(env,"/api/auth/me",{cookie});
 assert.equal(refresh.status,200);assert.match(refresh.headers.get("Set-Cookie"),/Max-Age=2592000$/);
 assert.equal((await refresh.json()).user.role,"student");
 const admin=await issue(sqlite,"operator","admin");
 const a=await call(env,"/api/auth/exchange",{method:"POST",code:admin});
 assert.match(a.headers.get("Set-Cookie"),/Max-Age=604800$/);
 const ac=a.headers.get("Set-Cookie").split(";")[0];
 sqlite.prepare("UPDATE sessions SET expires_at=? WHERE user_id=?").run(now()+100,"operator");
 assert.equal((await call(env,"/api/auth/me",{cookie:ac})).headers.get("Set-Cookie"),null);
 sqlite.prepare("UPDATE users SET active=0 WHERE id=?").run("rolling");
 assert.equal((await call(env,"/api/auth/me",{cookie})).status,401);
});
test("student rolling session is capped at 180 days and does not change subscription",async()=>{
 const {env,sqlite}=setup(), t=now();
 const cookie=await signIn(env,sqlite,"limited");
 grant(sqlite,"expired-grant","limited","BASE",t-1000,t-1);
 sqlite.prepare("UPDATE sessions SET created_at=?,expires_at=? WHERE user_id=?").run(t-179*86400,t+100,"limited");
 const r=await call(env,"/api/auth/me",{cookie});
 assert.equal(r.status,200);assert.match(r.headers.get("Set-Cookie"),/Max-Age=86[34][0-9][0-9]$/);
 assert.equal((await (await call(env,"/api/learning/access",{cookie})).json()).access.modules,0);
 sqlite.prepare("UPDATE sessions SET expires_at=? WHERE user_id=?").run(t-1,"limited");
 assert.equal((await call(env,"/api/auth/me",{cookie})).status,401);
});

test("reader denies original PDFs, serves clean pages without watermarks, respects publication and entitlements",async()=>{
 const {env,sqlite}=setup(),t=now(),student=await signIn(env,sqlite,"reader"),outsider=await signIn(env,sqlite,"outsider");
 const asset="reader-asset",filename="TOCHKA_SALES_MODULE_01_STUDENT.pdf";
 sqlite.prepare("INSERT INTO material_assets VALUES (?,?,?,?,?,?,?)").run(asset,"Lesson","private/original.pdf",filename,1,null,1);
 grant(sqlite,"base","reader","BASE",t-10,t+1000);
 const objects=new Map([["private/original.pdf","PDF original"],["reader/v1/"+filename+"/1","/9j/AAAA"]]);let fetched=[];
 env.MATERIALS_KV={get:async k=>{fetched.push(k);return objects.has(k)?new Response(objects.get(k)).body:null}};
 const url="/api/learning/materials/"+asset;
 const list=await (await call(env,"/api/learning/access",{cookie:student})).json();
 assert.equal(list.materials[0].reader_pages,6);assert.equal("filename" in list.materials[0],false);
 assert.equal((await call(env,url,{cookie:student})).status,403);
 assert.equal((await call(env,url+"/page/1")).status,401);
 assert.equal((await call(env,url+"/page/1",{cookie:outsider})).status,404);
 assert.equal((await call(env,url+"/page/7",{cookie:student})).status,404);
 assert.deepEqual(fetched,[]);
 const page=await call(env,url+"/page/1",{cookie:student});assert.equal(page.status,200);
 assert.match(page.headers.get("Content-Type"),/^image\/svg\+xml/);
 assert.equal(page.headers.get("Cache-Control"),"private, no-store");
 const svg=await page.text();assert.doesNotMatch(svg,/reader@example.com|<text\b|<rect\b/);assert.match(svg,/data:image\/jpeg;base64,/);assert.doesNotMatch(svg,/PDF original/);
 assert.equal((await call(env,url+"/page/2",{cookie:student})).status,503);
 sqlite.prepare("UPDATE material_assets SET published=0 WHERE id=?").run(asset);
 assert.equal((await call(env,url+"/page/1",{cookie:student})).status,404);
 sqlite.prepare("UPDATE material_assets SET published=1 WHERE id=?").run(asset);
 sqlite.prepare("UPDATE entitlements SET revoked_at=? WHERE id=?").run(now(),"base");
 assert.equal((await call(env,url+"/page/1",{cookie:student})).status,404);
});

test("Firebase verified registration, existing grants, admin enrollment, revocation and encrypted session",async()=>{
 const {env,sqlite}=setup();
 Object.assign(env,{FIREBASE_ENABLED:"true",FIREBASE_PROJECT_ID:"tochka-test",FIREBASE_API_KEY:"AIza"+ "a".repeat(35),FIREBASE_SESSION_KEY:"a".repeat(64)});
 const profiles=new Map();
 function profile(name,email,verified=true){const t="test-refresh-token-"+name+"-0123456789";profiles.set(t,{uid:"uid_"+name,email,verified,active:true,project:env.FIREBASE_PROJECT_ID});return t;}
 const b64=value=>Buffer.from(JSON.stringify(value)).toString("base64url");
 const oldFetch=globalThis.fetch;globalThis.fetch=async (url,options)=>{
  const u=new URL(url);assert.equal(u.searchParams.get("key"),env.FIREBASE_API_KEY);
  assert.equal(options.redirect,"manual");assert.equal(options.signal,undefined);
  if(u.hostname==="securetoken.googleapis.com"){
    const token=new URLSearchParams(options.body).get("refresh_token"),p=profiles.get(token);
    if(!p?.active)return Response.json({}, {status:400});
    return Response.json({user_id:p.uid,refresh_token:token,id_token:"e30."+b64({aud:p.project,iss:"https://securetoken.google.com/"+p.project,sub:p.uid,exp:now()+3600})+".mock-google"});
  }
  assert.equal(u.hostname,"identitytoolkit.googleapis.com");
  const uid=JSON.parse(Buffer.from(JSON.parse(options.body).idToken.split(".")[1],"base64url")).sub;
  const p=[...profiles.values()].find(x=>x.uid===uid);
  return Response.json({users:[{localId:p.uid,email:p.email,emailVerified:p.verified,disabled:!p.active}]});
 };
 async function exchange(token,cookie){return worker.fetch(new Request("https://sales-api.tocchhka.pro/api/auth/firebase",{method:"POST",headers:{Origin:ORIGIN,"Content-Type":"application/json",...cookie&&{Cookie:cookie}},body:JSON.stringify({refresh_token:token})}),env);}
 try{
  const providerFetch=globalThis.fetch;
  globalThis.fetch=async()=>{throw new Error("private diagnostic must not leak")};
  const failed=await exchange("test-refresh-token-unknown-0123456789");
  assert.equal(failed.status,503);assert.deepEqual(await failed.json(),{error:"unavailable",diagnostic:"refresh_network"});
  globalThis.fetch=async()=>Response.json({}, {status:429});
  const limited=await exchange("test-refresh-token-unknown-0123456789");
  assert.equal(limited.status,503);assert.deepEqual(await limited.json(),{error:"unavailable",diagnostic:"refresh_quota"});
  globalThis.fetch=providerFetch;
  const c=await (await call(env,"/api/auth/config")).json();assert.deepEqual(c.firebase,{api_key:env.FIREBASE_API_KEY,project_id:env.FIREBASE_PROJECT_ID});assert.equal(JSON.stringify(c).includes(env.FIREBASE_SESSION_KEY),false);
  await issue(sqlite,"existing");grant(sqlite,"existing-grant","existing","BASE",now()-10,now()+86400);
  assert.equal((await exchange("made-up-refresh-token-with-long-length")).status,401);
  const wrong=profile("wrong","wrong@example.com");profiles.get(wrong).project="foreign-project";assert.equal((await exchange(wrong)).status,401);
  const a=profile("existing","existing@example.com");const login=await exchange(a);assert.equal(login.status,200);assert.match(login.headers.get("Set-Cookie"),/Max-Age=2592000/);const cookie=login.headers.get("Set-Cookie").split(";")[0];
  const row=sqlite.prepare("SELECT encrypted_refresh FROM firebase_sessions").get();assert.ok(row.encrypted_refresh);assert.equal(row.encrypted_refresh.includes(a),false);
  assert.equal((await (await call(env,"/api/auth/me",{cookie})).json()).user.id,"existing");
  assert.equal((await (await call(env,"/api/learning/access",{cookie})).json()).access.plan.sku,"BASE");
  assert.equal((await call(env,"/api/admin/check",{cookie})).status,403);
  const duplicate=profile("duplicate","existing@example.com");assert.equal((await exchange(duplicate)).status,409);
  const b=profile("new","new@example.com");const newLogin=await exchange(b);assert.equal(newLogin.status,200);const newCookie=newLogin.headers.get("Set-Cookie").split(";")[0];assert.equal((await (await call(env,"/api/learning/access",{cookie:newCookie})).json()).access.modules,0);
  const unverified=profile("unverified","unverified@example.com",false);assert.equal((await exchange(unverified)).status,403);assert.equal(sqlite.prepare("SELECT count(*) n FROM users WHERE email=?").get("unverified@example.com").n,0);
  const code=await issue(sqlite,"owner","admin");const owner=profile("owner","owner@example.com");assert.equal((await exchange(owner)).status,403);
  const legacy=await call(env,"/api/auth/exchange",{method:"POST",code});const legacyCookie=legacy.headers.get("Set-Cookie").split(";")[0];
  assert.equal((await (await call(env,"/api/auth/me",{cookie:legacyCookie})).json()).user.firebase_linked,false);
  const admin=await exchange(owner,legacyCookie);assert.equal(admin.status,200);const adminCookie=admin.headers.get("Set-Cookie").split(";")[0];
  assert.equal((await call(env,"/api/admin/check",{cookie:adminCookie})).status,200);assert.equal((await exchange(owner)).status,200);
  assert.equal((await (await call(env,"/api/auth/me",{cookie:adminCookie})).json()).user.firebase_linked,true);
  assert.equal((await (await call(env,"/api/auth/me",{cookie:legacyCookie})).json()).user.firebase_linked,true);
  const newUser=(await (await call(env,"/api/auth/me",{cookie:newCookie})).json()).user;
  assert.equal(newUser.firebase_linked,true);assert.equal(newUser.role,"student");
  assert.equal((await call(env,"/api/admin/check",{cookie:newCookie})).status,403);
  const listing=await (await call(env,"/api/admin/students?q=new%40",{cookie:adminCookie})).json();
  assert.ok(listing.students.some(s=>s.id===newUser.id));
  const asset="firebase-reader-test",filename="TOCHKA_SALES_MODULE_01_STUDENT.pdf",url="/api/learning/materials/"+asset;
  sqlite.prepare("INSERT INTO material_assets VALUES (?,?,?,?,?,?,?)").run(asset,"Lesson","private/original.pdf",filename,1,null,1);
  env.MATERIALS_KV={get:async k=>k==="reader/v1/"+filename+"/1"?new Response("/9j/AAAA").body:null};
  assert.equal((await call(env,url+"/page/1",{cookie:newCookie})).status,404);
  const starts=now(),ends=starts+30*86400,grantPath="/api/admin/students/"+newUser.id+"/grants";
  const g=await adminPost(env,grantPath,adminCookie,{sku:"BASE",starts_at:starts,expires_at:ends});assert.equal(g.status,201);
  const {grant_id}=await g.json();
  const renewed=await adminPost(env,grantPath,adminCookie,{sku:"BASE",starts_at:ends,expires_at:ends+30*86400});assert.equal(renewed.status,201);
  assert.equal((await call(env,url+"/page/1",{cookie:newCookie})).status,200);
  assert.equal((await call(env,url,{cookie:newCookie})).status,403);
  assert.equal((await adminPost(env,"/api/admin/grants/"+grant_id+"/revoke",adminCookie)).status,200);
  assert.equal((await call(env,url+"/page/1",{cookie:newCookie})).status,404);
  sqlite.prepare("UPDATE firebase_sessions SET checked_at=?").run(now()-8*86400);
  assert.equal((await call(env,"/api/auth/me",{cookie})).status,200);
  profiles.get(a).active=false;sqlite.prepare("UPDATE firebase_sessions SET checked_at=? WHERE firebase_uid=?").run(now()-301,"uid_existing");
  assert.equal((await call(env,"/api/auth/me",{cookie})).status,401);assert.equal((await call(env,"/api/learning/access",{cookie})).status,401);
  assert.equal((await call(env,"/api/auth/logout",{method:"POST",cookie:newCookie})).status,200);assert.equal((await call(env,"/api/auth/me",{cookie:newCookie})).status,401);
  env.FIREBASE_ENABLED="false";assert.equal((await call(env,"/api/admin/check",{cookie:adminCookie})).status,401);assert.equal((await call(env,"/api/admin/check",{cookie:legacyCookie})).status,200);
 }finally{globalThis.fetch=oldFetch;}
});
