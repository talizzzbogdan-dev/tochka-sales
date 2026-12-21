import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import worker,{hash,randomToken,now} from "../src/worker.mjs";
const ORIGIN="https://sales.tocchhka.pro";
function setup(){
 const sqlite=new DatabaseSync(":memory:");sqlite.exec(readFileSync(new URL("../migrations/0001_auth.sql",import.meta.url),"utf8"));sqlite.exec(readFileSync(new URL("../migrations/0002_access.sql",import.meta.url),"utf8"));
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
