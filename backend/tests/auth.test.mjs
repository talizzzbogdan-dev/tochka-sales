import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import worker,{hash,randomToken,now} from "../src/worker.mjs";
const ORIGIN="https://sales.tocchhka.pro";
function setup(){
 const sqlite=new DatabaseSync(":memory:");sqlite.exec(readFileSync(new URL("../migrations/0001_auth.sql",import.meta.url),"utf8"));
 const db={prepare(sql){return {bind(...args){return {first:async()=>sqlite.prepare(sql).get(...args)||null,run:async()=>({meta:{changes:Number(sqlite.prepare(sql).run(...args).changes)}}),sql,args}},first:async()=>sqlite.prepare(sql).get()||null}},async batch(stmts){sqlite.exec("BEGIN");try{const results=stmts.map(s=>({meta:{changes:Number(sqlite.prepare(s.sql).run(...s.args).changes)}}));sqlite.exec("COMMIT");return results;}catch(e){sqlite.exec("ROLLBACK");throw e;}}};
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
