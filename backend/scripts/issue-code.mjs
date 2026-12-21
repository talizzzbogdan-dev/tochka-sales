// Run locally in a trusted terminal. stdout: SQL; stderr: private one-time code.
// node scripts/issue-code.mjs name@example.com > /tmp/tochka-issue.sql
import {randomUUID,randomBytes,createHash} from "node:crypto";
const email=(process.argv[2]||"").trim().toLowerCase();
const role=process.argv[3]||"student";
if(email.length>254||!/^[a-z0-9.!#$%&'*+/=?^_\x60{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email)||!["student","admin"].includes(role)){
  console.error("Usage: node scripts/issue-code.mjs email [student|admin]");process.exit(1);
}
const q=s=>"'"+s.replaceAll("'","''")+"'";
const t=Math.floor(Date.now()/1000),code=randomBytes(32).toString("hex"),digest=createHash("sha256").update(code).digest("hex");
console.log("INSERT INTO users(id,email,role,active,created_at) VALUES ("+[q(randomUUID()),q(email),q(role),1,t].join(",")+") ON CONFLICT(email) DO NOTHING;");
console.log("DELETE FROM login_codes WHERE user_id=(SELECT id FROM users WHERE email="+q(email)+") AND used_at IS NULL;");
console.log("INSERT INTO login_codes(code_hash,user_id,expires_at) SELECT "+q(digest)+",id,"+(t+1800)+" FROM users WHERE email="+q(email)+" AND active=1;");
console.error("Private one-time code (30 minutes): "+code);
console.error("Existing accounts retain their existing role. Share the code privately only after applying SQL successfully.");
