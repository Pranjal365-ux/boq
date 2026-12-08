"use strict";

// BOQ Quotation Studio. Requires Node.js 22.5+ (built-in SQLite).
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");

const ROOT = __dirname;
const PORT = Number(process.env.PORT || 3000);
const DB_PATH = path.resolve(process.env.BOQ_DB_PATH || path.join(ROOT, "data", "boq.sqlite"));
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS quotations (id TEXT PRIMARY KEY, title TEXT NOT NULL, data TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'draft', archived INTEGER NOT NULL DEFAULT 0, finalized_at TEXT, created_by TEXT, updated_by TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS stock (id TEXT PRIMARY KEY, data TEXT NOT NULL, position INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, must_change_password INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS password_resets (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT);`);
const quoteCols = new Set(db.prepare("PRAGMA table_info(quotations)").all().map(c => c.name));
for (const [col, def] of [["status", "TEXT NOT NULL DEFAULT 'draft'"], ["archived", "INTEGER NOT NULL DEFAULT 0"], ["finalized_at", "TEXT"], ["created_by", "TEXT"], ["updated_by", "TEXT"]]) if (!quoteCols.has(col)) db.exec(`ALTER TABLE quotations ADD COLUMN ${col} ${def}`);
const userCols = new Set(db.prepare("PRAGMA table_info(users)").all().map(c => c.name)); if (!userCols.has("must_change_password")) db.exec("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0");

const sessions = new Map();
const attempts = new Map();
const SESSION_MS = 12 * 60 * 60 * 1000;
const COOKIE = "boq_session";
const MIME = { ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".ico": "image/x-icon" };

function send(res, status, value, headers = {}) {
  const body = JSON.stringify(value);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "Content-Security-Policy": "default-src 'self' data: blob:; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'", ...headers });
  res.end(body);
}
function readBody(req, limit = 12 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", chunk => { raw += chunk; if (raw.length > limit) { reject(Object.assign(new Error("Request is too large"), { status: 413 })); req.destroy(); } });
    req.on("end", () => { try { resolve(JSON.parse(raw || "{}")); } catch { reject(Object.assign(new Error("Invalid JSON"), { status: 400 })); } });
    req.on("error", reject);
  });
}
function cleanName(s) { return typeof s === "string" ? s.trim().slice(0, 100) : ""; }
function cookies(req) { return Object.fromEntries((req.headers.cookie || "").split(";").map(x => x.trim().split(/=(.*)/s)).filter(x => x.length > 1)); }
function session(req) {
  const id = cookies(req)[COOKIE];
  const item = id && sessions.get(id);
  if (!item || item.expires < Date.now()) { if (id) sessions.delete(id); return null; }
  item.expires = Date.now() + SESSION_MS;
  return item;
}
function cookieHeader(id, maxAge = 43200) { return `${COOKIE}=${id}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${process.env.NODE_ENV === "production" ? "; Secure" : ""}`; }
function derive(password, salt) { return crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }); }
function authHash() { return db.prepare("SELECT value FROM settings WHERE key='password_hash'").get()?.value; }
function checkLimit(req) {
  const key = req.socket.remoteAddress || "unknown";
  const old = attempts.get(key) || { count: 0, until: 0 };
  if (old.until < Date.now()) { old.count = 0; old.until = Date.now() + 15 * 60 * 1000; }
  if (old.count >= 10) return false;
  old.count++; attempts.set(key, old); return true;
}
function quoteRow(row) { return { id: row.id, title: row.title, createdAt: row.created_at, updatedAt: row.updated_at }; }

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  try {
    const quoteId = url.pathname === "/api/quotes" && req.method !== "POST" ? url.searchParams.get("id") : "";
    const userId = url.pathname === "/api/users" && req.method === "PATCH" ? url.searchParams.get("id") : "";
    if (quoteId && /^[\w-]{1,100}$/.test(quoteId)) url.pathname = `/api/quotes/${encodeURIComponent(quoteId)}`;
    if (userId && /^[\w-]{1,100}$/.test(userId)) url.pathname = `/api/users/${encodeURIComponent(userId)}`;
    if (url.pathname.startsWith("/api/")) {
      if (req.method === "GET" && url.pathname === "/api/status") {
        let user = db.prepare("SELECT id FROM users LIMIT 1").get();
        if (!user && process.env.BOQ_ADMIN_EMAIL && process.env.BOQ_ADMIN_PASSWORD && process.env.BOQ_ADMIN_PASSWORD.length >= 12) {
          const email = process.env.BOQ_ADMIN_EMAIL.trim().toLowerCase(), salt = crypto.randomBytes(16).toString("hex");
          db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('organization',?)").run(cleanName(process.env.BOQ_ORG_NAME) || "Organization");
          db.prepare("INSERT OR IGNORE INTO users(id,email,display_name,salt,password_hash,is_admin,created_at) VALUES(?,?,?,?,?,1,?)").run("00000000-0000-4000-8000-000000000001", email, cleanName(email.split("@")[0]), salt, derive(process.env.BOQ_ADMIN_PASSWORD, salt).toString("hex"), new Date().toISOString());
          user = db.prepare("SELECT id FROM users LIMIT 1").get();
        }
        return send(res, 200, { loginReady: !!user, configurationRequired: !user, organization: db.prepare("SELECT value FROM settings WHERE key='organization'").get()?.value || "" });
      }
      if (req.method === "POST" && url.pathname === "/api/login") {
        if (!checkLimit(req)) return send(res, 429, { error: "Too many attempts. Wait 15 minutes and try again." });
        const body = await readBody(req);
        const email = String(body.email || "").trim().toLowerCase();
        const row = db.prepare("SELECT * FROM users WHERE email=? AND active=1").get(email);
        const ok = row && typeof body.password === "string" && crypto.timingSafeEqual(derive(body.password, row.salt), Buffer.from(row.password_hash, "hex"));
        if (!ok) return send(res, 401, { error: "Email or password is incorrect." });
        const id = crypto.randomBytes(32).toString("hex");
        sessions.set(id, { expires: Date.now() + SESSION_MS, user: { id: row.id, email: row.email, name: row.display_name, isAdmin: !!row.is_admin,mustChangePassword:!!row.must_change_password } });
        return send(res, 200, { ...sessions.get(id).user, organization: db.prepare("SELECT value FROM settings WHERE key='organization'").get()?.value || "Organization" }, { "Set-Cookie": cookieHeader(id) });
      }
      if (req.method === "POST" && url.pathname === "/api/forgot-password") {
        if (!checkLimit(req)) return send(res, 429, { error: "Too many attempts. Wait 15 minutes and try again." });
        if (!process.env.RESEND_API_KEY || !process.env.BOQ_FROM_EMAIL) return send(res, 503, { error: "Password recovery email is not configured. Ask your organization admin to enable it." });
        const b=await readBody(req),email=String(b.email||"").trim().toLowerCase(),row=db.prepare("SELECT id FROM users WHERE email=? AND active=1").get(email);
        if(row){const token=crypto.randomBytes(32).toString("hex"),expires=new Date(Date.now()+30*60*1000).toISOString();db.prepare("UPDATE password_resets SET used_at=? WHERE user_id=? AND used_at IS NULL").run(new Date().toISOString(),row.id);db.prepare("INSERT INTO password_resets(token_hash,user_id,expires_at) VALUES(?,?,?)").run(crypto.createHash("sha256").update(token).digest("hex"),row.id,expires);const base=(process.env.BOQ_PUBLIC_URL||`http://localhost:${PORT}`).replace(/\/$/,""),link=`${base}/#reset=${token}`;const mail=await fetch("https://api.resend.com/emails",{method:"POST",headers:{Authorization:`Bearer ${process.env.RESEND_API_KEY}`,"Content-Type":"application/json"},body:JSON.stringify({from:process.env.BOQ_FROM_EMAIL,to:[email],subject:"Reset your BOQ Quotation Studio password",html:`<p>A password reset was requested for your BOQ account.</p><p><a href="${link}">Reset password</a></p><p>This link expires in 30 minutes and can only be used once. If you did not request it, ignore this email.</p>`})});if(!mail.ok)return send(res,502,{error:"Could not send the reset email. Ask your admin to check the mail provider settings."})}
        return send(res,200,{message:"If an active account matches that email, a reset link has been sent."});
      }
      if (req.method === "POST" && url.pathname === "/api/reset-password") {
        const b=await readBody(req);if(typeof b.password!=="string"||b.password.length<12)return send(res,400,{error:"Choose a password with at least 12 characters."});if(typeof b.token!=="string")return send(res,400,{error:"This reset link is invalid or expired. Request a new one."});const hash=crypto.createHash("sha256").update(b.token).digest("hex"),row=db.prepare("SELECT user_id FROM password_resets WHERE token_hash=? AND used_at IS NULL AND expires_at>?").get(hash,new Date().toISOString());if(!row)return send(res,400,{error:"This reset link is invalid or expired. Request a new one."});const salt=crypto.randomBytes(16).toString("hex"),tx=db.transaction(()=>{const mark=db.prepare("UPDATE password_resets SET used_at=? WHERE token_hash=? AND used_at IS NULL AND expires_at>?").run(new Date().toISOString(),hash,new Date().toISOString());if(!mark.changes)throw Error("used");db.prepare("UPDATE users SET salt=?,password_hash=?,must_change_password=0 WHERE id=?").run(salt,derive(b.password,salt).toString("hex"),row.user_id);for(const [sid,s] of sessions)if(s.user.id===row.user_id)sessions.delete(sid)});try{tx()}catch{return send(res,400,{error:"This reset link is invalid or expired. Request a new one."})}return send(res,200,{ok:true});
      }
      if (req.method === "POST" && url.pathname === "/api/logout") {
        const c = cookies(req)[COOKIE]; if (c) sessions.delete(c);
        return send(res, 200, { ok: true }, { "Set-Cookie": cookieHeader("", 0) });
      }
      const who = session(req);
      if (!who) return send(res, 401, { error: "Please sign in to your organization." });
      const current = who.user;
      if(current.mustChangePassword&&!['/api/password','/api/logout','/api/me'].includes(url.pathname))return send(res,403,{error:"Change your temporary password before using the workspace."});
      if (! ["GET", "HEAD"].includes(req.method)) {
        const origin = req.headers.origin;
        if (origin && new URL(origin).host !== req.headers.host) return send(res, 403, { error: "Request origin rejected." });
      }
      if (req.method === "GET" && url.pathname === "/api/me") return send(res, 200, { ...current, organization: db.prepare("SELECT value FROM settings WHERE key='organization'").get()?.value || "Organization" });
      if (req.method === "GET" && url.pathname === "/api/users") {
        if (!current.isAdmin) return send(res, 403, { error: "Only an organization admin can manage users." });
        return send(res, 200, db.prepare("SELECT id,email,display_name,is_admin,active,created_at FROM users ORDER BY created_at").all().map(u => ({ id:u.id,email:u.email,name:u.display_name,isAdmin:!!u.is_admin,active:!!u.active,createdAt:u.created_at })));
      }
      if (req.method === "POST" && url.pathname === "/api/users") {
        if (!current.isAdmin) return send(res, 403, { error: "Only an organization admin can manage users." });
        const b=await readBody(req),email=String(b.email||"").trim().toLowerCase(),display=cleanName(b.name)||cleanName(email.split("@")[0]);
        if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return send(res,400,{error:"Enter a valid email address."});
        if(typeof b.password!=="string"||b.password.length<12)return send(res,400,{error:"Set a temporary password with at least 12 characters."});
        const salt=crypto.randomBytes(16).toString("hex");try{db.prepare("INSERT INTO users(id,email,display_name,salt,password_hash,is_admin,must_change_password,created_at) VALUES(?,?,?,?,?,?,1,?)").run(crypto.randomUUID(),email,display,salt,derive(b.password,salt).toString("hex"),b.isAdmin?1:0,new Date().toISOString())}catch{return send(res,409,{error:"An account with that email already exists."})}return send(res,201,{ok:true});
      }
      const userMatch=url.pathname.match(/^\/api\/users\/([\w-]+)$/);
      if(userMatch&&req.method==="PATCH"){
        if(!current.isAdmin)return send(res,403,{error:"Only an organization admin can manage users."});const b=await readBody(req),id=userMatch[1],target=db.prepare("SELECT * FROM users WHERE id=?").get(id);if(!target)return send(res,404,{error:"User not found."});if(typeof b.password==="string"){if(b.password.length<12)return send(res,400,{error:"Set a temporary password with at least 12 characters."});const salt=crypto.randomBytes(16).toString("hex");db.prepare("UPDATE users SET salt=?,password_hash=?,must_change_password=1 WHERE id=?").run(salt,derive(b.password,salt).toString("hex"),id);for(const [sid,s] of sessions)if(s.user.id===id)sessions.delete(sid);return send(res,200,{ok:true})}const active=typeof b.active==="boolean"?+b.active:target.active,isAdmin=typeof b.isAdmin==="boolean"?+b.isAdmin:target.is_admin;if(id===current.id&&!active)return send(res,400,{error:"You cannot disable your own account."});if(target.is_admin&&(!active||!isAdmin)&&db.prepare("SELECT COUNT(*) n FROM users WHERE is_admin=1 AND active=1").get().n<=1)return send(res,400,{error:"Keep at least one active admin account."});db.prepare("UPDATE users SET active=?,is_admin=? WHERE id=?").run(active,isAdmin,id);if(!active)for(const [sid,s] of sessions)if(s.user.id===id)sessions.delete(sid);return send(res,200,{ok:true});
      }
      if(req.method==="POST"&&url.pathname==="/api/password"){
        const b=await readBody(req),row=db.prepare("SELECT * FROM users WHERE id=?").get(current.id);if(typeof b.password!=="string"||b.password.length<12)return send(res,400,{error:"Choose a password with at least 12 characters."});if(typeof b.oldPassword!=="string"||!crypto.timingSafeEqual(derive(b.oldPassword,row.salt),Buffer.from(row.password_hash,"hex")))return send(res,401,{error:"Current password is incorrect."});const salt=crypto.randomBytes(16).toString("hex");db.prepare("UPDATE users SET salt=?,password_hash=?,must_change_password=0 WHERE id=?").run(salt,derive(b.password,salt).toString("hex"),current.id);for(const [sid,s] of sessions)if(s.user.id===current.id)sessions.delete(sid);return send(res,200,{ok:true},{"Set-Cookie":cookieHeader("",0)});
      }
      if (req.method === "GET" && url.pathname === "/api/quotes") {
        const term=(url.searchParams.get("q")||"").trim().slice(0,120).toLowerCase(),status=url.searchParams.get("status")||"all",sort=url.searchParams.get("sort")||"recent";
        const rows=db.prepare("SELECT id,title,data,status,archived,created_at,updated_at FROM quotations ORDER BY updated_at DESC").all().map(r=>({...r,data:JSON.parse(r.data)})).filter(r=>{const d=r.data||{},isArchived=!!r.archived;if(status==="archived"?!isArchived:isArchived)return false;if(status==="draft"&&r.status!=="draft"||status==="final"&&r.status!=="final")return false;const search=[r.title,d.project,d.client,d.ref].join(" ").toLowerCase();return !term||search.includes(term)});
        if(sort==="oldest")rows.reverse();if(sort==="title")rows.sort((a,b)=>a.title.localeCompare(b.title));
        return send(res,200,rows.map(r=>({...quoteRow(r),status:r.status,archived:!!r.archived,client:r.data?.client||"",ref:r.data?.ref||""})));
      }
      if (req.method === "POST" && url.pathname === "/api/quotes") {
        const body = await readBody(req), data = body.data;
        if (!data || typeof data !== "object") return send(res, 400, { error: "Quotation data is required." });
        const id = crypto.randomUUID(), now = new Date().toISOString(), status=body.status==="final"?"final":"draft";
        const title = cleanName(body.title) || cleanName(data.project) || "Untitled quotation";
        db.prepare("INSERT INTO quotations(id,title,data,status,finalized_at,created_by,updated_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)").run(id,title,JSON.stringify(data),status,status==="final"?now:null,who.user.id,who.user.id,now,now);
        return send(res, 201, { id, title, status, createdAt: now, updatedAt: now });
      }
      const quoteMatch = url.pathname.match(/^\/api\/quotes\/([\w-]+)$/);
      if (quoteMatch && req.method === "GET") {
        const row = db.prepare("SELECT * FROM quotations WHERE id=?").get(quoteMatch[1]);
        return row ? send(res, 200, { ...quoteRow(row), status:row.status||"draft",archived:!!row.archived,data: JSON.parse(row.data) }) : send(res, 404, { error: "Quotation not found." });
      }
      if (quoteMatch && req.method === "PUT") {
        const body = await readBody(req);
        if (!body.data || typeof body.data !== "object") return send(res, 400, { error: "Quotation data is required." });
        const title = cleanName(body.title) || cleanName(body.data.project) || "Untitled quotation", now = new Date().toISOString(),status=body.status==="final"?"final":"draft";
        const result = db.prepare("UPDATE quotations SET title=?, data=?, status=?, finalized_at=?, updated_by=?, updated_at=? WHERE id=? AND archived=0").run(title, JSON.stringify(body.data),status,status==="final"?(db.prepare("SELECT finalized_at FROM quotations WHERE id=?").get(quoteMatch[1])?.finalized_at||now):null,who.user.id,now,quoteMatch[1]);
        return result.changes ? send(res, 200, { id: quoteMatch[1], title, updatedAt: now }) : send(res, 404, { error: "Quotation not found." });
      }
      if(quoteMatch&&req.method==="PATCH"){
        const b=await readBody(req);let result;
        if(typeof b.archived==="boolean")result=db.prepare("UPDATE quotations SET archived=?,updated_by=?,updated_at=? WHERE id=?").run(+b.archived,who.user.id,new Date().toISOString(),quoteMatch[1]);
        else if(b.status==="draft"||b.status==="final")result=db.prepare("UPDATE quotations SET status=?,finalized_at=?,updated_by=?,updated_at=? WHERE id=? AND archived=0").run(b.status,b.status==="final"?(db.prepare("SELECT finalized_at FROM quotations WHERE id=?").get(quoteMatch[1])?.finalized_at||new Date().toISOString()):null,who.user.id,new Date().toISOString(),quoteMatch[1]);
        else return send(res,400,{error:"Unsupported quotation update."});
        return result.changes?send(res,200,{ok:true}):send(res,404,{error:"Quotation not found."});
      }
      if (quoteMatch && req.method === "DELETE") {
        const result = db.prepare("DELETE FROM quotations WHERE id=? AND (status='draft' OR archived=1)").run(quoteMatch[1]);
        return result.changes ? send(res, 200, { ok: true }) : send(res, 409, { error: "Only drafts or archived quotations can be permanently deleted. Archive a final quotation first." });
      }
      if (req.method === "GET" && url.pathname === "/api/stock") {
        const rows = db.prepare("SELECT data FROM stock ORDER BY position").all();
        return send(res, 200, { items: rows.map(x => JSON.parse(x.data)), initialized: db.prepare("SELECT value FROM settings WHERE key='stock_initialized'").get()?.value === "true" });
      }
      if (req.method === "PUT" && url.pathname === "/api/stock") {
        const body = await readBody(req);
        if (!Array.isArray(body.items) || body.items.length > 5000) return send(res, 400, { error: "Provide a valid stock list with at most 5,000 items." });
        const put = db.prepare("INSERT INTO stock(id,data,position) VALUES(?,?,?)");
        db.exec("BEGIN IMMEDIATE");
        try {
          db.exec("DELETE FROM stock");
          body.items.forEach((item, i) => put.run(crypto.randomUUID(), JSON.stringify({ n: cleanName(item.n), s: String(item.s || "").slice(0, 5000), u: cleanName(item.u) || "Nos", r: Number(item.r) || 0 }), i));
          db.prepare("INSERT INTO settings(key,value) VALUES('stock_initialized','true') ON CONFLICT(key) DO UPDATE SET value='true'").run();
          db.exec("COMMIT");
        } catch (error) {
          db.exec("ROLLBACK");
          throw error;
        }
        return send(res, 200, { ok: true, count: body.items.length });
      }
      return send(res, 404, { error: "API route not found." });
    }
    if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: "Method not allowed." });
    const wanted = decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname);
    const target = path.resolve(ROOT, `.${wanted}`);
    if (!target.startsWith(ROOT + path.sep) || !fs.existsSync(target) || !fs.statSync(target).isFile()) return send(res, 404, { error: "Not found." });
    res.writeHead(200, { "Content-Type": MIME[path.extname(target)] || "application/octet-stream", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-cache", "Content-Security-Policy": "default-src 'self' data: blob:; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" });
    fs.createReadStream(target).pipe(res);
  } catch (error) {
    console.error(error);
    if (!res.headersSent) send(res, error.status || 500, { error: error.status ? error.message : "Something went wrong. Please try again." });
  }
});

server.listen(PORT, "0.0.0.0", () => console.log(`BOQ Quotation Studio listening on port ${PORT}`));
function close() { server.close(() => { db.close(); process.exit(0); }); }
process.on("SIGINT", close); process.on("SIGTERM", close);
