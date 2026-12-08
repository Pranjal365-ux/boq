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
CREATE TABLE IF NOT EXISTS quotations (id TEXT PRIMARY KEY, title TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS stock (id TEXT PRIMARY KEY, data TEXT NOT NULL, position INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);`);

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
        sessions.set(id, { expires: Date.now() + SESSION_MS, user: { id: row.id, email: row.email, name: row.display_name, isAdmin: !!row.is_admin } });
        return send(res, 200, { ...sessions.get(id).user, organization: db.prepare("SELECT value FROM settings WHERE key='organization'").get()?.value || "Organization" }, { "Set-Cookie": cookieHeader(id) });
      }
      if (req.method === "POST" && url.pathname === "/api/logout") {
        const c = cookies(req)[COOKIE]; if (c) sessions.delete(c);
        return send(res, 200, { ok: true }, { "Set-Cookie": cookieHeader("", 0) });
      }
      const who = session(req);
      if (!who) return send(res, 401, { error: "Please sign in to your organization." });
      const current = who.user;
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
        const salt=crypto.randomBytes(16).toString("hex");try{db.prepare("INSERT INTO users(id,email,display_name,salt,password_hash,is_admin,created_at) VALUES(?,?,?,?,?,?,?)").run(crypto.randomUUID(),email,display,salt,derive(b.password,salt).toString("hex"),b.isAdmin?1:0,new Date().toISOString())}catch{return send(res,409,{error:"An account with that email already exists."})}return send(res,201,{ok:true});
      }
      const userMatch=url.pathname.match(/^\/api\/users\/([\w-]+)$/);
      if(userMatch&&req.method==="PATCH"){
        if(!current.isAdmin)return send(res,403,{error:"Only an organization admin can manage users."});const b=await readBody(req),id=userMatch[1],target=db.prepare("SELECT * FROM users WHERE id=?").get(id);if(!target)return send(res,404,{error:"User not found."});const active=typeof b.active==="boolean"?+b.active:target.active,isAdmin=typeof b.isAdmin==="boolean"?+b.isAdmin:target.is_admin;if(id===current.id&&!active)return send(res,400,{error:"You cannot disable your own account."});if(target.is_admin&&(!active||!isAdmin)&&db.prepare("SELECT COUNT(*) n FROM users WHERE is_admin=1 AND active=1").get().n<=1)return send(res,400,{error:"Keep at least one active admin account."});db.prepare("UPDATE users SET active=?,is_admin=? WHERE id=?").run(active,isAdmin,id);if(!active)for(const [sid,s] of sessions)if(s.user.id===id)sessions.delete(sid);return send(res,200,{ok:true});
      }
      if(req.method==="POST"&&url.pathname==="/api/password"){
        const b=await readBody(req),row=db.prepare("SELECT * FROM users WHERE id=?").get(current.id);if(typeof b.password!=="string"||b.password.length<12)return send(res,400,{error:"Choose a password with at least 12 characters."});if(typeof b.oldPassword!=="string"||!crypto.timingSafeEqual(derive(b.oldPassword,row.salt),Buffer.from(row.password_hash,"hex")))return send(res,401,{error:"Current password is incorrect."});const salt=crypto.randomBytes(16).toString("hex");db.prepare("UPDATE users SET salt=?,password_hash=? WHERE id=?").run(salt,derive(b.password,salt).toString("hex"),current.id);for(const [sid,s] of sessions)if(s.user.id===current.id)sessions.delete(sid);return send(res,200,{ok:true},{"Set-Cookie":cookieHeader("",0)});
      }
      if (req.method === "GET" && url.pathname === "/api/quotes") {
        const rows = db.prepare("SELECT id,title,created_at,updated_at FROM quotations ORDER BY updated_at DESC").all();
        return send(res, 200, rows.map(quoteRow));
      }
      if (req.method === "POST" && url.pathname === "/api/quotes") {
        const body = await readBody(req), data = body.data;
        if (!data || typeof data !== "object") return send(res, 400, { error: "Quotation data is required." });
        const id = crypto.randomUUID(), now = new Date().toISOString();
        const title = cleanName(body.title) || cleanName(data.project) || "Untitled quotation";
        db.prepare("INSERT INTO quotations(id,title,data,created_at,updated_at) VALUES(?,?,?,?,?)").run(id, title, JSON.stringify(data), now, now);
        return send(res, 201, { id, title, createdAt: now, updatedAt: now });
      }
      const quoteMatch = url.pathname.match(/^\/api\/quotes\/([\w-]+)$/);
      if (quoteMatch && req.method === "GET") {
        const row = db.prepare("SELECT * FROM quotations WHERE id=?").get(quoteMatch[1]);
        return row ? send(res, 200, { ...quoteRow(row), data: JSON.parse(row.data) }) : send(res, 404, { error: "Quotation not found." });
      }
      if (quoteMatch && req.method === "PUT") {
        const body = await readBody(req);
        if (!body.data || typeof body.data !== "object") return send(res, 400, { error: "Quotation data is required." });
        const title = cleanName(body.title) || cleanName(body.data.project) || "Untitled quotation", now = new Date().toISOString();
        const result = db.prepare("UPDATE quotations SET title=?, data=?, updated_at=? WHERE id=?").run(title, JSON.stringify(body.data), now, quoteMatch[1]);
        return result.changes ? send(res, 200, { id: quoteMatch[1], title, updatedAt: now }) : send(res, 404, { error: "Quotation not found." });
      }
      if (quoteMatch && req.method === "DELETE") {
        const result = db.prepare("DELETE FROM quotations WHERE id=?").run(quoteMatch[1]);
        return result.changes ? send(res, 200, { ok: true }) : send(res, 404, { error: "Quotation not found." });
      }
      if (req.method === "GET" && url.pathname === "/api/stock") {
        const rows = db.prepare("SELECT data FROM stock ORDER BY position").all();
        return send(res, 200, { items: rows.map(x => JSON.parse(x.data)), initialized: db.prepare("SELECT value FROM settings WHERE key='stock_initialized'").get()?.value === "true" });
      }
      if (req.method === "PUT" && url.pathname === "/api/stock") {
        const body = await readBody(req);
        if (!Array.isArray(body.items) || body.items.length > 5000) return send(res, 400, { error: "Provide a valid stock list with at most 5,000 items." });
        const put = db.prepare("INSERT INTO stock(id,data,position) VALUES(?,?,?)");
        const tx = db.transaction(items => { db.exec("DELETE FROM stock"); items.forEach((item, i) => put.run(crypto.randomUUID(), JSON.stringify({ n: cleanName(item.n), s: String(item.s || "").slice(0, 5000), u: cleanName(item.u) || "Nos", r: Number(item.r) || 0 }), i)); db.prepare("INSERT INTO settings(key,value) VALUES('stock_initialized','true') ON CONFLICT(key) DO UPDATE SET value='true'").run(); });
        tx(body.items);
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
