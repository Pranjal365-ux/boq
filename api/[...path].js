"use strict";

const crypto = require("node:crypto");
const { neon } = require("@neondatabase/serverless");
const SESSION = "boq_session";
const DAY = 24 * 60 * 60 * 1000;
let schemaReady;

function sqlClient() {
  const connectionString = process.env.BOQ_DB_DATABASE_URL || process.env.BOQ_DB_POSTGRES_URL || process.env.BOQ_DB || process.env.DATABASE_URL;
  if (connectionString) return neon(connectionString);
  const host = process.env.BOQ_DB_PGHOST, user = process.env.BOQ_DB_PGUSER;
  const password = process.env.BOQ_DB_PGPASSWORD, database = process.env.BOQ_DB_PGDATABASE;
  if (host && user && password && database) return neon({ host, user, password, database, port: Number(process.env.BOQ_DB_PGPORT || 5432) });
  throw Object.assign(new Error("Neon database is not configured. Connect the BOQ_DB resource with its Postgres connection URL, or expose BOQ_DB_PGHOST, BOQ_DB_PGUSER, BOQ_DB_PGPASSWORD, and BOQ_DB_PGDATABASE to this deployment, then redeploy."), { status: 503 });
}
async function ensureSchema(sql) {
  if (!schemaReady) schemaReady = Promise.all([
    sql`CREATE TABLE IF NOT EXISTS boq_organization (id SMALLINT PRIMARY KEY CHECK (id=1), name TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
    sql`CREATE TABLE IF NOT EXISTS boq_sessions (token_hash TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL)`,
    sql`CREATE TABLE IF NOT EXISTS boq_auth_attempts (ip TEXT PRIMARY KEY, window_started TIMESTAMPTZ NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)`,
    sql`CREATE TABLE IF NOT EXISTS boq_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
    sql`CREATE TABLE IF NOT EXISTS boq_quotations (id UUID PRIMARY KEY, title TEXT NOT NULL, data JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
    sql`CREATE TABLE IF NOT EXISTS boq_stock (id UUID PRIMARY KEY, data JSONB NOT NULL, position INTEGER NOT NULL)`
  ]).catch(e => { schemaReady = null; throw e; });
  await schemaReady;
}
function json(res, status, data, headers={}) { res.setHeader("Cache-Control", "no-store"); res.setHeader("X-Content-Type-Options", "nosniff"); res.setHeader("Referrer-Policy", "same-origin"); res.setHeader("Content-Security-Policy", "default-src 'self' data: blob:; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"); for(const [k,v] of Object.entries(headers))res.setHeader(k,v); return res.status(status).json(data); }
function cookie(value, age=86400) { return `${SESSION}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${process.env.NODE_ENV==='production'?'; Secure':''}`; }
function getCookie(req,name) { const value=req.headers.cookie||""; for(const part of value.split(";")){const [k,...v]=part.trim().split("=");if(k===name)return v.join("=")}return "" }
function body(req) { if(req.body&&typeof req.body==='object')return req.body;if(typeof req.body==='string'){try{return JSON.parse(req.body)}catch{}}return {} }
function name(s) { return typeof s==='string'?s.trim().slice(0,100):'' }
function hashPassword(p,s){return crypto.scryptSync(p,s,64,{N:16384,r:8,p:1}).toString('hex')}
function tokenHash(token){return crypto.createHash('sha256').update(token).digest('hex')}
async function handler(req,res){
  const sql=sqlClient(); await ensureSchema(sql);
  const route='/'+(Array.isArray(req.query.path)?req.query.path.join('/'):String(req.query.path||''));
  const orgRows=route==='/status'?await sql`SELECT id FROM boq_organization WHERE id=1`:[];
  if(route==='/status'&&req.method==='GET')return json(res,200,{setupRequired:orgRows.length===0,setupTokenConfigured:!!process.env.BOQ_SETUP_TOKEN});
  if((route==='/setup'||route==='/login')&&req.method==='POST'){
    const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress||'unknown').split(',')[0].trim().slice(0,100);
    const limits=await sql`INSERT INTO boq_auth_attempts(ip,window_started,attempts) VALUES(${ip},now(),1) ON CONFLICT(ip) DO UPDATE SET attempts=CASE WHEN boq_auth_attempts.window_started<now()-interval '15 minutes' THEN 1 ELSE boq_auth_attempts.attempts+1 END,window_started=CASE WHEN boq_auth_attempts.window_started<now()-interval '15 minutes' THEN now() ELSE boq_auth_attempts.window_started END RETURNING attempts`;
    if(limits[0].attempts>10)return json(res,429,{error:'Too many attempts. Wait 15 minutes and try again.'});
    const b=body(req),exists=await sql`SELECT id FROM boq_organization WHERE id=1`;
    if(route==='/setup'){
      if(exists.length)return json(res,409,{error:'Organization setup is already complete. Please sign in.'});
      const expected=process.env.BOQ_SETUP_TOKEN||'',provided=typeof b.setupToken==='string'?b.setupToken:'';
      if(expected.length<24)return json(res,503,{error:'First-run protection is not configured. Add a random BOQ_SETUP_TOKEN of at least 24 characters in Vercel settings before organization setup.'});
      if(provided.length!==expected.length||!crypto.timingSafeEqual(Buffer.from(provided),Buffer.from(expected)))return json(res,401,{error:'The setup key is incorrect.'});
      const org=name(b.organization); if(org.length<2)return json(res,400,{error:'Enter an organization name (at least 2 characters).'});
      if(typeof b.password!=='string'||b.password.length<12)return json(res,400,{error:'Choose a password with at least 12 characters.'});
      const salt=crypto.randomBytes(16).toString('hex'),digest=hashPassword(b.password,salt);
      const inserted=await sql`INSERT INTO boq_organization(id,name,salt,password_hash) VALUES(1,${org},${salt},${digest}) ON CONFLICT(id) DO NOTHING RETURNING id`;
      if(!inserted.length)return json(res,409,{error:'Organization setup is already complete. Please sign in.'});
    }else{
      const rows=await sql`SELECT salt,password_hash FROM boq_organization WHERE id=1`,row=rows[0];
      const valid=row&&typeof b.password==='string'&&crypto.timingSafeEqual(Buffer.from(hashPassword(b.password,row.salt),'hex'),Buffer.from(row.password_hash,'hex'));
      if(!valid)return json(res,401,{error:'The organization password is incorrect.'});
    }
    const token=crypto.randomBytes(32).toString('hex'),expires=new Date(Date.now()+DAY);
    await sql`INSERT INTO boq_sessions(token_hash,expires_at) VALUES(${tokenHash(token)},${expires.toISOString()})`;
    const rows=await sql`SELECT name FROM boq_organization WHERE id=1`;
    return json(res,200,{organization:rows[0].name},{'Set-Cookie':cookie(token)});
  }
  if(route==='/logout'&&req.method==='POST'){
    const token=getCookie(req,SESSION);if(token)await sql`DELETE FROM boq_sessions WHERE token_hash=${tokenHash(token)}`;
    return json(res,200,{ok:true},{'Set-Cookie':cookie('',0)});
  }
  const token=getCookie(req,SESSION);
  const auth=token?await sql`SELECT token_hash FROM boq_sessions WHERE token_hash=${tokenHash(token)} AND expires_at>now()`:[];
  if(!auth.length)return json(res,401,{error:'Please sign in to your organization.'});
  if(!['GET','HEAD'].includes(req.method)&&req.headers.origin&&new URL(req.headers.origin).host!==req.headers.host)return json(res,403,{error:'Request origin rejected.'});
  if(route==='/me'&&req.method==='GET'){const rows=await sql`SELECT name FROM boq_organization WHERE id=1`;return json(res,200,{organization:rows[0].name})}
  if(route==='/quotes'&&req.method==='GET'){
    const rows=await sql`SELECT id,title,created_at,updated_at FROM boq_quotations ORDER BY updated_at DESC`;
    return json(res,200,rows.map(r=>({id:r.id,title:r.title,createdAt:r.created_at,updatedAt:r.updated_at})));
  }
  if(route==='/quotes'&&req.method==='POST'){
    const b=body(req);if(!b.data||typeof b.data!=='object')return json(res,400,{error:'Quotation data is required.'});
    const id=crypto.randomUUID(),title=name(b.title)||name(b.data.project)||'Untitled quotation';
    const rows=await sql`INSERT INTO boq_quotations(id,title,data) VALUES(${id},${title},${JSON.stringify(b.data)}::jsonb) RETURNING created_at,updated_at`;
    return json(res,201,{id,title,createdAt:rows[0].created_at,updatedAt:rows[0].updated_at});
  }
  const q=route.match(/^\/quotes\/([\w-]+)$/);
  if(q&&req.method==='GET'){const rows=await sql`SELECT id,title,data,created_at,updated_at FROM boq_quotations WHERE id=${q[1]}`;const r=rows[0];return r?json(res,200,{id:r.id,title:r.title,data:r.data,createdAt:r.created_at,updatedAt:r.updated_at}):json(res,404,{error:'Quotation not found.'})}
  if(q&&req.method==='PUT'){
    const b=body(req);if(!b.data||typeof b.data!=='object')return json(res,400,{error:'Quotation data is required.'});const title=name(b.title)||name(b.data.project)||'Untitled quotation';
    const rows=await sql`UPDATE boq_quotations SET title=${title},data=${JSON.stringify(b.data)}::jsonb,updated_at=now() WHERE id=${q[1]} RETURNING id,title,updated_at`;
    const r=rows[0];return r?json(res,200,{id:r.id,title:r.title,updatedAt:r.updated_at}):json(res,404,{error:'Quotation not found.'});
  }
  if(q&&req.method==='DELETE'){const rows=await sql`DELETE FROM boq_quotations WHERE id=${q[1]} RETURNING id`;return rows.length?json(res,200,{ok:true}):json(res,404,{error:'Quotation not found.'})}
  if(route==='/stock'&&req.method==='GET'){const [rows,marker]=await Promise.all([sql`SELECT data FROM boq_stock ORDER BY position`,sql`SELECT value FROM boq_settings WHERE key='stock_initialized'`]);return json(res,200,{items:rows.map(r=>r.data),initialized:marker[0]?.value==='true'})}
  if(route==='/stock'&&req.method==='PUT'){
    const b=body(req);if(!Array.isArray(b.items)||b.items.length>5000)return json(res,400,{error:'Provide a valid stock list with at most 5,000 items.'});
    const items=b.items.map(x=>({n:name(x.n),s:String(x.s||'').slice(0,5000),u:name(x.u)||'Nos',r:Number(x.r)||0}));
    await sql`WITH cleared AS (DELETE FROM boq_stock) INSERT INTO boq_stock(id,data,position) SELECT gen_random_uuid(),elem,(ord-1)::integer FROM jsonb_array_elements(${JSON.stringify(items)}::jsonb) WITH ORDINALITY AS rows(elem,ord)`;
    await sql`INSERT INTO boq_settings(key,value) VALUES('stock_initialized','true') ON CONFLICT(key) DO UPDATE SET value='true'`;
    return json(res,200,{ok:true,count:b.items.length});
  }
  return json(res,404,{error:'API route not found.'});
}
module.exports=async function(req,res){try{await handler(req,res)}catch(e){console.error(e);json(res,e.status||500,{error:e.status?e.message:'Request failed. Check the database connection and try again.'})}};
