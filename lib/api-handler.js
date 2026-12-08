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
  if (!schemaReady) schemaReady = (async()=>{
    await Promise.all([
      sql`CREATE TABLE IF NOT EXISTS boq_organization (id SMALLINT PRIMARY KEY CHECK (id=1), name TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
      sql`CREATE TABLE IF NOT EXISTS boq_users (id UUID PRIMARY KEY, email TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, is_admin BOOLEAN NOT NULL DEFAULT false, active BOOLEAN NOT NULL DEFAULT true, must_change_password BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
      sql`CREATE TABLE IF NOT EXISTS boq_sessions (token_hash TEXT PRIMARY KEY, user_id UUID, expires_at TIMESTAMPTZ NOT NULL)`,
      sql`CREATE TABLE IF NOT EXISTS boq_auth_attempts (ip TEXT PRIMARY KEY, window_started TIMESTAMPTZ NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)`,
      sql`CREATE TABLE IF NOT EXISTS boq_password_resets (token_hash TEXT PRIMARY KEY, user_id UUID NOT NULL, expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ)`,
      sql`CREATE TABLE IF NOT EXISTS boq_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
      sql`CREATE TABLE IF NOT EXISTS boq_quotations (id UUID PRIMARY KEY, title TEXT NOT NULL, data JSONB NOT NULL, status TEXT NOT NULL DEFAULT 'draft', archived BOOLEAN NOT NULL DEFAULT false, finalized_at TIMESTAMPTZ, created_by UUID, updated_by UUID, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
      sql`CREATE TABLE IF NOT EXISTS boq_stock (id UUID PRIMARY KEY, data JSONB NOT NULL, position INTEGER NOT NULL)`
    ]);
    await Promise.all([
      sql`ALTER TABLE boq_users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT false`,
      sql`ALTER TABLE boq_sessions ADD COLUMN IF NOT EXISTS user_id UUID`,
      sql`ALTER TABLE boq_quotations ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'draft'`,
      sql`ALTER TABLE boq_quotations ADD COLUMN IF NOT EXISTS archived BOOLEAN NOT NULL DEFAULT false`,
      sql`ALTER TABLE boq_quotations ADD COLUMN IF NOT EXISTS finalized_at TIMESTAMPTZ`,
      sql`ALTER TABLE boq_quotations ADD COLUMN IF NOT EXISTS created_by UUID`,
      sql`ALTER TABLE boq_quotations ADD COLUMN IF NOT EXISTS updated_by UUID`
    ]);
  })().catch(e => { schemaReady = null; throw e; });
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
  // Vercel's catch-all route normally provides `query.path`, but some runtime
  // configurations omit it. Fall back to the request pathname so public routes
  // such as /api/status and /api/login do not fall through to session auth.
  const queryPath=Array.isArray(req.query.path)?req.query.path.join('/'):String(req.query.path||'');
  const requestPath=new URL(req.url||'/',`https://${req.headers.host||'localhost'}`).pathname;
  // Vercel exposes catch-all segments through `query.path`. Prefer those over
  // the URL pathname, which can be the generic `/api/[...path]` function path.
  // Fall back to the concrete URL only when no catch-all path was supplied.
  let routePath=queryPath||requestPath;
  routePath=routePath.replace(/^\/?api(?=\/|$)/,'');
  routePath=routePath.replace(/^\/+|\/+$/g,'');
  if(routePath==='api')routePath='';
  if((routePath==='quotes'||routePath==='users')&&typeof req.query.id==='string'&&/^[\w-]{1,100}$/.test(req.query.id))routePath+='/'+req.query.id;
  const route='/'+routePath;
  if(route==='/status'&&req.method==='GET'){
    let users=await sql`SELECT id FROM boq_users LIMIT 1`;
    if(!users.length){
      if(process.env.BOQ_ADMIN_EMAIL&&process.env.BOQ_ADMIN_PASSWORD&&process.env.BOQ_ADMIN_PASSWORD.length>=12){
        const org=name(process.env.BOQ_ORG_NAME)||'Organization';
        await sql`INSERT INTO boq_organization(id,name,salt,password_hash) VALUES(1,${org},'bootstrap','bootstrap') ON CONFLICT(id) DO NOTHING`;
        const email=String(process.env.BOQ_ADMIN_EMAIL).trim().toLowerCase(),salt=crypto.randomBytes(16).toString('hex');
        await sql`INSERT INTO boq_users(id,email,display_name,salt,password_hash,is_admin) VALUES('00000000-0000-4000-8000-000000000001',${email},${name(email.split('@')[0])},${salt},${hashPassword(process.env.BOQ_ADMIN_PASSWORD,salt)},true) ON CONFLICT(id) DO NOTHING`;
        users=await sql`SELECT id FROM boq_users LIMIT 1`;
      }
    }
    const org=await sql`SELECT name FROM boq_organization WHERE id=1`;
    const ready=users.length>0;
    return json(res,200,{loginReady:ready,configurationRequired:!ready,organization:org[0]?.name||''});
  }
  if(route==='/login'&&req.method==='POST'){
    const ip=String(req.headers['x-real-ip']||req.socket.remoteAddress||'unknown').trim().slice(0,100);
    const limits=await sql`INSERT INTO boq_auth_attempts(ip,window_started,attempts) VALUES(${ip},now(),1) ON CONFLICT(ip) DO UPDATE SET attempts=CASE WHEN boq_auth_attempts.window_started<now()-interval '15 minutes' THEN 1 ELSE boq_auth_attempts.attempts+1 END,window_started=CASE WHEN boq_auth_attempts.window_started<now()-interval '15 minutes' THEN now() ELSE boq_auth_attempts.window_started END RETURNING attempts`;
    if(limits[0].attempts>10)return json(res,429,{error:'Too many attempts. Wait 15 minutes and try again.'});
    const b=body(req),email=String(b.email||'').trim().toLowerCase(),rows=await sql`SELECT id,email,display_name,salt,password_hash,is_admin,active,must_change_password FROM boq_users WHERE email=${email}`,row=rows[0];
    const valid=row&&row.active&&typeof b.password==='string'&&crypto.timingSafeEqual(Buffer.from(hashPassword(b.password,row.salt),'hex'),Buffer.from(row.password_hash,'hex'));
    if(!valid)return json(res,401,{error:'Email or password is incorrect.'});
    const token=crypto.randomBytes(32).toString('hex'),expires=new Date(Date.now()+DAY);
    await sql`INSERT INTO boq_sessions(token_hash,user_id,expires_at) VALUES(${tokenHash(token)},${row.id},${expires.toISOString()})`;
    const org=await sql`SELECT name FROM boq_organization WHERE id=1`;
    return json(res,200,{id:row.id,email:row.email,name:row.display_name,isAdmin:row.is_admin,mustChangePassword:row.must_change_password,organization:org[0]?.name||'Organization'},{'Set-Cookie':cookie(token)});
  }
  if(route==='/forgot-password'&&req.method==='POST'){
    const ip=String(req.headers['x-real-ip']||req.socket.remoteAddress||'unknown').trim().slice(0,100);
    const limits=await sql`INSERT INTO boq_auth_attempts(ip,window_started,attempts) VALUES(${ip},now(),1) ON CONFLICT(ip) DO UPDATE SET attempts=CASE WHEN boq_auth_attempts.window_started<now()-interval '15 minutes' THEN 1 ELSE boq_auth_attempts.attempts+1 END,window_started=CASE WHEN boq_auth_attempts.window_started<now()-interval '15 minutes' THEN now() ELSE boq_auth_attempts.window_started END RETURNING attempts`;
    if(limits[0].attempts>10)return json(res,429,{error:'Too many attempts. Wait 15 minutes and try again.'});
    if(!process.env.RESEND_API_KEY||!process.env.BOQ_FROM_EMAIL)return json(res,503,{error:'Password recovery email is not configured. Ask your organization admin to enable it.'});
    const b=body(req),email=String(b.email||'').trim().toLowerCase(),rows=await sql`SELECT id FROM boq_users WHERE email=${email} AND active=true`;
    if(rows.length){
      const token=crypto.randomBytes(32).toString('hex'),expires=new Date(Date.now()+30*60*1000);
      await sql`UPDATE boq_password_resets SET used_at=now() WHERE user_id=${rows[0].id} AND used_at IS NULL`;
      await sql`INSERT INTO boq_password_resets(token_hash,user_id,expires_at) VALUES(${tokenHash(token)},${rows[0].id},${expires.toISOString()})`;
      const base=(process.env.BOQ_PUBLIC_URL||'https://boqquotationstudio.vercel.app').replace(/\/$/,''),link=`${base}/#reset=${token}`;
      const response=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:`Bearer ${process.env.RESEND_API_KEY}`,'Content-Type':'application/json'},body:JSON.stringify({from:process.env.BOQ_FROM_EMAIL,to:[email],subject:'Reset your BOQ Quotation Studio password',html:`<p>A password reset was requested for your BOQ account.</p><p><a href="${link}">Reset password</a></p><p>This link expires in 30 minutes and can only be used once. If you did not request it, ignore this email.</p>`})});
      if(!response.ok){console.error('Password recovery email provider returned',response.status);return json(res,502,{error:'Could not send the reset email. Ask your admin to check the mail provider settings.'})}
    }
    return json(res,200,{message:'If an active account matches that email, a reset link has been sent.'});
  }
  if(route==='/reset-password'&&req.method==='POST'){
    const b=body(req);if(typeof b.password!=='string'||b.password.length<12)return json(res,400,{error:'Choose a password with at least 12 characters.'});
    if(typeof b.token!=='string'||b.token.length<40)return json(res,400,{error:'This reset link is invalid or expired. Request a new one.'});
    const salt=crypto.randomBytes(16).toString('hex'),digest=hashPassword(b.password,salt);
    const rows=await sql`WITH valid AS (UPDATE boq_password_resets SET used_at=now() WHERE token_hash=${tokenHash(b.token)} AND used_at IS NULL AND expires_at>now() RETURNING user_id) UPDATE boq_users SET salt=${salt},password_hash=${digest},must_change_password=false FROM valid WHERE boq_users.id=valid.user_id RETURNING boq_users.id`;
    if(!rows.length)return json(res,400,{error:'This reset link is invalid or expired. Request a new one.'});
    await sql`DELETE FROM boq_sessions WHERE user_id=${rows[0].id}`;
    return json(res,200,{ok:true});
  }
  if(route==='/logout'&&req.method==='POST'){
    const token=getCookie(req,SESSION);if(token)await sql`DELETE FROM boq_sessions WHERE token_hash=${tokenHash(token)}`;
    return json(res,200,{ok:true},{'Set-Cookie':cookie('',0)});
  }
  const token=getCookie(req,SESSION);
  const auth=token?await sql`SELECT s.token_hash,u.id,u.email,u.display_name,u.is_admin,u.must_change_password FROM boq_sessions s JOIN boq_users u ON u.id=s.user_id WHERE s.token_hash=${tokenHash(token)} AND s.expires_at>now() AND u.active=true`:[];
  if(!auth.length)return json(res,401,{error:'Please sign in to your organization.'});
  const current=auth[0];
  if(!['GET','HEAD'].includes(req.method)&&req.headers.origin&&new URL(req.headers.origin).host!==req.headers.host)return json(res,403,{error:'Request origin rejected.'});
  if(current.must_change_password&&!['/password','/logout','/me'].includes(route))return json(res,403,{error:'Change your temporary password before using the workspace.'});
  if(route==='/password'&&req.method==='POST'){
    const b=body(req);if(typeof b.password!=='string'||b.password.length<12)return json(res,400,{error:'Choose a password with at least 12 characters.'});
    const rows=await sql`SELECT salt,password_hash FROM boq_users WHERE id=${current.id}`,account=rows[0];
    if(!account||typeof b.oldPassword!=='string'||!crypto.timingSafeEqual(Buffer.from(hashPassword(b.oldPassword,account.salt),'hex'),Buffer.from(account.password_hash,'hex')))return json(res,401,{error:'Current password is incorrect.'});
    const salt=crypto.randomBytes(16).toString('hex');await sql`UPDATE boq_users SET salt=${salt},password_hash=${hashPassword(b.password,salt)},must_change_password=false WHERE id=${current.id}`;await sql`DELETE FROM boq_sessions WHERE user_id=${current.id}`;
    return json(res,200,{ok:true},{'Set-Cookie':cookie('',0)});
  }
  if(route==='/me'&&req.method==='GET'){const rows=await sql`SELECT name FROM boq_organization WHERE id=1`;return json(res,200,{id:current.id,email:current.email,name:current.display_name,isAdmin:current.is_admin,organization:rows[0]?.name||'Organization'})}
  if(route==='/users'&&req.method==='GET'){
    if(!current.is_admin)return json(res,403,{error:'Only an organization admin can manage users.'});
    const rows=await sql`SELECT id,email,display_name,is_admin,active,created_at FROM boq_users ORDER BY created_at`;
    return json(res,200,rows.map(u=>({id:u.id,email:u.email,name:u.display_name,isAdmin:u.is_admin,active:u.active,createdAt:u.created_at})));
  }
  if(route==='/users'&&req.method==='POST'){
    if(!current.is_admin)return json(res,403,{error:'Only an organization admin can manage users.'});
    const b=body(req),email=String(b.email||'').trim().toLowerCase(),display=name(b.name)||name(email.split('@')[0]);
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return json(res,400,{error:'Enter a valid email address.'});
    if(typeof b.password!=='string'||b.password.length<12)return json(res,400,{error:'Set a temporary password with at least 12 characters.'});
    const salt=crypto.randomBytes(16).toString('hex');
    try{const rows=await sql`INSERT INTO boq_users(id,email,display_name,salt,password_hash,is_admin,must_change_password) VALUES(${crypto.randomUUID()},${email},${display},${salt},${hashPassword(b.password,salt)},${!!b.isAdmin},true) RETURNING id,email,display_name,is_admin,active,created_at`;const u=rows[0];return json(res,201,{id:u.id,email:u.email,name:u.display_name,isAdmin:u.is_admin,active:u.active,createdAt:u.created_at})}catch(e){if(String(e.message).includes('boq_users_email_key'))return json(res,409,{error:'An account with that email already exists.'});throw e}
  }
  const userMatch=route.match(/^\/users\/([\w-]+)$/);
  if(userMatch&&req.method==='PATCH'){
    if(!current.is_admin)return json(res,403,{error:'Only an organization admin can manage users.'});
    const b=body(req),id=userMatch[1],target=(await sql`SELECT id,is_admin,active FROM boq_users WHERE id=${id}`)[0];
    if(!target)return json(res,404,{error:'User not found.'});
    if(typeof b.password==='string'){
      if(b.password.length<12)return json(res,400,{error:'Set a temporary password with at least 12 characters.'});
      const salt=crypto.randomBytes(16).toString('hex');await sql`UPDATE boq_users SET salt=${salt},password_hash=${hashPassword(b.password,salt)},must_change_password=true WHERE id=${id}`;await sql`DELETE FROM boq_sessions WHERE user_id=${id}`;await sql`UPDATE boq_password_resets SET used_at=now() WHERE user_id=${id} AND used_at IS NULL`;return json(res,200,{ok:true});
    }
    const active=typeof b.active==='boolean'?b.active:target.active,isAdmin=typeof b.isAdmin==='boolean'?b.isAdmin:target.is_admin;
    if((!active||!isAdmin)&&target.is_admin){const admins=await sql`SELECT count(*)::int AS count FROM boq_users WHERE is_admin=true AND active=true`;if(admins[0].count<=1)return json(res,400,{error:'Keep at least one active admin account.'})}
    if(id===current.id&&!active)return json(res,400,{error:'You cannot disable your own account.'});
    await sql`UPDATE boq_users SET active=${active},is_admin=${isAdmin} WHERE id=${id}`;
    if(!active)await sql`DELETE FROM boq_sessions WHERE user_id=${id}`;
    return json(res,200,{ok:true});
  }
  if(route==='/quotes'&&req.method==='GET'){
    const search=String(req.query.q||'').trim().slice(0,120),status=String(req.query.status||'all'),sort=String(req.query.sort||'recent');
    let rows;
    if(status==='archived')rows=await sql`SELECT q.id,q.title,q.status,q.archived,q.data->>'client' AS client,q.data->>'ref' AS ref,q.created_at,q.updated_at,u.display_name AS updated_by_name FROM boq_quotations q LEFT JOIN boq_users u ON u.id=q.updated_by WHERE q.archived=true AND (${search}='' OR q.title ILIKE '%'||${search}||'%' OR q.data->>'project' ILIKE '%'||${search}||'%' OR q.data->>'client' ILIKE '%'||${search}||'%' OR q.data->>'ref' ILIKE '%'||${search}||'%') ORDER BY q.updated_at DESC`;
    else if(status==='draft'||status==='final')rows=await sql`SELECT q.id,q.title,q.status,q.archived,q.data->>'client' AS client,q.data->>'ref' AS ref,q.created_at,q.updated_at,u.display_name AS updated_by_name FROM boq_quotations q LEFT JOIN boq_users u ON u.id=q.updated_by WHERE q.archived=false AND q.status=${status} AND (${search}='' OR q.title ILIKE '%'||${search}||'%' OR q.data->>'project' ILIKE '%'||${search}||'%' OR q.data->>'client' ILIKE '%'||${search}||'%' OR q.data->>'ref' ILIKE '%'||${search}||'%') ORDER BY q.updated_at DESC`;
    else rows=await sql`SELECT q.id,q.title,q.status,q.archived,q.data->>'client' AS client,q.data->>'ref' AS ref,q.created_at,q.updated_at,u.display_name AS updated_by_name FROM boq_quotations q LEFT JOIN boq_users u ON u.id=q.updated_by WHERE q.archived=false AND (${search}='' OR q.title ILIKE '%'||${search}||'%' OR q.data->>'project' ILIKE '%'||${search}||'%' OR q.data->>'client' ILIKE '%'||${search}||'%' OR q.data->>'ref' ILIKE '%'||${search}||'%') ORDER BY q.updated_at DESC`;
    if(sort==='oldest')rows.reverse();if(sort==='title')rows.sort((a,b)=>a.title.localeCompare(b.title));
    return json(res,200,rows.map(r=>({id:r.id,title:r.title,status:r.status,archived:r.archived,client:r.client,ref:r.ref,updatedBy:r.updated_by_name,createdAt:r.created_at,updatedAt:r.updated_at})));
  }
  if(route==='/quotes'&&req.method==='POST'){
    const b=body(req);if(!b.data||typeof b.data!=='object')return json(res,400,{error:'Quotation data is required.'});
    const id=crypto.randomUUID(),title=name(b.title)||name(b.data.project)||'Untitled quotation',status=b.status==='final'?'final':'draft';
    const rows=await sql`INSERT INTO boq_quotations(id,title,data,status,finalized_at,created_by,updated_by) VALUES(${id},${title},${JSON.stringify(b.data)}::jsonb,${status},${status==='final'?new Date().toISOString():null},${current.id},${current.id}) RETURNING created_at,updated_at`;
    return json(res,201,{id,title,status,createdAt:rows[0].created_at,updatedAt:rows[0].updated_at});
  }
  const q=route.match(/^\/quotes\/([\w-]+)$/);
  if(q&&req.method==='GET'){const rows=await sql`SELECT id,title,data,status,archived,created_at,updated_at FROM boq_quotations WHERE id=${q[1]}`;const r=rows[0];return r?json(res,200,{id:r.id,title:r.title,data:r.data,status:r.status,archived:r.archived,createdAt:r.created_at,updatedAt:r.updated_at}):json(res,404,{error:'Quotation not found.'})}
  if(q&&req.method==='PUT'){
    const b=body(req);if(!b.data||typeof b.data!=='object')return json(res,400,{error:'Quotation data is required.'});const title=name(b.title)||name(b.data.project)||'Untitled quotation';
    const status=b.status==='final'?'final':'draft';
    const rows=await sql`UPDATE boq_quotations SET title=${title},data=${JSON.stringify(b.data)}::jsonb,status=${status},finalized_at=CASE WHEN ${status}='final' THEN COALESCE(finalized_at,now()) ELSE NULL END,updated_by=${current.id},updated_at=now() WHERE id=${q[1]} AND archived=false RETURNING id,title,status,updated_at`;
    const r=rows[0];return r?json(res,200,{id:r.id,title:r.title,updatedAt:r.updated_at}):json(res,404,{error:'Quotation not found.'});
  }
  if(q&&req.method==='PATCH'){
    const b=body(req);let rows;
    if(typeof b.archived==='boolean')rows=await sql`UPDATE boq_quotations SET archived=${b.archived},updated_by=${current.id},updated_at=now() WHERE id=${q[1]} RETURNING id`;
    else if(b.status==='draft'||b.status==='final')rows=await sql`UPDATE boq_quotations SET status=${b.status},finalized_at=CASE WHEN ${b.status}='final' THEN COALESCE(finalized_at,now()) ELSE NULL END,updated_by=${current.id},updated_at=now() WHERE id=${q[1]} AND archived=false RETURNING id`;
    else return json(res,400,{error:'Unsupported quotation update.'});
    return rows.length?json(res,200,{ok:true}):json(res,404,{error:'Quotation not found.'});
  }
  if(q&&req.method==='DELETE'){const rows=await sql`DELETE FROM boq_quotations WHERE id=${q[1]} AND (status='draft' OR archived=true) RETURNING id`;return rows.length?json(res,200,{ok:true}):json(res,409,{error:'Only drafts or archived quotations can be permanently deleted. Archive a final quotation first.'})}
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
