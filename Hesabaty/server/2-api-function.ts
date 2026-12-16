// حساباتي — دالة السيرفر (Supabase Edge Function اسمها: api)
// بتتعامل مع: تفعيل الأجهزة، الدخول، مزامنة البيانات، المستخدمين والصلاحيات، سجل العمليات، ولوحة البائع.
import postgres from "npm:postgres@3.4.5";

const sql = postgres(Deno.env.get("SUPABASE_DB_URL")!, { prepare: false, max: 3 });
const SUPA_URL = Deno.env.get("SUPABASE_URL") || "";
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
const VENDOR_PASSWORD = Deno.env.get("VENDOR_PASSWORD") || "";
const SESSION_DAYS = 30;

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
class Fail extends Error { constructor(public code: string, msg: string, public status = 400) { super(msg); } }
const ok = (data: unknown) => new Response(JSON.stringify({ ok: true, ...(data as object) }), { headers: { ...CORS, "content-type": "application/json" } });
const bad = (code: string, msg: string, status = 400) => new Response(JSON.stringify({ ok: false, code, error: msg }), { status, headers: { ...CORS, "content-type": "application/json" } });

/* ---------- crypto ---------- */
const enc = new TextEncoder();
const hex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha = async (s: string) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const rand = (n = 32) => hex(crypto.getRandomValues(new Uint8Array(n)));
function eq(a: string, b: string) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
async function pbkdf2(pw: string, salt: string, iter: number) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: iter }, key, 256));
}
async function hashPw(pw: string) { const salt = rand(16), it = 100000; return `pbkdf2$${it}$${salt}$${await pbkdf2(pw, salt, it)}`; }
async function checkPw(pw: string, stored: string) { const [, it, salt, h] = stored.split("$"); return eq(await pbkdf2(pw, salt, +it), h); }
const CODE_ABC = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function newCode() { const b = crypto.getRandomValues(new Uint8Array(12)); let s = ""; for (let i = 0; i < 12; i++) { s += CODE_ABC[b[i] % CODE_ABC.length]; if (i % 4 === 3 && i < 11) s += "-"; } return s; }
const normCode = (c: string) => String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, "").replace(/O/g, "0").replace(/I/g, "1");

/* ---------- permissions ---------- */
const DOC_PERM: Record<string, string> = { sale: "sale", purchase: "purchase", quote: "quotes", po: "pos", sret: "returns", pret: "returns", adj: "stock" };
const COL_PERM: Record<string, string> = { items: "items", parties: "parties", vouchers: "vouchers", journals: "journals", accounts: "accounts", meta: "settings" };
const COLS = new Set(["items", "parties", "docs", "vouchers", "journals", "accounts", "meta"]);
const can = (u: any, p: string) => u.is_admin || !!(u.perms && u.perms[p]);
const canon = (v: any): string => Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : v && typeof v === "object" ? "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}" : JSON.stringify(v);
function strip(d: any) { if (!d) return d; const { updatedAt, createdAt, converted, ...r } = d; return canon(r); }
const KIND_AR: Record<string, string> = { sale: "فاتورة بيع", purchase: "فاتورة شراء", quote: "عرض سعر", po: "طلبية شراء", sret: "مرتجع مبيعات", pret: "مرتجع مشتريات", adj: "مذكرة تسوية" };
const COL_AR: Record<string, string> = { items: "صنف", parties: "عميل/مورد", accounts: "حساب", meta: "الإعدادات" };

/* ---------- realtime ping ---------- */
function ping(channel: string, seq: number) {
  if (!SUPA_URL || !SERVICE_KEY) return;
  fetch(`${SUPA_URL}/realtime/v1/api/broadcast`, {
    method: "POST",
    headers: { apikey: SERVICE_KEY, Authorization: `Bearer ${SERVICE_KEY}`, "content-type": "application/json" },
    body: JSON.stringify({ messages: [{ topic: channel, event: "sync", payload: { seq } }] }),
  }).catch(() => {});
}

/* ---------- auth helpers ---------- */
async function device(id: string, secret: string) {
  if (!id || !secret) throw new Fail("device", "الجهاز ده مش متفعّل.", 401);
  const [d] = await sql`select d.*, c.active as c_active, c.name as c_name, c.channel from devices d join customers c on c.id=d.customer_id where d.id=${id}`;
  if (!d || !eq(await sha(secret), d.secret_hash)) throw new Fail("device", "الجهاز ده مش متفعّل.", 401);
  if (d.revoked) throw new Fail("revoked", "الجهاز ده اتوقف من عند صاحب البرنامج.", 403);
  if (!d.c_active) throw new Fail("inactive", "الترخيص ده موقوف. كلّم صاحب البرنامج.", 403);
  return d;
}
async function session(token: string) {
  if (!token) throw new Fail("auth", "لازم تسجّل دخول.", 401);
  const [s] = await sql`select s.customer_id, s.device_id, s.expires_at, u.id as user_id, u.username, u.display_name, u.is_admin, u.perms, u.active as u_active,
    d.revoked, d.name as device_name, c.active as c_active, c.channel, c.name as c_name
    from sessions s join app_users u on u.id=s.user_id join devices d on d.id=s.device_id join customers c on c.id=s.customer_id
    where s.token_hash=${await sha(token)}`;
  if (!s || new Date(s.expires_at) < new Date()) throw new Fail("auth", "انتهت الجلسة، سجّل دخول تاني.", 401);
  if (s.revoked) throw new Fail("revoked", "الجهاز ده اتوقف من عند صاحب البرنامج.", 403);
  if (!s.c_active) throw new Fail("inactive", "الترخيص ده موقوف. كلّم صاحب البرنامج.", 403);
  if (!s.u_active) throw new Fail("auth", "المستخدم ده موقوف.", 401);
  return s;
}
const userOut = (u: any) => ({ id: u.id ?? u.user_id, username: u.username, display_name: u.display_name || "", is_admin: !!u.is_admin, perms: u.perms || {}, active: u.active ?? true });
async function log(cust: string, u: any, action: string, detail = "", deviceName = "") {
  await sql`insert into audit (customer_id,user_id,username,device_name,action,detail) values (${cust},${u?.user_id ?? u?.id ?? null},${u?.username ?? ""},${deviceName},${action},${detail})`;
}

async function vendor(b: any) {
  const [{ n }] = await sql`select count(*)::int as n from vendor_attempts where not ok and at > now() - interval '15 minutes'`;
  if (n >= 10) throw new Fail("locked", "محاولات كتير غلط. استنى ربع ساعة.", 429);
  const good = !!VENDOR_PASSWORD && eq(String(b.vendor_password || ""), VENDOR_PASSWORD);
  await sql`insert into vendor_attempts (ok) values (${good})`;
  if (!good) throw new Fail("vendor", "باسورد لوحة التحكم غلط.", 401);
}

/* ---------- actions ---------- */
const A: Record<string, (b: any) => Promise<Response>> = {
  async activate(b) {
    const code = normCode(b.code);
    if (code.length !== 12) throw new Fail("code", "كود التفعيل لازم يبقى 12 حرف ورقم.");
    const pretty = code.match(/.{4}/g)!.join("-");
    return await sql.begin(async (tx) => {
      const [c] = await tx`select a.*, c.max_devices, c.active, c.name, c.channel from activation_codes a join customers c on c.id=a.customer_id where a.code_hash=${await sha(pretty)} for update`;
      if (!c) throw new Fail("code", "كود التفعيل غلط.");
      if (c.used_at) throw new Fail("code", "كود التفعيل ده اتستخدم قبل كده على جهاز تاني.");
      if (!c.active) throw new Fail("inactive", "الترخيص ده موقوف.");
      const [{ n }] = await tx`select count(*)::int as n from devices where customer_id=${c.customer_id} and not revoked`;
      if (n >= c.max_devices) throw new Fail("limit", `الترخيص ده لـ ${c.max_devices} جهاز بس، وكلهم متفعّلين.`);
      const secret = rand(32);
      const [d] = await tx`insert into devices (customer_id,name,secret_hash) values (${c.customer_id},${String(b.device_name || "جهاز").slice(0, 60)},${await sha(secret)}) returning id`;
      await tx`update activation_codes set used_at=now(), device_id=${d.id} where code_hash=${c.code_hash}`;
      await tx`insert into audit (customer_id,action,detail,device_name) values (${c.customer_id},'تفعيل جهاز',${"كود " + pretty.slice(0, 4) + "…"},${String(b.device_name || "")})`;
      return ok({ device_id: d.id, device_secret: secret, customer: { name: c.name, channel: c.channel } });
    });
  },
  async device_check(b) {
    const d = await device(b.device_id, b.device_secret);
    await sql`update devices set last_seen=now() where id=${d.id}`;
    return ok({ customer: { name: d.c_name, channel: d.channel } });
  },
  async login(b) {
    const d = await device(b.device_id, b.device_secret);
    const [u] = await sql`select * from app_users where customer_id=${d.customer_id} and lower(username)=lower(${String(b.username || "").trim()})`;
    if (!u || !(await checkPw(String(b.password || ""), u.pass_hash))) {
      await log(d.customer_id, { username: String(b.username || "") }, "محاولة دخول فاشلة", "", d.name);
      throw new Fail("login", "اسم المستخدم أو الباسورد غلط.", 401);
    }
    if (!u.active) throw new Fail("login", "المستخدم ده موقوف.", 401);
    const token = rand(32);
    await sql`insert into sessions (token_hash,customer_id,user_id,device_id,expires_at) values (${await sha(token)},${d.customer_id},${u.id},${d.id},${new Date(Date.now() + SESSION_DAYS * 864e5)})`;
    await sql`update devices set last_seen=now() where id=${d.id}`;
    await sql`delete from sessions where expires_at < now()`;
    await log(d.customer_id, u, "تسجيل دخول", "", d.name);
    return ok({ token, user: userOut(u), customer: { name: d.c_name, channel: d.channel } });
  },
  async me(b) { const s = await session(b.token); return ok({ user: userOut(s), customer: { name: s.c_name, channel: s.channel } }); },
  async logout(b) { if (b.token) await sql`delete from sessions where token_hash=${await sha(b.token)}`; return ok({}); },
  async pull(b) {
    const s = await session(b.token);
    const since = Math.max(0, Number(b.since) || 0);
    const rows = await sql`select col,id,data,deleted,seq from records where customer_id=${s.customer_id} and seq>${since} order by seq limit 2000`;
    return ok({ rows: rows.map((r: any) => ({ ...r, seq: Number(r.seq) })), more: rows.length === 2000 });
  },
  async push(b) {
    const s = await session(b.token);
    const ops = Array.isArray(b.ops) ? b.ops.slice(0, 500) : [];
    const results: any[] = [];
    let maxSeq = 0;
    for (const op of ops) {
      const col = String(op.col), id = String(op.id || "");
      try {
        if (!COLS.has(col) || !id || id.length > 120) throw new Fail("bad", "بيانات غلط");
        const [old] = await sql`select data,deleted from records where customer_id=${s.customer_id} and col=${col} and id=${id}`;
        const exists = old && !old.deleted;
        const kinds = col === "docs" ? [op.data?.kind, old?.data?.kind].filter(Boolean) : [];
        const need = new Set<string>();
        if (col === "docs") kinds.forEach((k: string) => need.add(DOC_PERM[k] || "edit"));
        else need.add(COL_PERM[col]);
        if (exists && ["docs", "vouchers", "journals"].includes(col)) {
          if (op.deleted) need.add("delete");
          else if (strip(old.data) !== strip(op.data)) need.add("edit");
        }
        if (exists && op.deleted && col !== "docs" && col !== "vouchers" && col !== "journals") need.add("delete");
        for (const p of need) if (!can(s, p)) throw new Fail("perm", "مالكش صلاحية تعمل ده.", 403);
        const data = op.deleted ? null : op.data;
        if (!op.deleted && (typeof data !== "object" || Array.isArray(data) || JSON.stringify(data).length > 400000)) throw new Fail("bad", "بيانات غلط");
        const [r] = await sql`insert into records (customer_id,col,id,data,deleted,updated_by) values (${s.customer_id},${col},${id},${data ? sql.json(data) : null},${!!op.deleted},${s.user_id})
          on conflict (customer_id,col,id) do update set data=excluded.data, deleted=excluded.deleted, seq=nextval('records_seq'), updated_at=now(), updated_by=excluded.updated_by returning seq`;
        maxSeq = Math.max(maxSeq, Number(r.seq));
        results.push({ col, id, ok: true, seq: Number(r.seq) });
        const dd = op.data || old?.data || {};
        const what = col === "docs" ? (KIND_AR[dd.kind] || "مستند") + " #" + (dd.no ?? "") : col === "vouchers" ? (dd.type === "payment" ? "سند صرف #" : "سند قبض #") + (dd.no ?? "") : col === "journals" ? "قيد #" + (dd.no ?? "") : (COL_AR[col] || col) + (dd.name ? ": " + dd.name : "");
        await log(s.customer_id, s, op.deleted ? "حذف" : exists ? "تعديل" : "إضافة", what, s.device_name);
      } catch (e) {
        results.push({ col, id, ok: false, code: e instanceof Fail ? e.code : "error", error: e instanceof Fail ? e.message : "خطأ" });
      }
    }
    if (maxSeq) ping(s.channel, maxSeq);
    return ok({ results, seq: maxSeq });
  },
  async users_list(b) {
    const s = await session(b.token);
    if (!can(s, "users")) throw new Fail("perm", "مالكش صلاحية.", 403);
    const us = await sql`select id,username,display_name,is_admin,perms,active,created_at from app_users where customer_id=${s.customer_id} order by created_at`;
    return ok({ users: us.map(userOut) });
  },
  async user_save(b) {
    const s = await session(b.token);
    if (!s.is_admin) throw new Fail("perm", "المدير بس اللي يقدر يعدّل المستخدمين.", 403);
    const u = b.user || {};
    const username = String(u.username || "").trim();
    if (!/^[\p{L}\p{N}_.\- ]{2,40}$/u.test(username)) throw new Fail("bad", "اسم المستخدم لازم يبقى من 2 لـ 40 حرف.");
    const perms = typeof u.perms === "object" && u.perms ? u.perms : {};
    if (u.id) {
      if (u.id === s.user_id && (!u.is_admin || u.active === false)) throw new Fail("bad", "مينفعش تشيل صلاحية المدير من نفسك أو توقف نفسك.");
      const [x] = await sql`select id from app_users where id=${u.id} and customer_id=${s.customer_id}`;
      if (!x) throw new Fail("bad", "المستخدم مش موجود.");
      await sql`update app_users set username=${username}, display_name=${String(u.display_name || "")}, is_admin=${!!u.is_admin}, perms=${sql.json(perms)}, active=${u.active !== false} where id=${u.id}`;
      if (u.password) { if (String(u.password).length < 4) throw new Fail("bad", "الباسورد لازم 4 حروف على الأقل."); await sql`update app_users set pass_hash=${await hashPw(String(u.password))} where id=${u.id}`; await sql`delete from sessions where user_id=${u.id} and user_id<>${s.user_id}`; }
      if (u.active === false) await sql`delete from sessions where user_id=${u.id}`;
      await log(s.customer_id, s, "تعديل مستخدم", username, s.device_name);
    } else {
      if (!u.password || String(u.password).length < 4) throw new Fail("bad", "الباسورد لازم 4 حروف على الأقل.");
      try {
        await sql`insert into app_users (customer_id,username,display_name,pass_hash,is_admin,perms,active) values (${s.customer_id},${username},${String(u.display_name || "")},${await hashPw(String(u.password))},${!!u.is_admin},${sql.json(perms)},${u.active !== false})`;
      } catch { throw new Fail("bad", "اسم المستخدم ده موجود قبل كده."); }
      await log(s.customer_id, s, "إضافة مستخدم", username, s.device_name);
    }
    return ok({});
  },
  async user_delete(b) {
    const s = await session(b.token);
    if (!s.is_admin) throw new Fail("perm", "المدير بس اللي يقدر يمسح مستخدمين.", 403);
    if (b.id === s.user_id) throw new Fail("bad", "مينفعش تمسح نفسك.");
    const [u] = await sql`delete from app_users where id=${b.id} and customer_id=${s.customer_id} returning username`;
    if (u) await log(s.customer_id, s, "حذف مستخدم", u.username, s.device_name);
    return ok({});
  },
  async change_password(b) {
    const s = await session(b.token);
    const [u] = await sql`select pass_hash from app_users where id=${s.user_id}`;
    if (!(await checkPw(String(b.old || ""), u.pass_hash))) throw new Fail("bad", "الباسورد القديم غلط.");
    if (String(b.new || "").length < 4) throw new Fail("bad", "الباسورد الجديد لازم 4 حروف على الأقل.");
    await sql`update app_users set pass_hash=${await hashPw(String(b.new))} where id=${s.user_id}`;
    await log(s.customer_id, s, "تغيير الباسورد", "", s.device_name);
    return ok({});
  },
  async audit_list(b) {
    const s = await session(b.token);
    if (!s.is_admin && !can(s, "audit")) throw new Fail("perm", "مالكش صلاحية.", 403);
    const rows = await sql`select username,device_name,action,detail,at from audit where customer_id=${s.customer_id} order by at desc limit ${Math.min(500, Number(b.limit) || 200)}`;
    return ok({ rows });
  },
  async devices_list(b) {
    const s = await session(b.token);
    if (!s.is_admin) throw new Fail("perm", "مالكش صلاحية.", 403);
    const rows = await sql`select id,name,activated_at,last_seen,revoked from devices where customer_id=${s.customer_id} order by activated_at`;
    return ok({ rows, this_device: s.device_id });
  },

  /* ----- vendor (صاحب البرنامج) ----- */
  async vendor_list(b) {
    await vendor(b);
    const rows = await sql`select c.*, (select count(*)::int from devices d where d.customer_id=c.id and not d.revoked) as devices,
      (select count(*)::int from app_users u where u.customer_id=c.id) as users,
      (select count(*)::int from activation_codes a where a.customer_id=c.id and a.used_at is null) as open_codes,
      (select max(last_seen) from devices d where d.customer_id=c.id) as last_seen
      from customers c order by c.created_at desc`;
    return ok({ customers: rows.map(({ channel, ...r }: any) => r) });
  },
  async vendor_customer_save(b) {
    await vendor(b);
    const c = b.customer || {};
    const name = String(c.name || "").trim();
    if (!name) throw new Fail("bad", "اكتب اسم العميل.");
    const max = Math.max(1, Math.min(100, Number(c.max_devices) || 1));
    if (c.id) {
      await sql`update customers set name=${name}, phone=${String(c.phone || "")}, note=${String(c.note || "")}, max_devices=${max}, active=${c.active !== false} where id=${c.id}`;
      return ok({ id: c.id });
    }
    const uname = String(c.admin_username || "admin").trim(), pw = String(c.admin_password || "");
    if (pw.length < 4) throw new Fail("bad", "باسورد مدير العميل لازم 4 حروف على الأقل.");
    const id = await sql.begin(async (tx) => {
      const [r] = await tx`insert into customers (name,phone,note,max_devices) values (${name},${String(c.phone || "")},${String(c.note || "")},${max}) returning id`;
      await tx`insert into app_users (customer_id,username,display_name,pass_hash,is_admin) values (${r.id},${uname},'المدير',${await hashPw(pw)},true)`;
      return r.id;
    });
    return ok({ id });
  },
  async vendor_code(b) {
    await vendor(b);
    const [c] = await sql`select id from customers where id=${b.customer_id}`;
    if (!c) throw new Fail("bad", "العميل مش موجود.");
    const code = newCode();
    await sql`insert into activation_codes (code_hash,customer_id) values (${await sha(code)},${c.id})`;
    return ok({ code });
  },
  async vendor_devices(b) {
    await vendor(b);
    const devices = await sql`select id,name,activated_at,last_seen,revoked from devices where customer_id=${b.customer_id} order by activated_at`;
    const codes = await sql`select created_at,used_at from activation_codes where customer_id=${b.customer_id} order by created_at desc limit 50`;
    const users = await sql`select username,display_name,is_admin,active from app_users where customer_id=${b.customer_id} order by created_at`;
    return ok({ devices, codes, users });
  },
  async vendor_device_revoke(b) {
    await vendor(b);
    await sql`update devices set revoked=${b.revoked !== false} where id=${b.device_id}`;
    if (b.revoked !== false) await sql`delete from sessions where device_id=${b.device_id}`;
    return ok({});
  },
  async vendor_cancel_codes(b) {
    await vendor(b);
    await sql`delete from activation_codes where customer_id=${b.customer_id} and used_at is null`;
    return ok({});
  },
  async vendor_reset_admin(b) {
    await vendor(b);
    const pw = String(b.password || "");
    if (pw.length < 4) throw new Fail("bad", "الباسورد لازم 4 حروف على الأقل.");
    const uname = String(b.username || "").trim();
    const [u] = uname
      ? await sql`select id from app_users where customer_id=${b.customer_id} and lower(username)=lower(${uname})`
      : await sql`select id from app_users where customer_id=${b.customer_id} and is_admin order by created_at limit 1`;
    if (u) {
      await sql`update app_users set pass_hash=${await hashPw(pw)}, active=true, is_admin=true where id=${u.id}`;
      await sql`delete from sessions where user_id=${u.id}`;
    } else {
      await sql`insert into app_users (customer_id,username,display_name,pass_hash,is_admin) values (${b.customer_id},${uname || "admin"},'المدير',${await hashPw(pw)},true)`;
    }
    return ok({});
  },
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return bad("method", "POST only", 405);
  let b: any;
  try { b = await req.json(); } catch { return bad("bad", "طلب غلط"); }
  const fn = A[String(b?.action || "")];
  if (!fn) return bad("bad", "طلب غير معروف");
  try { return await fn(b); }
  catch (e) {
    if (e instanceof Fail) return bad(e.code, e.message, e.status);
    console.error(e);
    return bad("server", "حصلت مشكلة في السيرفر، جرّب تاني.", 500);
  }
});
