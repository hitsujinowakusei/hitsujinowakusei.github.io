// ひつじの惑星のアカウント処理(Cloudflare Pages Functions + D1)
// /api/register, /api/login, /api/logout, /api/me, /api/icon, /api/users(adminだけ)
//
// Cloudflareの設定で必要なもの
//   DB               … D1データベースのバインディング
//   ADMIN_SETUP_KEY  … adminを登録するときの合言葉(シークレット)。コードには書かない
//
// パスワードはサーバーに送らない。ブラウザで60万回かき混ぜた「鍵」を受け取り、
// さらに利用者ごとのランダムな塩を足してハッシュにして保存する。

const SESSION_DAYS = 30;
const MAX_FAILS = 10;                 // この回数まちがえると
const LOCK_MS = 15 * 60 * 1000;       // 15分ログインできない
const COOKIE = "__Host-session";
// アイコンは animals.js の絵だけ。画像そのものは受け取らない
const ICON = /^(ねずみ|うし|とら|うさぎ|たつ|へび|うま|ひつじ|さる|とり|いぬ|いのしし|ねこ|パンダ|ペンギン|かえる)\|(#d9534f|#e8683c|#f29b4b|#f2b63d|#f4d35e|#b7d45a|#5cab7d|#2f6f4f|#3e9e9e|#69b3d6|#a9d6f5|#3f73c4|#1f2f5c|#6a4c9c|#b39ddb|#f4a6c0|#8c6239|#8a93a8|#ffffff|#14141c)?$/;   // 色は20色だけ

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user', created INTEGER NOT NULL,
    fails INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS icons(user_id INTEGER PRIMARY KEY, data TEXT NOT NULL)`,
];

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers } });
const fail = (status, message) => json({ error: message }, status);

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const random = () => hex(crypto.getRandomValues(new Uint8Array(32)));
const sha256 = async text => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));

// 文字列の比較(時間の差から中身を推測されないように、ハッシュ同士を全部くらべる)
function same(a, b) {
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const cookie = (value, maxAge) => `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

function token(request) {
  const m = (request.headers.get("cookie") || "").match(/(?:^|;\s*)__Host-session=([0-9a-f]{64})/);
  return m ? m[1] : null;
}

async function currentUser(db, request) {
  const t = token(request);
  if (!t) return null;
  return db.prepare("SELECT u.id, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires > ?")
    .bind(await sha256(t), Date.now()).first();
}

// ログイン状態を作る。DBにはトークンそのものではなくハッシュを置く
async function startSession(db, user) {
  const t = random(), now = Date.now();
  await db.batch([
    db.prepare("DELETE FROM sessions WHERE expires <= ?").bind(now),
    db.prepare("INSERT INTO sessions(token, user_id, expires) VALUES(?, ?, ?)").bind(await sha256(t), user.id, now + SESSION_DAYS * 86400000),
  ]);
  return json({ user: { name: user.name, role: user.role } }, 200, { "set-cookie": cookie(t, SESSION_DAYS * 86400) });
}

async function register(db, env, body) {
  const { name, key } = body;
  const admin = name === "admin";
  if (admin) {
    const given = typeof body.setupKey === "string" ? body.setupKey : "";
    if (!env.ADMIN_SETUP_KEY || !same(await sha256(given), await sha256(env.ADMIN_SETUP_KEY)))
      return fail(403, "管理者の合言葉が違います");
  }
  const salt = random();
  const row = await db.prepare(
    "INSERT INTO users(name, salt, hash, role, created) VALUES(?, ?, ?, ?, ?) ON CONFLICT(name) DO NOTHING RETURNING id, name, role")
    .bind(name, salt, await sha256(salt + key), admin ? "admin" : "user", Date.now()).first();
  if (!row) return fail(409, "そのIDは使われています");
  return startSession(db, row);
}

async function login(db, body) {
  const wrong = () => fail(401, "IDかパスワードが違います");
  const user = await db.prepare("SELECT * FROM users WHERE name = ?").bind(body.name).first();
  if (!user) return wrong();
  const now = Date.now();
  if (user.locked_until > now) return fail(429, "まちがいが続いたので、しばらくしてから試してください");
  if (!same(await sha256(user.salt + body.key), user.hash)) {
    await db.prepare(
      "UPDATE users SET locked_until = CASE WHEN fails + 1 >= ?1 THEN ?2 ELSE 0 END, fails = CASE WHEN fails + 1 >= ?1 THEN 0 ELSE fails + 1 END WHERE id = ?3")
      .bind(MAX_FAILS, now + LOCK_MS, user.id).run();
    return wrong();
  }
  await db.prepare("UPDATE users SET fails = 0, locked_until = 0 WHERE id = ?").bind(user.id).run();
  return startSession(db, user);
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api\//, "");
  const method = request.method;
  if (!env.DB) return fail(503, "アカウント機能は準備中です");

  try {
    await env.DB.batch(SCHEMA.map(sql => env.DB.prepare(sql)));   // 初回だけ表ができる

    if (method === "GET" && path === "me") {
      const u = await currentUser(env.DB, request);
      if (!u) return json({ user: null });
      const icon = await env.DB.prepare("SELECT data FROM icons WHERE user_id = ?").bind(u.id).first();
      return json({ user: { name: u.name, role: u.role, icon: icon && ICON.test(icon.data) ? icon.data : null } });
    }

    if (method === "GET" && path === "users") {
      const u = await currentUser(env.DB, request);
      if (!u || u.role !== "admin") return fail(403, "管理者だけが見られます");
      const { results } = await env.DB.prepare("SELECT name, role, created FROM users ORDER BY created DESC LIMIT 500").all();
      return json({ users: results });
    }

    if (method !== "POST" || !["register", "login", "logout", "icon"].includes(path)) return fail(404, "見つかりません");

    // ほかのサイトからの送信は受け付けない
    if (request.headers.get("origin") !== url.origin) return fail(403, "このサイトから操作してください");

    if (path === "logout") {
      const t = token(request);
      if (t) await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(await sha256(t)).run();
      return json({ user: null }, 200, { "set-cookie": cookie("", 0) });
    }

    let body;
    try { body = await request.json(); } catch (e) { return fail(400, "送られた内容が読めません"); }

    // 自分のアイコンを変える(null なら消す)
    if (path === "icon") {
      const u = await currentUser(env.DB, request);
      if (!u) return fail(401, "ログインしてください");
      const icon = body?.icon;
      if (icon === null) await env.DB.prepare("DELETE FROM icons WHERE user_id = ?").bind(u.id).run();
      else if (typeof icon === "string" && ICON.test(icon))
        await env.DB.prepare("INSERT INTO icons(user_id, data) VALUES(?1, ?2) ON CONFLICT(user_id) DO UPDATE SET data = ?2").bind(u.id, icon).run();
      else return fail(400, "このアイコンは使えません");
      return json({ icon });
    }

    if (typeof body?.name !== "string" || !/^[a-z0-9_]{3,20}$/.test(body.name)) return fail(400, "IDは半角の英小文字・数字・_ で3〜20文字です");
    if (typeof body.key !== "string" || !/^[0-9a-f]{64}$/.test(body.key)) return fail(400, "送られた内容が読めません");

    return path === "register" ? register(env.DB, env, body) : login(env.DB, body);
  } catch (e) {
    console.error(e);
    return fail(500, "サーバーでエラーが起きました");
  }
}
