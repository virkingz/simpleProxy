import express from 'express';
import httpProxy from 'http-proxy';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/* ------------------------------------------------------------------ *
 * 配置
 * ------------------------------------------------------------------ */
const PORT = parseInt(process.env.PORT || '8080', 10);
const TOKEN = process.env.TOKEN || 'changeme';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
// 未通过校验的访客：界面完全一致，仅输入地址后由浏览器直接跳转（不做代理）。
// 跳转目标由访客自己填写，因此有「开放重定向」风险。默认**只允许内网/私有地址**，
// 避免本网关被当作公网钓鱼跳板。设 NAVIGATE_ALLOW_PUBLIC=true 可放开为任意地址。
const NAVIGATE_ENABLED = process.env.NAVIGATE_ENABLED !== 'false';
const NAVIGATE_ALLOW_PUBLIC = process.env.NAVIGATE_ALLOW_PUBLIC === 'true';
const NAVIGATE_LOG = process.env.NAVIGATE_LOG !== 'false';
// 退出代理时是否「重置目标登录态」：
// 透明代理下浏览器认为所有内容都来自网关这个源，被代理页面自己下发的登录
// Cookie / localStorage 也记在网关域下。若不清，下次代理同一服务会带着旧
// 登录态 → 跳过目标自己的登录页。开启后：退出时按台账逐个过期这些 Cookie
// （含 HttpOnly），并清空该源的 localStorage/sessionStorage/IndexedDB。
const CLEAR_TARGET_ON_EXIT = process.env.CLEAR_TARGET_COOKIES_ON_EXIT !== 'false';
// 出站请求是否清洗「网关来源」头（默认开）。403 排查时可设为 false 做 A/B 对比。
const STRIP_CLIENT_HEADERS = process.env.STRIP_CLIENT_HEADERS !== 'false';
// 打印每个代理请求的上游状态，便于定位 4xx/5xx 来自哪一层
const PROXY_LOG = process.env.PROXY_LOG === 'true';
const SESSION_TTL_MS = 1000 * 60 * 60 * 12; // 12 小时无操作过期
const COOKIE_NAME = '_gate_sid';
const BASE = '/_gate';
// 判断请求是否为静态资源（用于还原浏览器原生的请求头：静态请求不带 Origin、必带 Sec-Fetch-*）
const STATIC_RE = /\.(?:js|mjs|cjs|css|map|ico|png|jpe?g|gif|svg|webp|bmp|woff2?|ttf|eot|otf|json|txt|wasm)(?:[?#]|$)/i;

/* ---- Token 防爆破 ----
 * 防爆破策略（简单、诚实、可审计）：
 *   错误 token → **显式 401**，并按 IP 计数失败；连续失败达阈值后**指数退避**
 *   （返回 429 + `Retry-After`），把爆破速率压到不可行。
 *   正确 token → 复位计数。
 *   token 用**恒定时间比较**，避免时序侧信道。
 *
 * 说明（重要）：这里**不再使用「诱饵」**。早期版本让错误 token 也返回与成功
 * 完全一致的响应，试图让爆破「无法收敛」。但该机制有一个**无法修补**的缺陷：
 * 一旦登录成功，诱饵会话必须让它「看起来像能正常代理」，否则（恒 502 / 恒跳转）
 * 攻击者只需「代理一个自己控制的可达地址 + 看状态码」即可 100% 判定 token 真假；
 * 而真要做到「看起来一样」，就只能让它**真的代理** —— 那等于给了错 token 一个
 * 可用的开放代理（旁路），比预言机本身更危险。
 * 因此改为显式 401 + 退避：不隐藏、不误导，安全性来自 **Token 熵值** 本身。
 */
const AUTH_MAX_FAILS = parseInt(process.env.AUTH_MAX_FAILS || '5', 10);
const AUTH_LOCK_BASE_MS = parseInt(process.env.AUTH_LOCK_BASE_MS || '1000', 10);
const AUTH_FAIL_WINDOW_MS = parseInt(process.env.AUTH_FAIL_WINDOW_MS || String(15 * 60 * 1000), 10);
// 计数：ip -> { fails, firstAt, lockedUntil }
const authFails = new Map();
// 客户端 IP 解析（用于限速/退避/日志）。
//
// 安全要点（有真实依据）：EdgeOne 等 CDN 回源时对 X-Forwarded-For 是**追加**而非覆盖 ——
//   客户端自带 `XFF: 1.2.3.4` → 回源变成 `XFF: 1.2.3.4,<真实客户端IP>`（官方文档示例：
//   客户端带入 192.168.1.1 时，回源为 `192.168.1.1,10.1.1.1`）。
//   因此 **最左侧 = 客户端可任意伪造**，**最右侧 = 代理追加的、可信的**。
//   早期实现取 `split(',')[0]`（最左）—— 一旦 TRUST_PROXY=true，攻击者每次换一个
//   伪造值就能获得全新计数桶，退避/限流被彻底绕过（比"共享桶"更危险）。
//
// 取值优先级（仅在 TRUST_PROXY=true 时启用，即显式声明"我前面有可信代理"）：
//   ① `EO-Connecting-IP`：EdgeOne 强制写入、客户端伪造无效，最可信；
//   ② `X-Forwarded-For` 的**最右侧**：即紧邻网关的那一跳代理写入的值；
//   ③ `X-Real-IP`：部分反代（nginx/Lucky）会写；
//   ④ 兜底：TCP 直连地址 `socket.remoteAddress`（直连内网时即真实客户端）。
// TRUST_PROXY=false（默认）：完全忽略上述头，只用 socket 地址 —— 直连部署下最安全。
//
// ⚠ 重要前提：TRUST_PROXY=true 只在「源站只能经可信代理访问」时才安全。
//   若源站端口也能被直连（绕过 CDN），攻击者可直接自带 XFF 命中 ② —— 此时应改用
//   TRUST_PROXY=false，或在网络层限制源站只接受来自 CDN 的回源 IP。
function clientIp(req) {
  const direct = (req.socket && req.socket.remoteAddress) || 'unknown';
  if (process.env.TRUST_PROXY !== 'true') return direct;

  // 只接受「像 IP 的值」，过滤掉换行/分号等可污染日志或计数键的字符
  const clean = (v) => {
    const s = String(v || '').trim();
    return /^[0-9a-fA-F:.]{3,45}$/.test(s) ? s : '';
  };
  const h = (n) => clean(req.headers[n]);

  // ① EdgeOne 的连接 IP（客户端无法伪造：它在边缘被覆盖写入）
  const eo = h('eo-connecting-ip');
  if (eo) return eo;

  // ② XFF 最右侧（代理追加的最近一跳）
  const parts = String(req.headers['x-forwarded-for'] || '')
    .split(',').map((s) => s.trim()).filter(Boolean);
  for (let i = parts.length - 1; i >= 0; i--) {
    const c = clean(parts[i]);
    if (c) return c;
  }

  // ③ X-Real-IP
  const xri = h('x-real-ip');
  if (xri) return xri;

  // ④ 兜底：直连地址（可能是反代自身；总比伪造值可信）
  return direct;
}
function authRec(ip) {
  const now = Date.now();
  let rec = authFails.get(ip);
  if (!rec || now - rec.firstAt > AUTH_FAIL_WINDOW_MS) rec = { fails: 0, firstAt: now, lockedUntil: 0 };
  return rec;
}
function authLockRemaining(req) {
  const rec = authFails.get(clientIp(req));
  if (!rec) return 0;
  const left = rec.lockedUntil - Date.now();
  return left > 0 ? left : 0;
}
function authNoteFail(req) {
  const ip = clientIp(req);
  const rec = authRec(ip);
  rec.fails++;
  if (rec.fails >= AUTH_MAX_FAILS) {
    // 指数退避（第 N 次超出阈值 → base * 2^(超出次数)，上限 5 分钟）
    const over = rec.fails - AUTH_MAX_FAILS;
    rec.lockedUntil = Date.now() + Math.min(AUTH_LOCK_BASE_MS * Math.pow(2, over), 5 * 60 * 1000);
  }
  authFails.set(ip, rec);
}
function authNoteSuccess(req) { authFails.delete(clientIp(req)); }
setInterval(() => {
  const now = Date.now();
  for (const [ip, rec] of authFails) {
    if (now - rec.firstAt > AUTH_FAIL_WINDOW_MS && now > rec.lockedUntil) authFails.delete(ip);
  }
}, 60 * 1000).unref?.();

/* ---- /api/navigate 限流（未鉴权端点，防止刷日志 / 探测）---- */
const NAV_RATE_MAX = parseInt(process.env.NAVIGATE_RATE_MAX || '10', 10);       // 窗口内最大次数
const NAV_RATE_WINDOW_MS = parseInt(process.env.NAVIGATE_RATE_WINDOW_MS || '60000', 10); // 窗口长度
const navHits = new Map();   // ip -> { count, firstAt }
// 返回需要等待的毫秒数（0 = 放行）
function navigateRateLimit(req) {
  const ip = clientIp(req);
  const now = Date.now();
  let rec = navHits.get(ip);
  if (!rec || now - rec.firstAt > NAV_RATE_WINDOW_MS) rec = { count: 0, firstAt: now };
  rec.count++;
  navHits.set(ip, rec);
  if (rec.count <= NAV_RATE_MAX) return 0;
  return rec.firstAt + NAV_RATE_WINDOW_MS - now;
}
setInterval(() => {
  const now = Date.now();
  for (const [ip, rec] of navHits) {
    if (now - rec.firstAt > NAV_RATE_WINDOW_MS) navHits.delete(ip);
  }
}, 60 * 1000).unref?.();

// 是否启用安全响应头（可关，便于 A/B 排查被代理站点异常）
const SECURITY_HEADERS = process.env.SECURITY_HEADERS !== 'false';
// HSTS 仅在有把握全程 HTTPS 时生效（默认开）。内网 HTTP 直连访问不受影响 —— HSTS 只由浏览器在 HTTPS 响应后记录。
const HSTS_MAX_AGE = parseInt(process.env.HSTS_MAX_AGE || '15552000', 10); // 180 天
// 构建标识：优先用环境变量（CI 可注入 commit sha），否则用「自身代码内容」的哈希。
// 用内容哈希的好处：同一次发布内保持不变（不影响浏览器缓存），
// 一旦代码更新就自动变化 → 参与静态资源缓存破坏参数，
// 升级镜像后旧的（可能已损坏的）缓存响应会立即失效。
const BUILD_ID = (() => {
  const fromEnv = String(process.env.BUILD_ID || process.env.GIT_SHA || process.env.VERSION || '').trim();
  if (fromEnv) return fromEnv.slice(0, 16);
  try {
    const self = fs.readFileSync(fileURLToPath(import.meta.url));
    return crypto.createHash('sha256').update(self).digest('hex').slice(0, 10);
  } catch {
    return 'dev';
  }
})();

// 所有网关响应（含代理透传）一律禁止「共享缓存」。
// 真实案例：EdgeOne 按 URL 缓存了网关的「未登录 404」，且缓存键不含 Cookie，
// 于是带会话的浏览器请求 /static/js/*.js 也命中缓存的 404 → 页面空白；
// 同一会话切换目标时还会命中上一个目标的资源（串味）。
// 默认 private + no-store 最强；如需放宽可用 CACHE_CONTROL 覆盖，
// 例如 private, max-age=600（仍禁止 CDN 共享缓存，允许浏览器本地缓存）。
const CACHE_CONTROL = process.env.CACHE_CONTROL || 'private, no-store, max-age=0, must-revalidate';

/* ------------------------------------------------------------------ *
 * 透明代理模式（nginx 风格）—— 唯一工作模式
 *
 * **完全不碰响应体**：不重写 origin、不改写资源地址、不去 base、不注入任何内容。
 * 只做三件事：
 *   · 把请求原样转给目标（换 Host）；
 *   · 把上游 Set-Cookie 原样回传（仅剥掉 Domain，见 fixPassthroughHeaders）；
 *   · 透传状态码与响应头。
 *
 * 为什么坚持「零改写」：任何对响应体的改动都可能破坏前端逻辑。
 * 真实教训：曾为修「目标按 Host 拼绝对地址导致图片破」而做地址改写，
 * 结果把 JS 里 `postMessage(data, 'http://host:port')` 的 targetOrigin 改成了 `''`
 * —— 消息发不出去，fnOS 这类「外壳 + iframe」应用的编辑器直接打不开。
 * 结论：改写响应体的收益远小于风险，故彻底移除。
 *
 * 若某个目标确实按 Host 拼绝对地址（图片指向内网 IP），正确解法是：
 *   · 目标侧配置「对外基础地址 / PUBLIC_URL」；或
 *   · 登录时直接填**浏览器可达的 LAN IP**（而不是 172.17.x 这类 Docker 网桥地址）。
 *
 * 退出入口（不依赖注入）：
 *   · 任意页面在地址栏 URL 后加 ?_gate_exit=1 回车；
 *   · 或访问 /_gate/exit。
 * ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ *
 * 数据层（SQLite，零原生依赖）
 * ------------------------------------------------------------------ */
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'gateway.db'));
db.exec(`
  CREATE TABLE IF NOT EXISTS sites (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL,
    note         TEXT    NOT NULL DEFAULT '',
    protocol     TEXT    NOT NULL DEFAULT 'http',
    host         TEXT    NOT NULL,
    port         INTEGER,
    base         TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER,
    UNIQUE(protocol, host, port, base)
  );
`);

// 兼容旧库：老版本没有 note / base 列，且唯一键不含 base，平滑升级
{
  const cols = db.prepare('PRAGMA table_info(sites)').all().map((c) => c.name);
  const idx = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='sites'").get();
  const ddl = idx ? String(db.prepare("SELECT sql FROM sqlite_master WHERE name='sites'").get()?.sql || '') : '';
  if (!cols.includes('note') || !cols.includes('base') || !/UNIQUE\s*\(\s*protocol\s*,\s*host\s*,\s*port\s*,\s*base\s*\)/i.test(ddl)) {
    const noteExpr = cols.includes('note') ? 'note' : "''";
    const baseExpr = cols.includes('base') ? 'base' : "''";
    db.exec(`
      ALTER TABLE sites RENAME TO sites_old;
      CREATE TABLE sites (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        name         TEXT    NOT NULL,
        note         TEXT    NOT NULL DEFAULT '',
        protocol     TEXT    NOT NULL DEFAULT 'http',
        host         TEXT    NOT NULL,
        port         INTEGER,
        base         TEXT    NOT NULL DEFAULT '',
        created_at   INTEGER NOT NULL,
        last_used_at INTEGER,
        UNIQUE(protocol, host, port, base)
      );
      INSERT INTO sites (id, name, note, protocol, host, port, base, created_at, last_used_at)
        SELECT id, name, ${noteExpr}, protocol, host, port, ${baseExpr}, created_at, last_used_at FROM sites_old;
      DROP TABLE sites_old;
    `);
  }
}

const stmt = {
  list: db.prepare('SELECT * FROM sites ORDER BY last_used_at DESC, id DESC'),
  get: db.prepare('SELECT * FROM sites WHERE id = ?'),
  upsert: db.prepare(`
    INSERT INTO sites (name, note, protocol, host, port, base, created_at, last_used_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(protocol, host, port, base)
    DO UPDATE SET name = excluded.name, note = excluded.note, last_used_at = excluded.last_used_at
  `),
  touch: db.prepare('UPDATE sites SET last_used_at = ? WHERE id = ?'),
  update: db.prepare('UPDATE sites SET name = ?, note = ?, base = ? WHERE id = ?'),
  del: db.prepare('DELETE FROM sites WHERE id = ?'),
  find: db.prepare('SELECT * FROM sites WHERE protocol = ? AND host = ? AND port = ? AND base = ?'),
};

/* ------------------------------------------------------------------ *
 * 会话层（内存）
 * ------------------------------------------------------------------ */
const sessions = new Map(); // sid -> { authed, target, createdAt, lastSeen }

/* ---- 会话数量上限（防内存 DoS）----
 * 每次无 Cookie 的 POST /auth 都会新建会话；若不设上限，攻击者可无成本刷爆
 * sessions Map（清理任务 60s 一轮、TTL 12h，回收不及）。
 * 策略：超过软上限时**立即淘汰**最久未活跃的会话，且**优先淘汰未认证**的
 * （未完成登录的会话最没有保留价值）。已登录会话尽量保留，避免误伤。
 * 硬上限：连同已认证会话一起淘汰，保证内存绝不越界。*/
const MAX_SESSIONS = Math.max(64, parseInt(process.env.MAX_SESSIONS || '2000', 10) || 2000);
const MAX_PENDING_SESSIONS = Math.max(32, parseInt(process.env.MAX_PENDING_SESSIONS || '500', 10) || 500);

// 溢出淘汰：先清未认证会话中最久未用的，再清全部中最久未用的
function enforceSessionLimits() {
  if (sessions.size <= MAX_SESSIONS) {
    // 仅在「未认证会话」过多时做一次轻量清理
    if (sessions.size <= MAX_PENDING_SESSIONS) return;
    const pend = [];
    for (const [sid, s] of sessions) if (!s.authed) pend.push([sid, s.lastSeen]);
    if (pend.length <= MAX_PENDING_SESSIONS) return;
    pend.sort((a, b) => a[1] - b[1]);
    const drop = pend.length - MAX_PENDING_SESSIONS;
    for (let i = 0; i < drop; i++) {
      sessions.delete(pend[i][0]);
    }
    return;
  }
  // 超过硬上限：先淘汰未认证的，仍不够再按最久未用淘汰全部
  const pending = [], all = [];
  for (const [sid, s] of sessions) {
    all.push([sid, s.lastSeen]);
    if (!s.authed) pending.push([sid, s.lastSeen]);
  }
  pending.sort((a, b) => a[1] - b[1]);
  let need = sessions.size - MAX_SESSIONS;
  for (const [sid] of pending) {
    if (need <= 0) break;
    sessions.delete(sid);
    need--;
  }
  if (need > 0) {
    all.sort((a, b) => a[1] - b[1]);
    for (const [sid] of all) {
      if (need <= 0) break;
      if (!sessions.has(sid)) continue;
      sessions.delete(sid);
      need--;
    }
  }
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    const raw = part.slice(i + 1).trim();
    // decodeURIComponent 遇到不完整的百分号转义（如 "%"、"%" 后非十六进制）会抛异常。
    // 直接抛出会冒泡成 500 —— 而这里只是读网关自己的会话 ID，不能因畸形 Cookie 崩掉。
    try { out[k] = decodeURIComponent(raw); } catch { out[k] = raw; }
  }
  return out;
}

function getSession(req, res, create = false) {
  const cookies = parseCookies(req.headers.cookie);
  let sid = cookies[COOKIE_NAME];
  let s = sid && sessions.get(sid);
  if (!s && create) {
    // 先按上限腾位（淘汰最久未活跃 / 优先未认证的），再新建，避免 Map 无界增长
    enforceSessionLimits();
    sid = crypto.randomUUID().replace(/-/g, '');
    s = { sid, authed: false, target: null, tgtCookies: [], createdAt: Date.now(), lastSeen: Date.now() };
    sessions.set(sid, s);
    // HTTPS 时带 Secure；HTTP 直连不带（否则浏览器拒收）
    res.setHeader('Set-Cookie', sessionCookie(req, sid, 43200));
  }
  if (s) s.lastSeen = Date.now();
  return s || null;
}

setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of sessions) {
    if (now - s.lastSeen > SESSION_TTL_MS) {
      sessions.delete(sid);
    }
  }
}, 60 * 1000).unref();

/* ------------------------------------------------------------------ *
 * 目标解析 / 校验
 * ------------------------------------------------------------------ */
function normalizeTarget(input) {
  if (!input) return null;
  let raw = String(input).trim();
  if (!raw) return null;
  // 长度上限：正常地址远短于此。防止超长输入被当成合法目标存入
  // （会写进 SQLite、并可能被拼进 Host 头 → 触发 HTTP 层 431/连接异常）。
  if (raw.length > 2048) return null;
  if (!/^[a-z]+:\/\//i.test(raw)) raw = 'http://' + raw;

  let u;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;

  const host = u.hostname;
  if (!host) return null;
  // 主机名长度上限（DNS 规范单标签 63、全名 253；这里放宽到 255 足够）
  if (host.length > 255) return null;
  // 只允许 IP 或内网/域名形式，禁止空格等异常字符
  if (!/^[A-Za-z0-9._:\-]+$/.test(host)) return null;

  let port = u.port ? parseInt(u.port, 10) : u.protocol === 'https:' ? 443 : 80;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;

  // 保留 URL 里的路径作为 base：/wangzhang/ 、/web/ui/ 这类子路径部署
  let base = '';
  try { base = decodeURIComponent(u.pathname || '/'); } catch { return null; }
  if (base.includes('..') || base.includes('\\')) return null;
  base = base.replace(/\/+/g, '/');
  if (!base.startsWith('/')) base = '/' + base;
  // 最后一段看起来是文件名/页面名时当作入口页，只保留目录部分
  if (!base.endsWith('/')) base = base.replace(/\/[^/]*$/, '/');
  if (base === '/' || base === '') base = '';
  if (base && !/^\/[A-Za-z0-9._~%\-/]*$/.test(base)) return null;

  const protocol = u.protocol.replace(':', '');
  return {
    protocol, host, port, base,
    key: `${protocol}//${host}:${port}${base}`,
  };
}

function targetOrigin(t) {
  const isDefault = (t.protocol === 'http' && t.port === 80) || (t.protocol === 'https' && t.port === 443);
  return `${t.protocol}://${t.host}${isDefault ? '' : ':' + t.port}`;
}

// 判断主机是否为「允许跳转的内网地址」。
// 用于「未通过校验的访客」的安全闸：只放行**字面量内网 IP**，不放行任何域名。
//   ✅ 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、127.0.0.0/8、IPv6 ULA/回环
//   ❌ 一切域名（含 evil.internal / metadata.google.internal 这类`*.internal`）、
//      169.254.0.0/16（云元数据 169.254.169.254 所在段）、100.64.0.0/10（CGNAT）、
//      fe80::/10（IPv6 link-local）、公网 IP
// 之所以连 169.254 / 100.64 也拒掉：它们并非真正的「内网」，
// 而 169.254.169.254 是云厂商实例元数据服务，被用于跳转即是内网探测跳板。
function isAllowedNavigateHost(host) {
  const h = String(host || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return false;

  // ① IPv4：仅字面量，且必须落在真正的私有/回环段
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (m) {
    const o = m.slice(1).map((x) => parseInt(x, 10));
    if (o.some((n) => n > 255)) return false;             // 非法八位组
    const [a, b] = o;
    if (a === 10) return true;                            // 10.0.0.0/8
    if (a === 127) return true;                           // 回环
    if (a === 192 && b === 168) return true;              // 192.168.0.0/16
    if (a === 172 && b >= 16 && b <= 31) return true;     // 172.16.0.0/12
    return false;   // 含 169.254/16（元数据）、100.64/10（CGNAT）、公网
  }

  // ② IPv6：仅字面量，且仅 ULA(fc00::/7) / 回环(::1)
  if (h.includes(':')) {
    if (h === '::1') return true;
    if (/^f[cd][0-9a-f]{2}:/.test(h)) return true;        // fc00::/7 → fc/fd 开头
    return false;   // fe80::/10 等一律拒绝
  }

  // ③ 其余一律视为域名/主机名 → 拒绝（本闸只允许字面 IP）
  return false;
}

/* ---- 网关根路径 <-> 目标 base 的双向映射 ---- */
function splitUrl(url) {
  const i = url.indexOf('?');
  return i < 0
    ? { path: url || '/', query: '' }
    : { path: url.slice(0, i) || '/', query: url.slice(i) };
}

function joinBase(base, path) {
  const b = String(base || '').replace(/\/+$/, '');
  if (!b) return path;
  if (path === b || path === b + '/' || path.startsWith(b + '/')) return path;
  return b + (path.startsWith('/') ? path : '/' + path);
}
/* ------------------------------------------------------------------ *
 * 代理实例
 * ------------------------------------------------------------------ */
/* ---- 连接池：网关 → 目标 复用 TCP 连接（重要性能项）----
 * 默认情况下 http-proxy 每个请求都新建连接：实测 20 个请求 = 20 次 TCP 握手。
 * SPA 一次加载几十个 JS/CSS/接口，握手与慢启动的开销会直接累积成「加载很慢」。
 * 这里为 http / https 各建一个 keepAlive agent，把连接复用起来。
 * maxSockets 给足（内网单目标场景不需要限流，限了反而排队变慢）。
 */
const HTTP_AGENT = new http.Agent({ keepAlive: true, maxSockets: 128, maxFreeSockets: 32, keepAliveMsecs: 15000 });
const HTTPS_AGENT = new https.Agent({ keepAlive: true, maxSockets: 128, maxFreeSockets: 32, keepAliveMsecs: 15000 });

const proxy = httpProxy.createProxyServer({
  changeOrigin: true,
  secure: false,          // 忽略后端自签 https 证书
  ws: true,
  selfHandleResponse: true,
  // 不注入 x-forwarded-*：这些头会把「网关域名」暴露给目标，
  // 很多内网服务（Lucky/nginx 等）据此做来源校验，直接返回 403。
  xfwd: false,
});

// 按目标协议挑 keepAlive agent（http 与 https 的 agent 不能混用）。
// ⚠️ 注意 protocol 的格式：normalizeTarget 里是 `u.protocol.replace(':', '')`，
// 所以是 **'https'（不带冒号）**，不是 'https:'。写错会导致 https 目标配到 http agent，
// Node 直接抛 ERR_INVALID_PROTOCOL → 落到兜底错误页显示「Server error.」。
function agentFor(target) {
  return target && target.protocol === 'https' ? HTTPS_AGENT : HTTP_AGENT;
}

proxy.on('error', (err, req, res) => {
  if (res && !res.headersSent && typeof res.writeHead === 'function') {
    res.writeHead(502, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(errorPage(err.message, req && req.__gate_target));
  } else if (res && typeof res.end === 'function') {
    try { res.end(); } catch {}
  }
});

// Accept-Encoding 处理（**不再解码/改写响应体**，故只做一件事）：
// 有些设备（飞牛 fnOS / 部分 Nginx）的静态资源**只提供 .js.gz / .css.br 预压缩文件**，
// 客户端不声明 gzip/br 时 Nginx 找不到未压缩文件 → 404（表现为「页面能开、JS/CSS 全 404」）。
// 因此：客户端声明了什么就**原样转发**（不削减）；
//       若客户端完全没声明（极少见），兜底补上 `gzip, deflate, br`，避免上述 404。
//
// 注意：**不再剥离 zstd**。早期版本为了「解开响应体再改写」而剥掉 Node 不能解的编码
// （zstd），但既然现在完全不解压、直接 pipe，就应让浏览器保留它声明的全部编码
// （zstd 压缩率优于 br），网关原样透传即可 —— 剥离只会白白增大下行体积。
function sanitizeAcceptEncoding(clientAE) {
  const raw = String(clientAE || '').trim();
  return raw || 'gzip, deflate, br';
}

function prepareProxyReq(proxyReq, req, target) {
  // Cookie 处理取决于模式：
  // 透明明代理：Cookie **原样透传**（仅剔除网关自身的会话 cookie）。
  // 目标自己的会话 cookie（如 token=...）必须完整送达，否则目标每次请求都
  // 认为未登录 →「登录已过期」。响应侧 Set-Cookie 也原样回传，因此浏览器里
  // 存的就是目标原生 cookie，直接透传即可闭环。
  {
    const raw = String(req.headers.cookie || '');
    const kept = raw.split(';').map((s) => s.trim()).filter(Boolean)
      .filter((p) => !p.startsWith(COOKIE_NAME + '='));
    proxyReq.removeHeader('Cookie');
    if (kept.length) proxyReq.setHeader('Cookie', kept.join('; '));
  }

  // Accept-Encoding：客户端声明了什么就原样转发（网关不解压响应体，无需削减编码）；
  // 仅在客户端完全没声明时兜底补 gzip，以兼容「只提供预压缩静态资源」的设备。
  const ae = sanitizeAcceptEncoding(req.headers['accept-encoding']);
  if (ae) proxyReq.setHeader('accept-encoding', ae);
  else proxyReq.removeHeader('accept-encoding');

  // 抹掉会把「网关域名」暴露给目标的头。很多内网服务（Lucky / nginx）
  // 据此做防盗链、Host 白名单或 CSRF 校验，命中即返回 403。
  // STRIP_CLIENT_HEADERS=false 可关闭，用于 A/B 对比定位问题。
  if (STRIP_CLIENT_HEADERS) {
    // 静态资源：尽量还原「浏览器直连目标」时的请求头。
    // 浏览器请求 .js/.css 时不会带 Origin，也一定会带 Sec-Fetch-*；
    // 旧实现无条件注入 Origin、剥掉 Sec-Fetch-*，部分嵌入式设备
    // （iKuai 等）会把它判成跨域接口请求，静态资源直接回 404。
    const isAsset = STATIC_RE.test(String(req.originalUrl || req.url || ''));
    for (const h of Object.keys(proxyReq.getHeaders())) {
      if (/^(x-forwarded-|forwarded$)/i.test(h)) proxyReq.removeHeader(h);
      if (/^sec-fetch-/i.test(h) && !isAsset) proxyReq.removeHeader(h);
    }
    const tOrigin = targetOrigin(target);
    if (isAsset) {
      proxyReq.removeHeader('origin');
      for (const [h, v] of Object.entries(req.headers)) {
        if (/^sec-fetch-/i.test(h) && v !== undefined) proxyReq.setHeader(h, v);
      }
    } else {
      // 比「删除」更稳：把来源伪装成目标自身，兼容要求 Referer 必须同源的防盗链
      proxyReq.setHeader('origin', tOrigin);
    }
    const ref = String(req.headers.referer || '');
    let refPath = '/';
    try { if (ref) refPath = new URL(ref).pathname + new URL(ref).search; } catch {}
    proxyReq.setHeader('referer', tOrigin + refPath);
  }
}

/* ------------------------------------------------------------------ *
 * 代理调度
 * ------------------------------------------------------------------ */
function doProxy(req, res, target) {
  stripGateHeaders(res);    // 移除网关自身的安全头，避免污染被代理内容（见函数注释）
  // 记下「浏览器看到的路径」：Cookie 的默认 Path 要按它推导，
  // 而不是按补了 base 前缀后发往上游的路径（否则过期指令的 Path 会不匹配）。
  req.__gate_visible_path = req.url;
  // 纯透明代理：零响应体改写、零注入。
  // 但用户显式填写的路径前缀（base）必须保留：否则 /lucky 这类部署会被丢掉，
  // 请求落到上游根路径，表现为「打开的是另一个页面 / 目标服务器默认页」。
  req.__gate_transparent = true;
  if (target.base) {
    const { path, query } = splitUrl(req.url);
    // 已经带该前缀的不重复叠加（浏览器可能直接请求 /lucky/xxx）
    req.url = (path === target.base.replace(/\/$/, '') || path.startsWith(target.base)
      ? path
      : joinBase(target.base, path)) + query;
  }
  req.__gate_out = req.url;
  prepareProxyReqHook(req, target);
  proxy.web(req, res, {
    target: targetOrigin(target),
    changeOrigin: true,
    secure: false,
    selfHandleResponse: true,
    xfwd: false,
    agent: agentFor(target),
    headers: { host: `${target.host}${target.port ? ':' + target.port : ''}` },
  }, (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(errorPage(err.message, target));
    }
  });
}

// 在 proxy.web 之前挂上钩子（每次请求设置）
function prepareProxyReqHook(req, target) {
  req.__gate_target = target;
}
proxy.on('proxyReq', (proxyReq, req) => {
  if (req.__gate_target) prepareProxyReq(proxyReq, req, req.__gate_target);
});
proxy.on('proxyReqWs', (proxyReq, req) => {
  if (req.__gate_target) prepareProxyReq(proxyReq, req, req.__gate_target);
});
// 透明代理的响应统一由下方的直通处理器接管（不做任何改写）

/* ------------------------------------------------------------------ *
 * WebSocket 升级处理
 * ------------------------------------------------------------------ */
function handleUpgrade(req, socket, head) {
  const s = getSession(req);
  if (!s || !s.target) return socket.destroy();
  // 与 HTTP 透明代理保持一致：出站路径补上 base（已带则不重复叠加）。
  if (s.target.base) {
    const { path, query } = splitUrl(req.url);
    req.url = (path === s.target.base.replace(/\/$/, '') || path.startsWith(s.target.base)
      ? path
      : joinBase(s.target.base, path)) + query;
  }
  req.__gate_target = s.target;
  proxy.ws(req, socket, head, {
    target: targetOrigin(s.target),
    changeOrigin: true,
    secure: false,
    // 注意：**不要**给 WS 传 keepAlive agent。
    // WS 升级要求独占一条 socket，而 keepAlive 池会把"已升级的连接"当成可复用连接，
    // 语义冲突；且 WS 本就是长连接，池化毫无收益。只给普通 HTTP 用 agentFor。
    headers: { host: `${s.target.host}${s.target.port ? ':' + s.target.port : ''}` },
  });
}

/* ---- 透明代理：原样回传（零改写）----
 * 状态码、全部响应头、Set-Cookie、Content-Encoding、分块传输……
 * 一律原封不动交给浏览器，**从不读取响应体**（零缓冲、直接 pipe）。
 *
 * 历史上这里会为「注入退出按钮」「改写自身绝对地址」而缓冲文本类响应，
 * 结果两次踩坑：① chunked 流被缓冲 → 面板 RPC 超时；② 改写把 postMessage
 * 的 targetOrigin 清空 → 嵌入式应用打不开。现已全部移除，回归纯透传。
 * 退出改用服务端能力 /_gate/exit（不依赖响应体改写）。
 * 仅有的头部调整是「防共享缓存」与「Set-Cookie 去 Domain / Location 去绝对地址」，
 * 都不触碰响应体（见 fixPassthroughHeaders 注释）。*/
proxy.on('proxyRes', (proxyRes, req, res) => {
  if (!req.__gate_transparent) return;
  if (PROXY_LOG) {
    const ctype = String(proxyRes.headers['content-type'] || '');
    console.log(`[transparent] ${req.method} ${req.originalUrl} => ${proxyRes.statusCode || 200} (${ctype || '-'})`);
  }
  // 防共享缓存：代理响应若被 CDN 按 URL 缓存，会导致切换目标串味 / 旧响应固化。
  // 只覆盖缓存头，其它头保持原样；另修正 Set-Cookie 的 Domain 与绝对 Location。
  const headers = fixPassthroughHeaders({ ...proxyRes.headers }, req.__gate_target);
  // 记录目标下发的 Cookie（供退出时精确过期，含 HttpOnly）
  ledgerAdd(req.__gate_session, headers['set-cookie'], req.__gate_visible_path || req.url);
  delete headers['cache-control'];
  delete headers['expires'];
  delete headers['pragma'];
  delete headers['age'];
  headers['cache-control'] = CACHE_CONTROL;
  const vary = String(headers['vary'] || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!vary.some((v) => v.toLowerCase() === 'cookie')) vary.push('Cookie');
  headers['vary'] = vary.join(', ');
  res.writeHead(proxyRes.statusCode || 200, headers);
  proxyRes.pipe(res);
});

/* ---- 透明代理下的「最小必要头部修正」 ----
 * 这两处不改响应体，但**必须**修正，否则会出现「登录已过期」或资源绕过网关：
 *
 * 1) Set-Cookie 里的 Domain：
 *    目标是内网 IP（如 192.168.3.1）时，它会下发 `Domain=192.168.3.1` 的 cookie。
 *    浏览器看到当前站点是网关域名，域不匹配 → **直接拒收该 cookie**
 *    → 目标每次请求都收不到会话 → 表现为「登录已过期」。
 *    做法：剥掉 Domain 属性，使其变为「当前站点」的 host-only cookie。
 *    （同源覆盖场景下这是标准做法；Path/HttpOnly/Secure/SameSite 全部保留。）
 *
 * 2) 绝对地址 Location 且指向目标自身：
 *    目标若 302 到 `http://192.168.3.1/xxx`，浏览器会**直连内网地址**、绕过网关，
 *    在浏览器侧通常表现为连不上 / 混合内容拦截。
 *    做法：把「指向目标自身 origin」的绝对 Location 改成相对路径（其余原样）。
 */
function pfStripCookieDomain(v) {
  return String(v).replace(/;\s*Domain=[^;]*/gi, '');
}

/* ---- 目标登录态「台账」：记录目标下发过的 Cookie（名字 + Path）----
 * 目的：退出代理时能精确把这些 Cookie 过期掉，让下次代理回到「未登录」。
 * 为什么不靠前端删：登录 Cookie 多为 HttpOnly，JS 读不到也删不掉，必须服务端发。
 * 为什么必须记 Path：删除 Cookie 要求 name+path 完全匹配，Path 猜不中就删不掉。 */
function ledgerAdd(session, setCookieValues, reqPath) {
  if (!session || !CLEAR_TARGET_ON_EXIT) return;
  if (!Array.isArray(session.tgtCookies)) session.tgtCookies = [];
  const list = Array.isArray(setCookieValues) ? setCookieValues : [setCookieValues];
  for (const sc of list) {
    const raw = String(sc || '');
    const name = (/^\s*([^=;\s]+)\s*=/.exec(raw) || [])[1];
    if (!name) continue;
    // Path：显式声明优先；否则按浏览器默认规则，取请求路径的目录部分
    let p = (/;\s*Path=([^;]*)/i.exec(raw) || [])[1];
    if (p === undefined) {
      const path = String(reqPath || '/').split('?')[0];
      p = path.slice(0, path.lastIndexOf('/') + 1) || '/';
    }
    p = String(p).trim() || '/';
    // 过期（Max-Age=0 / 过去时间）的 cookie 不必记
    const expired = /;\s*Max-Age\s*=\s*0\b/i.test(raw) ||
      (() => { const m = /;\s*Expires=([^;]+)/i.exec(raw); if (!m) return false; const t = Date.parse(m[1]); return !isNaN(t) && t <= Date.now(); })();
    if (expired) {
      session.tgtCookies = session.tgtCookies.filter((c) => !(c.name === name && c.path === p));
      continue;
    }
    if (!session.tgtCookies.some((c) => c.name === name && c.path === p)) {
      session.tgtCookies.push({ name, path: p });
    }
  }
}

// 生成「清空目标登录态」的一组 Set-Cookie 头（每个记录的 name+path 各一条）
// 注意：删除 Cookie 需要与「原 Cookie 的属性」匹配，因此 HTTPS 下也要带 Secure，
// 否则浏览器可能拒绝这条过期指令、导致旧登录态残留。
function targetClearCookies(session, req) {
  if (!session || !Array.isArray(session.tgtCookies)) return [];
  const secure = req && isHttpsReq(req) ? '; Secure' : '';
  return session.tgtCookies.map((c) =>
    `${c.name}=; Path=${c.path}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax${secure}`
  );
}
function rewriteTargetAbsoluteLocation(loc, target) {
  try {
    const u = new URL(String(loc));
    const sameHost = u.hostname === target.host &&
      (u.port || (u.protocol === 'https:' ? '443' : '80')) === String(target.port);
    if (!sameHost) return loc;                       // 指向别处：原样保留
    // 已是目标自身 → 改为相对路径，强制经网关
    let p = (u.pathname || '/') + (u.search || '') + (u.hash || '');
    // 若目标挂在子路径下，去掉该前缀（浏览器侧路径不含前缀）
    if (target.base && p.startsWith(target.base)) {
      p = '/' + p.slice(target.base.length).replace(/^\/+/, '');
    }
    return p || '/';
  } catch {
    return loc;
  }
}
// 就地修正直通类响应的头部（Set-Cookie / Location）
function fixPassthroughHeaders(headers, target) {
  if (!target) return headers;
  const sc = headers['set-cookie'];
  if (sc) {
    headers['set-cookie'] = Array.isArray(sc)
      ? sc.map(pfStripCookieDomain)
      : pfStripCookieDomain(sc);
  }
  const loc = headers['location'];
  if (loc) {
    headers['location'] = Array.isArray(loc)
      ? loc.map((l) => rewriteTargetAbsoluteLocation(l, target))
      : rewriteTargetAbsoluteLocation(loc, target);
  }
  return headers;
}

/* ------------------------------------------------------------------ *
 * Express 应用
 * ------------------------------------------------------------------ */
const app = express();
app.disable('x-powered-by');

/* --- 防 CDN / 共享缓存：作用于网关自身所有响应（登录页、API、404） --- */
app.use((req, res, next) => {
  res.setHeader('Cache-Control', CACHE_CONTROL);
  res.setHeader('Vary', 'Cookie');
  next();
});

app.use(BASE + '/api', express.json({ limit: '64kb' }));

/* --- 安全响应头（只作用于「网关自身」的响应）---
 * 注意：**绝不**加到被代理的内容上 —— 那会破坏透明代理「零改写」承诺，
 * 且 X-Frame-Options / CSP 可能让被代理应用无法按自身需要内嵌或被内嵌。
 * 这里挂在最前面的中间件上；代理响应走 res.writeHead 时不会继承这些头
 * （因为它们只在 next() 前设置到 res 上，而 writeHead 会以传入对象为准覆盖）。
 * 为稳妥起见，代理写出点用的是显式 headers 对象，天然不带这些头。
 */
app.use((req, res, next) => {
  if (SECURITY_HEADERS) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'same-origin');
    // 防点击劫持：Token 输入框在首屏，必须禁止被 iframe 嵌套
    res.setHeader('X-Frame-Options', 'DENY');
    // 仅在 HTTPS 场景下发给浏览器才有效；HTTP 访问时浏览器会忽略
    if (HSTS_MAX_AGE > 0 && isHttpsReq(req)) {
      res.setHeader('Strict-Transport-Security', `max-age=${HSTS_MAX_AGE}; includeSubDomains`);
    }
    // 登录页含内联 <script>/<style>，因此保留 'unsafe-inline'；
    // 其余一律收紧到自身来源，杜绝外链注入与 base 劫持。
    res.setHeader('Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
      "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; " +
      "frame-ancestors 'none'; form-action 'self'");
  }
  next();
});

// 判断当前请求是否经 HTTPS（网关前面可能有 CDN/TLS 终止）。
// 与 clientIp 同理：X-Forwarded-Proto 是**逐跳追加**的，取**最右侧**（紧邻网关那一跳写的）
// 才可信；取最左侧会被客户端伪造（HTTP 访问时谎称 https，从而骗到 HSTS / Secure Cookie）。
function isHttpsReq(req) {
  if (req.socket && req.socket.encrypted) return true;
  if (process.env.TRUST_PROXY !== 'true') return false;
  const xf = String(req.headers['x-forwarded-proto'] || '').trim();
  if (!xf) return false;
  const parts = xf.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (!parts.length) return false;
  // EdgeOne 的 X-Forwarded-Proto 可能是 https / http / quic（HTTP/3，也是加密传输）
  return parts[parts.length - 1] === 'https' || parts[parts.length - 1] === 'quic';
}

// 这些是「网关自身」才该带的安全头。
// ⚠️ Node 的 res.setHeader 会**合并**进后续 res.writeHead()，所以代理响应会
// 意外继承它们 —— 那会破坏透明代理「零改写」，且 CSP/X-Frame-Options 可能
// 让被代理应用无法正常工作。因此在进入代理前必须显式移除。
const GATE_HEADER_NAMES = [
  'X-Content-Type-Options', 'Referrer-Policy', 'X-Frame-Options',
  'Strict-Transport-Security', 'Content-Security-Policy',
];
function stripGateHeaders(res) {
  for (const h of GATE_HEADER_NAMES) {
    try { res.removeHeader(h); } catch {}
  }
}

// 会话 Cookie 的 Secure 策略（COOKIE_SECURE）：
//   auto（默认）：HTTPS 请求才加 Secure，HTTP 直连（内网 192.168.x.x）不加
//                 —— 否则浏览器会**拒收**带 Secure 的 Cookie，直接登录不上。
//   true        ：恒加 Secure。**仅在「只通过 HTTPS 访问」的部署下设**，
//                 若同时保留 HTTP 直连入口，HTTP 下会因拒收而无法登录。
function cookieSecure(req) {
  const mode = String(process.env.COOKIE_SECURE || 'auto').toLowerCase();
  if (mode === 'true' || mode === '1' || mode === 'always') return true;
  if (mode === 'false' || mode === '0' || mode === 'never') return false;
  return isHttpsReq(req);   // auto
}

// 组装会话 Cookie：HTTPS 时附加 Secure（防协议降级被明文携带），
// HTTP 直连（内网 192.168.x.x）时不加，否则浏览器拒收该 Cookie。
function sessionCookie(req, sid, maxAge) {
  return `${COOKIE_NAME}=${sid}; Path=/; HttpOnly; SameSite=Lax` +
    (cookieSecure(req) ? '; Secure' : '') +
    `; Max-Age=${maxAge}`;
}

app.use(BASE + '/static', express.static(path.join(__dirname, 'public'), { index: false }));

/* --- Token 校验（恒定时间比较 + 失败指数退避）--- */
app.post(BASE + '/api/auth', async (req, res) => {
  // 退避期内直接 429（避免爆破）
  const left = authLockRemaining(req);
  if (left > 0) {
    res.setHeader('Retry-After', String(Math.ceil(left / 1000)));
    return res.status(429).json({ ok: false, error: `尝试过于频繁，请 ${Math.ceil(left / 1000)} 秒后重试` });
  }
  const token = String((req.body && req.body.token) || '');
  const sha = (v) => crypto.createHash('sha256').update(v).digest();
  const ok = crypto.timingSafeEqual(sha(token), sha(TOKEN));   // 恒定时间比较

  if (!ok) {
    authNoteFail(req);
    return res.status(401).json({ ok: false, error: 'Token 不正确' });
  }
  authNoteSuccess(req);
  const s = getSession(req, res, true);
  s.authed = true;
  res.json({ ok: true });
});

/* --- 当前状态 --- */
app.get(BASE + '/api/me', (req, res) => {
  const s = getSession(req);
  res.json({
    ok: true,
    build: BUILD_ID,
    authed: !!(s && s.authed),
    navigate: NAVIGATE_ENABLED,
    hasTarget: !!(s && s.target),
    target: s && s.target ? { protocol: s.target.protocol, host: s.target.host, port: s.target.port, base: s.target.base } : null,
  });
});

/* --- 未通过校验的访客：输入地址后只做 URL 跳转（不代理）--- */
app.post(BASE + '/api/navigate', async (req, res) => {
  if (!NAVIGATE_ENABLED) return res.status(404).json({ ok: false, error: '导航模式未启用' });
  // 已通过 Token 的会话应走真实代理，不应来这里
  const s = getSession(req);
  if (s && s.authed) return res.status(409).json({ ok: false, error: '当前会话已鉴权，请直接使用代理' });

  // 限流（在解析/校验之前，防止无成本刷日志或探测）
  const rl = navigateRateLimit(req);
  if (rl > 0) {
    res.setHeader('Retry-After', String(Math.ceil(rl / 1000)));
    return res.status(429).json({ ok: false, error: '请求过于频繁，请稍后重试' });
  }

  const raw = String((req.body && req.body.target) || '').trim();
  const target = normalizeTarget(raw);
  if (!target) return res.status(400).json({ ok: false, error: '地址格式不正确，示例：192.168.1.10:8080' });

  // 安全闸（默认开）：只允许「字面量内网 IP + 显式端口」，不放行任何域名
  if (!NAVIGATE_ALLOW_PUBLIC) {
    if (!isAllowedNavigateHost(target.host)) {
      return res.status(403).json({
        ok: false,
        error: '仅支持内网 IP 地址（10. / 172.16-31. / 192.168. / 127. 等），且需带端口',
      });
    }
    // 必须显式写出端口（按需求「只有 内网IP:端口」；也避免误跳默认端口）
    if (!/:\d{1,5}(?:[/?#]|$)/.test(raw)) {
      return res.status(400).json({ ok: false, error: '请带上端口，例如 192.168.1.10:8080' });
    }
  }

  const url = targetOrigin(target) + (target.base || '');
  const ip = clientIp(req);
  if (NAVIGATE_LOG) {
    console.log(`[navigate] ${new Date().toISOString()} ip=${ip} -> ${url} (ua=${String(req.headers['user-agent'] || '-').slice(0, 80)})`);
  }
  res.json({ ok: true, url });
});

/* --- 登录目标（仅透明代理）--- */
app.post(BASE + '/api/login', async (req, res) => {
  const s = getSession(req);
  if (!s || !s.authed) return res.status(401).json({ ok: false, error: '未通过 Token 校验' });

  const target = normalizeTarget((req.body && req.body.target) || '');
  if (!target) return res.status(400).json({ ok: false, error: '地址格式不正确，示例：192.168.1.10:8080' });

  s.target = target;
  s.lastSeen = Date.now();

  const now = Date.now();
  if (req.body && req.body.save) {
    const name = String(req.body.name || '').trim() || `${target.host}:${target.port}${target.base}`;
    const note = String(req.body.note || '').trim();
    stmt.upsert.run(name, note, target.protocol, target.host, target.port, target.base, now, now);
  } else {
    const found = stmt.find.get(target.protocol, target.host, target.port, target.base);
    if (found) stmt.touch.run(now, found.id);
  }

  res.json({
    ok: true,
    target: { protocol: target.protocol, host: target.host, port: target.port, base: target.base },
  });
});

/* --- 退出当前代理（回登录页） ---
 * 关键：透明代理下，被代理页面自己的登录 Cookie 也存在于「网关」这个源下。
 * 若不清掉，下次代理同一服务会带着旧登录态 → 跳过目标自己的登录页。
 * 这里按台账把目标下发过的 Cookie 逐个过期（含 HttpOnly，指名道姓 + 原 Path）。
 * 前端脚本还会清 localStorage/sessionStorage/IndexedDB（覆盖非 Cookie 方案）。 */
app.post(BASE + '/api/logout', (req, res) => {
  const s = getSession(req);
  let cleared = [];
  if (s) {
    // 清目标的登录 Cookie（不碰网关自身的 _gate_sid，保留 Token 门禁）
    cleared = targetClearCookies(s, req);
    s.tgtCookies = [];
    s.target = null;
  }
  if (cleared.length) res.setHeader('Set-Cookie', cleared);
  // Clear-Site-Data 是最可靠的「清源」方式：让浏览器丢掉该源的
  // Service Worker 注册与 Cache Storage（PWA 缓存），以及各存储。
  // 注意：**不含 cookies** —— 网关自身与目标的会话 Cookie 由 Set-Cookie 精确处理。
  res.setHeader('Clear-Site-Data', '"cache", "storage"');
  res.json({ ok: true, clearedCookies: cleared.length });
});

/* --- 完全退出（清 Token 会话） --- */
app.post(BASE + '/api/exit', (req, res) => {
  const cookies = parseCookies(req.headers.cookie);
  const sid = cookies[COOKIE_NAME];
  const s = sid && sessions.get(sid);
  let cleared = [];
  if (s) {
    cleared = targetClearCookies(s, req);
  }
  if (sid) sessions.delete(sid);
  const all = [...cleared, sessionCookie(req, '', 0)];
  res.setHeader('Set-Cookie', all);
  res.json({ ok: true, clearedCookies: cleared.length });
});

/* --- 站点列表（全局共享的已保存地址） --- */
app.get(BASE + '/api/sites', (req, res) => {
  const s = getSession(req);
  if (!s || !s.authed) return res.status(401).json({ ok: false, error: '未通过 Token 校验' });
  res.json({ ok: true, sites: stmt.list.all() });
});

app.delete(BASE + '/api/sites/:id', (req, res) => {
  const s = getSession(req);
  if (!s || !s.authed) return res.status(401).json({ ok: false, error: '未通过 Token 校验' });
  stmt.del.run(parseInt(req.params.id, 10));
  res.json({ ok: true });
});

/* --- 编辑已保存站点（名称 / 备注） --- */
app.patch(BASE + '/api/sites/:id', (req, res) => {
  const s = getSession(req);
  if (!s || !s.authed) return res.status(401).json({ ok: false, error: '未通过 Token 校验' });
  const id = parseInt(req.params.id, 10);
  const row = stmt.get.get(id);
  if (!row) return res.status(404).json({ ok: false, error: '记录不存在' });
  const name = req.body && req.body.name !== undefined ? String(req.body.name).trim() : row.name;
  const note = req.body && req.body.note !== undefined ? String(req.body.note).trim() : row.note;
  let base = req.body && req.body.base !== undefined ? String(req.body.base).trim() : (row.base || '');
  if (base && !base.startsWith('/')) base = '/' + base;
  if (base && !base.endsWith('/')) base += '/';
  if (base === '/') base = '';
  if (base && !/^\/[A-Za-z0-9._~\-%/]*$/.test(base)) return res.status(400).json({ ok: false, error: '子路径格式不正确' });
  try {
    stmt.update.run(name || row.name, note, base, id);
  } catch {
    return res.status(409).json({ ok: false, error: '已存在相同地址与子路径的保存项' });
  }
  res.json({ ok: true });
});

/* --- 退出请求判定（服务端能力，唯一退出入口）--- */
// 两种触发方式：
//   ?_gate_exit=<任意值>  —— 在地址栏当前 URL 后追加即可
//   /_gate/exit           —— 路径式入口（可直接在地址栏敲，BASE 即 /_gate）
// 设计取舍：
//   · 只认 GET/HEAD —— 避免误伤表单 POST；
//   · 对所有路径生效（包括子路径/接口路径），这样**任何页面**都能退出去；
//   · 参数名带 `_gate_` 前缀，与被代理站点的自有参数冲突概率极低。
// 注意：命中后请求不会转发给目标 —— 这是刻意的，退出是网关自己的行为。
function isExitRequest(req) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;
  const { path: p, query } = splitUrl(req.url || '');
  if (p === BASE + '/exit') return true;
  const params = new URLSearchParams(query || '');
  return params.has('_gate_exit');
}

// 执行退出并 302 回登录页：
//   清会话 + 过期目标 Cookie（含 HttpOnly，靠台账）+ 清 Cookie（防浏览器缓存旧页）
// 用 302 + Cache-Control: no-store，确保浏览器不会拿缓存的代理页顶回来。
function doExitRedirect(req, res) {
  const cookies = parseCookies(req.headers.cookie);
  const sid = cookies[COOKIE_NAME];
  const s = sid && sessions.get(sid);
  const cleared = s ? targetClearCookies(s, req) : [];
  if (sid) sessions.delete(sid);
  const all = [...cleared, sessionCookie(req, '', 0)];
  res.setHeader('Set-Cookie', all);
  // Clear-Site-Data 让浏览器丢掉该源的 SW / Cache Storage / 各存储，
  // 避免 PWA 缓存把旧页面顶回来（与 /api/logout 行为一致）。
  res.setHeader('Clear-Site-Data', '"cache", "storage"');
  res.setHeader('Cache-Control', 'no-store, max-age=0, must-revalidate');
  // 去掉 _gate_exit 参数后回首页（避免把参数留在地址栏里）
  return res.redirect(302, '/');
}

/* --- 根路径：有目标则代理，否则给登录页 --- */
const indexPath = path.join(__dirname, 'public', 'index.html');
app.use((req, res, next) => {
  // ---- 退出入口：?_gate_exit=任意值（或 /_gate/exit）----
  // 这是**唯一**的用户退出方式，做成服务端能力的好处是：
  //   无论当前页面是什么内容类型（HTML/JSON/图片/PDF/视频…）都能退出，
  //   不依赖在被代理内容里注入任何脚本（那是风险源，已移除）。
  // 用法：在地址栏当前 URL 后加 ?_gate_exit=1 回车，或访问 /_gate/exit。
  // 注意：这段判定必须在「/_gate/ 前缀放行」之前，否则 /_gate/exit 会被提前放行而 404。
  if (isExitRequest(req)) return doExitRedirect(req, res);

  if (req.path.startsWith(BASE + '/')) return next();

  const s = getSession(req);
  if (s && s.target) {
    req.__gate_session = s;       // 供响应侧记录目标 Cookie 台账 / 退出时清理
    return doProxy(req, res, s.target);
  }
  if (req.method === 'GET' && (req.path === '/' || req.path === '/index.html')) {
    // cacheControl:false 避免 Express 覆盖上面设置的 no-store
    return res.sendFile(indexPath, { cacheControl: false });
  }
  res.status(404).type('text/plain; charset=utf-8').send('Not found. 请先通过网关登录。');
});

// 兜底 404：覆盖 /_gate/* 下未匹配的路由，避免落到 Express 默认错误页
// （默认页会回 "Cannot GET /xxx"，暴露后端为 Node/Express）。
app.use((req, res) => {
  res.status(404).type('text/plain; charset=utf-8').send('Not found.');
});

// 兜底错误处理：不让 Express 默认错误页泄露堆栈/技术栈。
// 但要**记日志** —— 否则出问题只能看到一句 "Server error."，无从排查
// （真实教训：agent 用了错误的 protocol 格式导致 HTTPS 目标全部 500，
//  因为没日志，只能靠本地复现才定位到）。
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const code = err && err.status && err.status >= 400 ? err.status : 500;
  try {
    console.error(`[error] ${req.method} ${req.originalUrl} -> ${code}: ${err && err.stack ? err.stack : err}`);
  } catch {}
  res.status(code).type('text/plain; charset=utf-8').send(code === 400 ? 'Bad request.' : 'Server error.');
});

/* ---- 代理失败页（502）----
 * 这个页面由网关自己生成（目标连不上时），**不走代理**。
 * 此刻会话里还记着那个不可达的目标 —— 若「返回登录页」只是跳到 "/"，
 * 会立刻再代理到同一个坏目标、又回到本页，形成死循环（用户表现为「怎么点都退不出去」）。
 * 因此链接改成「先 POST /api/logout 清掉目标，再跳转」，保证点了就能出去。
 * 注：此页仍保留内联脚本，但它是**网关自己生成的页面**，不属于被代理内容。
 */
// 把 Node 的网络错误码翻译成人话 —— 502 页面直接给出「下一步该查什么」
function proxyErrHint(msg) {
  const m = String(msg || '');
  if (/ECONNREFUSED/i.test(m)) return '目标端口没有服务在监听，或该服务只监听在 127.0.0.1（容器内访问不到）。请确认服务已启动、且监听 0.0.0.0。';
  if (/ETIMEDOUT|ESOCKETTIMEDOUT/i.test(m)) return '连接超时：网络不通或被防火墙丢包。请确认网关所在机器能访问该地址。';
  if (/ENOTFOUND|EAI_AGAIN/i.test(m)) return '主机名解析失败：请直接填 IP 地址。';
  if (/EHOSTUNREACH|ENETUNREACH/i.test(m)) return '路由不可达：检查目标网段是否与 Docker 网段冲突（172.17~31.x），或改用 host 网络。';
  if (/socket hang up|ECONNRESET/i.test(m)) return '连接被对端重置：目标可能只接受 HTTPS（把地址前缀改成 https://），或拒绝了该请求。';
  return '';
}

function errorPage(msg, target) {
  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const label = target && target.host
    ? esc(`${target.host}${target.port ? ':' + target.port : ''}${target.base || ''}`)
    : '';
  const hint = proxyErrHint(msg);
  return `<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>代理失败</title></head>
<body style="margin:0;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;padding:48px;background:#f8fafc;color:#0f172a">
<h2 style="margin:0 0 8px;font-size:20px">无法连接到目标服务</h2>
${label ? `<p style="color:#64748b;margin:0 0 10px;font-size:13px">目标：<code>${label}</code></p>` : ''}
<p style="color:#475569;line-height:1.7;margin:0 0 20px">${esc(msg)}</p>
${hint ? `<p style="color:#b45309;background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:10px 12px;font-size:13px;line-height:1.6;margin:0 0 20px">${esc(hint)}</p>` : ''}
<p style="margin:0 0 14px"><a href="/_gate/exit" style="color:#2563eb;text-decoration:none">← 退出并返回登录页</a></p>
<p style="margin:0;color:#94a3b8;font-size:12px;line-height:1.6">
也可在地址栏 URL 后加 <code style="background:#f1f5f9;padding:1px 5px;border-radius:4px">?_gate_exit=1</code> 回车退出。</p>
</body></html>`;
}

/* ------------------------------------------------------------------ *
 * 启动
 * ------------------------------------------------------------------ */
/* ---- 全局异常兜底 ----
 * 没有这一段时，任何**未捕获**异常都会让 Node 进程直接退出 —— 对一个长期在线的
 * 网关来说是不可接受的（一次边缘情况就能把服务打挂，且容器重启期间所有代理中断）。
 * 这里记录日志后**不退出**：让进程继续服务其它请求。
 * 说明：这是「保命」措施，不替代正常的错误处理（每个请求路径已各自 try/catch）。
 */
process.on('uncaughtException', (err) => {
  console.error('[fatal] uncaughtException:', err && err.stack ? err.stack : err);
});
process.on('unhandledRejection', (reason) => {
  console.error('[fatal] unhandledRejection:', reason && reason.stack ? reason.stack : reason);
});

const server = http.createServer(app);
server.on('upgrade', handleUpgrade);

/* ---- 服务端超时（防慢连接/半开连接长期占用）----
 * keepAliveTimeout 略大于常见反代（如 60s）以配合连接复用；
 * headersTimeout 必须 > keepAliveTimeout，否则 Node 会告警/异常。
 * requestTimeout=0 表示不限制「单个请求的处理时长」—— 代理目标是长连接/大文件时
 * 需要这个，超时交给 TCP 与上游自身控制。
 */
server.keepAliveTimeout = 65000;
server.headersTimeout = 70000;
server.requestTimeout = 0;

server.listen(PORT, () => {
  console.log(`[intranet-gateway] listening on :${PORT}`);
  console.log(`[intranet-gateway] data dir: ${DATA_DIR}`);
  if (TOKEN === 'changeme') console.warn('[intranet-gateway] ⚠ 正在使用默认 TOKEN=changeme，请通过环境变量修改！');
});
