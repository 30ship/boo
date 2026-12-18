// خراس (Khras) — اتاق تماس صوتی/تصویری گروهی روی Cloudflare
// Worker صفحه و اجازه‌ی ورود را می‌دهد و با کلید محرمانه از طرف مرورگر با
// Cloudflare Realtime SFU حرف می‌زند؛ مرورگر کلید را هرگز نمی‌بیند.
// Durable Object هر اتاق: حضور، اسم‌ها، میزبان، قفل، چت و معرفی trackها.
// امنیت: session هر نفر فقط مال خودش است؛ اشتراک فقط روی trackهای اعلام‌شده‌ی
// همان اتاق؛ نام trackها را سرور می‌سازد و پیام «published» از مرورگر پذیرفته نمی‌شود.

const MAX_PEERS = 40; // queen's instance: raised from upstream 8 (2026-12-18)
const MAX_UNJOINED = 20;
const JOIN_TIMEOUT_MS = 15000;
const ROOM_RE = /^[A-Za-z0-9-]{10,32}$/; // فقط کدهای ساخته‌شده‌ی ۱۰+ حرفی
const SFU_BASE = "https://rtc.live.cloudflare.com/v1";
const TOKEN_TTL_MS = 6 * 60 * 60 * 1000; // توکن ورود: ۶ ساعت
const TURN_TTL_S = 3600; // اعتبار TURN: ۱ ساعت
// سقف مصرف داخلی: هر دقیقه‌ی شرکت‌کننده ≈ ۴۵ مگابایت خروجی (چند جریان ویدیو)،
// پس ۱۷٬۰۰۰ دقیقه ≈ ۷۶۵ گیگابایت؛ پیش از رسیدن به ۱۰۰۰ گیگ رایگان، اتاق تازه بسته می‌شود.
const USAGE_CAP_MINUTES = 17000;
const USAGE_MB_PER_MINUTE = 45; // برآورد خروجی هر دقیقه‌ی شرکت‌کننده
const USAGE_CAP_GB = USAGE_CAP_MINUTES * USAGE_MB_PER_MINUTE / 1000; // ≈۷۶۵ گیگ
const EMPTY_ROOM_TTL_MS = 10 * 60 * 1000;
// رمز اتاق: سقف تلاش اشتباه در هر پنجره؛ بعد از سقف، رمز اصلاً بررسی نمی‌شود
// (حتی رمز درست) تا حدس‌زدن متوقف شود. سقف هر منبع جدا از سقف کل اتاق است
// تا یک مهاجم نتواند بقیه را برای همیشه قفل کند؛ پنجره که بگذرد، باز می‌شود.
const PW_WINDOW_MS = 10 * 60 * 1000;
const PW_MAX_PER_SOURCE = 10;
const PW_MAX_PER_ROOM = 30;
const PW_PBKDF2_ITER = 100000; // سقف مجاز PBKDF2 در Workers
const REACTIONS = ["❤️", "👍", "👏", "😂", "🎉"];
const STATUSES = ["agree", "disagree", "faster", "slower", "away"];
const BOARD_COLORS = ["#ffb84d", "#ffffff", "#7be495", "#6ec3ff", "#ff8a7a"];
const DOOR_COLORS = ["pink", "mint", "sky", "lavender", "peach", "lemon"];
const SLOTS = { audio: "audio", video: "video", screen: "video" };
const DEFAULT_SETTINGS = { locked: false, maxPeers: MAX_PEERS, chatOn: true, e2ee: false, publicRoom: false, hasPassword: false, doorColor: "pink" };

// تنظیمات اتاق فقط از میزبان پذیرفته می‌شود؛ مقادیر همیشه امن‌سازی می‌شوند.
function sanitizeSettings(raw, base) {
  const s = Object.assign({}, DEFAULT_SETTINGS, base || {});
  if (raw && typeof raw === "object") {
    if (typeof raw.locked === "boolean") s.locked = raw.locked;
    if (typeof raw.chatOn === "boolean") s.chatOn = raw.chatOn;
    if (typeof raw.e2ee === "boolean") s.e2ee = raw.e2ee;
    if (typeof raw.publicRoom === "boolean") s.publicRoom = raw.publicRoom;
    if (typeof raw.hasPassword === "boolean") s.hasPassword = raw.hasPassword;
    if (DOOR_COLORS.includes(raw.doorColor)) s.doorColor = raw.doorColor;
    const max = Math.floor(Number(raw.maxPeers));
    if (Number.isFinite(max)) s.maxPeers = Math.min(MAX_PEERS, Math.max(2, max));
  }
  return s;
}

const SEC_HEADERS = {
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
    "font-src 'self'; img-src 'self' data: blob:; media-src 'self' blob: mediastream:; " +
    "connect-src 'self' wss: https://rtc.live.cloudflare.com; worker-src 'self'; " +
    "manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Permissions-Policy": "camera=(self), microphone=(self), display-capture=(self)",
  "X-Frame-Options": "DENY",
};

function withSec(headers) {
  return Object.assign({}, SEC_HEADERS, headers || {});
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: withSec({ "Content-Type": "application/json", "Cache-Control": "no-store" }),
  });
}

async function ipHash(request) {
  const ip =
    request.headers.get("CF-Connecting-IP") ||
    (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
    "unknown";
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("khras:" + ip));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function hexToBytes(hex) {
  const clean = String(hex || "");
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  return out;
}
// مقایسه‌ی زمان‌ثابت هش‌ها: طول و همه‌ی بایت‌ها همیشه بررسی می‌شوند.
function timingSafeEqualHex(a, b) {
  const x = hexToBytes(a), y = hexToBytes(b);
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0 && x.length > 0;
}

// نام نمایشی: نویسه‌های کنترلی و جهت‌دهنده‌های نامرئی (bidi) حذف می‌شوند تا
// اسم نتواند رابط بقیه را جابه‌جا یا جعل کند.
function cleanName(raw) {
  const cleaned = String(raw || "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "")
    .trim().slice(0, 24).trim();
  return cleaned || "Guest";
}
function isPlainObject(v) {
  return !!v && typeof v === "object" && !Array.isArray(v);
}
// Origin اگر آمده باشد باید همان میزبان باشد (جلوگیری از CSWSH/CSRF مرورگری)؛
// نبودنش یعنی مشتری غیرمرورگری است و به‌تنهایی رد نمی‌شود.
function originOk(request, url) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  try { return new URL(origin).host === url.host; } catch (e) { return false; }
}
// بدنه‌ی JSON با سقف اندازه؛ خروجی { ok, body } یا { ok:false, status }.
async function readJsonBody(request, maxBytes) {
  const declared = Number(request.headers.get("Content-Length") || 0);
  if (declared > maxBytes) return { ok: false, status: 413 };
  let text;
  try { text = await request.text(); } catch (e) { return { ok: false, status: 400 }; }
  if (new TextEncoder().encode(text).length > maxBytes) return { ok: false, status: 413 };
  let body;
  try { body = JSON.parse(text); } catch (e) { return { ok: false, status: 400 }; }
  if (!isPlainObject(body)) return { ok: false, status: 400 };
  return { ok: true, body };
}
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return bytesToHex(new Uint8Array(digest));
}
function randomTokenHex() {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
}

export class CallRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this._lock = Promise.resolve(); // صف سریال‌سازی ورود/تأیید/خروج/کنترل میزبان
    this._unjoinedReserved = 0;    // جای رزروشده پیش از await هش IP
    this._closedHandled = new Set();
    this._leftBroadcast = new Set();
  }

  // عملیات حساس اتاق یکی‌یکی اجرا می‌شوند؛ await وسط کار، نفر دوم را
  // وارد همان تصمیم (میزبان/ظرفیت/قفل) نمی‌کند.
  withLock(fn) {
    const run = this._lock.then(fn, fn);
    this._lock = run.then(() => {}, () => {});
    return run;
  }

  peers() {
    const list = [];
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att && att.id && att.name !== null && !att.pending &&
          !this._closedHandled.has(att.id)) list.push({ ws, att });
    }
    return list;
  }

  pendingList() {
    const list = [];
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att && att.id && att.name !== null && att.pending &&
          !this._closedHandled.has(att.id)) list.push({ ws, att });
    }
    list.sort((a, b) => (a.att.joinedAt || 0) - (b.att.joinedAt || 0));
    return list;
  }

  joinRequestOf(att) {
    return { id: att.id, name: att.name, e2eePub: att.e2eePub || null,
             e2eePlain: !!att.e2eePlain, e2eeCapable: !!att.e2eeCapable,
             joinedAt: att.joinedAt || 0 };
  }

  async notifyHostQueue() {
    const hostId = await this.ctx.storage.get("hostId");
    const host = this.peers().find((p) => p.att.id === hostId) ||
                 this.peers().find((p) => p.att.host);
    if (!host) return;
    this.send(host.ws, { type: "join-queue",
      queue: this.pendingList().map((p) => this.joinRequestOf(p.att)) });
  }

  isMod(att) { return !!(att && (att.host || att.presenter)); }

  pollView(poll, forId) {
    if (!poll) return null;
    const counts = poll.options.map(() => 0);
    for (const idx of Object.values(poll.votes || {})) {
      if (counts[idx] !== undefined) counts[idx] += 1;
    }
    return { id: poll.id, question: poll.question, options: poll.options,
             counts, open: !!poll.open, by: poll.by || "",
             myVote: forId && poll.votes && poll.votes[forId] !== undefined
               ? poll.votes[forId] : -1 };
  }

  qaView(list, att) {
    const all = Array.isArray(list) ? list : [];
    if (this.isMod(att)) return all;
    return all.filter((q) => q.from === att.id || q.answered);
  }

  async classroomState(att) {
    const poll = await this.ctx.storage.get("poll");
    const qa = await this.ctx.storage.get("qa");
    const notes = await this.ctx.storage.get("notes");
    const board = await this.ctx.storage.get("board");
    return { poll: this.pollView(poll, att.id), qa: this.qaView(qa, att),
             notes: typeof notes === "string" ? notes : "",
             board: Array.isArray(board) ? board : [] };
  }

  async sendWelcome(ws, att, settings, resumeToken) {
    const others = this.peers().filter((p) => p.att.id !== att.id);
    const history = (await this.ctx.storage.get("chat")) || [];
    const classroom = await this.classroomState(att);
    this.send(ws, {
      type: "welcome", id: att.id, token: att.token, host: !!att.host, history,
      resumeToken: resumeToken || null,
      joinedAt: att.joinedAt,
      hostId: att.host ? att.id : (await this.ctx.storage.get("hostId")) || null,
      locked: settings.locked, settings, classroom,
      presenter: !!att.presenter,
      usage: att.host ? await this.usageInfo() : null,
      peers: others.map((p) => this.publicPeer(p.att)),
    });
    this.broadcast({ type: "peer-joined", peer: this.publicPeer(att) }, att.id);
  }

  send(ws, obj) {
    try { ws.send(JSON.stringify(obj)); } catch (e) { /* سوکت بسته شده */ }
  }

  publicPeer(att) {
    return {
      id: att.id,
      name: att.name,
      sessionId: att.sessionId || null,
      tracks: att.tracks || [],
      host: !!att.host,
      presenter: !!att.presenter,
      status: att.status || "",
      handUp: !!att.handUp,
      joinedAt: att.joinedAt || 0,
      e2eePub: att.e2eePub || null,
      e2eeSig: att.e2eeSig || null,
      e2eePlain: !!att.e2eePlain,
      e2eeCapable: !!att.e2eeCapable,
      state: att.state || {},
    };
  }

  broadcast(obj, exceptId) {
    for (const p of this.peers()) {
      if (p.att.id !== exceptId) this.send(p.ws, obj);
    }
  }

  // پیکربندی سقف تلاش؛ پیش‌فرض‌ها ثابت‌اند و فقط دیپلوی‌کننده با env می‌تواند
  // در بازه‌ی امن تغییرشان دهد (برای تست پنجره‌ی کوتاه).
  pwLimits() {
    const num = (v, dflt, lo, hi) => {
      const n = Math.floor(Number(v));
      return Number.isFinite(n) && n > 0 ? Math.min(hi, Math.max(lo, n)) : dflt;
    };
    const env = this.env || {};
    return {
      windowMs: num(env.PW_WINDOW_MS, PW_WINDOW_MS, 1000, 60 * 60 * 1000),
      perSource: num(env.PW_MAX_PER_SOURCE, PW_MAX_PER_SOURCE, 3, 50),
      perRoom: num(env.PW_MAX_PER_ROOM, PW_MAX_PER_ROOM, 5, 200),
    };
  }

  // تلاش‌های اشتباه: { room: [ts], bySource: { srcHash: [ts] } }
  // قالب قدیمی (آرایه‌ی ساده) به‌عنوان سابقه‌ی کل اتاق خوانده می‌شود.
  async pwAttemptsLoad(now, windowMs) {
    const raw = await this.ctx.storage.get("pwAttempts");
    const fresh = (list) => (Array.isArray(list) ? list : [])
      .filter((t) => typeof t === "number" && now - t < windowMs);
    const rec = { room: [], bySource: {} };
    if (Array.isArray(raw)) rec.room = fresh(raw);
    else if (raw && typeof raw === "object") {
      rec.room = fresh(raw.room);
      const by = raw.bySource && typeof raw.bySource === "object" ? raw.bySource : {};
      for (const [src, list] of Object.entries(by).slice(-64)) {
        const kept = fresh(list);
        if (kept.length) rec.bySource[src] = kept.slice(-50);
      }
    }
    rec.room = rec.room.slice(-200);
    return rec;
  }

  // پیش از بررسی رمز صدا زده می‌شود؛ اگر سقف پر شده باشد رمز بررسی نمی‌شود.
  async pwGate(src) {
    const { windowMs, perSource, perRoom } = this.pwLimits();
    const now = Date.now();
    const rec = await this.pwAttemptsLoad(now, windowMs);
    const mine = (src && rec.bySource[src]) || [];
    const blocked = mine.length >= perSource || rec.room.length >= perRoom;
    let retryAfterMs = 0;
    if (blocked) {
      const oldest = Math.min(
        mine.length >= perSource ? mine[0] : Infinity,
        rec.room.length >= perRoom ? rec.room[0] : Infinity);
      retryAfterMs = Math.max(0, oldest + windowMs - now);
    }
    return { blocked, retryAfterMs };
  }

  async pwRecordFailure(src) {
    const { windowMs } = this.pwLimits();
    const now = Date.now();
    const rec = await this.pwAttemptsLoad(now, windowMs);
    rec.room.push(now);
    if (src) {
      rec.bySource[src] = (rec.bySource[src] || []).concat(now).slice(-50);
      const keys = Object.keys(rec.bySource);
      for (const k of keys.slice(0, Math.max(0, keys.length - 64))) delete rec.bySource[k];
    }
    await this.ctx.storage.put("pwAttempts", rec);
    return rec;
  }

  // ورود موفق، سابقه‌ی همان منبع را پاک می‌کند (اشتباه تایپی کاربر واقعی).
  async pwClearSource(src) {
    if (!src) return;
    const { windowMs } = this.pwLimits();
    const rec = await this.pwAttemptsLoad(Date.now(), windowMs);
    if (rec.bySource[src]) {
      delete rec.bySource[src];
      await this.ctx.storage.put("pwAttempts", rec);
    }
  }

  // رزرو تلاش پیش از PBKDF2: اول شمرده می‌شود، بعد سقف سنجیده می‌شود؛
  // پس حدس‌های هم‌زمان نمی‌توانند از سقف رد شوند. تلاش مسدود شمرده نمی‌شود
  // تا پنجره واقعاً تمام شود و قفل برای همیشه تمدید نشود.
  async pwReserve(src) {
    const { windowMs, perSource, perRoom } = this.pwLimits();
    const now = Date.now();
    const rec = await this.pwAttemptsLoad(now, windowMs);
    const mine = (src && rec.bySource[src]) || [];
    if (mine.length >= perSource || rec.room.length >= perRoom) {
      const oldest = Math.min(
        mine.length >= perSource ? mine[0] : Infinity,
        rec.room.length >= perRoom ? rec.room[0] : Infinity);
      return { blocked: true, retryAfterMs: Math.max(0, oldest + windowMs - now), ts: 0 };
    }
    rec.room.push(now);
    if (src) {
      rec.bySource[src] = mine.concat(now).slice(-50);
      const keys = Object.keys(rec.bySource);
      for (const k of keys.slice(0, Math.max(0, keys.length - 64))) delete rec.bySource[k];
    }
    await this.ctx.storage.put("pwAttempts", rec);
    return { blocked: false, retryAfterMs: 0, ts: now };
  }

  // ورود موفق: رزرو همان تلاش پس داده و سابقه‌ی همان منبع پاک می‌شود.
  async pwRefund(src, ts) {
    const { windowMs } = this.pwLimits();
    const rec = await this.pwAttemptsLoad(Date.now(), windowMs);
    const idx = rec.room.indexOf(ts);
    if (idx >= 0) rec.room.splice(idx, 1);
    if (src) delete rec.bySource[src];
    await this.ctx.storage.put("pwAttempts", rec);
  }

  async pbkdf2Hash(password, saltHex, iterations) {
    const key = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(saltHex), iterations },
      key, 256);
    return bytesToHex(new Uint8Array(bits));
  }

  // فقط برای خواندن رکوردهای قدیمی (SHA-256 سریع)؛ رکورد تازه همیشه PBKDF2 است.
  async legacyHash(password, salt) {
    const data = new TextEncoder().encode(salt + ":" + password);
    const digest = await crypto.subtle.digest("SHA-256", data);
    return bytesToHex(new Uint8Array(digest));
  }

  // خروجی { ok, hasPassword, error }؛ رمز ۱ تا ۳ حرفی رد می‌شود و چیزی عوض نمی‌شود.
  async setRoomPassword(password) {
    const pw = typeof password === "string" ? password : "";
    if (pw && pw.length < 4) return { ok: false, hasPassword: null, error: "password-too-short" };
    // رمز تازه/حذف رمز: سابقه‌ی تلاش‌ها پاک می‌شود تا قفل قبلی نماند.
    await this.ctx.storage.delete("pwAttempts");
    if (!pw) {
      await this.ctx.storage.delete("pwHash");
      return { ok: true, hasPassword: false, error: null };
    }
    const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await this.pbkdf2Hash(pw.slice(0, 64), salt, PW_PBKDF2_ITER);
    // فقط هش PBKDF2 نمک‌دار نگه داشته می‌شود؛ رمز خام نه ذخیره می‌شود نه لاگ.
    await this.ctx.storage.put("pwHash",
      { v: 2, algo: "PBKDF2-SHA256", iter: PW_PBKDF2_ITER, salt, hash });
    return { ok: true, hasPassword: true, error: null };
  }

  async checkRoomPassword(password, recOverride, expectPassword) {
    const rec = recOverride !== undefined ? recOverride
      : await this.ctx.storage.get("pwHash");
    // تنظیمات می‌گوید رمز هست ولی هش نیست: بسته رد می‌شود، نه باز.
    if (!rec) return !expectPassword;
    if (!password) return false;
    const pw = String(password).slice(0, 64);
    if (rec.v === 2 && rec.algo === "PBKDF2-SHA256") {
      const iter = Math.min(Math.max(Math.floor(Number(rec.iter)) || PW_PBKDF2_ITER, 1), PW_PBKDF2_ITER);
      const hash = await this.pbkdf2Hash(pw, rec.salt, iter);
      return timingSafeEqualHex(hash, rec.hash);
    }
    // رکورد قدیمی: بررسی با روش قبلی و در صورت درستی، مهاجرت فوری به PBKDF2.
    const hash = await this.legacyHash(pw, rec.salt);
    const ok = timingSafeEqualHex(hash, rec.hash);
    if (ok) {
      const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
      const strong = await this.pbkdf2Hash(pw, salt, PW_PBKDF2_ITER);
      await this.ctx.storage.put("pwHash",
        { v: 2, algo: "PBKDF2-SHA256", iter: PW_PBKDF2_ITER, salt, hash: strong });
    }
    return ok;
  }

  async getSettings() {
    const stored = await this.ctx.storage.get("settings");
    if (stored) return sanitizeSettings(stored);
    // سازگاری با اتاق‌های پیش از تنظیمات: کلید قدیمی «locked»
    const locked = !!(await this.ctx.storage.get("locked"));
    return sanitizeSettings({ locked });
  }

  async saveSettings(settings) {
    const clean = sanitizeSettings(settings);
    await this.ctx.storage.put("settings", clean);
    await this.ctx.storage.put("locked", clean.locked);
    return clean;
  }

  // اتاق خالی: همه‌ی وضعیت اتاق با هم پاک می‌شود تا تکه‌ای از اتاق قبلی
  // (قفل/رمز/تأییدها/ممنوع‌ها) به اتاق بعدی نرسد.
  async resetRoomState() {
    for (const key of ["settings", "hostId", "locked", "chat", "pwHash",
                       "pwAttempts", "approvedPubs", "resumeHashes", "banned",
                       "poll", "qa", "notes", "board"]) {
      await this.ctx.storage.delete(key);
    }
  }

  // نزدیک‌ترین مهلت: ورود ناتمام، انتظار تأیید، یا انقضای اتاق خالی.
  async earliestDeadline() {
    const candidates = [];
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att && att.deadline && (att.name === null || att.pending) &&
          !this._closedHandled.has(att.id)) candidates.push(att.deadline);
    }
    if (this.peers().length === 0) {
      const emptySince = await this.ctx.storage.get("emptySince");
      if (emptySince) candidates.push(emptySince + EMPTY_ROOM_TTL_MS);
    }
    return candidates.length ? Math.min(...candidates) : null;
  }

  async scheduleAlarm() {
    const next = await this.earliestDeadline();
    if (next !== null) {
      await this.ctx.storage.setAlarm(Math.max(Date.now() + 250, next + 500));
    }
  }

  // میزبان همیشه دقیقاً یکی از حاضران است؛ اگر هیچ‌کس میزبان نیست قدیمی‌ترین
  // حاضر میزبان می‌شود و اگر چند نفر علامت میزبانی دارند فقط یکی می‌ماند.
  async ensureHost() {
    const list = this.peers();
    if (!list.length) return null;
    const storedId = await this.ctx.storage.get("hostId");
    const flagged = list.filter((x) => x.att.host)
      .sort((a, b) => (a.att.joinedAt || 0) - (b.att.joinedAt || 0));
    let host = list.find((x) => x.att.id === storedId && x.att.host) || flagged[0] || null;
    if (!host) {
      host = list.slice().sort((a, b) => (a.att.joinedAt || 0) - (b.att.joinedAt || 0))[0];
    }
    let changed = storedId !== host.att.id || !host.att.host;
    for (const x of list) {
      const shouldHost = x.att.id === host.att.id;
      if (!!x.att.host !== shouldHost) {
        x.ws.serializeAttachment(Object.assign({}, x.att, { host: shouldHost }));
        if (shouldHost) host = { ws: x.ws, att: Object.assign({}, x.att, { host: true }) };
        changed = true;
      }
    }
    if (changed) {
      await this.ctx.storage.put("hostId", host.att.id);
      this.broadcast({ type: "host-changed", hostId: host.att.id, name: host.att.name });
      await this.notifyHostQueue();
      await this.sendUsageToHost();
    }
    return host;
  }

  async bannedSets() {
    const raw = await this.ctx.storage.get("banned");
    return {
      pubs: new Set(raw && Array.isArray(raw.pubs) ? raw.pubs : []),
      srcs: new Set(raw && Array.isArray(raw.srcs) ? raw.srcs : []),
    };
  }

  // توکن بازگشت: راز فقط به همان سوکت داده می‌شود؛ سرور هشش را بسته به
  // کلید عمومی نگه می‌دارد. ادعای کلید تأییدشده بدون این توکن = صف تأیید.
  async issueResumeToken(pub) {
    if (!pub) return null;
    const pubKey = pub.x + "." + pub.y;
    const pubs = (await this.ctx.storage.get("approvedPubs")) || [];
    if (!pubs.includes(pubKey)) {
      pubs.push(pubKey);
      await this.ctx.storage.put("approvedPubs", pubs.slice(-32));
    }
    const token = randomTokenHex();
    const hashes = (await this.ctx.storage.get("resumeHashes")) || {};
    hashes[pubKey] = await sha256Hex(token);
    const keys = Object.keys(hashes);
    for (const k of keys.slice(0, Math.max(0, keys.length - 32))) delete hashes[k];
    await this.ctx.storage.put("resumeHashes", hashes);
    return token;
  }

  // منتظرها بدون میزبان خودکار میزبان نمی‌شوند؛ با پیام روشن بسته می‌شوند.
  closePendingHostLeft() {
    for (const pend of this.pendingList()) {
      this._closedHandled.add(pend.att.id);
      this.send(pend.ws, { type: "host-left" });
      try { pend.ws.close(1013, "host left"); } catch (e) {}
    }
  }

  usageStub() {
    return this.env.ROOMS.get(this.env.ROOMS.idFromName("__usage__"));
  }

  async usageMinutes() {
    try {
      const res = await this.usageStub().fetch("https://internal/usage-get");
      const data = await res.json();
      return data.minutes || 0;
    } catch (e) { return 0; }
  }

  // مقدار مصرف ماه برای نمایش به میزبان: دقیقه، برآورد گیگ و درصد سقف.
  async usageInfo() {
    const minutes = Math.max(0, await this.usageMinutes());
    return {
      minutes: Math.round(minutes),
      capMinutes: USAGE_CAP_MINUTES,
      estGb: Math.round(minutes * USAGE_MB_PER_MINUTE / 1000 * 10) / 10,
      capGb: USAGE_CAP_GB,
      percent: Math.min(100, Math.round(minutes / USAGE_CAP_MINUTES * 1000) / 10),
    };
  }

  // مصرف فقط برای میزبان فرستاده می‌شود، نه بقیه‌ی اتاق.
  async sendUsageToHost() {
    const hostId = await this.ctx.storage.get("hostId");
    const host = this.peers().find((p) => p.att.id === hostId) ||
                 this.peers().find((p) => p.att.host);
    if (host) this.send(host.ws, { type: "usage", usage: await this.usageInfo() });
  }

  async accrue(minutes) {
    if (!(minutes > 0)) return;
    try {
      await this.usageStub().fetch("https://internal/usage-add", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ minutes }),
      });
    } catch (e) { /* شمارش مصرف نباید تماس را خراب کند */ }
  }

  monthKey() {
    const d = new Date();
    return "usage:" + d.getUTCFullYear() + "-" + String(d.getUTCMonth() + 1).padStart(2, "0");
  }

  async fetch(request) {
    const url = new URL(request.url);

    // --- نمونه‌های داخلی: شمارش مصرف ماهانه و محدودیت نرخ ---
    if (url.pathname === "/door-get") {
      const st = await this.getSettings();
      return json({ doorColor: st.doorColor || "pink" });
    }
    if (url.pathname === "/usage-get") {
      const minutes = (await this.ctx.storage.get(this.monthKey())) || 0;
      return json({ minutes });
    }
    if (url.pathname === "/usage-add" && request.method === "POST") {
      const parsed = await readJsonBody(request, 4096);
      if (!parsed.ok) return json({ ok: false }, parsed.status);
      const body = parsed.body;
      const add = Math.min(Math.max(Number(body.minutes) || 0, 0), 600);
      const key = this.monthKey();
      const minutes = ((await this.ctx.storage.get(key)) || 0) + add;
      await this.ctx.storage.put(key, minutes);
      return json({ ok: true, minutes });
    }
    if (url.pathname === "/rate" && request.method === "POST") {
      const parsed = await readJsonBody(request, 4096);
      if (!parsed.ok) return json({ ok: false }, parsed.status);
      const body = parsed.body;
      const key = "rate:" + String(body.key || "").slice(0, 80);
      const limit = Math.min(Math.max(Number(body.limit) || 60, 1), 10000);
      const windowMs = Math.min(Math.max(Number(body.windowMs) || 60000, 1000), 3600000);
      const now = Date.now();
      let rec = await this.ctx.storage.get(key);
      if (!rec || now >= rec.reset) rec = { count: 0, reset: now + windowMs };
      rec.count += 1;
      await this.ctx.storage.put(key, rec);
      return json({ ok: rec.count <= limit, count: rec.count });
    }

    // --- احراز هویت و مجوز API (فقط Worker صدا می‌زند) ---
    if (url.pathname === "/api-auth" && request.method === "POST") {
      const parsed = await readJsonBody(request, 131072);
      if (!parsed.ok) return json({ ok: false }, parsed.status);
      const body = parsed.body;
      const entry = this.peers().find(
        (p) => p.att.id === body.id && p.att.token && p.att.token === body.token &&
               p.att.tokenExp && p.att.tokenExp > Date.now()
      );
      if (!entry) return json({ ok: false, error: "not-in-room" }, 403);
      const att = entry.att;
      const save = (patch) => {
        const mine = Object.assign({}, att, patch);
        entry.ws.serializeAttachment(mine);
        return mine;
      };

      if (body.action === "ice") {
        if ((att.iceCount || 0) >= 6) return json({ ok: false, error: "ice-cap" }, 429);
        save({ iceCount: (att.iceCount || 0) + 1 });
        return json({ ok: true });
      }
      if (body.action === "session") {
        if ((att.sessionCount || 0) >= 3) return json({ ok: false, error: "session-cap" }, 429);
        save({ sessionCount: (att.sessionCount || 0) + 1 });
        return json({ ok: true });
      }
      if (body.action === "register-session") {
        // session تازه‌ی SFU به همین نفر و همین اتاق قفل می‌شود.
        save({ sessionId: String(body.sessionId).slice(0, 64), tracks: [] });
        return json({ ok: true });
      }
      if (body.action === "publish") {
        if (!att.sessionId || body.sessionId !== att.sessionId) {
          return json({ ok: false, error: "not-your-session" }, 403);
        }
        const req = Array.isArray(body.tracks) ? body.tracks.slice(0, 4) : [];
        const tracks = [];
        for (const t of req) {
          if (!t || !SLOTS[t.slot]) return json({ ok: false, error: "bad-slot" }, 400);
          // نام track را سرور می‌سازد؛ مرورگر نمی‌تواند نام دلخواه جا بزند.
          tracks.push({ mid: String(t.mid).slice(0, 8), slot: t.slot, kind: SLOTS[t.slot],
                        trackName: att.id + "-" + t.slot });
        }
        if (!tracks.length) return json({ ok: false, error: "bad-publish" }, 400);
        const known = new Set((att.tracks || []).map((t) => t.slot));
        const fresh = tracks.filter((t) => !known.has(t.slot)).length;
        if ((att.tracks || []).length + fresh > 4) return json({ ok: false, error: "track-cap" }, 429);
        return json({ ok: true, tracks });
      }
      if (body.action === "published-record") {
        if (!att.sessionId || body.sessionId !== att.sessionId) {
          return json({ ok: false, error: "not-your-session" }, 403);
        }
        const incoming = (Array.isArray(body.tracks) ? body.tracks : [])
          .filter((t) => t && SLOTS[t.slot] && t.trackName === att.id + "-" + t.slot)
          .map((t) => ({ trackName: t.trackName, kind: SLOTS[t.slot], slot: t.slot }));
        const merged = (att.tracks || []).filter(
          (t) => !incoming.some((x) => x.slot === t.slot)).concat(incoming).slice(0, 4);
        const mine = save({ tracks: merged });
        this.broadcast({ type: "peer-published", peer: this.publicPeer(mine) }, att.id);
        return json({ ok: true });
      }
      if (body.action === "subscribe") {
        if (!att.sessionId || body.sessionId !== att.sessionId) {
          return json({ ok: false, error: "not-your-session" }, 403);
        }
        const req = Array.isArray(body.tracks) ? body.tracks.slice(0, 16) : [];
        if (!req.length) return json({ ok: false, error: "bad-subscribe" }, 400);
        if ((att.subCount || 0) + req.length > 120) return json({ ok: false, error: "sub-cap" }, 429);
        // فقط session/track اعلام‌شده در همین اتاق؛ اتاق دیگر یا جعلی رد می‌شود.
        for (const t of req) {
          const owner = this.peers().find((p) => p.att.id !== att.id &&
            p.att.sessionId && p.att.sessionId === t.sessionId &&
            (p.att.tracks || []).some((x) => x.trackName === t.trackName));
          if (!owner) return json({ ok: false, error: "track-not-in-room" }, 403);
        }
        save({ subCount: (att.subCount || 0) + req.length });
        return json({ ok: true });
      }
      // پس‌دادن شمارنده وقتی بالادست (SFU) شکست خورد؛ فقط Worker این را صدا می‌زند.
      if (body.action === "ice-refund") {
        save({ iceCount: Math.max(0, (att.iceCount || 0) - 1) });
        return json({ ok: true });
      }
      if (body.action === "session-refund") {
        save({ sessionCount: Math.max(0, (att.sessionCount || 0) - 1) });
        return json({ ok: true });
      }
      if (body.action === "subscribe-refund") {
        const n = Math.min(Math.max(Math.floor(Number(body.count)) || 0, 0), 16);
        save({ subCount: Math.max(0, (att.subCount || 0) - n) });
        return json({ ok: true });
      }
      if (body.action === "renegotiate") {
        if (!att.sessionId || body.sessionId !== att.sessionId) {
          return json({ ok: false, error: "not-your-session" }, 403);
        }
        return json({ ok: true });
      }
      return json({ ok: false, error: "bad-action" }, 400);
    }

    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("expected websocket", { status: 426, headers: withSec() });
    }
    // سقف سوکت‌های هنوز واردنشده: جا پیش از await هش IP رزرو می‌شود تا
    // اتصال‌های هم‌زمان از سقف رد نشوند.
    let unjoined = 0;
    for (const ws of this.ctx.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a && a.name === null && !this._closedHandled.has(a.id)) unjoined += 1;
    }
    if (unjoined + this._unjoinedReserved >= MAX_UNJOINED) {
      return new Response("too many pending", { status: 429, headers: withSec() });
    }
    this._unjoinedReserved += 1;
    try {
      const src = await ipHash(request);
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      const id = crypto.randomUUID(); // شناسه‌ی کامل، بدون بریدن
      server.serializeAttachment({
        // src فقط هش IP است (برای سقف تلاش رمز)؛ IP خام نگه داشته/لاگ نمی‌شود.
        id, src,
        name: null, token: null, tokenExp: 0, sessionId: null, tracks: [],
        host: false, presenter: false, status: "", handUp: false, state: {}, joinedAt: 0, lastAccrue: 0,
        iceCount: 0, sessionCount: 0, subCount: 0, chatTimes: [], reactTimes: [],
        handTimes: [], stateTimes: [], pingTimes: [], hostTimes: [],
        deadline: Date.now() + JOIN_TIMEOUT_MS,
      });
      this.ctx.acceptWebSocket(server);
      await this.scheduleAlarm();
      return new Response(null, { status: 101, webSocket: client });
    } finally {
      this._unjoinedReserved -= 1;
    }
  }

  async alarm() {
    return this.withLock(() => this.handleAlarm());
  }

  async handleAlarm() {
    const now = Date.now();
    // سوکت‌هایی که در مهلت وارد نشدند بسته می‌شوند.
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att && att.name === null && att.deadline && att.deadline <= now &&
          !this._closedHandled.has(att.id)) {
        this._closedHandled.add(att.id);
        try { ws.close(1013, "join timeout"); } catch (e) {}
      }
    }
    for (const pend of this.pendingList()) {
      if (pend.att.deadline && pend.att.deadline <= now) {
        this._closedHandled.add(pend.att.id);
        this.send(pend.ws, { type: "approval-timeout" });
        try { pend.ws.close(1013, "approval timeout"); } catch (e) {}
      }
    }
    if (this.peers().length === 0 && this.pendingList().length === 0) {
      const emptySince = await this.ctx.storage.get("emptySince");
      if (emptySince && now - emptySince >= EMPTY_ROOM_TTL_MS) {
        await this.resetRoomState(); // اتاق خالی منقضی شد: همه‌ی وضعیت پاک
        await this.ctx.storage.delete("emptySince");
      }
    }
    await this.scheduleAlarm(); // نزدیک‌ترین مهلت بعدی
  }

  rateOk(att, field, limit, windowMs) {
    const now = Date.now();
    const times = (att[field] || []).filter((t) => now - t < windowMs);
    if (times.length >= limit) return null;
    times.push(now);
    return times;
  }

  async webSocketMessage(ws, raw) {
    if (typeof raw !== "string" || raw.length > 16384) { ws.close(1009, "too big"); return; }
    let msg;
    try { msg = JSON.parse(raw); } catch (e) { return; }
    if (!isPlainObject(msg) || typeof msg.type !== "string") return;
    // ورود و کنترل‌های میزبان سریال اجرا می‌شوند تا تصمیم‌ها روی هم نیفتند.
    const lockedTypes = ["join", "approve", "reject", "kick", "transfer-host",
                         "settings", "lock", "set-password", "presenter",
                         "mute-all", "poll-create", "poll-close", "qa-answer",
                         "qa-dismiss", "board-clear"];
    if (lockedTypes.includes(msg.type)) {
      return this.withLock(() => this.handleMessage(ws, msg));
    }
    return this.handleMessage(ws, msg);
  }

  async handleMessage(ws, msg) {
    const att = ws.deserializeAttachment();
    if (!att) return;

    if (msg.type === "join" && att.name === null) {
      if (att.deadline && Date.now() > att.deadline) { ws.close(1013, "join timeout"); return; }
      // منتظرِ بدون میزبان میزبان نمی‌شود؛ پیش از سازنده‌ی تازه بسته می‌شود.
      if (this.peers().length === 0 && this.pendingList().length) {
        this.closePendingHostLeft();
      }
      const name = cleanName(msg.name);
      const pub = (msg.e2eePub && typeof msg.e2eePub === "object" &&
        typeof msg.e2eePub.x === "string" && typeof msg.e2eePub.y === "string" &&
        msg.e2eePub.x.length <= 64 && msg.e2eePub.y.length <= 64)
        ? { kty: "EC", crv: "P-256", x: msg.e2eePub.x, y: msg.e2eePub.y } : null;
      const pubKey = pub ? pub.x + "." + pub.y : null;
      const banned = await this.bannedSets();
      if ((pubKey && banned.pubs.has(pubKey)) || (att.src && banned.srcs.has(att.src))) {
        this.send(ws, { type: "banned" });
        ws.close(4001, "banned");
        return;
      }
      const others = this.peers();
      const isCreator = others.length === 0;
      // اتاق خالیِ منقضی: همه‌ی وضعیت قبلی دور ریخته می‌شود.
      const emptySince = await this.ctx.storage.get("emptySince");
      if (isCreator && emptySince && Date.now() - emptySince >= EMPTY_ROOM_TTL_MS) {
        await this.resetRoomState();
        await this.ctx.storage.delete("emptySince");
      }
      // سازنده می‌تواند تنظیمات را پیش از آمدن بقیه از لابی اعمال کند؛
      // تنظیمات ارسالیِ کسی که به اتاق پرشده می‌پیوندد نادیده گرفته می‌شود.
      let settings = isCreator
        ? sanitizeSettings(msg.settings)
        : await this.getSettings();
      if (!isCreator && others.length >= settings.maxPeers) {
        this.send(ws, { type: "full", max: settings.maxPeers });
        ws.close(1013, "room full");
        return;
      }
      if (!isCreator && settings.locked) {
        this.send(ws, { type: "locked" });
        ws.close(1013, "room locked");
        return;
      }
      if ((await this.usageMinutes()) >= USAGE_CAP_MINUTES) {
        this.send(ws, { type: "usage-cap" });
        ws.close(1013, "usage cap");
        return;
      }
      // رمز اتاق: سازنده تعیینش می‌کند؛ تازه‌وارد پیش از تأیید/ورود سنجیده می‌شود.
      if (isCreator) {
        const pw = typeof msg.roomPassword === "string" ? msg.roomPassword : "";
        if (pw && pw.length < 4) {
          this.send(ws, { type: "password-too-short" });
          ws.close(4004, "password");
          return;
        }
        const res = await this.setRoomPassword(pw);
        settings.hasPassword = res.hasPassword;
      } else {
        const pwHash = await this.ctx.storage.get("pwHash");
        if (settings.hasPassword && !pwHash) {
          // هش گم شده: بسته رد می‌شود، هرگز باز نمی‌شود.
          this.send(ws, { type: "password-wrong", needed: true });
          ws.close(4004, "password");
          return;
        }
        if (pwHash) {
          const given = typeof msg.roomPassword === "string" ? msg.roomPassword : "";
          // رمز خالی یعنی «هنوز وارد نکرده» (کشف رمزدار بودن اتاق)، حدس نیست.
          if (!given) {
            this.send(ws, { type: "password-wrong", needed: true });
            ws.close(4004, "password");
            return;
          }
          // تلاش پیش از PBKDF2 رزرو/شمرده می‌شود؛ بعد از سقف رمز بررسی نمی‌شود.
          const reserve = await this.pwReserve(att.src);
          if (reserve.blocked) {
            this.send(ws, { type: "password-rate", needed: true,
              retryAfterMs: reserve.retryAfterMs });
            ws.close(4004, "password");
            return;
          }
          const okPw = await this.checkRoomPassword(given, pwHash, true);
          if (!okPw) {
            // رزرو همان سابقه‌ی تلاش اشتباه می‌ماند.
            this.send(ws, { type: "password-wrong", needed: true });
            ws.close(4004, "password");
            return;
          }
          await this.pwRefund(att.src, reserve.ts);
        }
      }
      // داده‌های لازم برای تصمیم نهایی، پیش از بخش هم‌زمان خوانده می‌شوند.
      const approvedPubs = (await this.ctx.storage.get("approvedPubs")) || [];
      const resumeHashes = (await this.ctx.storage.get("resumeHashes")) || {};
      const presentedHash = (typeof msg.resumeToken === "string" && msg.resumeToken)
        ? await sha256Hex(msg.resumeToken.slice(0, 128)) : null;
      const storedSettings = await this.getSettings();
      const freshPwHash = await this.ctx.storage.get("pwHash");
      const now = Date.now();
      // ===== بازبینی نهایی + ثبت: از اینجا تا serialize هیچ await نیست =====
      const finalPeers = this.peers();
      const finalPending = this.pendingList();
      const finalCreator = finalPeers.length === 0;
      if (att.deadline && now > att.deadline) { ws.close(1013, "join timeout"); return; }
      if (!finalCreator && isCreator) {
        // در فاصله‌ی awaitها کسی حاضر شده: دیگر سازنده نیستیم و رمز مهمان
        // سنجیده نشده، پس با تنظیمات ذخیره‌شده دوباره سنجیده می‌شویم.
        settings = storedSettings;
        if (finalPeers.length >= settings.maxPeers) {
          this.send(ws, { type: "full", max: settings.maxPeers });
          ws.close(1013, "room full");
          return;
        }
        if (settings.locked) {
          this.send(ws, { type: "locked" });
          ws.close(1013, "room locked");
          return;
        }
        if (settings.hasPassword || freshPwHash) {
          this.send(ws, { type: "password-wrong", needed: true });
          ws.close(4004, "password");
          return;
        }
      } else if (finalCreator && !isCreator) {
        settings = storedSettings; // میزبان تازه با تنظیمات موجود اتاق
      } else if (!finalCreator) {
        settings = storedSettings;
        if (finalPeers.length >= settings.maxPeers) {
          this.send(ws, { type: "full", max: settings.maxPeers });
          ws.close(1013, "room full");
          return;
        }
        if (settings.locked) {
          this.send(ws, { type: "locked" });
          ws.close(1013, "room locked");
          return;
        }
      }
      if ((pubKey && banned.pubs.has(pubKey)) || (att.src && banned.srcs.has(att.src))) {
        this.send(ws, { type: "banned" });
        ws.close(4001, "banned");
        return;
      }
      // اتاق رمزنگاری‌شده‌ی خصوصی: تازه‌وارد منتظر تأیید میزبان می‌ماند.
      // بازگشت با کلید تأییدشده فقط با توکن بازگشت معتبر مستقیم است؛
      // ادعای کلید بدون توکن دوباره به صف تأیید می‌رود.
      const needsApproval = settings.e2ee && !settings.publicRoom && !finalCreator;
      const resumeOk = !!(pubKey && approvedPubs.includes(pubKey) && presentedHash &&
        resumeHashes[pubKey] && timingSafeEqualHex(presentedHash, resumeHashes[pubKey]));
      if (needsApproval && !resumeOk) {
        if (finalPending.length >= MAX_PEERS) {
          this.send(ws, { type: "full", max: settings.maxPeers });
          ws.close(1013, "queue full");
          return;
        }
        ws.serializeAttachment(Object.assign({}, att, {
          name, pending: true, joinedAt: now, deadline: now + 120000,
          e2eePub: pub, e2eeSig: null,
          e2eePlain: !!msg.e2eePlain, e2eeCapable: !!msg.e2eeCapable,
        }));
        const hostEntry = this.peers().find((p) => p.att.host);
        this.send(ws, { type: "pending", e2ee: true,
          hostName: hostEntry ? hostEntry.att.name : "" });
        await this.notifyHostQueue();
        await this.scheduleAlarm();
        return;
      }
      const mine = Object.assign({}, att, {
        name, token: crypto.randomUUID(), tokenExp: now + TOKEN_TTL_MS,
        host: finalCreator, joinedAt: now, lastAccrue: now, deadline: 0,
        e2eePub: pub,
        e2eeSig: null,
        e2eePlain: !!msg.e2eePlain,
        e2eeCapable: !!msg.e2eeCapable,
      });
      ws.serializeAttachment(mine);
      // ===== ثبت انجام شد؛ awaitهای بعدی وضعیت حاضرها را عوض نمی‌کنند =====
      await this.ctx.storage.delete("emptySince");
      if (finalCreator) {
        await this.ctx.storage.put("hostId", att.id);
        await this.saveSettings(settings);
      }
      let resumeToken = null;
      // ورود مستقیم اتاق عمومی تأیید میزبان نیست و توکن بازگشت نمی‌گیرد؛
      // فقط سازنده و بازگشتِ قبلاً تأییدشده توکن تازه می‌گیرند.
      if (settings.e2ee && pub && (finalCreator || resumeOk)) {
        resumeToken = await this.issueResumeToken(pub);
      }
      await this.sendWelcome(ws, mine, settings, resumeToken);
      await this.ensureHost();
      if (finalCreator) await this.notifyHostQueue();
      return;
    }

    if (att.name === null) return; // پیش از ورود هیچ پیام دیگری پذیرفته نیست
    if (att.pending) {
      // منتظر تأیید: فقط رضایت «بدون رمزنگاری» یا لغو (بستن سوکت) ممکن است.
      if (msg.type === "e2ee-plain" && !att.e2eePlain) {
        ws.serializeAttachment(Object.assign({}, att, { e2eePlain: true }));
        await this.notifyHostQueue();
      }
      return;
    }
    // پیام «published» از مرورگر عمداً نادیده گرفته می‌شود؛ اعلام track فقط
    // از مسیر سرور (بعد از انتشار موفق روی SFU) انجام می‌شود.

    if (msg.type === "ping") {
      const pingTimes = this.rateOk(att, "pingTimes", 20, 60000);
      if (!pingTimes) return;
      ws.serializeAttachment(Object.assign({}, ws.deserializeAttachment() || att,
        { pingTimes }));
      await this.withLock(() => this.ensureHost());
      const now = Date.now();
      const fresh = ws.deserializeAttachment() || att;
      if (now - (fresh.lastAccrue || now) >= 25000) {
        const minutes = (now - fresh.lastAccrue) / 60000;
        ws.serializeAttachment(Object.assign({}, fresh, { lastAccrue: now }));
        await this.accrue(minutes);
      }
      const settings = await this.getSettings();
      const meNow = ws.deserializeAttachment() || fresh;
      this.send(ws, { type: "sync", settings, locked: settings.locked,
        hostId: (await this.ctx.storage.get("hostId")) || null,
        // به‌روزرسانی دوره‌ای مصرف (با هر ping) فقط برای میزبان.
        usage: meNow.host ? await this.usageInfo() : null,
        peers: this.peers().filter((p) => p.att.id !== att.id)
          .map((p) => this.publicPeer(p.att)) });
      return;
    }

    if (msg.type === "chat") {
      const roomSettingsNow = await this.getSettings();
      if (!roomSettingsNow.chatOn) {
        this.send(ws, { type: "chat-off" });
        return;
      }
      // در اتاق E2EE متن باز از عضو رمزنگاری‌شده پذیرفته نمی‌شود؛ سرور فقط
      // متن رمز را می‌بیند. عضو «بدون رمزنگاری» (با هشدار و انتخاب خودش) جداست.
      let enc = null;
      if (msg.enc && typeof msg.enc === "object" &&
          Number.isInteger(msg.enc.epoch) &&
          typeof msg.enc.iv === "string" && msg.enc.iv.length <= 32 &&
          typeof msg.enc.ct === "string" && msg.enc.ct.length <= 2048 &&
          /^[A-Za-z0-9_-]+$/.test(msg.enc.iv) && /^[A-Za-z0-9_-]+$/.test(msg.enc.ct)) {
        enc = { epoch: msg.enc.epoch >>> 0, iv: msg.enc.iv, ct: msg.enc.ct };
      }
      const text = enc ? "" : String(msg.text || "").slice(0, 500).trim();
      if (!enc && !text) return;
      if (roomSettingsNow.e2ee && !att.e2eePlain && !enc) {
        this.send(ws, { type: "chat-e2ee-required" });
        return;
      }
      const times = this.rateOk(att, "chatTimes", 20, 60000);
      if (!times) { this.send(ws, { type: "chat-rate" }); return; }
      ws.serializeAttachment(Object.assign({}, ws.deserializeAttachment() || att,
        { chatTimes: times }));
      const entry = enc
        ? { from: att.id, name: att.name, enc, ts: Date.now() }
        : { from: att.id, name: att.name, text, plain: !!att.e2eePlain, ts: Date.now() };
      const history = ((await this.ctx.storage.get("chat")) || []).concat(entry).slice(-100);
      await this.ctx.storage.put("chat", history);
      this.broadcast(Object.assign({ type: "chat" }, entry));
      return;
    }

    if (msg.type === "reaction") {
      if (!REACTIONS.includes(msg.emoji)) return;
      const times = this.rateOk(att, "reactTimes", 30, 60000);
      if (!times) return;
      ws.serializeAttachment(Object.assign({}, ws.deserializeAttachment() || att,
        { reactTimes: times }));
      this.broadcast({ type: "reaction", from: att.id, name: att.name, emoji: msg.emoji });
      return;
    }

    if (msg.type === "hand") {
      const handTimes = this.rateOk(att, "handTimes", 30, 60000);
      if (!handTimes) return;
      const up = !!msg.up;
      ws.serializeAttachment(Object.assign({}, ws.deserializeAttachment() || att,
        { handUp: up, handTimes }));
      this.broadcast({ type: "hand", from: att.id, name: att.name, up });
      return;
    }

    if (msg.type === "state") {
      const stateTimes = this.rateOk(att, "stateTimes", 120, 60000);
      if (!stateTimes) return;
      const s = isPlainObject(msg.state) ? msg.state : {};
      const state = {
        micOn: !!s.micOn, camOn: !!s.camOn,
        audioOnly: !!s.audioOnly, sharing: !!s.sharing,
      };
      ws.serializeAttachment(Object.assign({}, ws.deserializeAttachment() || att,
        { state, stateTimes }));
      this.broadcast({ type: "peer-state", id: att.id, state }, att.id);
      return;
    }


    // --- کلاس: وضعیت، ارائه‌دهنده، بی‌صدا کردن همه ---
    if (msg.type === "status") {
      const st = STATUSES.includes(msg.status) ? msg.status : "";
      const times = this.rateOk(att, "stateTimes", 120, 60000);
      if (!times) return;
      ws.serializeAttachment(Object.assign({}, ws.deserializeAttachment() || att,
        { status: st, stateTimes: times }));
      this.broadcast({ type: "peer-status", id: att.id, name: att.name, status: st });
      return;
    }

    if (msg.type === "presenter") {
      if (!att.host) { this.send(ws, { type: "forbidden" }); return; }
      if (typeof msg.id !== "string" || msg.id === att.id) return;
      const target = this.peers().find((p) => p.att.id === msg.id);
      if (!target) return;
      const on = !!msg.on;
      target.ws.serializeAttachment(Object.assign({}, target.att, { presenter: on }));
      this.broadcast({ type: "presenter-changed", id: msg.id, name: target.att.name, on });
      if (on) {
        const qa = await this.ctx.storage.get("qa");
        this.send(target.ws, { type: "qa-sync", qa: this.qaView(qa,
          Object.assign({}, target.att, { presenter: true })) });
      }
      return;
    }

    if (msg.type === "mute-all") {
      if (!this.isMod(att)) { this.send(ws, { type: "forbidden" }); return; }
      const times = this.rateOk(att, "hostTimes", 30, 60000);
      if (!times) return;
      ws.serializeAttachment(Object.assign({}, ws.deserializeAttachment() || att,
        { hostTimes: times }));
      this.broadcast({ type: "mute-all", from: att.id, name: att.name }, att.id);
      return;
    }

    // متن کلاس (نظرسنجی/پرسش/یادداشت/تخته) رمزنگاری سرتاسری ندارد؛
    // در اتاق E2EE این بخش‌ها بسته‌اند تا قول رمزنگاری نشکند.
    const classroomText = ["poll-create", "poll-vote", "poll-close", "qa-submit",
      "qa-answer", "qa-dismiss", "notes-set", "board-stroke", "board-clear",
      "board-show"].includes(msg.type);
    if (classroomText) {
      const settingsNow = await this.getSettings();
      if (settingsNow.e2ee) { this.send(ws, { type: "classroom-e2ee" }); return; }
    }

    if (msg.type === "poll-create") {
      if (!this.isMod(att)) { this.send(ws, { type: "forbidden" }); return; }
      const question = String(msg.question || "").slice(0, 200).trim();
      const options = (Array.isArray(msg.options) ? msg.options : [])
        .map((o) => String(o || "").slice(0, 80).trim()).filter(Boolean).slice(0, 6);
      if (!question || options.length < 2) return;
      const poll = { id: crypto.randomUUID(), question, options, votes: {},
                     open: true, by: att.name };
      await this.ctx.storage.put("poll", poll);
      for (const p of this.peers()) {
        this.send(p.ws, { type: "poll", poll: this.pollView(poll, p.att.id) });
      }
      return;
    }

    if (msg.type === "poll-vote") {
      const poll = await this.ctx.storage.get("poll");
      if (!poll || !poll.open) return;
      const choice = Math.floor(Number(msg.choice));
      if (!(choice >= 0 && choice < poll.options.length)) return;
      poll.votes = poll.votes || {};
      poll.votes[att.id] = choice;
      await this.ctx.storage.put("poll", poll);
      for (const p of this.peers()) {
        this.send(p.ws, { type: "poll", poll: this.pollView(poll, p.att.id) });
      }
      return;
    }

    if (msg.type === "poll-close") {
      if (!this.isMod(att)) { this.send(ws, { type: "forbidden" }); return; }
      if (msg.clear) {
        await this.ctx.storage.delete("poll");
        this.broadcast({ type: "poll", poll: null });
        return;
      }
      const poll = await this.ctx.storage.get("poll");
      if (!poll) return;
      poll.open = false;
      await this.ctx.storage.put("poll", poll);
      for (const p of this.peers()) {
        this.send(p.ws, { type: "poll", poll: this.pollView(poll, p.att.id) });
      }
      return;
    }

    if (msg.type === "qa-submit") {
      const text = String(msg.text || "").slice(0, 500).trim();
      if (!text) return;
      const times = this.rateOk(att, "chatTimes", 20, 60000);
      if (!times) { this.send(ws, { type: "chat-rate" }); return; }
      ws.serializeAttachment(Object.assign({}, ws.deserializeAttachment() || att,
        { chatTimes: times }));
      const item = { id: crypto.randomUUID(), from: att.id, name: att.name,
                     text, ts: Date.now(), answered: false };
      const list = ((await this.ctx.storage.get("qa")) || []).concat(item).slice(-100);
      await this.ctx.storage.put("qa", list);
      for (const p of this.peers()) {
        if (this.isMod(p.att) || p.att.id === att.id) {
          this.send(p.ws, { type: "qa-item", item });
        }
      }
      return;
    }

    if (msg.type === "qa-answer" || msg.type === "qa-dismiss") {
      if (!this.isMod(att)) { this.send(ws, { type: "forbidden" }); return; }
      let list = (await this.ctx.storage.get("qa")) || [];
      const item = list.find((q) => q.id === msg.id);
      if (!item) return;
      if (msg.type === "qa-dismiss") {
        list = list.filter((q) => q.id !== msg.id);
        await this.ctx.storage.put("qa", list);
        for (const p of this.peers()) {
          if (this.isMod(p.att) || p.att.id === item.from) {
            this.send(p.ws, { type: "qa-removed", id: item.id });
          }
        }
      } else {
        item.answered = true;
        await this.ctx.storage.put("qa", list);
        this.broadcast({ type: "qa-item", item });
      }
      return;
    }

    if (msg.type === "notes-set") {
      if (!this.isMod(att)) { this.send(ws, { type: "forbidden" }); return; }
      const text = String(msg.text || "").slice(0, 4000);
      await this.ctx.storage.put("notes", text);
      this.broadcast({ type: "notes", text, by: att.name }, att.id);
      return;
    }

    if (msg.type === "board-stroke") {
      const pts = (Array.isArray(msg.points) ? msg.points : []).slice(0, 200)
        .filter((pt) => Array.isArray(pt) && pt.length === 2 &&
          Number.isFinite(pt[0]) && Number.isFinite(pt[1]))
        .map((pt) => [Math.min(1, Math.max(0, pt[0])),
                      Math.min(1, Math.max(0, pt[1]))]);
      if (pts.length < 2) return;
      const times = this.rateOk(att, "boardTimes", 900, 60000);
      if (!times) return;
      ws.serializeAttachment(Object.assign({}, ws.deserializeAttachment() || att,
        { boardTimes: times }));
      const stroke = { points: pts,
        color: BOARD_COLORS.includes(msg.color) ? msg.color : BOARD_COLORS[0],
        width: Math.min(12, Math.max(1, Math.floor(Number(msg.width)) || 3)) };
      const board = ((await this.ctx.storage.get("board")) || [])
        .concat(stroke).slice(-500);
      await this.ctx.storage.put("board", board);
      this.broadcast({ type: "board-stroke", stroke }, att.id);
      return;
    }

    if (msg.type === "board-clear") {
      if (!this.isMod(att)) { this.send(ws, { type: "forbidden" }); return; }
      await this.ctx.storage.delete("board");
      this.broadcast({ type: "board-clear", by: att.name });
      return;
    }

    if (msg.type === "board-show") {
      if (!this.isMod(att)) { this.send(ws, { type: "forbidden" }); return; }
      this.broadcast({ type: "board-show", by: att.name }, att.id);
      return;
    }

    if (msg.type === "set-password") {
      if (!att.host) { this.send(ws, { type: "forbidden" }); return; }
      const hostTimes = this.rateOk(att, "hostTimes", 120, 60000);
      if (!hostTimes) return;
      ws.serializeAttachment(Object.assign({}, att, { hostTimes }));
      const res = await this.setRoomPassword(
        typeof msg.password === "string" ? msg.password : "");
      if (!res.ok) { this.send(ws, { type: "password-too-short" }); return; }
      const settings = await this.saveSettings(
        sanitizeSettings({ hasPassword: res.hasPassword }, await this.getSettings()));
      this.broadcast({ type: "room-settings", settings });
      return;
    }

    // تأیید/رد میزبان برای صف انتظار اتاق رمزنگاری‌شده
    if (msg.type === "approve" || msg.type === "reject") {
      if (!att.host) { this.send(ws, { type: "forbidden" }); return; }
      const hostTimes = this.rateOk(att, "hostTimes", 120, 60000);
      if (!hostTimes) return;
      ws.serializeAttachment(Object.assign({}, att, { hostTimes }));
      const target = this.pendingList().find((p) => p.att.id === msg.id);
      if (!target) { await this.notifyHostQueue(); return; }
      if (msg.type === "reject") {
        this._closedHandled.add(target.att.id);
        this.send(target.ws, { type: "rejected" });
        try { target.ws.close(4003, "rejected"); } catch (e) {}
        await this.notifyHostQueue();
        return;
      }
      // بازبینی هنگام تأیید: مهلت، ظرفیت، قفل، سقف مصرف و ممنوعیت.
      const settings = await this.getSettings();
      const usageOk = (await this.usageMinutes()) < USAGE_CAP_MINUTES;
      const banned = await this.bannedSets();
      const targetPubKey = target.att.e2eePub
        ? target.att.e2eePub.x + "." + target.att.e2eePub.y : null;
      const now = Date.now();
      if (target.att.deadline && target.att.deadline <= now) {
        this._closedHandled.add(target.att.id);
        this.send(target.ws, { type: "approval-timeout" });
        try { target.ws.close(1013, "approval timeout"); } catch (e) {}
        await this.notifyHostQueue();
        return;
      }
      if ((targetPubKey && banned.pubs.has(targetPubKey)) ||
          (target.att.src && banned.srcs.has(target.att.src))) {
        this._closedHandled.add(target.att.id);
        this.send(target.ws, { type: "banned" });
        try { target.ws.close(4001, "banned"); } catch (e) {}
        await this.notifyHostQueue();
        return;
      }
      const blockedReason = this.peers().length >= settings.maxPeers ? "full"
        : settings.locked ? "locked"
        : !usageOk ? "usage-cap" : null;
      if (blockedReason) {
        // منتظر در صف می‌ماند تا میزبان بعد از رفع مانع دوباره تأیید کند.
        this.send(ws, { type: "approve-blocked", reason: blockedReason });
        await this.notifyHostQueue();
        return;
      }
      // ثبت نهایی بدون await بین بازبینی و serialize (قفل اتاق هم برقرار است).
      const approved = Object.assign({}, target.att, {
        pending: false, token: crypto.randomUUID(),
        tokenExp: now + TOKEN_TTL_MS, joinedAt: now, lastAccrue: now, deadline: 0,
      });
      target.ws.serializeAttachment(approved);
      let resumeToken = null;
      if (approved.e2eePub) resumeToken = await this.issueResumeToken(approved.e2eePub);
      await this.sendWelcome(target.ws, approved, settings, resumeToken);
      await this.notifyHostQueue();
      return;
    }

    // رساندن کلید دوره: سرور فقط بسته‌ی رمز را به گیرنده می‌رساند و کلید را ندارد.
    if (msg.type === "e2ee-epoch") {
      if (typeof msg.to !== "string" || !Number.isInteger(msg.epoch) ||
          typeof msg.iv !== "string" || msg.iv.length > 32 ||
          typeof msg.ct !== "string" || msg.ct.length > 256 ||
          !/^[A-Za-z0-9_-]+$/.test(msg.iv) || !/^[A-Za-z0-9_-]+$/.test(msg.ct)) return;
      const times = this.rateOk(att, "epochTimes", 120, 60000);
      if (!times) return;
      ws.serializeAttachment(Object.assign({}, ws.deserializeAttachment() || att,
        { epochTimes: times }));
      const target = this.peers().find((p) => p.att.id === msg.to);
      if (target) {
        const out = { type: "e2ee-epoch", from: att.id,
          epoch: msg.epoch >>> 0, iv: msg.iv, ct: msg.ct };
        if (Number.isInteger(msg.seq) && msg.seq >= 0 && msg.seq <= 2147483647) {
          out.seq = msg.seq;
        }
        this.send(target.ws, out);
      }
      return;
    }

    // «بدون رمزنگاری» فقط هنگام ورود (یا در صف تأیید) پذیرفته می‌شود؛
    // عضو تأییدشده وسط تماس نمی‌تواند بی‌صدا به باز برگردد، باید دوباره وارد شود.
    if (msg.type === "e2ee-plain") {
      if (!att.e2eePlain) this.send(ws, { type: "plain-rejected" });
      return;
    }

    // کنترل‌های میزبان: غیرمیزبان نه در رابط می‌بیند، نه سرور قبول می‌کند.
    if (msg.type === "settings" || msg.type === "lock") {
      if (!att.host) { this.send(ws, { type: "forbidden" }); return; }
      const hostTimes = this.rateOk(att, "hostTimes", 120, 60000);
      if (!hostTimes) return;
      ws.serializeAttachment(Object.assign({}, att, { hostTimes }));
      const patch = msg.type === "lock" ? { locked: !!msg.locked }
        : (isPlainObject(msg.settings) ? msg.settings : {});
      const before = await this.getSettings();
      // رمزنگاری سرتاسری هنگام ساخته‌شدن اتاق قفل می‌شود و وسط تماس عوض نمی‌شود.
      const settings = await this.saveSettings(
        sanitizeSettings(Object.assign({}, patch,
          { e2ee: before.e2ee, hasPassword: before.hasPassword }), before));
      // عمومی به خصوصی: منتظرها صف می‌شوند و کلید دوره با پیام تنظیمات می‌چرخد
      // (چرخش را مرورگر میزبان با دیدن تغییر انجام می‌دهد).
      this.broadcast({ type: "room-settings", settings });
      this.broadcast({ type: "room-locked", locked: settings.locked });
      return;
    }

    if (msg.type === "transfer-host") {
      if (!att.host) { this.send(ws, { type: "forbidden" }); return; }
      const hostTimes = this.rateOk(att, "hostTimes", 120, 60000);
      if (!hostTimes) return;
      if (typeof msg.id !== "string" || msg.id === att.id) return;
      const target = this.peers().find((p) => p.att.id === msg.id);
      if (!target) return;
      ws.serializeAttachment(Object.assign({}, att, { host: false, hostTimes }));
      target.ws.serializeAttachment(Object.assign({}, target.att, { host: true }));
      await this.ctx.storage.put("hostId", target.att.id);
      this.broadcast({ type: "host-changed", hostId: target.att.id, name: target.att.name });
      await this.notifyHostQueue();
      await this.sendUsageToHost();
      return;
    }

    if (msg.type === "kick") {
      if (!att.host) { this.send(ws, { type: "forbidden" }); return; }
      const hostTimes = this.rateOk(att, "hostTimes", 120, 60000);
      if (!hostTimes) return;
      ws.serializeAttachment(Object.assign({}, att, { hostTimes }));
      if (typeof msg.id !== "string" || msg.id === att.id) return;
      const target = this.peers().find((p) => p.att.id === msg.id);
      if (!target) return;
      // اخراج یعنی لغو تأیید و ممنوعیت همان کلید/منبع تا پایان عمر اتاق؛
      // بازگشت خودکار با کلید قبلی یا همان منبع ممکن نیست.
      const pubKey = target.att.e2eePub
        ? target.att.e2eePub.x + "." + target.att.e2eePub.y : null;
      if (pubKey) {
        const pubs = ((await this.ctx.storage.get("approvedPubs")) || [])
          .filter((k) => k !== pubKey);
        await this.ctx.storage.put("approvedPubs", pubs);
        const hashes = (await this.ctx.storage.get("resumeHashes")) || {};
        delete hashes[pubKey];
        await this.ctx.storage.put("resumeHashes", hashes);
      }
      const banned = await this.bannedSets();
      if (pubKey) banned.pubs.add(pubKey);
      if (target.att.src) banned.srcs.add(target.att.src);
      await this.ctx.storage.put("banned", {
        pubs: [...banned.pubs].slice(-64), srcs: [...banned.srcs].slice(-64),
      });
      this._leftBroadcast.add(msg.id);
      this.send(target.ws, { type: "kicked" });
      try { target.ws.close(4001, "kicked"); } catch (e) {}
      this.broadcast({ type: "peer-left", id: msg.id }, msg.id);
      return;
    }
  }

  async webSocketClose(ws) {
    return this.withLock(() => this.handleClose(ws));
  }

  async handleClose(ws) {
    const att = ws.deserializeAttachment();
    if (!att) return;
    // close و error هر دو می‌آیند؛ فقط اولی اثر دارد.
    if (this._closedHandled.has(att.id)) return;
    this._closedHandled.add(att.id);
    if (this._closedHandled.size > 512) {
      for (const old of [...this._closedHandled].slice(0, 256)) {
        this._closedHandled.delete(old);
        this._leftBroadcast.delete(old);
      }
    }
    if (att.name === null) { await this.scheduleAlarm(); return; }
    if (att.pending) {
      await this.notifyHostQueue();
      await this.scheduleAlarm();
      return;
    }
    if (att.lastAccrue) {
      await this.accrue(Math.max(0, (Date.now() - att.lastAccrue) / 60000));
    }
    const remaining = this.peers(); // سوکت بسته‌شده از حاضرها حذف شده است
    if (!this._leftBroadcast.has(att.id)) {
      this._leftBroadcast.add(att.id);
      this.broadcast({ type: "peer-left", id: att.id }, att.id);
    }
    if (remaining.length === 0) {
      // کسی نمانده: منتظرها میزبان نمی‌شوند و همه‌ی وضعیت اتاق پاک می‌شود.
      this.closePendingHostLeft();
      await this.resetRoomState();
      await this.ctx.storage.put("emptySince", Date.now());
      await this.scheduleAlarm();
      return;
    }
    await this.ensureHost(); // میزبان رفته باشد قدیمی‌ترین حاضر میزبان می‌شود
    await this.scheduleAlarm();
  }

  async webSocketError(ws) {
    await this.webSocketClose(ws);
  }
}

async function apiAuth(env, room, id, token, action, extra) {
  const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
  const res = await stub.fetch("https://room/api-auth", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(Object.assign({ id, token, action }, extra || {})),
  });
  let data = null;
  try { data = await res.json(); } catch (e) {}
  return { ok: res.ok && data && data.ok, status: res.status, data: data || {} };
}

async function rateLimit(env, key, limit, windowMs) {
  try {
    const stub = env.ROOMS.get(env.ROOMS.idFromName("__ratelimit__"));
    const res = await stub.fetch("https://internal/rate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key, limit, windowMs }),
    });
    const data = await res.json();
    return !!data.ok;
  } catch (e) { return true; }
}

async function sfuCall(env, path, method, body) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10000);
  try {
    const res = await fetch(SFU_BASE + "/apps/" + env.SFU_APP_ID + path, {
      method,
      signal: ctrl.signal,
      headers: {
        Authorization: "Bearer " + env.SFU_APP_SECRET,
        "Content-Type": "application/json",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data = null;
    try { data = await res.json(); } catch (e) { /* پاسخ خالی */ }
    // خطای ۵xx بالادست (مثلاً SDP خراب که SFU با ۵۰۰ رد می‌کند) خطای داخلی
    // این Worker نیست؛ ۵۰۲ برمی‌گردانیم تا کلاینت/تست آن‌ها را قاطی نکنند.
    if (res.status >= 500) return { status: 502, data: data || { error: "sfu-error" } };
    return { status: res.status, data };
  } catch (e) {
    return { status: 502, data: { error: "sfu-unreachable" } };
  } finally {
    clearTimeout(timer);
  }
}

async function handleApi(request, env, url) {
  if (request.method !== "POST") return json({ error: "method" }, 405);
  if (!originOk(request, url)) return json({ error: "bad-origin" }, 403);
  if (!env.SFU_APP_ID || !env.SFU_APP_SECRET) return json({ error: "sfu-not-configured" }, 503);
  if (!(await rateLimit(env, "api:" + (await ipHash(request)), 300, 60000))) {
    return json({ error: "rate-limited" }, 429);
  }
  const parsed = await readJsonBody(request, 131072);
  if (!parsed.ok) {
    return json({ error: parsed.status === 413 ? "too-large" : "bad-json" }, parsed.status);
  }
  const body = parsed.body;
  const room = body.room;
  const authz = request.headers.get("Authorization") || "";
  const token = authz.startsWith("Bearer ") ? authz.slice(7) : "";
  if (!ROOM_RE.test(room || "") || typeof body.id !== "string" || !token) {
    return json({ error: "not-in-room" }, 403);
  }
  const auth = (action, extra) => apiAuth(env, room, body.id, token, action, extra);

  if (url.pathname === "/api/ice") {
    const a = await auth("ice");
    if (!a.ok) return json({ error: a.data.error || "not-in-room" }, a.status);
    const iceServers = [{ urls: "stun:stun.cloudflare.com:3478" }];
    if (env.TURN_KEY_ID && env.TURN_KEY_SECRET) {
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 5000);
        const res = await fetch(
          SFU_BASE + "/turn/keys/" + env.TURN_KEY_ID + "/credentials/generate-ice-servers",
          {
            method: "POST",
            signal: ctrl.signal,
            headers: {
              Authorization: "Bearer " + env.TURN_KEY_SECRET,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ ttl: TURN_TTL_S }),
          }
        ).finally(() => clearTimeout(timer));
        if (res.ok) {
          const data = await res.json();
          if (Array.isArray(data.iceServers)) iceServers.push(...data.iceServers);
        }
      } catch (e) { /* بدون TURN ادامه می‌دهیم */ }
    }
    return json({ iceServers });
  }

  if (url.pathname === "/api/session") {
    const a = await auth("session");
    if (!a.ok) return json({ error: a.data.error || "not-in-room" }, a.status);
    const usageStub = env.ROOMS.get(env.ROOMS.idFromName("__usage__"));
    const usage = await usageStub.fetch("https://internal/usage-get").then((r) => r.json()).catch(() => ({}));
    if ((usage.minutes || 0) >= USAGE_CAP_MINUTES) {
      await auth("session-refund");
      return json({ error: "usage-cap" }, 429);
    }
    const r = await sfuCall(env, "/sessions/new", "POST"); // بدون body؛ {} خطای ۴۰۰ می‌دهد
    if (r.status < 300 && r.data && r.data.sessionId) {
      await auth("register-session", { sessionId: r.data.sessionId });
    } else {
      await auth("session-refund"); // شکست بالادست از سهم کاربر کم نمی‌کند
    }
    return json(r.data || { error: "sfu" }, r.status);
  }

  const sessionId = typeof body.sessionId === "string" ? body.sessionId : "";
  if (!/^[A-Za-z0-9-]{8,64}$/.test(sessionId)) return json({ error: "bad-session" }, 400);

  if (url.pathname === "/api/publish") {
    const sdp = body.sessionDescription;
    if (!sdp || sdp.type !== "offer" || typeof sdp.sdp !== "string" || sdp.sdp.length > 65536) {
      return json({ error: "bad-publish" }, 400);
    }
    const a = await auth("publish", { sessionId, tracks: body.tracks });
    if (!a.ok) return json({ error: a.data.error || "forbidden" }, a.status);
    const r = await sfuCall(env, "/sessions/" + sessionId + "/tracks/new", "POST", {
      sessionDescription: { type: "offer", sdp: sdp.sdp },
      tracks: a.data.tracks.map((t) => ({ location: "local", mid: t.mid, trackName: t.trackName })),
    });
    if (r.status < 300) {
      // فقط trackهای بدون خطا ثبت/اعلام می‌شوند.
      const respTracks = r.data && Array.isArray(r.data.tracks) ? r.data.tracks : null;
      const okTracks = a.data.tracks.filter((t, i) => {
        if (!respTracks) return true;
        const rt = respTracks.find((x) => x && x.trackName === t.trackName) || respTracks[i];
        return !(rt && rt.errorCode);
      });
      if (okTracks.length) {
        await auth("published-record", { sessionId, tracks: okTracks });
      }
    }
    return json(r.data || { error: "sfu" }, r.status);
  }

  if (url.pathname === "/api/subscribe") {
    const a = await auth("subscribe", { sessionId, tracks: body.tracks });
    if (!a.ok) return json({ error: a.data.error || "forbidden" }, a.status);
    const tracks = body.tracks.slice(0, 16);
    const r = await sfuCall(env, "/sessions/" + sessionId + "/tracks/new", "POST", {
      tracks: tracks.map((t) => ({
        location: "remote",
        sessionId: String(t.sessionId).slice(0, 64),
        trackName: String(t.trackName).slice(0, 80),
      })),
    });
    if (r.status >= 300) {
      await auth("subscribe-refund", { count: tracks.length });
    } else if (r.data && Array.isArray(r.data.tracks)) {
      const failed = r.data.tracks.filter((t) => t && t.errorCode).length;
      if (failed) await auth("subscribe-refund", { count: failed });
    }
    return json(r.data || { error: "sfu" }, r.status);
  }

  if (url.pathname === "/api/renegotiate") {
    const sdp = body.sessionDescription;
    if (!sdp || sdp.type !== "answer" || typeof sdp.sdp !== "string" || sdp.sdp.length > 65536) {
      return json({ error: "bad-answer" }, 400);
    }
    const a = await auth("renegotiate", { sessionId });
    if (!a.ok) return json({ error: a.data.error || "forbidden" }, a.status);
    const r = await sfuCall(env, "/sessions/" + sessionId + "/renegotiate", "PUT", {
      sessionDescription: { type: "answer", sdp: sdp.sdp },
    });
    return json(r.data || { ok: r.status < 300 }, r.status);
  }

  return json({ error: "not-found" }, 404);
}

// Vazirmatn (OFL-1.1) — self-hosted, served from /fonts/ with long cache.
const FONTS = {
  "/fonts/Vazirmatn-FD-Regular.woff2": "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",
  "/fonts/Vazirmatn-FD-Bold.woff2": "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",
};
function fontResponse(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Response(bytes, { headers: withSec({
    "Content-Type": "font/woff2",
    "Cache-Control": "public, max-age=31536000, immutable",
  }) });
}

const ICONS = {
  "/icon-192.png": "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",
  "/icon-512.png": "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bW3typUr58+fv3z58iNHjpy2vG1DhK/m3pI2qLduKwbFxcWXXnrpVVddVV5ersb/hcPhpNikio6mp6ffdNNNL730UipOiUABQFJbBlRxWIUFEydOnDlz5oQJE/r06aNeEIvFVMZZGZSkg3mmfUkauKS9U/VPlRgBgAMHDqxYsWLevHnLly9X73jLLbe88MILqXKqu7K/KnNlmuaaNWteeumlRYsWVVVVtTX6yWLAebpeSdr6y6Wlpd/61rdmzpw5YMAAAIhGo4Zh2F7hP8tVpZQmEomxY8emYjEABQBpV9EAAKSnp0+YMGHChAkjR44sKSlJViBVzK7soGmabY2LOpFGWZy2+40bGhp27969YcOGFStWrFixIhgMKhWhlJaUlKxatSolzrBsa/qPHTs2f/78l156ad26dcncjjJbFlsuJQNKv5XeuFyuqVOn3nLLLVOmTElPT08VGVC9ABUVFRMmTIhGo6lVDEABQNpVNKAeyORfdu/evX///sOGDSsrK8vJyenXr5+maX6/Pz09/bQfDwaDoVDINM29e/fW19dv2bKloqJiz549R48eTb5GZUWU5Vq5cuXIkSNDoZCTkz9tTX9VVdUzzzzzzDPP1NTUJJfLIdZK5XySF660tPTee++dOXNmqsiAKgY89thj9913X2oVA1AAkPapBMqgnGbdMjIyCCGdOnXq2rUr51zZFHUocXV19cmTJ6WUzc3NZ4YXycSIerx//vOf/+53v3N48sc0zaTpV/VqZfqTX8fhEt5WBiKRiCpdODwOmDRp0ooVK1KoGIACgLRnknXgZDn36/yIcpmHDBmybt26tjtdHWiMVLdSdXX1008/nfT6NU07UxQde9XaysD111/v8/laWlocGwqozuD9+/dfcMEFkUhE3R7Of0BwFATSnmk7xkDZa+VmnklyaMFpP3Kaf6rr+muvvdazZ894PO7AnkWV8wkEApTSv//979dff/2CBQvUMG1nev2fc9XUdampqZk/f/7SpUt79uxZWlpKCEkkEg5ceUJIPB4vKCjwer2LFi1KlXPkMQJAkLPzlRjjnP/kJz/5n//5H2cmf1SSJC0tbe3atb/85S+XL1+eQl7/2UQDyR3gwWDQma2iQoi0tLRx48atWbMmJRJBKAAIclZmSErZq1evTZs2eb1eB3b+mKaZnp4ej8d/97vfPfLII+pgtZQ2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w2EVLrTvgEC5/Iwxn88HAB999NE//vGPV199de/evWj6UQAQpEPIQDK50a1bt+985zszZswYMGAAAKiAQA0aamd2X5l15fKbprl27dp//OMfb7zxRjAYRNOPAoAgHYu2G5pcLtfUqVNvueWWcePG5ebmAkAkEjFNU5WRUzcmUDZdSul2u91uNwAcOnRo0aJF//rXv9avX39mVISgACBIR3qG23QKqYBgxowZV155ZXl5eVpaGgDEYjHDMCB1skNqPo/a9OByuVwuFwDU1tauWrXqjTfeeOutt5TLr744lnlRABAEZYCo0WZJR7ikpOTSSy+96qqrBg8enJWVBQCmacbjcc65mi3hqKKxbIOu6263W3286urqdevWzZ8/f+nSpVVVVejyowAgCPJ5SqA2PSX94h49ekycOPHyyy8vKyvr1auXpmlJMVDus4oMLA4O1MdTH0DNwksa/XA4XFlZuWnTpv/85z/r1q2rr69XP5LcyosuPwoAgiCfh2oMbasEaWlpgwcPnjx58siRI/v169e7d28lBgCQSCQMw0iaYyUk50oV1AdIOvjql2uapmmaruvqNcro7927d/Xq1UuXLt23b18yqXXmF0FQABAE+RJKoLonk3+ZlpY2YMCA0tLSsWPHlpaWFhYW5uTkqGy7gnPOOVeqcNoInc9XhbZmWr2vpmmMMV3X2/5gKBRqbGzct2/f1q1bV69evXfv3v3797c9jT15RiPafRQABEG+9tN+qiNIzcdv+7+ys7N79+7do0ePAQMGDBgwIDs7u1evXoFAIDs7u60qfDWCwWA4HK6urq6trT1y5EhlZWVFRcXRo0erq6tbWlravpIxlkzyoN1HAUAQ5HyJQbJu/KlT0rxer8fjKSwsDAQChJDy8nJd14UQmZmZQ4YM+dQfIYQYhrFp0yY1vLqhoWHHjh2Mserq6pqampaWljN/KhmdtE0QISgACIJYrQeKZBfmOX+XZLUZLT4KAIIgjpaEpDDAJ/P+n68NbbtL25Z/4ZPlAQRBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBOgb/H9fl2bSse26fAAAAAElFTkSuQmCC"
};

const DOOR_WEBP_B64 = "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";
const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 38 38" role="img" aria-label="Boo">
  <rect width="38" height="38" rx="5" fill="#241a45"/>
  <rect x="10" y="4" width="18" height="30" rx="3" fill="#ff8fb8"/>
  <rect x="13.5" y="7.5" width="11" height="23" rx="2" fill="#5ec8d8"/>
  <circle cx="24.5" cy="19" r="1.8" fill="#fff3f8"/>
  <path d="M17.5 11a3.2 3.2 0 1 0 3 4.6 2.6 2.6 0 1 1-3-4.6z" fill="#fff3f8"/>
</svg>`;

const MANIFEST = JSON.stringify({
  name: "بو — Boo",
  short_name: "بو",
  description: "اتاق تماس صوتی و تصویری گروهی — group audio/video call room",
  lang: "fa",
  dir: "rtl",
  start_url: "/",
  scope: "/",
  display: "standalone",
  background_color: "#241a45",
  theme_color: "#241a45",
  icons: [
    { src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
    { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
    { src: "/favicon.svg?v=2", sizes: "any", type: "image/svg+xml", purpose: "any" },
  ],
});

// سرویس‌ورکر فقط پوسته‌ی برنامه را کش می‌کند؛ هرگز رسانه یا API را نه.
const SW_JS = `
const CACHE = "boo-shell-v6";
const SHELL = ["/", "/manifest.webmanifest", "/favicon.svg", "/icon-192.png",
  "/fonts/Vazirmatn-FD-Regular.woff2", "/fonts/Vazirmatn-FD-Bold.woff2", "/door.webp"];
self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) =>
    Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
  ).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.pathname.startsWith("/api/") ||
      url.pathname.startsWith("/ws/")) return;
  if (url.pathname === "/" || url.pathname === "/index.html" ||
      e.request.mode === "navigate") {
    // پوسته‌ی صفحه اول از شبکه می‌آید تا نسخه‌ی تازه بماند؛ کش فقط پشتیبان آفلاین است.
    e.respondWith(fetch(e.request).then((res) => {
      if (res.ok) {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put("/", copy));
      }
      return res;
    }).catch(() => caches.match("/")));
    return;
  }
  if (SHELL.includes(url.pathname)) {
    e.respondWith(caches.match(e.request).then((hit) => hit || fetch(e.request)));
  }
});
`;

function pngResponse(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Response(bytes, { headers: withSec({
    "Content-Type": "image/png",
    "Cache-Control": "public, max-age=31536000, immutable",
  }) });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/ws/")) {
      if (!originOk(request, url)) {
        return new Response("bad origin", { status: 403, headers: withSec() });
      }
      const room = url.pathname.slice(4);
      if (!ROOM_RE.test(room)) {
        return new Response("bad room", { status: 400, headers: withSec() });
      }
      if (!(await rateLimit(env, "join:" + (await ipHash(request)), 60, 600000)) ||
          !(await rateLimit(env, "joinroom:" + room, 60, 600000))) {
        return new Response("rate limited", { status: 429, headers: withSec() });
      }
      const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
      return stub.fetch(request);
    }
    if (FONTS[url.pathname]) return fontResponse(FONTS[url.pathname]);
    if (ICONS[url.pathname]) return pngResponse(ICONS[url.pathname]);
    if (url.pathname === "/door.webp") {
      const bin = atob(DOOR_WEBP_B64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new Response(bytes, { headers: withSec({
        "Content-Type": "image/webp",
        "Cache-Control": "public, max-age=31536000, immutable",
      }) });
    }
    if (url.pathname === "/favicon.svg" || url.pathname === "/logo.svg") {
      return new Response(LOGO_SVG, { headers: withSec({
        "Content-Type": "image/svg+xml",
        "Cache-Control": "public, max-age=31536000, immutable",
      }) });
    }
    if (url.pathname === "/e2ee-core.js" || url.pathname === "/e2ee-worker.js") {
      return new Response(
        url.pathname === "/e2ee-core.js" ? E2EE_CORE_JS : E2EE_CORE_JS + E2EE_WORKER_JS,
        { headers: withSec({
          "Content-Type": "application/javascript; charset=utf-8",
          "Cache-Control": "no-store",
        }) });
    }
    if (url.pathname === "/manifest.webmanifest") {
      return new Response(MANIFEST, { headers: withSec({
        "Content-Type": "application/manifest+json",
        "Cache-Control": "public, max-age=3600",
      }) });
    }
    if (url.pathname === "/sw.js") {
      return new Response(SW_JS, { headers: withSec({
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-cache",
        "Service-Worker-Allowed": "/",
      }) });
    }
    if (url.pathname === "/api/door" && request.method === "GET") {
      const code = url.searchParams.get("room") || "";
      if (!ROOM_RE.test(code)) return json({ doorColor: "pink" });
      if (!(await rateLimit(env, "door:" + (await ipHash(request)), 60, 60000))) {
        return json({ doorColor: "pink" });
      }
      const stub = env.ROOMS.get(env.ROOMS.idFromName(code));
      const data = await stub.fetch("https://internal/door-get")
        .then((r) => r.json()).catch(() => ({}));
      return json({ doorColor: DOOR_COLORS.includes(data.doorColor) ? data.doorColor : "pink" });
    }
    if (url.pathname.startsWith("/api/")) return handleApi(request, env, url);
    if (url.pathname === "/" || url.pathname === "/index.html") {
      return new Response(PAGE, { headers: withSec({
        "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
      }) });
    }
    return new Response("not found", { status: 404, headers: withSec() });
  },
};

// --- هسته‌ی رمزنگاری سرتاسری: هم در صفحه، هم در Worker فریم‌ها، هم در تست ---
const E2EE_CORE_JS = `// خراس — هسته‌ی رمزنگاری سرتاسری (E2EE)
// قالب فریم به سبک SFrame: چند بایت اول برای مسیریابی SFU باز می‌ماند و
// احراز می‌شود؛ بقیه‌ی فریم با AES-128-GCM قفل است. کلید هر فرستنده از
// کلید دوره مشتق می‌شود تا nonce هیچ‌وقت بین دو نفر تکرار نشود.
"use strict";
var KhrasE2EE = (function () {
  var MAGIC0 = 0x4b, MAGIC1 = 0x45, VERSION = 1, HEADER = 15;
  var epochs = new Map();      // epochId -> Uint8Array(32)
  var keyCache = new Map();    // epochId|sender|slot -> Promise<CryptoKey>
  var counters = new Map();    // slot -> counter (فقط فرستنده‌ی خودم)
  var plainSenders = new Set();// فرستنده‌هایی که با هشدار، بدون رمزنگاری ادامه دادند

  function b64uEncode(bytes) {
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).split("+").join("-").split("/").join("_").split("=").join("");
  }
  function b64uDecode(text) {
    var b64 = String(text).split("-").join("+").split("_").join("/");
    while (b64.length % 4) b64 += "=";
    var bin = atob(b64), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function concat(parts) {
    var len = 0;
    parts.forEach(function (p) { len += p.length; });
    var out = new Uint8Array(len), off = 0;
    parts.forEach(function (p) { out.set(p, off); off += p.length; });
    return out;
  }
  function utf8(text) { return new TextEncoder().encode(text); }

  async function hkdf(ikm, info, bytes) {
    var key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    var bits = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: utf8("khras-e2ee-v1"), info: utf8(info) },
      key, (bytes || 32) * 8);
    return new Uint8Array(bits);
  }
  async function senderKey(epochId, senderId, slot) {
    var cacheKey = epochId + "|" + senderId + "|" + slot;
    if (!keyCache.has(cacheKey)) {
      var epochKey = epochs.get(epochId);
      if (!epochKey) return null;
      keyCache.set(cacheKey, hkdf(epochKey, "frame:" + senderId + ":" + slot, 16)
        .then(function (raw) {
          return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
        }));
    }
    return keyCache.get(cacheKey);
  }
  function setEpoch(epochId, keyBytes) {
    epochs.set(epochId >>> 0, keyBytes);
    // فقط چند دوره‌ی آخر نگه داشته می‌شود (برای فریم/چت در راه).
    while (epochs.size > 4) {
      var oldest = epochs.keys().next().value;
      epochs.delete(oldest);
      keyCache.forEach(function (v, k) {
        if (k.indexOf(oldest + "|") === 0) keyCache.delete(k);
      });
    }
  }
  function currentEpoch() {
    var last = null;
    epochs.forEach(function (v, k) { last = k; });
    return last;
  }
  function clearPrefixLen(kind, isKeyFrame, dataLen) {
    var n = kind === "audio" ? 1 : (isKeyFrame ? 10 : 3);
    return Math.min(n, Math.max(0, dataLen - 1));
  }
  function headerBytes(epochId, counter) {
    var h = new Uint8Array(HEADER);
    var dv = new DataView(h.buffer);
    h[0] = MAGIC0; h[1] = MAGIC1; h[2] = VERSION;
    dv.setUint32(3, epochId >>> 0);
    dv.setBigUint64(7, BigInt(counter));
    return h;
  }
  function nonce(counter) {
    var n = new Uint8Array(12);
    new DataView(n.buffer).setBigUint64(4, BigInt(counter));
    return n;
  }

  // رمز فریم خروجی. اگر کلید دوره نیست null برمی‌گردد تا فریم دور انداخته شود
  // (fail-closed؛ فریم باز هرگز فرستاده نمی‌شود).
  async function encryptFrame(opts, data, isKeyFrame) {
    var epochId = currentEpoch();
    if (epochId === null) return null;
    var key = await senderKey(epochId, opts.senderId, opts.slot);
    if (!key) return null;
    var counter = (counters.get(opts.slot) || 0) + 1;
    counters.set(opts.slot, counter);
    var clearLen = clearPrefixLen(opts.kind, isKeyFrame, data.length);
    var clear = data.slice(0, clearLen);
    var header = headerBytes(epochId, counter);
    var aad = concat([clear, header, utf8(opts.senderId + ":" + opts.slot)]);
    var ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce(counter), additionalData: aad },
      key, data.slice(clearLen));
    return concat([clear, header, new Uint8Array(ct)]);
  }

  // باز کردن فریم ورودی. فریم بدون نشان رمز فقط از فرستنده‌ی «بدون رمزنگاری»
  // پذیرفته می‌شود؛ بقیه دور انداخته می‌شوند.
  async function decryptFrame(opts, data) {
    var offsets = opts.kind === "audio" ? [1] : [10, 3];
    for (var i = 0; i < offsets.length; i++) {
      var off = offsets[i];
      if (data.length > off + HEADER + 16 &&
          data[off] === MAGIC0 && data[off + 1] === MAGIC1 && data[off + 2] === VERSION) {
        var header = data.slice(off, off + HEADER);
        var dv = new DataView(header.buffer, header.byteOffset, HEADER);
        var epochId = dv.getUint32(3);
        var counter = Number(dv.getBigUint64(7));
        var key = await senderKey(epochId, opts.senderId, opts.slot);
        if (!key) return null;
        var clear = data.slice(0, off);
        var aad = concat([clear, header, utf8(opts.senderId + ":" + opts.slot)]);
        try {
          var pt = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: nonce(counter), additionalData: aad },
            key, data.slice(off + HEADER));
          return concat([clear, new Uint8Array(pt)]);
        } catch (e) { return null; }
      }
    }
    if (plainSenders.has(opts.senderId)) return data;
    return null;
  }

  async function chatKey(epochId) {
    var epochKey = epochs.get(epochId >>> 0);
    if (!epochKey) return null;
    var raw = await hkdf(epochKey, "chat", 16);
    return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  }
  async function encryptChat(text) {
    var epochId = currentEpoch();
    if (epochId === null) return null;
    var key = await chatKey(epochId);
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, utf8(text));
    return { epoch: epochId, iv: b64uEncode(iv), ct: b64uEncode(new Uint8Array(ct)) };
  }
  async function decryptChat(enc) {
    if (!enc) return null;
    var key = await chatKey(enc.epoch);
    if (!key) return null;
    try {
      var pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: b64uDecode(enc.iv) }, key, b64uDecode(enc.ct));
      return new TextDecoder().decode(pt);
    } catch (e) { return null; }
  }

  return {
    b64uEncode: b64uEncode, b64uDecode: b64uDecode, hkdf: hkdf, utf8: utf8,
    setEpoch: setEpoch, currentEpoch: currentEpoch,
    encryptFrame: encryptFrame, decryptFrame: decryptFrame,
    encryptChat: encryptChat, decryptChat: decryptChat,
    setPlainSender: function (id, plain) {
      if (plain) plainSenders.add(id); else plainSenders.delete(id);
    },
    hasEpoch: function (epochId) { return epochs.has(epochId >>> 0); },
  };
})();
if (typeof module !== "undefined" && module.exports) module.exports = KhrasE2EE;
`;
const E2EE_WORKER_JS = `
// Worker رمزنگاری فریم‌ها (Encoded Transform) — نخ اصلی صفحه گیر نمی‌کند.
self.onmessage = function (e) {
  var m = e.data || {};
  if (m.type === "epoch") {
    KhrasE2EE.setEpoch(m.epoch, KhrasE2EE.b64uDecode(m.key));
  } else if (m.type === "plain") {
    KhrasE2EE.setPlainSender(m.id, !!m.plain);
  }
};
self.onrtctransform = function (event) {
  var transformer = event.transformer;
  var opts = transformer.options || {};
  var reader = transformer.readable.getReader();
  var writer = transformer.writable.getWriter();
  (async function () {
    for (;;) {
      var read = await reader.read();
      if (read.done) break;
      var frame = read.value;
      try {
        var data = new Uint8Array(frame.data);
        var out = opts.op === "encrypt"
          ? await KhrasE2EE.encryptFrame(opts, data, frame.type === "key")
          : await KhrasE2EE.decryptFrame(opts, data);
        if (out) {
          frame.data = out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
          await writer.write(frame);
        }
        // فریم بدون کلید یا خراب دور انداخته می‌شود؛ باز فرستاده نمی‌شود.
      } catch (err) { /* دور انداختن فریم خراب */ }
    }
  })();
};
`;

const PAGE = `<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover, interactive-widget=resizes-content">
<title>بو — اتاق تماس و کلاس گروهی</title>
<meta name="theme-color" content="#241a45">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<link rel="icon" type="image/svg+xml" href="/favicon.svg?v=2">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" href="/icon-192.png">
<script>try{if(localStorage.getItem("tamas-lang")==="en"){document.documentElement.lang="en";document.documentElement.dir="ltr";}}catch(e){}
try{var bt=localStorage.getItem("boo-theme");if(bt!=="day"&&bt!=="night"){bt=window.matchMedia&&matchMedia("(prefers-color-scheme: light)").matches?"day":"night";}document.documentElement.dataset.theme=bt;}catch(e){document.documentElement.dataset.theme="night";}</script>
<style>
  @font-face { font-family:Vazirmatn; src:url(/fonts/Vazirmatn-FD-Regular.woff2) format("woff2"); font-weight:400; font-display:swap; }
  @font-face { font-family:Vazirmatn; src:url(/fonts/Vazirmatn-FD-Bold.woff2) format("woff2"); font-weight:600 900; font-display:swap; }
  * { box-sizing:border-box; -webkit-tap-highlight-color:transparent; }
  :root { --line:#3d2f73; --foam:#fdf4ff; --mist:#c9b8ec; --amber:#ff8fb8; --amber-ink:#43092a;
          --red:#ff7a6e; --bg:#17102b; --bg2:#2a1c52; --surface:#241a45; --surface2:#2f2260;
          --input:#1d1438; --tile:#120c26; --chip:rgba(36,26,69,.82); --teal:#5eead4;
          --dot:rgba(255,143,184,.16); --dot2:rgba(94,234,212,.13);
          --wall:#2c3e4f; --floor:#232a33; --fur1:#1d6f74; --fur2:#14555e; --spot:rgba(88,60,160,.55); --furline:rgba(255,255,255,.05); }
  html[data-theme="day"] { --line:#b9def5; --foam:#3a2b5c; --mist:#7a6fa8; --amber:#ff6fa5;
          --amber-ink:#ffffff; --red:#f0524a; --bg:#dff3ff; --bg2:#ffe9f4; --surface:#fffafd;
          --surface2:#ffe4f1; --input:#ffffff; --tile:#3a2b5c; --chip:rgba(255,255,255,.85);
          --teal:#1fa8bd; --dot:rgba(255,111,165,.20); --dot2:rgba(94,200,216,.28);
          --wall:#bfe6f7; --floor:#8fb8cc; --fur1:#a8e6e0; --fur2:#7fd4dc; --spot:rgba(150,110,210,.38); --furline:rgba(255,255,255,.35); }
  html[lang="en"] body { font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
  body { margin:0; font-family:Vazirmatn,system-ui,Tahoma,sans-serif; color:var(--foam);
         height:100dvh; overflow:hidden; display:flex; flex-direction:column; background:#000; }
  header { position:fixed; top:0; inset-inline:0; z-index:20; pointer-events:none;
           padding:calc(10px + env(safe-area-inset-top)) 16px 34px;
           display:flex; align-items:center; gap:10px;
           background:linear-gradient(to bottom, rgba(0,0,0,.72), rgba(0,0,0,0)); }
  .mark { width:26px; height:26px; position:relative; flex:none; }
  .mark svg { width:26px; height:26px; display:block; }
  .mark i { position:absolute; border-radius:50%; border:2.5px solid var(--amber); }
  .mark i:nth-child(1) { width:12px; height:12px; top:0; inset-inline-start:0; }
  .mark i:nth-child(2) { width:12px; height:12px; bottom:0; inset-inline-end:0; border-color:#f5f5f5; }
  .mark i:nth-child(3) { width:5px; height:5px; top:10px; inset-inline-start:10px; background:var(--foam); border:0; }
  header h1 { font-size:17px; margin:0; letter-spacing:-.5px; text-shadow:0 1px 8px rgba(0,0,0,.8); }
  header h1 small { display:none; }
  #status { display:none; margin-inline-start:auto; color:var(--mist); font-size:13px; text-align:end; }
  body.incall #status { display:block; }
  #langBtn { flex:none; pointer-events:auto; margin-inline-start:auto; background:rgba(0,0,0,.45); border:1px solid rgba(255,255,255,.18); color:var(--foam);
             border-radius:999px; padding:7px 14px; font-size:13px; font-weight:700; }
  body.incall #langBtn { margin-inline-start:0; }
  main { flex:1; min-height:0; padding:0; width:100%; display:flex; flex-direction:column; }
  #joinBox { position:fixed; inset:0; z-index:1; background:#000; }
  #joinBox[hidden] { display:none; }
  #joinBox::after { content:""; position:absolute; inset-inline:0; bottom:0; height:46dvh;
             background:linear-gradient(to top, rgba(0,0,0,.82), rgba(0,0,0,0));
             pointer-events:none; }
  input { width:100%; padding:14px 16px; border-radius:999px; border:1px solid rgba(255,255,255,.18);
          background:rgba(10,10,10,.78); color:var(--foam); font-size:16px; font-family:inherit; outline:none;
          text-align:center; }
  input:focus { border-color:var(--amber); }
  button { border:0; cursor:pointer; font-family:inherit; color:var(--foam);
           background:#161616; border-radius:999px; padding:13px 20px; font-size:15px; }
  button:active { transform:scale(.97); }
  button.primary { background:var(--amber); color:var(--amber-ink); width:100%;
                   font-weight:800; font-size:16px; padding:15px; border-radius:999px;
                   display:flex; align-items:center; justify-content:center; gap:9px;
                   box-shadow:0 10px 30px rgba(0,0,0,.55); }
  button.primary svg { width:21px; height:21px; }
  button.primary:disabled { opacity:.55; }
  #previewWrap { position:absolute; inset:0; overflow:hidden; background:#000; }
  #preview { position:absolute; inset:0; width:100%; height:100%; object-fit:cover; transform:scaleX(-1); }
  #preview.rear { transform:none; }
  .flipFab { position:absolute; z-index:30; width:48px; height:48px; padding:0; border-radius:50%;
             display:flex; align-items:center; justify-content:center; color:var(--amber);
             background:rgba(10,10,10,.72); border:1.5px solid rgba(255,184,77,.75);
             box-shadow:0 8px 24px rgba(0,0,0,.6); backdrop-filter:blur(6px); }
  .flipFab svg { width:24px; height:24px; }
  .flipFab:disabled { opacity:.55; }
  /* دکمه‌ی چرخش داخل جریان نوار لابی است تا هیچ‌وقت روی قرص‌ها نیفتد */
  #lobbyFlipBtn { position:relative; align-self:flex-end; flex:none; width:52px; height:52px; }
  /* دکمه‌ی چرخش کنار اسم و سمت راست آن است، در همه‌ی حالت‌ها */
  .tile.local .label .flipFab { position:static; flex:none; width:44px; height:44px; }
  .tile.local .label .flipFab svg { width:23px; height:23px; }
  #previewEmpty { position:absolute; inset:0; display:flex; align-items:center; justify-content:center;
                  background:radial-gradient(circle at 50% 42%, #141414, #000 72%); }
  #previewEmpty span { width:110px; height:110px; border-radius:50%; border:3px solid var(--amber);
             background:rgba(255,184,77,.08); display:flex; align-items:center; justify-content:center;
             font-size:48px; font-weight:800; color:var(--amber); }
  #lobbyBar { position:absolute; z-index:5; inset-inline:0;
              bottom:calc(16px + env(safe-area-inset-bottom));
              width:min(430px, calc(100vw - 28px)); margin:0 auto;
              display:flex; flex-direction:column; gap:10px; }
  #lobbyToggles { display:flex; gap:9px; }
  #lobbyToggles button { flex:1; display:flex; align-items:center; justify-content:center; gap:8px;
                  padding:12px; border-radius:999px; font-size:14.5px; font-weight:700;
                  background:rgba(14,14,14,.82); border:1px solid rgba(255,255,255,.16); }
  #lobbyToggles button.active { border-color:var(--amber); color:var(--amber); background:rgba(58,36,3,.82); }
  #lobbyToggles button .st { font-size:12px; color:var(--mist); }
  #lobbyToggles button.active .st { color:var(--amber); }
  #joinBox #roomHint { text-align:center; margin:2px 0 0;
             display:flex; justify-content:center; gap:8px; flex-wrap:wrap; }
  #lobbySettingsBtn { display:inline-flex; align-items:center; gap:7px;
             background:rgba(10,10,10,.78); border:1px solid rgba(255,255,255,.16);
             border-radius:999px; padding:8px 16px; color:var(--mist);
             font-size:13px; font-weight:700; font-family:inherit; cursor:pointer; }
  #roomHint .chip { display:inline-flex; align-items:center; gap:8px; background:rgba(10,10,10,.78);
             border:1px solid rgba(255,255,255,.16); border-radius:999px; padding:8px 16px;
             color:var(--mist); font-size:13px; font-family:inherit; cursor:pointer; }
  #roomHint .chip.copied { border-color:var(--amber); color:var(--amber); }
  #roomHint .chip b { color:var(--amber); letter-spacing:2px; font-size:14px;
             font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; direction:ltr; }
  #joinByCode { display:flex; gap:9px; }
  #codeInput { flex:1; min-width:0; padding:12px 16px; font-size:15px; letter-spacing:1px; }
  #codeInput::placeholder { letter-spacing:0; font-size:14px; }
  #codeInput.invalid { border-color:var(--red); }
  #codeJoinBtn { flex:none; padding:12px 18px; font-size:14.5px; font-weight:800;
             color:var(--amber); background:rgba(58,36,3,.82);
             border:1px solid rgba(255,184,77,.75); }
  #codeError { margin:0; text-align:center; color:var(--red); font-size:13.5px; font-weight:700;
             text-shadow:0 1px 8px rgba(0,0,0,.9); }
  body.incall { overflow:hidden; height:100dvh; }
  body.incall main { padding:0; max-width:none; }
  body.incall header { position:fixed; top:0; inset-inline:0; z-index:20; pointer-events:none;
              padding:calc(10px + env(safe-area-inset-top)) 16px 34px;
              background:linear-gradient(to bottom, rgba(0,0,0,.72), rgba(0,0,0,0)); }
  body.incall header h1 { font-size:17px; text-shadow:0 1px 8px rgba(0,0,0,.8); }
  body.incall header h1 small { display:none; }
  body.incall .mark { width:26px; height:26px; }
  body.incall #status { color:#e8e8e8; background:rgba(0,0,0,.45); border-radius:999px;
              padding:5px 13px; font-size:12.5px; max-width:55vw; white-space:nowrap;
              overflow:hidden; text-overflow:ellipsis; }
  #grid { position:fixed; inset:0; z-index:1; display:grid; gap:2px; background:#000;
          grid-template-columns:1fr; grid-auto-rows:1fr; }
  #grid[hidden] { display:none; }
  #grid[data-cols="2"], #grid[data-cols="3"], #grid[data-cols="4"], #grid[data-cols="5"] { box-sizing:border-box;
          padding-bottom:calc(92px + env(safe-area-inset-bottom)); }
  #grid[data-cols="2"] .tile.last-row .label, #grid[data-cols="3"] .tile.last-row .label, #grid[data-cols="4"] .tile.last-row .label, #grid[data-cols="5"] .tile.last-row .label { bottom:12px; }
  @media (orientation:landscape) { #grid[data-remotes="2"] { grid-template-columns:1fr 1fr; } }
  #grid.spotlight { grid-template-columns:repeat(auto-fit,minmax(84px,1fr));
                    grid-template-rows:1fr 104px; grid-auto-rows:104px; }
  #grid.spotlight .tile.spot { grid-column:1/-1; grid-row:1; }
  #grid.spotlight .tile.spot video { object-fit:contain; background:#000; }
  .fsFab { position:absolute; z-index:5; top:calc(66px + env(safe-area-inset-top));
           inset-inline-end:12px; width:44px; height:44px; padding:0; border-radius:50%;
           background:rgba(10,10,10,.72); border:1.5px solid rgba(255,184,77,.75);
           color:var(--amber); box-shadow:0 8px 24px rgba(0,0,0,.6);
           backdrop-filter:blur(6px); display:flex; align-items:center; justify-content:center; }
  .fsFab svg { width:22px; height:22px; }
  .tile:fullscreen { background:#000; }
  .tile:fullscreen video { object-fit:contain; }
  .tile:fullscreen .label { bottom:16px; }
  .tile:fullscreen .fsFab { top:calc(12px + env(safe-area-inset-top)); }
  .tile { position:relative; background:#050505; overflow:hidden; min-height:0; min-width:0;
          transition:box-shadow .18s; }
  .tile.span2 { grid-column:span 2; }
  .tile.speaking { box-shadow:inset 0 0 0 3px var(--amber); z-index:3; }
  .tile video { position:absolute; inset:0; width:100%; height:100%; object-fit:cover; display:block; }
  .tile.local video { transform:scaleX(-1); }
  .tile.local.rear video { transform:none; }
  .tile.local { order:99; }
  .tile.local.pip, .tile.pip-remote { position:fixed; z-index:15; width:104px; aspect-ratio:3/4;
              overflow:visible;
              inset-inline-end:44px; bottom:calc(200px + env(safe-area-inset-bottom));
              border-radius:18px; border:1.5px solid rgba(255,184,77,.75);
              box-shadow:0 8px 28px rgba(0,0,0,.65);
              touch-action:none; cursor:grab; user-select:none; -webkit-user-select:none;
              container-type:inline-size; }
  .tile.local.pip.dragging, .tile.pip-remote.dragging { cursor:grabbing; }
  /* اسم بیرون از تصویر کوچک، زیر آن و وسط است؛ هیچ‌وقت بریده نمی‌شود */
  .tile.local.pip video, .tile.pip-remote video,
  .tile.local.pip .empty, .tile.pip-remote .empty { border-radius:18px; }
  .tile.local.pip .label, .tile.pip-remote .label { display:flex;
              top:calc(100% + 8px); bottom:auto;
              left:50%; right:auto; transform:translateX(-50%);
              justify-content:center; padding:0; font-size:11.5px;
              max-width:calc(100% + 110px); z-index:5; pointer-events:none; }
  .tile.local.pip .label .flipFab { pointer-events:auto; }
  .tile.local.pip .namePill, .tile.pip-remote .namePill { padding:4px 10px;
              background:rgba(10,10,10,.78); border:1px solid rgba(255,184,77,.35); }
  .pipResize { display:none; position:absolute; z-index:6; top:0; left:0; width:34px; height:34px;
              cursor:nwse-resize; touch-action:none; }
  .pipResize::before { content:""; position:absolute; top:7px; left:7px; width:14px; height:14px;
              border-top:3px solid rgba(255,184,77,.9); border-left:3px solid rgba(255,184,77,.9);
              border-top-left-radius:8px; filter:drop-shadow(0 1px 3px rgba(0,0,0,.8)); }
  .tile.local.pip .pipResize, .tile.pip-remote .pipResize { display:block; }
  .tile.local.pip .empty span, .tile.pip-remote .empty span { width:44px; height:44px; font-size:20px; border-width:2px; }
  .tile.local.expanded { position:fixed; inset:0; z-index:14; }
  .tile .empty { position:absolute; inset:0; z-index:1; display:flex; align-items:center; justify-content:center;
              background:radial-gradient(circle at 50% 42%, #141414, #000 72%); }
  .tile .empty span { width:96px; height:96px; border-radius:50%; border:3px solid var(--amber);
             background:rgba(255,184,77,.08); display:flex; align-items:center; justify-content:center;
             font-size:42px; font-weight:800; color:var(--amber); }
  /* اسم همه‌ی کاشی‌ها پایین کاشی است، نه وسط و نه زیر آواتار؛
     دکمه‌ی چرخش کنار اسم و سمت راست آن می‌نشیند (direction:ltr روی ردیف) */
  .tile .label { position:absolute; z-index:2; bottom:12px; left:50%; transform:translateX(-50%);
                 display:flex; gap:8px; justify-content:center; direction:ltr;
                 align-items:center; font-size:13px; max-width:calc(100% - 16px);
                 white-space:nowrap; }
  .tile .namePill { display:flex; gap:7px; align-items:center; min-width:0;
                 background:rgba(0,0,0,.55); padding:5px 13px; border-radius:999px;
                 direction:rtl; }
  html[lang="en"] .tile .namePill { direction:ltr; }
  .tile .nameText { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; min-width:0; }
  .tile.last-row .label { bottom:calc(104px + env(safe-area-inset-bottom)); }
  /* ردیف اسم کاشی خودی بلندتر است (دکمه‌ی چرخش)؛ پایین‌تر می‌نشیند تا
     قرص اسم با اسم بقیه‌ی ردیف آخر هم‌خط شود */
  .tile.last-row.local:not(.pip) .label { bottom:calc(96px + env(safe-area-inset-bottom)); }
  #grid[data-cols="2"] .tile .label { max-width:calc(100% - 12px); }
  #grid.spotlight .tile .label { bottom:12px; }
  #grid.spotlight .tile.local:not(.spot) .label { bottom:6px; }
  .tile.local.expanded .label { bottom:calc(104px + env(safe-area-inset-bottom));
                 top:auto; max-width:calc(100% - 24px); }
  .dot { width:8px; height:8px; flex:none; border-radius:50%; background:var(--amber); }
  .dot.on { background:#ffb84d; } .dot.off { background:var(--red); }
  .tile .badges { position:absolute; z-index:2; top:calc(66px + env(safe-area-inset-top)); inset-inline-start:12px;
                  display:flex; gap:6px; }
  .tile .badge { background:rgba(0,0,0,.6); border:1px solid rgba(255,184,77,.55); color:var(--amber);
                 border-radius:999px; padding:3px 10px; font-size:11.5px; font-weight:700; }
  .tile .fly { position:absolute; z-index:4; bottom:18%; inset-inline-start:50%; font-size:44px;
               pointer-events:none; animation:flyUp 2.4s ease-out forwards; }
  @keyframes flyUp { 0%{transform:translate(-50%,0) scale(.6);opacity:0}
                     15%{opacity:1} 100%{transform:translate(-50%,-46vh) scale(1.25);opacity:0} }
  #waiting { position:fixed; z-index:14; inset-inline:0; bottom:calc(156px + env(safe-area-inset-bottom));
              display:none; justify-content:center; pointer-events:none; }
  #waiting span { background:rgba(10,10,10,.78); border:1px solid #2a2a2a; border-radius:999px;
              padding:9px 18px; font-size:13.5px; color:#e8e8e8; }
  #toast { position:fixed; z-index:60; inset-inline:0; bottom:calc(172px + env(safe-area-inset-bottom));
              display:flex; justify-content:center; pointer-events:none; padding:0 18px;
              opacity:0; transform:translateY(8px); transition:opacity .25s, transform .25s; }
  #toast.show { opacity:1; transform:none; }
  body.approve-open #toast { bottom:calc(286px + env(safe-area-inset-bottom)); }
  body:has(.sheetWrap:not([hidden])) #toast { bottom:auto;
              top:calc(74px + env(safe-area-inset-top)); }
  #toast span { background:rgba(16,16,16,.92); border:1px solid #333; border-radius:16px;
              padding:11px 18px; font-size:13.5px; line-height:1.8; text-align:center;
              max-width:min(520px, calc(100vw - 124px)); box-shadow:0 10px 32px rgba(0,0,0,.6); }
  #controls { display:none; position:fixed; z-index:25; inset-inline:0;
              bottom:calc(16px + env(safe-area-inset-bottom)); margin:0 auto;
              gap:6px; justify-content:center; align-items:center;
              width:fit-content; max-width:calc(100vw - 16px);
              background:rgba(14,14,14,.85); border:1px solid rgba(255,255,255,.14);
              border-radius:999px; padding:9px 12px; box-shadow:0 12px 36px rgba(0,0,0,.55); }
  #controls button { position:relative; width:54px; height:54px; min-width:48px; min-height:48px; border-radius:50%;
              display:flex; flex-direction:column; align-items:center; justify-content:center; gap:2px;
              background:#1c1c1c; color:var(--foam); padding:0; flex:none; }
  #controls button svg { width:22px; height:22px; flex:none; }
  #controls button small { font-size:9.5px; line-height:1; color:var(--mist); font-weight:600; }
  #controls button .icon-off { display:none; }
  #controls button.off { background:#3a1512; color:#ff8a7a; }
  #controls button.off small { color:#ff8a7a; }
  #controls button.off .icon-on { display:none; }
  #controls button.off .icon-off { display:block; }
  #leaveBtn { background:var(--red) !important; color:#2b0a06 !important; }
  #leaveBtn small { color:#2b0a06 !important; font-weight:800; }
  .unread { position:absolute; top:-2px; inset-inline-end:-2px; min-width:20px; height:20px;
            background:var(--amber); color:var(--amber-ink); border-radius:999px;
            font-size:11px; font-weight:800; display:none; align-items:center; justify-content:center; padding:0 5px; }
  .unread.show { display:flex; }
  .sheetWrap { position:fixed; inset:0; z-index:50; }
  .sheetWrap[hidden] { display:none; }
  .sheetWrap .backdrop { position:absolute; inset:0; background:rgba(0,0,0,.62); }
  .sheetWrap .sheet { position:absolute; inset-inline:0; bottom:0; margin:0 auto;
              width:100%; max-width:430px; background:#0d0d0d;
              border:1px solid var(--line); border-bottom:0;
              border-radius:28px 28px 0 0; padding:10px 22px calc(18px + env(safe-area-inset-bottom));
              box-shadow:0 -14px 44px rgba(0,0,0,.7); text-align:center;
              animation:sheetUp .28s cubic-bezier(.2,.9,.3,1); max-height:92dvh; overflow:auto; }
  @keyframes sheetUp { from { transform:translateY(36px); opacity:.4; } }
  .sheetWrap .handle { width:44px; height:5px; border-radius:99px; background:#333; margin:2px auto 14px; }
  .sheetWrap h3 { margin:0 0 4px; font-size:18px; }
  .sheetWrap .hint { margin:0 0 16px; color:var(--mist); font-size:13.5px; }
  #qrCanvas { background:#fff; border-radius:18px; padding:12px; width:216px; height:216px; image-rendering:pixelated; }
  #shareCode { margin:14px 0 4px; font-size:26px; font-weight:800; letter-spacing:4px; color:var(--amber); direction:ltr;
             font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  .codeLabel { color:var(--mist); font-size:12.5px; margin-bottom:16px; }
  .actions { display:flex; flex-direction:column; gap:9px; }
  .actions button[hidden] { display:none; }
  .actions button { display:flex; align-items:center; justify-content:center; gap:9px;
              width:100%; padding:14px; border-radius:16px; font-size:15px; font-weight:700;
              background:#181818; border:1px solid var(--line); }
  .actions button.amber { background:var(--amber); color:var(--amber-ink); border-color:var(--amber); }
  .actions button.active { border-color:var(--amber); color:var(--amber); background:rgba(255,184,77,.1); }
  .actions button.ghost { background:transparent; border-color:transparent; color:var(--mist); padding:10px; }
  .actions button .st { margin-inline-start:auto; font-size:12.5px; color:var(--mist); font-weight:600; }
  .actions button.active .st { color:var(--amber); }
  #chatSheet .sheet { text-align:start; display:flex; flex-direction:column; height:min(72dvh,560px); }
  /* جهت لیست ثابت است تا جای پیام‌ها در فارسی و انگلیسی یکی باشد:
     پیام خودم همیشه راست، بقیه همیشه چپ */
  #chatList { flex:1 1 auto; min-height:0; overflow-y:auto; display:flex; flex-direction:column;
              gap:8px; padding:6px 2px 16px; direction:ltr; }
  .msg { max-width:82%; background:#181818; border:1px solid var(--line); border-radius:16px;
         padding:8px 13px; align-self:flex-start; text-align:left; }
  .msg.me { align-self:flex-end; background:rgba(255,184,77,.14); border-color:rgba(255,184,77,.45); }
  html[lang="fa"] .msg { text-align:right; }
  .msg .who { font-size:11.5px; color:var(--amber); font-weight:700; margin-bottom:2px; }
  .msg .txt { font-size:14.5px; line-height:1.8; white-space:pre-wrap; word-break:break-word;
              unicode-bidi:plaintext; }
  #chatEmpty { color:var(--mist); text-align:center; margin:auto; font-size:13.5px; line-height:1.9; }
  #chatRow { display:flex; gap:8px; align-items:center; flex:none; padding-top:8px; }
  #chatInput { margin:0; flex:1; min-width:0; }
  #chatSend { background:var(--amber); color:var(--amber-ink); font-weight:800; border-radius:14px;
              padding:14px 20px; flex:none; }
  #reactBar { position:fixed; z-index:45; inset-inline:0; bottom:calc(92px + env(safe-area-inset-bottom));
              display:none; justify-content:center; pointer-events:none; }
  #reactBar.show { display:flex; }
  #reactBar .inner { pointer-events:auto; display:flex; gap:4px; align-items:center;
              background:rgba(14,14,14,.98); border:1px solid rgba(255,255,255,.16);
              border-radius:999px; padding:8px 12px; box-shadow:0 12px 36px rgba(0,0,0,.55); }
  #reactBar button { background:transparent; font-size:26px; padding:6px 8px; border-radius:50%; line-height:1; }
  #reactBar button:active { transform:scale(1.25); }
  #handBtn { font-size:15px !important; font-weight:700; color:var(--foam);
             border:1px solid var(--line) !important; border-radius:999px !important; padding:9px 14px !important; }
  #handBtn.active { color:var(--amber); border-color:var(--amber) !important; background:rgba(255,184,77,.12); }
  #peopleList { display:flex; flex-direction:column; gap:8px; margin-top:6px; text-align:start; }
  .person { display:flex; align-items:center; gap:10px; background:#141414; border:1px solid var(--line);
            border-radius:14px; padding:10px 14px; font-size:14px; }
  .person .nm { flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .person .tag { font-size:11px; color:var(--amber); border:1px solid rgba(255,184,77,.5);
                 border-radius:999px; padding:2px 9px; font-weight:700; }
  .person button { background:#3a1512; color:#ff8a7a; border-radius:999px; padding:7px 14px;
                   font-size:12.5px; font-weight:700; flex:none; }
  .person button.transfer { background:rgba(255,184,77,.1); color:var(--amber);
                   border:1px solid rgba(255,184,77,.5); }
  .stepper { display:flex; align-items:center; justify-content:space-between; gap:10px;
             width:100%; padding:10px 14px; border-radius:16px; background:#181818;
             border:1px solid var(--line); font-size:15px; font-weight:700; }
  .stepper .ctl { display:flex; align-items:center; gap:12px; }
  .stepper .ctl button { width:38px; height:38px; border-radius:50%; padding:0;
             font-size:20px; font-weight:800; background:#232323; color:var(--amber); }
  .stepper .ctl b { min-width:22px; text-align:center; color:var(--amber); font-size:17px; }
  .sectLabel { text-align:start; color:var(--mist); font-size:12.5px; font-weight:700; margin:16px 2px 8px; }
  #e2eeBadge { position:fixed; z-index:21; top:calc(56px + env(safe-area-inset-top));
               inset-inline-start:16px; border-radius:999px; padding:5px 13px;
               font-size:12px; font-weight:800; background:rgba(10,10,10,.78);
               border:1px solid rgba(255,255,255,.2); color:var(--mist); pointer-events:none; }
  #e2eeBadge.on { color:#7be495; border-color:rgba(123,228,149,.6); }
  #e2eeBadge.plain { color:#ff8a7a; border-color:rgba(255,138,122,.65); }
  #e2eeBadge.wait { color:var(--amber); border-color:rgba(255,184,77,.6); }
  #verifyCode { color:var(--mist); font-size:12.5px; margin-top:10px; direction:ltr; }
  /* نشان مصرف ماه: همیشه بالای صفحه، فقط برای میزبان */
  #usageBadge { position:fixed; z-index:21; top:calc(98px + env(safe-area-inset-top));
               inset-inline-start:16px; max-width:min(80vw, 330px); border-radius:16px;
               padding:7px 12px 9px; padding-inline-end:40px; font-size:12px;
               font-weight:700; line-height:1.7;
               background:rgba(10,10,10,.78); border:1px solid rgba(255,184,77,.55);
               color:var(--foam); backdrop-filter:blur(6px); }
  #usageBadge .uHide { position:absolute; top:5px; inset-inline-end:5px; width:28px;
               height:28px; border-radius:50%; padding:6px; background:transparent;
               color:var(--mist); display:flex; align-items:center; justify-content:center; }
  #usageBadge .uHide svg { width:100%; height:100%; }
  #usageBadge .uHide:active { background:rgba(255,255,255,.14); color:var(--foam); }
  #usageBadge[hidden] { display:none; }
  #usageBadge .uTitle { color:var(--amber); font-weight:800; }
  #usageBadge .uDetail { color:var(--mist); font-weight:600; font-size:11.5px; }
  #usageBadge .uBar { height:5px; border-radius:999px; background:rgba(255,255,255,.16);
               margin-top:5px; overflow:hidden; }
  #usageBadge .uFill { height:100%; width:0; border-radius:999px; background:var(--amber); }
  #usageBadge.warn { border-color:rgba(255,107,94,.8); }
  #usageBadge.warn .uTitle { color:#ff8a7a; }
  #usageBadge.warn .uFill { background:var(--red); }
  #approveCard { position:fixed; z-index:55; inset-inline:16px;
                 bottom:calc(96px + env(safe-area-inset-bottom));
                 max-width:430px; margin:0 auto; background:#141414;
                 border:1.5px solid var(--amber); border-radius:22px;
                 padding:16px 18px; box-shadow:0 16px 44px rgba(0,0,0,.75);
                 animation:sheetUp .28s cubic-bezier(.2,.9,.3,1); }
  #approveCard[hidden] { display:none; }
  #approveCard .who { font-size:16px; font-weight:800; margin-bottom:4px; }
  #approveCard .sub { color:var(--mist); font-size:13px; line-height:1.8; margin-bottom:12px; }
  #approveCard .row { display:flex; gap:9px; }
  #approveCard button { flex:1; padding:14px; border-radius:16px; font-size:15px; font-weight:800; }
  #approveYes { background:var(--amber); color:var(--amber-ink); }
  #approveNo { background:#3a1512; color:#ff8a7a; }
  .spinner { width:44px; height:44px; margin:6px auto 14px; border-radius:50%;
             border:4px solid rgba(255,184,77,.25); border-top-color:var(--amber);
             animation:spin 0.9s linear infinite; }
  @keyframes spin { to { transform:rotate(360deg); } }
  /* چت شناور پایین-راست هنگام اشتراک صفحه */
  #floatChat { position:fixed; z-index:40; right:12px;
               bottom:calc(96px + env(safe-area-inset-bottom));
               width:min(330px, 74vw); display:none; flex-direction:column;
               background:rgba(10,10,10,.88); border:1px solid rgba(255,184,77,.45);
               border-radius:18px; box-shadow:0 14px 40px rgba(0,0,0,.65);
               backdrop-filter:blur(8px); overflow:hidden; text-align:start; }
  #floatChat.show { display:flex; }
  #floatChat .fcHead { display:flex; align-items:center; gap:8px; padding:9px 12px;
               font-size:13px; font-weight:800; color:var(--amber);
               border-bottom:1px solid rgba(255,255,255,.1); }
  #floatChat .fcHead button { margin-inline-start:auto; background:transparent;
               color:var(--mist); font-size:16px; padding:2px 8px; border-radius:8px; }
  #floatList { max-height:34dvh; overflow-y:auto; display:flex; flex-direction:column;
               gap:6px; padding:9px 10px; direction:ltr; }
  #floatChat.min #floatList, #floatChat.min #floatRow { display:none; }
  #floatList .msg { max-width:92%; padding:6px 10px; }
  #floatList .msg .txt { font-size:13px; line-height:1.65; }
  #floatRow { display:flex; gap:7px; padding:8px 10px 10px; }
  #floatInput { margin:0; flex:1; min-width:0; padding:10px 12px; font-size:14px; }
  #floatSend { background:var(--amber); color:var(--amber-ink); font-weight:800;
               border-radius:12px; padding:10px 14px; flex:none; }
  /* کلاس: نظرسنجی، پرسش‌وپاسخ، یادداشت، تخته */
  #classSheet .sheet { text-align:start; }
  #classSheet.boardMode .sheet { max-width:min(1180px,97vw); max-height:96dvh;
               padding-inline:14px; }
  .classTabs { display:flex; gap:6px; margin:10px 0 14px; flex-wrap:wrap; }
  .classTabs button { flex:1; min-width:70px; padding:10px 6px; border-radius:12px;
               background:#181818; border:1px solid var(--line); font-size:13.5px;
               font-weight:700; color:var(--mist); }
  .classTabs button.active { color:var(--amber); border-color:var(--amber);
               background:rgba(255,184,77,.1); }
  .classPane[hidden] { display:none; }
  .classPane input, .classPane textarea { width:100%; margin:0 0 9px; text-align:start; }
  .classPane textarea { min-height:74px; resize:vertical; font-family:inherit;
               background:#141414; border:1px solid var(--line); border-radius:14px;
               padding:12px 14px; color:var(--foam); font-size:15px; line-height:1.8; }
  .pollOpt { position:relative; width:100%; text-align:start; padding:12px 14px;
               border-radius:14px; background:#181818; border:1px solid var(--line);
               margin-bottom:8px; overflow:hidden; font-size:15px; font-weight:600; }
  .pollOpt .bar { position:absolute; inset:0; width:0; background:rgba(255,184,77,.16); }
  .pollOpt .row { position:relative; display:flex; justify-content:space-between; gap:10px; }
  .pollOpt.mine { border-color:var(--amber); color:var(--amber); }
  .pollQ { font-size:16px; font-weight:800; margin:4px 0 12px; line-height:1.8; }
  .qaItem { background:#141414; border:1px solid var(--line); border-radius:14px;
               padding:10px 14px; margin-bottom:8px; }
  .qaItem .who { font-size:11.5px; color:var(--amber); font-weight:700; }
  .qaItem .txt { font-size:14.5px; line-height:1.8; white-space:pre-wrap;
               word-break:break-word; unicode-bidi:plaintext; }
  .qaItem .row { display:flex; gap:7px; margin-top:8px; }
  .qaItem .row button { border-radius:999px; padding:6px 13px; font-size:12.5px;
               font-weight:700; background:rgba(255,184,77,.1); color:var(--amber);
               border:1px solid rgba(255,184,77,.5); }
  .qaItem.answered { opacity:.65; }
  .statusRow { display:flex; gap:6px; flex-wrap:wrap; margin:4px 0 6px; }
  .statusRow button { flex:1; min-width:62px; padding:10px 4px; border-radius:12px;
               background:#181818; border:1px solid var(--line); font-size:12.5px;
               font-weight:700; color:var(--mist); }
  .statusRow button.active { color:var(--amber); border-color:var(--amber);
               background:rgba(255,184,77,.12); }
  #boardCanvas { width:100%; aspect-ratio:16/9; max-height:68dvh; background:#101010;
               border:1px solid var(--line); border-radius:16px; touch-action:none;
               display:block; }
  .boardTools { display:flex; gap:7px; align-items:center; margin:10px 0; flex-wrap:wrap; }
  .boardTools .swatch { width:32px; height:32px; border-radius:50%; padding:0;
               border:2px solid transparent; }
  .boardTools .swatch.active { border-color:#fff; }
  /* موبایل و آیفون: بدون زوم خودکار سفری، دکمه‌های لمسی بزرگ، تخته‌ی بلند در حالت عمودی */
  input, textarea, select { font-size:16px; }
  body { -webkit-text-size-adjust:100%; overscroll-behavior:none; }
  .sheetWrap .sheet { -webkit-overflow-scrolling:touch; }
  @media (max-width:480px) {
    #controls { gap:4px; padding:8px 10px; max-width:calc(100vw - 10px); }
    #controls button { width:48px; height:48px; }
    #floatChat { width:min(330px,86vw); right:8px; }
    #chatSheet .sheet { height:min(80dvh,560px); }
    .sheetWrap .sheet { padding-inline:16px; }
    #classSheet.boardMode .sheet { padding-inline:10px; }
    .classTabs button, .statusRow button { min-height:46px; }
    .boardTools .swatch { width:40px; height:40px; }
    .boardTools button.tool { min-height:44px; padding:10px 16px; }
  }
  @media (max-width:480px) and (orientation:portrait) {
    #boardCanvas { aspect-ratio:3/4; max-height:62dvh; }
  }
  .boardTools button.tool { border-radius:999px; padding:8px 14px; font-size:13px;
               font-weight:700; background:#181818; border:1px solid var(--line);
               color:var(--foam); }
  .person { flex-wrap:wrap; }
  .person button.presenterBtn { background:rgba(123,228,149,.12); color:#7be495;
               border:1px solid rgba(123,228,149,.5); }

  /* اتاق بو: روز و شب */
  body, #joinBox, #grid { background:
    radial-gradient(circle at 18% 22%, var(--dot) 0 7px, transparent 8px),
    radial-gradient(circle at 82% 16%, var(--dot2) 0 6px, transparent 7px),
    radial-gradient(circle at 68% 78%, var(--dot) 0 8px, transparent 9px),
    radial-gradient(circle at 26% 84%, var(--dot2) 0 5px, transparent 6px),
    linear-gradient(160deg, var(--bg) 0%, var(--bg2) 100%); }
  header { background:linear-gradient(to bottom, color-mix(in srgb, var(--bg) 72%, transparent), transparent); }
  header h1 { text-shadow:none; color:var(--foam); }
  .mark i { border-color:var(--amber); }
  .mark i:nth-child(2) { border-color:var(--teal); }
  .mark i:nth-child(3) { background:var(--amber); }
  #langBtn, #themeBtn { background:var(--chip); border:1px solid var(--line); color:var(--foam);
             border-radius:999px; padding:7px 14px; font-size:13px; font-weight:700; flex:none; }
  #themeBtn { margin-inline-start:auto; padding:7px 11px; font-size:15px; line-height:1; pointer-events:auto; }
  #langBtn { margin-inline-start:0; }
  body.incall #themeBtn { margin-inline-start:0; }
  .sheetWrap .sheet { background:var(--surface); color:var(--foam); }
  .sheetWrap .handle { background:var(--line); }
  #controls { background:var(--chip); border-color:var(--line); }
  #controls button { background:var(--surface2); color:var(--foam); }
  #controls button.off { background:color-mix(in srgb, var(--red) 22%, var(--surface)); color:var(--red); }
  #controls button.off small { color:var(--red); }
  .tile { background:var(--tile); }
  .actions button, .classTabs button, .statusRow button, .boardTools button.tool,
  .person, .msg { background:var(--surface2); color:var(--foam); border-color:var(--line); }
  .msg.me { background:color-mix(in srgb, var(--amber) 22%, var(--surface));
            border-color:color-mix(in srgb, var(--amber) 55%, transparent); }
  .classTabs button.active, .statusRow button.active, .actions button.active {
            color:var(--amber); border-color:var(--amber);
            background:color-mix(in srgb, var(--amber) 16%, var(--surface)); }
  input, textarea, select { background:var(--input); color:var(--foam); border-color:var(--line); }
  #floatChat { background:var(--chip); border-color:color-mix(in srgb, var(--amber) 55%, transparent); }
  #toast span, #waiting span { background:var(--surface); color:var(--foam); border-color:var(--line); }
  #lobbyToggles button, #roomHint .chip, #lobbySettingsBtn, #codeJoinBtn { background:var(--chip); color:var(--foam);
            border-color:var(--line); }
  #lobbyToggles button.active { color:var(--amber); border-color:var(--amber);
            background:color-mix(in srgb, var(--amber) 18%, var(--surface)); }
  .dot.on { background:var(--teal); }
  .tile .badge { border-color:color-mix(in srgb, var(--amber) 55%, transparent); color:#ffd7e6; }
  #boardCanvas { border-color:var(--line); }
  html[data-theme="day"] #previewWrap { background:var(--bg2); }
  #previewWrap { background:transparent; }
  #joinBox::after { background:linear-gradient(to top,
    color-mix(in srgb, var(--bg) 82%, transparent), transparent); }
  #previewEmpty { background:color-mix(in srgb, var(--amber) 14%, var(--surface));
            border-color:color-mix(in srgb, var(--amber) 65%, transparent); color:var(--amber); }
  html[data-theme="day"] .sheetWrap .backdrop { background:rgba(58,43,92,.45); }
  /* خز سالیوان روی منوها: فیروزه‌ای با لکه‌های بنفش */
  .sheetWrap .sheet, #controls, #floatChat, #reactBar .inner, #approveCard {
    background:
      radial-gradient(ellipse 46px 30px at 12% 18%, var(--spot) 0 60%, transparent 62%),
      radial-gradient(ellipse 60px 38px at 84% 12%, var(--spot) 0 60%, transparent 62%),
      radial-gradient(ellipse 52px 34px at 70% 82%, var(--spot) 0 60%, transparent 62%),
      radial-gradient(ellipse 38px 26px at 24% 88%, var(--spot) 0 60%, transparent 62%),
      radial-gradient(ellipse 30px 20px at 48% 46%, var(--spot) 0 60%, transparent 62%),
      repeating-linear-gradient(96deg, var(--furline) 0 1px, transparent 1px 5px),
      repeating-linear-gradient(84deg, rgba(0,0,0,.05) 0 1px, transparent 1px 7px),
      linear-gradient(155deg, var(--fur1), var(--fur2));
  }
  html[data-theme="night"] .sheetWrap .sheet,
  html[data-theme="night"] #controls,
  html[data-theme="night"] #floatChat { color:#f2fbfa; }
  html[data-theme="night"] .sheetWrap .sheet .hint { color:#cfeeea; }
  /* صحنه‌ی درِ بو در صفحه‌ی ورود */
  #doorScene { position:absolute; top:0; inset-inline:0; width:100%;
    height:calc(100% - 210px); object-fit:cover; object-position:center 38%; }
  html[data-theme="day"] #doorScene { filter:brightness(1.28) saturate(.82); }
  #stars { position:absolute; inset:0; pointer-events:none; opacity:0;
    transition:opacity 1s; z-index:1;
    background:
      radial-gradient(3px 3px at 8% 12%, #fff 50%, transparent 51%),
      radial-gradient(2.6px 2.6px at 22% 30%, #ffe9f4 50%, transparent 51%),
      radial-gradient(3.4px 3.4px at 38% 8%, #fff 50%, transparent 51%),
      radial-gradient(2.4px 2.4px at 55% 22%, #d9f6ff 50%, transparent 51%),
      radial-gradient(3px 3px at 68% 10%, #fff 50%, transparent 51%),
      radial-gradient(2.8px 2.8px at 82% 28%, #ffe9f4 50%, transparent 51%),
      radial-gradient(3.6px 3.6px at 93% 14%, #fff 50%, transparent 51%),
      radial-gradient(2.4px 2.4px at 15% 48%, #fff 50%, transparent 51%),
      radial-gradient(2.8px 2.8px at 88% 46%, #d9f6ff 50%, transparent 51%),
      radial-gradient(2.2px 2.2px at 47% 38%, #fff 50%, transparent 51%);
    animation:twinkle 2.8s ease-in-out infinite alternate; }
  html[data-theme="night"] #stars { opacity:1; filter:drop-shadow(0 0 4px #fff); }
  @keyframes twinkle { from { filter:brightness(.75); } to { filter:brightness(1.3); } }
  #doorTint { position:absolute; pointer-events:none; z-index:2; display:none;
    border-radius:6px; mix-blend-mode:color; opacity:.72; }
  #doorLight { position:absolute; pointer-events:none; z-index:2; opacity:0;
    border-radius:6px; transition:opacity .45s;
    background:radial-gradient(ellipse at center, #fff8e0 0%, #ffe9a8 55%, rgba(255,220,140,.25) 100%);
    box-shadow:0 0 90px 34px rgba(255,232,170,.75); }
  #doorPanel { position:absolute; pointer-events:none; z-index:3; opacity:0;
    border-radius:6px; transform-origin:left center;
    background:linear-gradient(100deg,#fff0f6,#ffd9ea 60%,#f6b8d0);
    border:3px solid #e58bb2;
    transition:transform .85s cubic-bezier(.3,.7,.3,1), opacity .2s; }
  #joinBox.opening #doorPanel { opacity:1; transform:perspective(700px) rotateY(-74deg); }
  #joinBox.opening #doorLight { opacity:1; }
  #doorSwatches button { width:34px; height:34px; border-radius:50%; padding:0;
    border:2px solid rgba(0,0,0,.18); }
  #doorSwatches button.active { border-color:var(--foam); box-shadow:0 0 0 2px var(--amber); }
  #laughMeter { position:fixed; z-index:22; inset-inline-start:14px;
    top:calc(168px + env(safe-area-inset-top)); width:34px; height:118px;
    border-radius:17px; border:2px solid #c99700; overflow:hidden;
    background:rgba(20,20,20,.55); backdrop-filter:blur(4px); }
  #laughMeter span { position:absolute; inset-inline:0; bottom:4px;
    text-align:center; font-size:17px; }
  #laughFill { position:absolute; inset-inline:0; bottom:0; height:0%;
    background:linear-gradient(to top,#f5c518,#ffe066);
    transition:height .4s ease; }
  .confetti { position:fixed; z-index:60; top:-14px; width:9px; height:14px;
    pointer-events:none; animation:confFall 2.4s ease-in forwards; }
  @keyframes confFall { to { transform:translateY(105dvh) rotate(720deg); opacity:.85; } }
  #joinBox { background:var(--wall); }
  #joinBox::after { display:none; }
  #previewWrap { inset:auto; top:calc(66px + env(safe-area-inset-top));
    inset-inline-start:14px; width:min(230px,50vw); aspect-ratio:4/3;
    border-radius:18px; border:3px solid #8b98a6;
    box-shadow:0 14px 34px rgba(0,0,0,.45); z-index:3; }
  #previewEmpty span { width:72px; height:72px; font-size:34px; }
  #lobbyBar { background:var(--chip); backdrop-filter:blur(10px);
    border:1px solid var(--line); border-radius:26px; padding:14px;
    box-shadow:0 18px 44px rgba(0,0,0,.35); }
  @media (max-width:480px) {
    #previewWrap { width:min(168px,44vw); top:calc(60px + env(safe-area-inset-top)); }
  }
  .stepper, .toggleRow { background:var(--surface2); color:var(--foam); border-color:var(--line); }
  html[data-theme="day"] .sheetWrap .sheet .hint { color:#5c4a8a; }
  html[data-theme="day"] .sheetWrap .sheet .st { color:#5c4a8a; }

</style>
</head>
<body>
<header>
  <div class="mark" aria-hidden="true"><svg viewBox="0 0 38 38"><rect width="38" height="38" rx="5" fill="#241a45"/><rect x="10" y="4" width="18" height="30" rx="3" fill="#ff8fb8"/><rect x="13.5" y="7.5" width="11" height="23" rx="2" fill="#5ec8d8"/><circle cx="24.5" cy="19" r="1.8" fill="#fff3f8"/><path d="M17.5 11a3.2 3.2 0 1 0 3 4.6 2.6 2.6 0 1 1-3-4.6z" fill="#fff3f8"/></svg></div>
  <h1><span data-i18n="appName">بو</span><small data-i18n="tagline">اتاق تماس و کلاس گروهی خودمون</small></h1>
  <span id="status">آماده‌ای؟</span>
  <button id="themeBtn" type="button" aria-label="Day / night">🌙</button>
  <button id="langBtn" type="button" aria-label="Language">EN</button>
</header>
<main>
  <section id="joinBox">
    <img id="doorScene" src="/door.webp?v=1" alt="" aria-hidden="true">
    <div id="stars" aria-hidden="true"></div>
    <div id="doorTint" aria-hidden="true"></div>
    <div id="doorLight" aria-hidden="true"></div>
    <div id="doorPanel" aria-hidden="true"></div>
    
    <div id="previewWrap"><video id="preview" autoplay playsinline muted></video>
      <div id="previewEmpty"><span id="previewAvatar">؟</span></div></div>

    <div id="lobbyBar">
<button type="button" id="lobbyFlipBtn" class="flipFab" data-i18n-aria="flipCam" aria-label="چرخوندن دوربین"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/><circle cx="12" cy="12" r="3"/></svg></button>
      <div id="lobbyToggles">
        <button type="button" id="lobbyMic"><span data-i18n="mic">میکروفون</span><span class="st" id="lobbyMicState"></span></button>
        <button type="button" id="lobbyCam"><span data-i18n="camera">دوربین</span><span class="st" id="lobbyCamState"></span></button>
      </div>
      <input id="name" data-i18n-ph="namePh" placeholder="اسمت" maxlength="24" autocomplete="name">
      <button class="primary" id="joinBtn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m22 8-6 4 6 4V8Z"/><rect x="2" y="6" width="14" height="12" rx="2"/></svg><span data-i18n="joinBtn">ورود به اتاق</span></button>
      <p id="roomHint"><button type="button" id="lobbySettingsBtn"><span data-i18n="roomSettings">تنظیمات اتاق</span></button></p>
      <div id="joinByCode">
        <input id="codeInput" data-i18n-ph="codePh" placeholder="کد اتاق یا لینک دعوت" maxlength="300" autocomplete="off" autocapitalize="characters" spellcheck="false" dir="ltr">
        <button type="button" id="codeJoinBtn"><span data-i18n="joinByCode">ورود با کد</span></button>
      </div>
      <p id="codeError" role="alert" hidden></p>
    </div>
  </section>
  <section id="grid" hidden></section>
</main>
<div id="controls">
  <button id="micBtn" data-i18n-aria="mic" aria-label="میکروفون"><svg class="icon-on" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" x2="12" y1="19" y2="22"/></svg><svg class="icon-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="2" x2="22" y1="2" y2="22"/><path d="M18.89 13.23A7.12 7.12 0 0 0 19 12v-2"/><path d="M5 10v2a7 7 0 0 0 12 5"/><path d="M15 9.34V5a3 3 0 0 0-5.68-1.33"/><path d="M9 9v3a3 3 0 0 0 5.12 2.12"/><line x1="12" x2="12" y1="19" y2="22"/></svg><small data-i18n="micShort">صدا</small></button>
  <button id="camBtn" data-i18n-aria="camera" aria-label="دوربین"><svg class="icon-on" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m22 8-6 4 6 4V8Z"/><rect x="2" y="6" width="14" height="12" rx="2"/></svg><svg class="icon-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.66 6H14a2 2 0 0 1 2 2v2.34l1 1L22 8v8"/><path d="M16 16a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h2l10 10Z"/><line x1="2" x2="22" y1="2" y2="22"/></svg><small data-i18n="camShort">دوربین</small></button>
  <button id="chatBtn" data-i18n-aria="chat" aria-label="چت"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg><small data-i18n="chatShort">چت</small><span class="unread" id="chatUnread"></span></button>
  <button id="reactBtn" data-i18n-aria="reactions" aria-label="واکنش"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" x2="9.01" y1="9" y2="9"/><line x1="15" x2="15.01" y1="9" y2="9"/></svg><small data-i18n="reactShort">واکنش</small></button>
  <button id="moreBtn" data-i18n-aria="more" aria-label="بیشتر"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="19" cy="12" r="2"/></svg><small data-i18n="moreShort">بیشتر</small></button>
  <button id="leaveBtn" data-i18n-aria="leave" aria-label="قطع تماس"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.127.96.361 1.903.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.907.339 1.85.573 2.81.7A2 2 0 0 1 22 16.92z"/><line x1="2" x2="22" y1="2" y2="22"/></svg><small data-i18n="leaveShort">قطع</small></button>
</div>
<div id="reactBar"><div class="inner">
  <button type="button" data-emoji="❤️" aria-label="love">❤️</button>
  <button type="button" data-emoji="👍" aria-label="like">👍</button>
  <button type="button" data-emoji="👏" aria-label="clap">👏</button>
  <button type="button" data-emoji="😂" aria-label="laugh">😂</button>
  <button type="button" data-emoji="🎉" aria-label="party">🎉</button>
  <button type="button" id="handBtn">✋ <span data-i18n="raiseHand">دست</span></button>
</div></div>
<div id="e2eeBadge" hidden></div>
<div id="usageBadge" hidden role="status"></div>
<div id="laughMeter" hidden aria-hidden="true"><div id="laughFill"></div><span>😂</span></div>
<div id="waiting"><span data-i18n="waiting">منتظر بقیه‌ایم؛ لینک اتاق رو بفرست</span></div>
<div id="toast" role="status"><span></span></div>
<div id="shareSheet" class="sheetWrap" hidden>
  <div class="backdrop" id="shareBackdrop"></div>
  <div class="sheet" role="dialog" aria-modal="true" data-i18n-aria="shareTitle" aria-label="دعوت به اتاق">
    <div class="handle"></div>
    <h3 data-i18n="shareTitle">دعوت به اتاق</h3>
    <p class="hint" data-i18n="shareHint">کیو‌آر رو اسکن کنن، یا لینک و کد رو بفرست</p>
    <canvas id="qrCanvas" width="216" height="216"></canvas>
    <div id="shareCode"></div>
    <div class="codeLabel" data-i18n="roomCode">کد اتاق</div>
    <div class="actions">
      <button id="nativeShareBtn" class="amber" hidden><span data-i18n="nativeShare">اشتراک‌گذاری</span></button>
      <button id="copyLinkBtn"><span data-i18n="copyLink">کپی لینک</span></button>
      <button id="copyCodeBtn"><span data-i18n="copyCode">کپی کد اتاق</span></button>
      <button id="closeShareBtn" class="ghost"><span data-i18n="close">بستن</span></button>
    </div>
  </div>
</div>
<div id="chatSheet" class="sheetWrap" hidden>
  <div class="backdrop" id="chatBackdrop"></div>
  <div class="sheet" role="dialog" aria-modal="true" data-i18n-aria="chat" aria-label="چت">
    <div class="handle"></div>
    <h3 data-i18n="chat">چت</h3>
    <div id="chatList"><div id="chatEmpty" data-i18n="chatEmpty">هنوز پیامی نیست؛ اولین پیام رو تو بفرست.</div></div>
    <div id="chatRow">
      <input id="chatInput" data-i18n-ph="chatPh" placeholder="پیامت رو بنویس…" maxlength="500" autocomplete="off">
      <button id="chatSend" data-i18n="send">بفرست</button>
    </div>
  </div>
</div>
<div id="floatChat" aria-label="chat">
  <div class="fcHead"><span data-i18n="chat">چت</span>
    <button type="button" id="floatMin" aria-label="minimize">–</button>
    <button type="button" id="floatClose" aria-label="close">✕</button>
  </div>
  <div id="floatList"></div>
  <div id="floatRow">
    <input id="floatInput" data-i18n-ph="chatPh" placeholder="پیامت رو بنویس…" maxlength="500" autocomplete="off">
    <button id="floatSend" data-i18n="send">بفرست</button>
  </div>
</div>
<div id="classSheet" class="sheetWrap" hidden>
  <div class="backdrop" id="classBackdrop"></div>
  <div class="sheet" role="dialog" aria-modal="true" data-i18n-aria="classroom" aria-label="کلاس">
    <div class="handle"></div>
    <h3 data-i18n="classroom">کلاس</h3>
    <div class="sectLabel" data-i18n="statusLabel">وضعیت من</div>
    <div class="statusRow" id="statusRow">
      <button type="button" data-status="agree">👍 <span data-i18n="stAgree">موافقم</span></button>
      <button type="button" data-status="disagree">👎 <span data-i18n="stDisagree">مخالفم</span></button>
      <button type="button" data-status="faster">⏩ <span data-i18n="stFaster">سریع‌تر</span></button>
      <button type="button" data-status="slower">🐢 <span data-i18n="stSlower">آهسته‌تر</span></button>
      <button type="button" data-status="away">🚶 <span data-i18n="stAway">نیستم</span></button>
    </div>
    <div class="classTabs" id="classTabs">
      <button type="button" data-pane="poll" class="active"><span data-i18n="poll">نظرسنجی</span></button>
      <button type="button" data-pane="qa"><span data-i18n="qa">پرسش‌وپاسخ</span></button>
      <button type="button" data-pane="notes"><span data-i18n="notes">یادداشت</span></button>
      <button type="button" data-pane="board"><span data-i18n="whiteboard">تخته</span></button>
    </div>
    <div class="classPane" id="pane-poll">
      <div id="pollView"></div>
      <div id="pollCreate" hidden>
        <div class="sectLabel" data-i18n="pollNew">نظرسنجی تازه</div>
        <input id="pollQuestion" data-i18n-ph="pollQuestionPh" placeholder="پرسش نظرسنجی" maxlength="200" autocomplete="off">
        <textarea id="pollOptions" data-i18n-ph="pollOptionsPh" placeholder="هر گزینه در یک خط" rows="4"></textarea>
        <div class="actions"><button id="pollStartBtn" class="amber"><span data-i18n="pollStart">شروع نظرسنجی</span></button></div>
      </div>
    </div>
    <div class="classPane" id="pane-qa" hidden>
      <div id="qaList"></div>
      <div id="chatRow" style="padding-top:4px">
        <input id="qaInput" data-i18n-ph="qaPh" placeholder="پرسشت رو بنویس…" maxlength="500" autocomplete="off">
        <button id="qaSend" data-i18n="send">بفرست</button>
      </div>
    </div>
    <div class="classPane" id="pane-notes" hidden>
      <textarea id="notesText" data-i18n-ph="notesPh" placeholder="یادداشت مشترک کلاس…" rows="8" maxlength="4000"></textarea>
      <p class="hint" id="notesHint"></p>
    </div>
    <div class="classPane" id="pane-board" hidden>
      <canvas id="boardCanvas" width="1600" height="900"></canvas>
      <div class="boardTools" id="boardTools">
        <button type="button" class="tool" id="boardShowBtn" hidden><span data-i18n="boardShow">نمایش به همه</span></button>
        <button type="button" class="tool" id="boardClearBtn" hidden><span data-i18n="boardClear">پاک کردن تخته</span></button>
      </div>
    </div>
    <div class="actions" style="margin-top:12px">
      <button id="closeClassBtn" class="ghost"><span data-i18n="close">بستن</span></button>
    </div>
  </div>
</div>
<div id="moreSheet" class="sheetWrap" hidden>
  <div class="backdrop" id="moreBackdrop"></div>
  <div class="sheet" role="dialog" aria-modal="true" data-i18n-aria="more" aria-label="بیشتر">
    <div class="handle"></div>
    <h3 data-i18n="more">بیشتر</h3>
    <p class="hint" id="moreHint"></p>
    <div class="actions">
      <button id="shareBtn"><span data-i18n="share">لینک اتاق</span></button>
      <button id="screenBtn"><span data-i18n="screenShare">اشتراک صفحه</span><span class="st" id="screenState"></span></button>
      <button id="classBtn"><span data-i18n="classroom">کلاس</span><span class="st" data-i18n="classroomHint">نظرسنجی · پرسش · تخته</span></button>
      <button id="muteAllBtn" hidden><span data-i18n="muteAll">بی‌صدا کردن همه</span></button>
      <button id="audioOnlyBtn"><span data-i18n="audioOnly">فقط صدا (کم‌مصرف)</span><span class="st" id="audioOnlyState"></span></button>
      <button id="usageToggleBtn" hidden><span data-i18n="usageBadgeLabel">نشان مصرف</span><span class="st" id="usageToggleState"></span></button>
      <button id="lockBtn" hidden><span data-i18n="lockRoom">قفل اتاق</span><span class="st" id="lockState"></span></button>
      <button id="hostSettingsBtn" hidden><span data-i18n="roomSettings">تنظیمات اتاق</span><span class="st" id="hostSettingsState"></span></button>
    </div>
    <div class="sectLabel" data-i18n="people">شرکت‌کننده‌ها</div>
    <div id="peopleList"></div>
    <div id="verifyCode"></div>
    <div class="actions" style="margin-top:14px">
      <button id="closeMoreBtn" class="ghost"><span data-i18n="close">بستن</span></button>
    </div>
  </div>
</div>
<div id="settingsSheet" class="sheetWrap" hidden>
  <div class="backdrop" id="settingsBackdrop"></div>
  <div class="sheet" role="dialog" aria-modal="true" data-i18n-aria="roomSettings" aria-label="تنظیمات اتاق">
    <div class="handle"></div>
    <h3 data-i18n="roomSettings">تنظیمات اتاق</h3>
    <p class="hint" id="settingsHint"></p>
    <div class="actions">
      <button id="setLockBtn"><span data-i18n="lockRoom">قفل اتاق</span><span class="st" id="setLockState"></span></button>
      <button id="setChatBtn"><span data-i18n="chatSetting">چت</span><span class="st" id="setChatState"></span></button>
      <button id="setE2eeBtn"><span data-i18n="e2eeSetting">رمزنگاری سرتاسری</span><span class="st" id="setE2eeState"></span></button>
      <input id="roomPasswordInput" type="password" data-i18n-ph="roomPasswordPh"
             placeholder="رمز اتاق (اختیاری)" maxlength="64" autocomplete="off">
      <div class="stepper" id="roomTypeRow"><span data-i18n="roomType">نوع اتاق</span>
        <span class="ctl">
          <button type="button" id="typePrivate" style="width:auto;border-radius:999px;padding:8px 14px;font-size:13px"></button>
          <button type="button" id="typePublic" style="width:auto;border-radius:999px;padding:8px 14px;font-size:13px"></button>
        </span>
      </div>
      <div class="stepper"><span data-i18n="maxPeople">حداکثر نفرات</span>
        <span class="ctl"><button type="button" id="maxMinus" aria-label="-">−</button><b id="maxVal">8</b><button type="button" id="maxPlus" aria-label="+">+</button></span>
      </div>
      <div class="stepper"><span data-i18n="doorColor">رنگ در</span>
        <span class="ctl" id="doorSwatches">
          <button type="button" data-door="pink" style="background:#ff8fb8" aria-label="pink"></button>
          <button type="button" data-door="mint" style="background:#7be4c3" aria-label="mint"></button>
          <button type="button" data-door="sky" style="background:#7ec8f7" aria-label="sky"></button>
          <button type="button" data-door="lavender" style="background:#b79ced" aria-label="lavender"></button>
          <button type="button" data-door="peach" style="background:#ffb27a" aria-label="peach"></button>
          <button type="button" data-door="lemon" style="background:#ffe066" aria-label="lemon"></button>
        </span>
      </div>
      <button id="closeSettingsBtn" class="ghost"><span data-i18n="close">بستن</span></button>
    </div>
  </div>
</div>
<div id="approveCard" hidden role="alertdialog" aria-live="assertive">
  <div class="who" id="approveWho"></div>
  <div class="sub" id="approveSub"></div>
  <div class="row">
    <button type="button" id="approveYes"><span data-i18n="approveYes">تأیید و ورود</span></button>
    <button type="button" id="approveNo"><span data-i18n="approveNo">رد</span></button>
  </div>
</div>
<div id="passwordSheet" class="sheetWrap" hidden>
  <div class="backdrop"></div>
  <div class="sheet" role="alertdialog" aria-modal="true" data-i18n-aria="passwordTitle" aria-label="رمز اتاق">
    <div class="handle"></div>
    <h3 data-i18n="passwordTitle">🔑 این اتاق رمز داره</h3>
    <p class="hint" id="passwordHint"></p>
    <input id="passwordInput" type="password" data-i18n-ph="passwordPh"
           placeholder="رمز اتاق" maxlength="64" autocomplete="off">
    <div class="actions" style="margin-top:12px">
      <button id="passwordGo" class="amber"><span data-i18n="passwordGo">ورود با رمز</span></button>
      <button id="passwordCancel" class="ghost"><span data-i18n="pendingCancel">لغو و برگشت</span></button>
    </div>
  </div>
</div>
<div id="pendingSheet" class="sheetWrap" hidden>
  <div class="backdrop"></div>
  <div class="sheet" role="alertdialog" aria-modal="true" data-i18n-aria="pendingTitle" aria-label="منتظر تأیید میزبان">
    <div class="handle"></div>
    <div class="spinner" aria-hidden="true"></div>
    <h3 data-i18n="pendingTitle">منتظر تأیید میزبانیم…</h3>
    <p class="hint" id="pendingText"></p>
    <div class="actions">
      <button id="pendingCancel" class="ghost"><span data-i18n="pendingCancel">لغو و برگشت</span></button>
    </div>
  </div>
</div>
<div id="e2eeWarnSheet" class="sheetWrap" hidden>
  <div class="backdrop"></div>
  <div class="sheet" role="alertdialog" aria-modal="true" data-i18n-aria="e2eeWarnTitle" aria-label="هشدار رمزنگاری">
    <div class="handle"></div>
    <h3 data-i18n="e2eeWarnTitle">⚠️ بدون رمزنگاری سرتاسری؟</h3>
    <p class="hint" id="e2eeWarnText"></p>
    <div class="actions">
      <button id="e2eeWarnContinue"><span data-i18n="e2eeWarnContinue">می‌دونم؛ بدون رمزنگاری ادامه بده</span></button>
      <button id="e2eeWarnCancel" class="amber"><span data-i18n="e2eeWarnCancel">نه، وارد نمی‌شم</span></button>
    </div>
  </div>
</div>
<script src="/e2ee-core.js"></script>
<script>
"use strict";
var $ = function (id) { return document.getElementById(id); };
var STRINGS = {
  fa: {
    title: "بو — اتاق تماس و کلاس گروهی", appName: "بو", tagline: "اتاق تماس و کلاس گروهی خودمون",
        namePh: "اسمت", joinBtn: "ورود به اتاق", guest: "مهمان", you: "تو",
    roomCode: "کد اتاق", copyCode: "کپی کد اتاق", copied: "کپی شد",
        doorColor: "رنگ در", laughFull: "🎉 مخزن خنده پر شد!",
    joinByCode: "ورود با کد", codePh: "کد اتاق یا لینک دعوت",
    codeInvalid: "این کد درست نیست؛ کد اتاق رو کامل وارد کن یا لینک دعوت رو بچسبون.",
    codeSame: "الان توی همین اتاقی.",
    mic: "میکروفون", camera: "دوربین", share: "لینک اتاق", leave: "قطع تماس",
    micShort: "صدا", camShort: "دوربین", chatShort: "چت", reactShort: "واکنش",
    moreShort: "بیشتر", leaveShort: "قطع",
    chat: "چت", reactions: "واکنش", more: "بیشتر", raiseHand: "دست",
    chatEmpty: "هنوز پیامی نیست؛ اولین پیام رو تو بفرست.", chatPh: "پیامت رو بنویس…", send: "بفرست",
    chatRate: "خیلی تند پیام می‌فرستی؛ یه کم صبر کن.",
    waiting: "منتظر بقیه‌ایم؛ لینک اتاق رو بفرست",
    inCall: "{n} نفر در تماس", waitingShort: "منتظر بقیه‌ایم؛ لینک رو بفرست",
    connFailed: "اتصال به مرکز تماس برقرار نشد؛ اینترنت رو چک کن و صفحه رو تازه کن.",
    reconnecting: "اتصال قطع شد؛ دارم دوباره وصل می‌شم…", reconnected: "دوباره وصل شدی.",
    peerFailed: "گرفتن صدا و تصویر {name} نشد؛ شاید دوباره تلاش کنیم.",
    camWord: "دوربین", micWord: "میکروفون",
    denied: "اجازه‌ی {what} داده نشد؛ از تنظیمات مرورگر برای این سایت {what} رو روشن کن و دوباره روی دکمه بزن.",
    notFound: "{what}ی روی این گوشی پیدا نشد.",
    busy: "{what} الان درگیر برنامه‌ی دیگه‌ایه؛ اونو ببند و دوباره بزن.",
    openFailed: "{what} باز نشد؛ دوباره روی دکمه بزن.",
    gettingMedia: "در حال گرفتن میکروفون و دوربین…",
    listenOnly: "دوربین و میکروفون در دسترس نیست؛ فقط شنونده‌ای.",
    sfuFailed: "وصل شدن به مرکز تماس نشد؛ صفحه رو تازه کن.",
    roomFull: "اتاق پره؛ حداکثر {max} نفر.",
    roomLockedJoin: "اتاق قفله؛ میزبان ورود تازه رو بسته.",
    usageCap: "سقف مصرف رایگان این ماه تموم شده؛ تماس تازه فعلاً ممکن نیست.",
    usageTitle: "مصرف این ماه: {percent}٪",
    usageDetail: "{minutes} از {capMinutes} دقیقه · حدود {gb} از {capGb} گیگ",
    usageBadgeLabel: "نشان مصرف", usageHide: "پنهان کردن نشان مصرف",
    kicked: "میزبان تو رو از اتاق بیرون کرد.",
    openingCam: "در حال باز کردن دوربین…", openingMic: "در حال باز کردن میکروفون…",
    publishFailed: "تصویرت باز شد ولی فرستادنش به بقیه نشد؛ صفحه رو تازه کن.",
    linkCopied: "لینک کپی شد؛ بفرستش برای دوستات.", roomLink: "لینک اتاق:",
    shareTitle: "دعوت به اتاق", shareHint: "کیو‌آر رو اسکن کنن، یا لینک و کد رو بفرست",
    copyLink: "کپی لینک", nativeShare: "اشتراک‌گذاری", close: "بستن",
    screenShare: "اشتراک صفحه", screenStop: "پایان اشتراک صفحه",
    screenUnsupported: "اشتراک صفحه روی مرورگر این گوشی پشتیبانی نمی‌شه.",
    screenDenied: "اجازه‌ی اشتراک صفحه داده نشد.",
    screenStarted: "صفحه‌ات داره برای بقیه نمایش داده می‌شه.",
    screenEnded: "اشتراک صفحه تموم شد.",
    fullscreen: "تمام‌صفحه",
    flipCam: "چرخوندن دوربین", frontCam: "جلو", backCam: "پشت",
    flipFailed: "چرخوندن دوربین نشد؛ شاید دوربین دیگه‌ای نیست.",
    audioOnly: "فقط صدا (کم‌مصرف)", on: "روشن", off: "خاموش",
    audioOnlyOn: "حالت فقط صدا روشن شد؛ تصویر نمی‌فرستی و نمی‌گیری.",
    audioOnlyOff: "حالت فقط صدا خاموش شد.",
    audioOnlyBadge: "فقط صدا", sharingBadge: "صفحه", handBadge: "✋ دست",
    lockRoom: "قفل اتاق", lockedNow: "اتاق قفل شد؛ کسی تازه نمی‌تونه بیاد تو.",
    unlockedNow: "قفل اتاق باز شد.",
    hostTag: "میزبان", people: "شرکت‌کننده‌ها", kick: "بیرون کردن",
    roomSettings: "تنظیمات اتاق", chatSetting: "چت", maxPeople: "حداکثر نفرات",
    settingsHintLobby: "اگه اتاق رو تو می‌سازی، اینا از اول اعمال می‌شن.",
    settingsHintHost: "فقط تو به‌عنوان میزبان اینا رو می‌بینی و عوض می‌کنی.",
    makeHost: "میزبان کن", hostNow: "{name} میزبان شد.",
    chatOffMsg: "میزبان چت رو بسته.",
    youAreHost: "تو میزبانی؛ می‌تونی اتاق رو قفل کنی یا کسی رو بیرون کنی.",
    handUpMsg: "{name} دستش رو بلند کرد.", handDownMsg: "{name} دستش رو پایین آورد.",
    peerJoined: "{name} وارد شد.", peerLeft: "{name} رفت.",
    e2eeSetting: "رمزنگاری سرتاسری",
    e2eeOnBadge: "🔒 رمزنگاری سرتاسری روشنه",
    e2eeOffBadge: "بدون رمزنگاری سرتاسری",
    e2eePlainBadge: "⚠️ بدون رمزنگاری سرتاسری",
    e2eeWaitBadge: "🔒 در حال آماده‌کردن کلید…",
    e2eeWarnTitle: "⚠️ بدون رمزنگاری سرتاسری؟",
    e2eeWarnUnsupported: "مرورگرت رمزنگاری سرتاسری رو پشتیبانی نمی‌کنه؛ اگه ادامه بدی صدا، تصویر و چتت برای کلادفلر خوانا می‌مونه و بقیه هم نشان «بدون رمزنگاری» رو می‌بینن. با مرورگر تازه وارد بشی قفل‌دار می‌شه.",
    e2eeWarnNoKey: "این اتاق رمزنگاری سرتاسری داره ولی کلیدش رو نداری؛ کد تنها کافی نیست و لینک کامل دعوت لازم داره. اگه ادامه بدی بدون رمزنگاری وارد می‌شی و بقیه نشانش رو می‌بینن.",
    e2eeWarnContinue: "می‌دونم؛ بدون رمزنگاری ادامه بده",
    e2eeWarnCancel: "نه، وارد نمی‌شم",
    e2eeFailed: "رمزنگاری خراب شد؛ ارسال قطع شد تا چیزی باز فرستاده نشه.",
    e2eeChatLocked: "🔒 پیام رمزنگاری‌شده (کلیدش رو نداری)",
    e2eeChatWaitKey: "کلید رمزنگاری هنوز آماده نیست؛ یه لحظه صبر کن.",
    e2eeCodeWarn: "کد کپی شد؛ ولی برای اتاق رمزنگاری‌شده لینک کامل لازم داره، کد تنها کافی نیست.",
    verifyCode: "کد تأیید اتاق",
    pendingTitle: "منتظر تأیید میزبانیم…",
    pendingText: "میزبان باید ورودت رو تأیید کنه؛ بعدش کلید رمزنگاری فقط برای گوشی خودت فرستاده می‌شه.",
    pendingCancel: "لغو و برگشت",
    approveWho: "{name} می‌خواد وارد اتاق رمزنگاری‌شده بشه",
    approveSub: "با تأیید، کلید اتاق فقط برای گوشی اون فرستاده می‌شه.",
    approveSubPlain: "مرورگرش رمزنگاری رو پشتیبانی نمی‌کنه؛ بدون رمزنگاری وارد می‌شه و نشانش برای همه میاد.",
    approveQueue: " ({n} نفر در صف)",
    approveYes: "تأیید و ورود", approveNo: "رد",
    rejectedMsg: "میزبان ورودت رو تأیید نکرد.",
    approvalTimeout: "میزبان جواب نداد؛ دوباره تلاش کن.",
    joinRequestToast: "درخواست ورود تازه داری.",
    roomType: "نوع اتاق", typePrivate: "🔒 خصوصی", typePublic: "🔓 عمومی",
    typePrivateHint: "خصوصی: هر تازه‌وارد تأیید میزبان می‌خواهد.",
    typePublicHint: "عمومی: هرکس لینک یا کد را داشته باشد مستقیم وارد می‌شود؛ رمزنگاری همچنان روشن است.",
    e2eePublicBadge: "🔓 عمومی · رمزنگاری سرتاسری روشنه",
    roomPasswordPh: "رمز اتاق (اختیاری؛ خالی یعنی بدون رمز)",
    passwordPh: "رمز اتاق رو وارد کن",
    passwordTitle: "🔑 این اتاق رمز داره",
    passwordHint: "رمز رو از میزبان بگیر و وارد کن.",
    passwordWrong: "رمز اشتباهه؛ دوباره تلاش کن.",
    passwordRate: "تلاش‌های اشتباه زیاد شد؛ چند دقیقه صبر کن.",
    passwordGo: "ورود با رمز",
    passwordSaved: "رمز اتاق ذخیره شد.",
    passwordTooShort: "رمز اتاق باید دست‌کم ۴ حرف باشد.",
    hostLeftMsg: "میزبان رفت و اتاق بسته شد؛ دوباره تلاش کن.",
    bannedMsg: "میزبان تو رو از این اتاق بیرون کرده و برگشت ممکن نیست.",
    approveBlocked: "الان نمی‌شود تأیید کرد؛ اتاق پر یا قفل است یا سقف مصرف تمام شده.",
    plainRejected: "وسط تماس نمی‌شود بدون رمزنگاری شد؛ برای ادامه‌ی باز باید دوباره وارد شوی.",
    classroom: "کلاس", classroomHint: "نظرسنجی · پرسش · تخته",
    poll: "نظرسنجی", qa: "پرسش‌وپاسخ", notes: "یادداشت", whiteboard: "تخته",
    statusLabel: "وضعیت من", stAgree: "موافقم", stDisagree: "مخالفم",
    stFaster: "سریع‌تر", stSlower: "آهسته‌تر", stAway: "نیستم",
    pollNew: "نظرسنجی تازه", pollQuestionPh: "پرسش نظرسنجی",
    pollOptionsPh: "هر گزینه در یک خط (۲ تا ۶ گزینه)", pollStart: "شروع نظرسنجی",
    pollClose: "بستن نظرسنجی", pollClear: "حذف نظرسنجی", pollNone: "الان نظرسنجی‌ای نیست.",
    pollVotes: "{n} رأی", pollClosed: "نظرسنجی بسته شد.", pollBy: "نظرسنجی {name}",
    qaPh: "پرسشت رو بنویس…", qaNone: "هنوز پرسشی نیست.",
    qaAnswer: "پاسخ داده شد", qaDismiss: "حذف", qaAnswered: "✅ پاسخ داده شد",
    qaSent: "پرسشت برای میزبان رفت.",
    notesPh: "یادداشت مشترک کلاس…", notesHostHint: "تو می‌نویسی؛ همه می‌خونن.",
    notesReadHint: "یادداشت رو میزبان و ارائه‌دهنده می‌نویسن.",
    boardShow: "نمایش به همه", boardClear: "پاک کردن تخته",
    boardShown: "{name} تخته رو باز کرد.",
    presenterTag: "ارائه‌دهنده", makePresenter: "ارائه‌دهنده کن",
    removePresenter: "حذف ارائه‌دهنده",
    presenterOn: "{name} ارائه‌دهنده شد.", presenterOff: "{name} دیگه ارائه‌دهنده نیست.",
    youPresenter: "تو ارائه‌دهنده‌ای.",
    muteAll: "بی‌صدا کردن همه", mutedBy: "{name} همه رو بی‌صدا کرد.",
    classroomE2ee: "در اتاق رمزنگاری‌شده، نظرسنجی و پرسش و یادداشت و تخته بسته‌ست.",
  },
  en: {
    title: "Boo — group call classroom", appName: "Boo", tagline: "Our own group call classroom",
        namePh: "Your name", joinBtn: "Join room", guest: "Guest", you: "you",
    roomCode: "Room code", copyCode: "Copy room code", copied: "Copied",
        doorColor: "Door color", laughFull: "🎉 Laugh canister full!",
    joinByCode: "Join by code", codePh: "Room code or invite link",
    codeInvalid: "That code is not valid; enter the full room code or paste the invite link.",
    codeSame: "You are already in this room.",
    mic: "Microphone", camera: "Camera", share: "Room link", leave: "Leave call",
    micShort: "Mic", camShort: "Camera", chatShort: "Chat", reactShort: "React",
    moreShort: "More", leaveShort: "Leave",
    chat: "Chat", reactions: "Reactions", more: "More", raiseHand: "Hand",
    chatEmpty: "No messages yet — send the first one.", chatPh: "Type a message…", send: "Send",
    chatRate: "You are sending too fast; wait a moment.",
    waiting: "Waiting for the others — send them the room link",
    inCall: "{n} people in the call", waitingShort: "Waiting for the others — send the link",
    connFailed: "Could not connect to the call center; check your internet and refresh the page.",
    reconnecting: "Connection lost; reconnecting…", reconnected: "You are reconnected.",
    peerFailed: "Could not get {name}'s audio and video; we may try again.",
    camWord: "camera", micWord: "microphone",
    denied: "{what} permission was denied; enable the {what} for this site in your browser settings, then tap the button again.",
    notFound: "No {what} was found on this device.",
    busy: "The {what} is busy in another app; close it and tap again.",
    openFailed: "The {what} did not open; tap the button again.",
    gettingMedia: "Getting microphone and camera…",
    listenOnly: "Camera and microphone are unavailable; you are listen-only.",
    sfuFailed: "Could not connect to the call center; refresh the page.",
    roomFull: "The room is full; maximum {max} people.",
    roomLockedJoin: "The room is locked; the host closed new joins.",
    usageCap: "This month's free usage cap is reached; new calls are not possible right now.",
    usageTitle: "Usage this month: {percent}%",
    usageDetail: "{minutes} of {capMinutes} min · ~{gb} of {capGb} GB",
    usageBadgeLabel: "Usage badge", usageHide: "Hide usage badge",
    kicked: "The host removed you from the room.",
    openingCam: "Opening camera…", openingMic: "Opening microphone…",
    publishFailed: "Your video opened but sending it to the others failed; refresh the page.",
    linkCopied: "Link copied; send it to your friends.", roomLink: "Room link:",
    shareTitle: "Invite to the room", shareHint: "Let them scan the QR, or send the link and code",
    copyLink: "Copy link", nativeShare: "Share", close: "Close",
    screenShare: "Share screen", screenStop: "Stop sharing",
    screenUnsupported: "Screen sharing is not supported in this phone's browser.",
    screenDenied: "Screen sharing permission was denied.",
    screenStarted: "Your screen is now shown to the others.",
    screenEnded: "Screen sharing ended.",
    fullscreen: "Full screen",
    flipCam: "Flip camera", frontCam: "Front", backCam: "Back",
    flipFailed: "Could not flip the camera; there may be no other camera.",
    audioOnly: "Audio only (data saver)", on: "On", off: "Off",
    audioOnlyOn: "Audio-only is on; you neither send nor receive video.",
    audioOnlyOff: "Audio-only is off.",
    audioOnlyBadge: "Audio only", sharingBadge: "Screen", handBadge: "✋ Hand",
    lockRoom: "Lock room", lockedNow: "Room locked; nobody new can join.",
    unlockedNow: "Room unlocked.",
    hostTag: "Host", people: "Participants", kick: "Remove",
    roomSettings: "Room settings", chatSetting: "Chat", maxPeople: "Max participants",
    settingsHintLobby: "If you are creating the room, these apply from the start.",
    settingsHintHost: "Only you, as host, see and change these.",
    makeHost: "Make host", hostNow: "{name} is now the host.",
    chatOffMsg: "The host turned chat off.",
    youAreHost: "You are the host; you can lock the room or remove someone.",
    handUpMsg: "{name} raised a hand.", handDownMsg: "{name} lowered their hand.",
    peerJoined: "{name} joined.", peerLeft: "{name} left.",
    e2eeSetting: "End-to-end encryption",
    e2eeOnBadge: "🔒 End-to-end encrypted",
    e2eeOffBadge: "No end-to-end encryption",
    e2eePlainBadge: "⚠️ No end-to-end encryption",
    e2eeWaitBadge: "🔒 Preparing encryption key…",
    e2eeWarnTitle: "⚠️ Continue without encryption?",
    e2eeWarnUnsupported: "Your browser does not support end-to-end encryption; if you continue, your audio, video and chat stay readable to Cloudflare and everyone sees the no-encryption badge. Use an up-to-date browser to be encrypted.",
    e2eeWarnNoKey: "This room is end-to-end encrypted but you do not have its key; the code alone is not enough, you need the full invite link. If you continue you join unencrypted and everyone sees the badge.",
    e2eeWarnContinue: "I understand; continue unencrypted",
    e2eeWarnCancel: "No, do not join",
    e2eeFailed: "Encryption failed; sending stopped so nothing goes out unencrypted.",
    e2eeChatLocked: "🔒 Encrypted message (you do not have its key)",
    e2eeChatWaitKey: "The encryption key is not ready yet; wait a moment.",
    e2eeCodeWarn: "Code copied; but an encrypted room needs the full link, the code alone is not enough.",
    verifyCode: "Room verification code",
    pendingTitle: "Waiting for host approval…",
    pendingText: "The host must approve your entry; then the encryption key is sent only to your phone.",
    pendingCancel: "Cancel and go back",
    approveWho: "{name} wants to join the encrypted room",
    approveSub: "On approval, the room key is sent only to their phone.",
    approveSubPlain: "Their browser does not support encryption; they join unencrypted and everyone sees the badge.",
    approveQueue: " ({n} in queue)",
    approveYes: "Approve and let in", approveNo: "Reject",
    rejectedMsg: "The host did not approve your entry.",
    approvalTimeout: "The host did not answer; try again.",
    joinRequestToast: "You have a new join request.",
    roomType: "Room type", typePrivate: "🔒 Private", typePublic: "🔓 Public",
    typePrivateHint: "Private: every newcomer needs host approval.",
    typePublicHint: "Public: anyone with the link or code joins directly; encryption stays on.",
    e2eePublicBadge: "🔓 Public · End-to-end encrypted",
    roomPasswordPh: "Room password (optional; empty = none)",
    passwordPh: "Enter the room password",
    passwordTitle: "🔑 This room has a password",
    passwordHint: "Get the password from the host and enter it.",
    passwordWrong: "Wrong password; try again.",
    passwordRate: "Too many wrong attempts; wait a few minutes.",
    passwordGo: "Join with password",
    passwordSaved: "Room password saved.",
    passwordTooShort: "The room password must be at least 4 characters.",
    hostLeftMsg: "The host left and the room closed; please try again.",
    bannedMsg: "The host removed you from this room and rejoining is not possible.",
    approveBlocked: "Cannot approve right now; the room is full or locked, or the usage cap is reached.",
    plainRejected: "You cannot switch to unencrypted mid-call; rejoin to continue unencrypted.",
    classroom: "Classroom", classroomHint: "Poll · Q&A · Board",
    poll: "Poll", qa: "Q&A", notes: "Notes", whiteboard: "Whiteboard",
    statusLabel: "My status", stAgree: "Agree", stDisagree: "Disagree",
    stFaster: "Faster", stSlower: "Slower", stAway: "Away",
    pollNew: "New poll", pollQuestionPh: "Poll question",
    pollOptionsPh: "One option per line (2 to 6 options)", pollStart: "Start poll",
    pollClose: "Close poll", pollClear: "Remove poll", pollNone: "No poll right now.",
    pollVotes: "{n} votes", pollClosed: "Poll closed.", pollBy: "Poll by {name}",
    qaPh: "Write your question…", qaNone: "No questions yet.",
    qaAnswer: "Mark answered", qaDismiss: "Dismiss", qaAnswered: "✅ Answered",
    qaSent: "Your question went to the host.",
    notesPh: "Shared class notes…", notesHostHint: "You write; everyone reads.",
    notesReadHint: "The host and presenters write the notes.",
    boardShow: "Show to everyone", boardClear: "Clear board",
    boardShown: "{name} opened the whiteboard.",
    presenterTag: "Presenter", makePresenter: "Make presenter",
    removePresenter: "Remove presenter",
    presenterOn: "{name} is now a presenter.", presenterOff: "{name} is no longer a presenter.",
    youPresenter: "You are a presenter.",
    muteAll: "Mute everyone", mutedBy: "{name} muted everyone.",
    classroomE2ee: "In an end-to-end encrypted room, polls, Q&A, notes and whiteboard are off.",
  }
};
var lang = "fa";
try { if (localStorage.getItem("tamas-lang") === "en") lang = "en"; } catch (e) {}
function t(key, vars) {
  var text = (STRINGS[lang] && STRINGS[lang][key]) || STRINGS.fa[key] || key;
  if (vars) for (var k in vars) text = text.split("{" + k + "}").join(vars[k]);
  return text;
}
function renderRoomChip(copied) {
  var chip = $("roomChip");
  if (!chip) return;
  chip.setAttribute("aria-label", t("copyCode"));
  chip.classList.toggle("copied", !!copied);
  chip.textContent = "";
  chip.appendChild(document.createTextNode(copied ? t("copied") : t("roomCode") + " "));
  if (!copied) { var b = document.createElement("b"); b.textContent = room; chip.appendChild(b); }
}
function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
  document.title = t("title");
  document.querySelectorAll("[data-i18n]").forEach(function (el) { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll("[data-i18n-ph]").forEach(function (el) { el.placeholder = t(el.dataset.i18nPh); });
  document.querySelectorAll("[data-i18n-aria]").forEach(function (el) { el.setAttribute("aria-label", t(el.dataset.i18nAria)); });
  $("langBtn").textContent = lang === "fa" ? "EN" : "فا";
    renderRoomChip(false);
  document.querySelectorAll(".msg.me .who").forEach(function (el) { el.textContent = t("you"); });
  if (typeof peers !== "undefined" && typeof setBadges === "function")
    peers.forEach(function (entry) { setBadges(entry); });
  syncMore();
  if (typeof syncButtons === "function" && document.body.classList.contains("incall")) syncButtons();
  if (typeof syncLobby === "function") syncLobby();
  if (typeof syncE2eeBadge === "function") syncE2eeBadge();
  if (typeof renderUsage === "function") renderUsage();
  if (typeof renderApproveQueue === "function" && typeof approveQueue !== "undefined")
    renderApproveQueue(approveQueue);
  if (typeof syncAvatar === "function") syncAvatar();
  if (typeof syncClassUi === "function") syncClassUi();
}
var params = new URLSearchParams(location.search);
var room = params.get("room");
if (!room || !/^[A-Za-z0-9-]{10,32}$/.test(room)) {
  var chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789", code = "";
  var rnd = new Uint32Array(12); crypto.getRandomValues(rnd);
  for (var i = 0; i < 12; i++) code += chars[rnd[i] % chars.length];
  room = code;
  history.replaceState(null, "", "?room=" + room);
}
$("roomHint").insertAdjacentHTML("afterbegin",
  '<button type="button" class="chip" id="roomChip"></button>');
renderRoomChip(false);
function syncThemeBtn() {
  $("themeBtn").textContent =
    document.documentElement.dataset.theme === "day" ? "☀️" : "🌙";
}
$("themeBtn").addEventListener("click", function () {
  var next = document.documentElement.dataset.theme === "day" ? "night" : "day";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("boo-theme", next); } catch (e) {}
  syncThemeBtn();
});
syncThemeBtn();
$("langBtn").addEventListener("click", function () {
  lang = lang === "fa" ? "en" : "fa";
  try { localStorage.setItem("tamas-lang", lang); } catch (e) {}
  applyLang();
  if (document.body.classList.contains("incall")) updateCount();
});
applyLang();
$("roomChip").addEventListener("click", function () {
  function done() { renderRoomChip(true); setTimeout(function () { renderRoomChip(false); }, 1600); }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(room).then(done, function () { fallbackCopy(); });
  } else { fallbackCopy(); }
  function fallbackCopy() {
    var ta = document.createElement("textarea");
    ta.value = room; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    var copied = false;
    try { copied = document.execCommand("copy"); } catch (e) {}
    ta.remove();
    if (copied) done(); else prompt(t("roomCode"), room);
  }
});
/* ورود با کد: کد تنها یا لینک کامل دعوت پذیرفته می‌شود */
function extractRoomCode(raw) {
  var text = (raw || "").trim();
  if (!text) return null;
  var keyMatch = text.match(/[#&]k=([A-Za-z0-9_-]{20,64})/);
  var key = keyMatch ? keyMatch[1] : null;
  var m = text.match(/[?&]room=([A-Za-z0-9-]{10,32})/);
  if (m) return { code: m[1], key: key };
  // «کد + کلید»: دو بخش با فاصله؛ بخش دوم کلید اتاق رمزنگاری‌شده است.
  var parts = text.split(/\s+/).filter(Boolean);
  if (parts.length === 2 && /^[A-Za-z0-9_-]{40,64}$/.test(parts[1])) key = parts[1];
  var compact = parts[0] || "";
  if (!/^[A-Za-z0-9-]{10,32}$/.test(compact)) return null;
  /* کدهای ساخته‌شده با حرف بزرگ‌اند؛ تایپ با حرف کوچک هم همان اتاق است */
  var code = /[A-Z]/.test(compact) ? compact : compact.toUpperCase();
  return { code: code, key: key };
}
function joinByCode() {
  var input = $("codeInput"), err = $("codeError");
  var found = extractRoomCode(input.value);
  var code = found && found.code;
  if (!code || (code === room && !found.key)) {
    err.textContent = t(code ? "codeSame" : "codeInvalid");
    err.hidden = false;
    input.classList.add("invalid");
    input.setAttribute("aria-invalid", "true");
    input.focus();
    return;
  }
  var n = $("name").value.trim();
  if (n) { try { localStorage.setItem("tamas-name", n); } catch (e) {} }
  location.href = location.pathname + "?room=" + encodeURIComponent(code) +
    (found.key ? "#k=" + found.key : "");
}
$("codeJoinBtn").addEventListener("click", joinByCode);
$("codeInput").addEventListener("keydown", function (e) {
  if (e.key === "Enter") { e.preventDefault(); joinByCode(); }
});
$("codeInput").addEventListener("input", function () {
  $("codeError").hidden = true;
  $("codeInput").classList.remove("invalid");
  $("codeInput").removeAttribute("aria-invalid");
});
try { $("name").value = localStorage.getItem("tamas-name") || ""; } catch (e) {}
function cleanName(raw) {
  return String(raw || "")
    .replace(/[\\u0000-\\u001f\\u007f-\\u009f\\u200e\\u200f\\u202a-\\u202e\\u2066-\\u2069\\ufeff]/g, "")
    .trim().slice(0, 24).trim();
}
function syncAvatar() { var n = cleanName($("name").value);
  $("previewAvatar").textContent = n ? n[0] : (lang === "en" ? "?" : "؟"); }
$("name").addEventListener("input", syncAvatar);
syncAvatar();
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(function () {});
}
var ws = null, myId = null, myToken = null, myName = "", myJoinedAt = 0;
var localStream = null, localEmpty = null, localVideo = null, localTile = null;
var screenStream = null, screenTile = null;
var pc = null, sessionId = null;
var peers = new Map();
var midOwner = new Map();
var senders = {};
var opQueue = Promise.resolve();
var isHost = false, hostId = null, roomLocked = false;
var myPresenter = false, myStatus = "";
var classPoll = null, classQa = [], boardStrokes = [], boardColor = "#ffb84d";
var floatDismissed = false, wasSharing = false, notesTimer = null;
var usageInfo = null;
var usageHidden = false;
try { usageHidden = localStorage.getItem("khras-usage-hidden") === "1"; } catch (e) {}
function setUsageHidden(v) {
  usageHidden = !!v;
  try { localStorage.setItem("khras-usage-hidden", usageHidden ? "1" : "0"); } catch (e) {}
  renderUsage(); syncMore();
}
function fmtNum(n) {
  try { return Number(n).toLocaleString(lang === "fa" ? "fa-IR" : "en-US",
    { maximumFractionDigits: 1 }); } catch (e) { return String(n); }
}
function renderUsage() {
  var badge = $("usageBadge");
  if (!badge) return;
  var show = !!(isHost && usageInfo && !usageHidden && document.body.classList.contains("incall"));
  badge.hidden = !show;
  if (!show) return;
  var u = usageInfo;
  badge.textContent = "";
  var title = document.createElement("div"); title.className = "uTitle";
  title.textContent = t("usageTitle", { percent: fmtNum(u.percent) });
  var detail = document.createElement("div"); detail.className = "uDetail";
  detail.textContent = t("usageDetail", { minutes: fmtNum(u.minutes),
    capMinutes: fmtNum(u.capMinutes), gb: fmtNum(u.estGb), capGb: fmtNum(u.capGb) });
  var bar = document.createElement("div"); bar.className = "uBar";
  var fill = document.createElement("div"); fill.className = "uFill";
  fill.style.width = Math.min(100, Math.max(0, Number(u.percent) || 0)) + "%";
  bar.appendChild(fill);
  var hideBtn = document.createElement("button");
  hideBtn.type = "button"; hideBtn.className = "uHide";
  hideBtn.setAttribute("aria-label", t("usageHide"));
  hideBtn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>';
  hideBtn.onclick = function () { setUsageHidden(true); };
  badge.appendChild(title); badge.appendChild(detail); badge.appendChild(bar);
  badge.appendChild(hideBtn);
  badge.classList.toggle("warn", Number(u.percent) >= 85);
}
var presetSettings = { locked: false, maxPeers: 40, chatOn: true, e2ee: false, publicRoom: false, hasPassword: false, doorColor: "pink" };
var lobbyPassword = "";
var roomSettings = { locked: false, maxPeers: 40, chatOn: true, e2ee: false, publicRoom: false, hasPassword: false, doorColor: "pink" };
var settingsMode = "lobby";
var audioOnly = false, camWasOn = true, facing = "user", handUp = false;
var lobbyMicOn = true, lobbyCamOn = true, micPublish = true, camPublish = true;
var audioPublished = false, videoPublished = false, joinedRoom = false, lobbyReady = null, lobbyCamBusy = false;
var leaving = false, kickedOut = false, reconnectDelay = 1000, pingTimer = null;
var unread = 0;
var toastTimer = null;
var pipPos = null, selfExpanded = false, pipWidth = 104;
function pipMinW(){return 72;} function pipMaxW(){return Math.max(120, Math.min(220, Math.floor(innerWidth*0.58)));}
function applyPipSize(tile){ if(tile&&(tile.classList.contains('pip')||tile.classList.contains('pip-remote'))) tile.style.width=Math.min(pipMaxW(),Math.max(pipMinW(),pipWidth))+'px'; }
function clampPip(tile) {
  if (!tile || !pipPos) return;
  var w = tile.offsetWidth || 104, h = tile.offsetHeight || 139;
  /* جا برای اسم زیر کاشی و دکمه‌ی چرخش گوشه‌ی بیرونی رزرو می‌شود */
  pipPos.x = Math.min(Math.max(44, pipPos.x), Math.max(44, innerWidth - w - 44));
  pipPos.y = Math.min(Math.max(72, pipPos.y), Math.max(72, innerHeight - h - 112));
  tile.style.left = pipPos.x + "px"; tile.style.top = pipPos.y + "px";
  tile.style.right = "auto"; tile.style.bottom = "auto";
}
function clearPipPos(tile) {
  if (!tile) return;
  tile.style.left = tile.style.top = tile.style.right = tile.style.bottom = tile.style.width = "";
}
function attachPip(tile, isLocal) {
  var grip = document.createElement("div"); grip.className = "pipResize"; grip.setAttribute("aria-hidden","true");
  tile.appendChild(grip);
  grip.addEventListener("pointerdown", function (e) {
    if (!(tile.classList.contains("pip") || tile.classList.contains("pip-remote"))) return;
    e.stopPropagation(); e.preventDefault();
    var sx=e.clientX, sy=e.clientY, sw=tile.offsetWidth||pipWidth;
    try{grip.setPointerCapture(e.pointerId);}catch(err){}
    function mv(ev){ pipWidth=Math.min(pipMaxW(),Math.max(pipMinW(), sw - ((ev.clientX-sx)+(ev.clientY-sy)))); applyPipSize(tile); clampPip(tile); }
    function up2(){ grip.removeEventListener("pointermove",mv); grip.removeEventListener("pointerup",up2); grip.removeEventListener("pointercancel",up2); }
    grip.addEventListener("pointermove",mv); grip.addEventListener("pointerup",up2); grip.addEventListener("pointercancel",up2);
  });
  var pointers = new Map(), pinchStart = null;
  tile.addEventListener("pointerdown", function (e) {
    var small0 = tile.classList.contains("pip") || tile.classList.contains("pip-remote");
    if (small0) {
      pointers.set(e.pointerId, {x:e.clientX,y:e.clientY});
      if (pointers.size===2) {
        var pts=[...pointers.values()];
        pinchStart={d:Math.hypot(pts[0].x-pts[1].x,pts[0].y-pts[1].y), w:tile.offsetWidth||pipWidth};
      }
    }
    var small = tile.classList.contains("pip") || tile.classList.contains("pip-remote");
    if (!small && !(isLocal && (selfExpanded || peers.size >= 3))) return;
    if (e.target.closest("button")) return;
    var rect = tile.getBoundingClientRect();
    var startX = e.clientX, startY = e.clientY, origX = rect.left, origY = rect.top;
    var moved = false;
    try { tile.setPointerCapture(e.pointerId); } catch (err) {}
    function move(ev) {
      if (pointers.has(ev.pointerId)) pointers.set(ev.pointerId,{x:ev.clientX,y:ev.clientY});
      if (pinchStart && pointers.size>=2) {
        var pts=[...pointers.values()];
        var d=Math.hypot(pts[0].x-pts[1].x,pts[0].y-pts[1].y);
        if (pinchStart.d>0) { pipWidth=Math.min(pipMaxW(),Math.max(pipMinW(), pinchStart.w*d/pinchStart.d)); applyPipSize(tile); clampPip(tile); }
        moved=true; ev.preventDefault(); return;
      }
      var dx = ev.clientX - startX, dy = ev.clientY - startY;
      if (!moved && Math.hypot(dx, dy) < 7) return;
      if (!small) return;
      moved = true;
      tile.classList.add("dragging");
      pipPos = { x: origX + dx, y: origY + dy };
      clampPip(tile);
      ev.preventDefault();
    }
    function up(ev) {
      pointers.delete(ev.pointerId); if (pointers.size<2) pinchStart=null;
      tile.removeEventListener("pointermove", move);
      tile.removeEventListener("pointerup", up);
      tile.removeEventListener("pointercancel", up);
      tile.classList.remove("dragging");
      if (moved && pipPos) {
        var w = tile.offsetWidth || 104, h = tile.offsetHeight || 139;
        if (pipPos.x < 84) pipPos.x = 44;
        else if (pipPos.x > innerWidth - w - 84) pipPos.x = innerWidth - w - 44;
        var dockTop = innerHeight - h - 200;
        if (pipPos.y > dockTop - 40) pipPos.y = Math.max(72, dockTop);
        if (pipPos.y < 72) pipPos.y = 72;
        clampPip(tile);
      } else if (!moved && peers.size >= 1) {
        selfExpanded = !selfExpanded;
        layout();
      }
    }
    tile.addEventListener("pointermove", move);
    tile.addEventListener("pointerup", up);
    tile.addEventListener("pointercancel", up);
  });
}
addEventListener("resize", function () {
  var small = document.querySelector(".tile.pip, .tile.pip-remote");
  if (small) clampPip(small);
});
function setStatus(text, quiet) {
  $("status").textContent = text;
  if (quiet || !document.body.classList.contains("incall")) return;
  var toast = $("toast");
  toast.querySelector("span").textContent = text;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { toast.classList.remove("show"); }, 4200);
}
function layout() {
  var grid = $("grid"), remotes = peers.size;
  grid.dataset.remotes = remotes;
  var spot = grid.querySelector(".tile.spot");
  grid.classList.toggle("spotlight", !!spot);
  var inGrid = remotes >= 3 && !spot;
  var totalTiles = remotes + 1;
  var gridCols = totalTiles <= 4 ? 2 : totalTiles <= 9 ? 3 : totalTiles <= 20 ? 4 : 5;
  grid.dataset.cols = inGrid ? String(gridCols) : "1";
  grid.style.gridTemplateColumns = inGrid ? "repeat(" + gridCols + ", 1fr)" : "";
  var swap = selfExpanded && remotes === 1 && !spot;
  if (localTile) {
    localTile.classList.toggle("pip", remotes >= 1 && !inGrid && !spot && !swap);
    localTile.classList.toggle("expanded", selfExpanded && (inGrid || !!spot));
    if (!localTile.classList.contains("pip")) clearPipPos(localTile);
  }
  peers.forEach(function (entry) {
    entry.tile.classList.toggle("pip-remote", swap);
    if (swap) { applyPipSize(entry.tile); clampPip(entry.tile); } else clearPipPos(entry.tile);
  });
  if (localTile && localTile.classList.contains("pip")) { applyPipSize(localTile); clampPip(localTile); }
  $("waiting").style.display =
    (remotes === 0 && document.body.classList.contains("incall")) ? "flex" : "none";
  if (localTile) syncButtons();
  var tiles = Array.prototype.slice.call(grid.querySelectorAll(".tile:not(.pip):not(.pip-remote)"));
  tiles.sort(function (a, b) {
    return (a.classList.contains("local") ? 1 : 0) - (b.classList.contains("local") ? 1 : 0);
  });
  var cols = inGrid ? gridCols : 1;
  if (typeof syncFloatChat === "function") syncFloatChat();
  tiles.forEach(function (tile, idx) {
    var lastRowStart = tiles.length - (tiles.length % cols || cols);
    tile.classList.toggle("last-row", !spot && idx >= lastRowStart);
    tile.classList.toggle("span2", inGrid && cols === 2 && tiles.length % 2 === 1 && idx === tiles.length - 1);
  });
}
function enqueue(fn) { opQueue = opQueue.then(fn, fn); return opQueue; }
async function api(path, extra) {
  var body = Object.assign({ room: room, id: myId }, extra || {});
  var res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": "Bearer " + myToken },
    body: JSON.stringify(body),
  });
  var data = null;
  try { data = await res.json(); } catch (e) {}
  if (!res.ok) throw new Error(path + " -> " + res.status);
  return data;
}
function makeTile(name, isLocal) {
  var tile = document.createElement("div");
  tile.className = "tile" + (isLocal ? " local" : "");
  var empty = document.createElement("div"); empty.className = "empty";
  var initial = document.createElement("span");
  initial.textContent = (name || "؟").trim().charAt(0);
  empty.appendChild(initial);
  var video = document.createElement("video");
  video.autoplay = true; video.playsInline = true;
  if (isLocal) video.muted = true;
  var badges = document.createElement("div"); badges.className = "badges";
  var label = document.createElement("div"); label.className = "label";
  var dot = document.createElement("span"); dot.className = "dot" + (isLocal ? " on" : "");
  var text = document.createElement("span"); text.className = "nameText"; text.textContent = name;
  var pill = document.createElement("span"); pill.className = "namePill";
  pill.appendChild(dot); pill.appendChild(text); label.appendChild(pill);
  tile.appendChild(empty); tile.appendChild(video); tile.appendChild(badges); tile.appendChild(label);
  if (isLocal) {
    var flip = document.createElement("button");
    flip.type = "button"; flip.className = "flipFab"; flip.id = "flipBtn";
    flip.setAttribute("aria-label", t("flipCam")); flip.title = t("flipCam");
    flip.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/><circle cx="12" cy="12" r="3"/></svg>';
    flip.onclick = function () { flipCamera(); };
    label.appendChild(flip);
    tile.classList.toggle("rear", facing !== "user");
  }
  attachPip(tile, isLocal);
  $("grid").appendChild(tile);
  return { tile: tile, video: video, dot: dot, empty: empty, badges: badges };
}
function addFullscreenBtn(ui) {
  var btn = document.createElement("button");
  btn.type = "button"; btn.className = "fsFab";
  btn.setAttribute("aria-label", t("fullscreen")); btn.title = t("fullscreen");
  btn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 3H5a2 2 0 0 0-2 2v3"/><path d="M21 8V5a2 2 0 0 0-2-2h-3"/><path d="M3 16v3a2 2 0 0 0 2 2h3"/><path d="M16 21h3a2 2 0 0 0 2-2v-3"/></svg>';
  function toggle() {
    if (document.fullscreenElement) { document.exitFullscreen().catch(function () {}); return; }
    var req = ui.tile.requestFullscreen ? ui.tile.requestFullscreen() : null;
    if (req && req.catch) req.catch(function () {
      if (ui.video.webkitEnterFullscreen) ui.video.webkitEnterFullscreen();
    });
    else if (!ui.tile.requestFullscreen && ui.video.webkitEnterFullscreen) {
      ui.video.webkitEnterFullscreen();
    }
  }
  btn.onclick = function (ev) { ev.stopPropagation(); toggle(); };
  ui.tile.ondblclick = toggle;
  ui.tile.appendChild(btn);
}
function setBadges(entry) {
  if (!entry || !entry.badges) return;
  entry.badges.textContent = "";
  var st = entry.state || {};
  function badge(text) {
    var b = document.createElement("span"); b.className = "badge"; b.textContent = text;
    entry.badges.appendChild(b);
  }
  if (entry.presenter) badge(t("presenterTag"));
  if (entry.status) badge(statusIcon(entry.status) + " " + statusLabel(entry.status));
  if (entry.handUp) badge(t("handBadge"));
  if (st.audioOnly) badge(t("audioOnlyBadge"));
  if (st.sharing) badge(t("sharingBadge"));
}
function ensurePeer(peer) {
  var entry = peers.get(peer.id);
  if (!entry) {
    var ui = makeTile(cleanName(peer.name) || peer.name, false);
    entry = { id: peer.id, name: cleanName(peer.name) || peer.name, tile: ui.tile, video: ui.video, dot: ui.dot,
              empty: ui.empty, badges: ui.badges, stream: new MediaStream(),
              screenStream: new MediaStream(), screenTile: null,
              subscribed: new Set(), state: peer.state || {}, handUp: !!peer.handUp,
              presenter: !!peer.presenter, status: peer.status || "",
              joinedAt: peer.joinedAt || 0,
              e2eePub: peer.e2eePub || null, e2eeSig: peer.e2eeSig || null,
              e2eePlain: !!peer.e2eePlain, e2eeCapable: !!peer.e2eeCapable,
              sessionId: peer.sessionId || null, tracks: peer.tracks || [] };
    if (entry.e2eePlain) markPlainSender(entry.id);
    entry.video.srcObject = entry.stream;
    peers.set(peer.id, entry);
    setBadges(entry);
  } else {
    if (peer.sessionId) entry.sessionId = peer.sessionId;
    if (peer.tracks) entry.tracks = peer.tracks;
    if (peer.state) entry.state = peer.state;
    if (peer.handUp !== undefined) entry.handUp = !!peer.handUp;
    if (peer.presenter !== undefined) entry.presenter = !!peer.presenter;
    if (peer.status !== undefined) entry.status = peer.status || "";
    if (peer.joinedAt) entry.joinedAt = peer.joinedAt;
    if (peer.e2eePub) { entry.e2eePub = peer.e2eePub; entry.e2eeSig = peer.e2eeSig; }
    if (peer.e2eePlain !== undefined) entry.e2eePlain = !!peer.e2eePlain;
    if (peer.e2eeCapable !== undefined) entry.e2eeCapable = !!peer.e2eeCapable;
    if (entry.e2eePlain) markPlainSender(entry.id);
    setBadges(entry);
  }
  return entry;
}
function updateCount() {
  var n = peers.size + 1;
  setStatus(n > 1 ? t("inCall", { n: n }) : t("waitingShort"), true);
  layout();
  renderPeople();
}
var audioCtx = null, analysers = [];
function watchAudio(stream, tile) {
  try {
    if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    if (audioCtx.state === "suspended") audioCtx.resume().catch(function () {});
    var audioTracks = stream.getAudioTracks();
    if (!audioTracks.length) return;
    var src = audioCtx.createMediaStreamSource(new MediaStream(audioTracks));
    var an = audioCtx.createAnalyser(); an.fftSize = 512;
    src.connect(an);
    analysers.push({ an: an, tile: tile, data: new Uint8Array(an.fftSize) });
  } catch (e) {}
}
setInterval(function () {
  if (!document.body.classList.contains("incall")) return;
  analysers = analysers.filter(function (a) { return a.tile.isConnected; });
  analysers.forEach(function (a) {
    a.an.getByteTimeDomainData(a.data);
    var sum = 0;
    for (var i = 0; i < a.data.length; i += 4) { var v = (a.data[i] - 128) / 128; sum += v * v; }
    var rms = Math.sqrt(sum / (a.data.length / 4));
    a.tile.classList.toggle("speaking", rms > 0.045);
  });
}, 220);
function waitIceGathering() {
  if (!pc || pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise(function (resolve) {
    var finished = false;
    var done = function () {
      if (finished) return; finished = true;
      if (pc) {
        pc.removeEventListener("icegatheringstatechange", check);
        pc.removeEventListener("icecandidate", onCand);
      }
      resolve();
    };
    var check = function () { if (pc && pc.iceGatheringState === "complete") done(); };
    var onCand = function (e) {
      // به محض رسیدن کاندیدای عمومی/رله، کمی صبر و بعد ادامه؛ منتظر کامل شدن نمی‌مانیم.
      if (e.candidate && / typ (srflx|relay) /.test(e.candidate.candidate)) {
        setTimeout(done, 400);
      }
    };
    pc.addEventListener("icegatheringstatechange", check);
    pc.addEventListener("icecandidate", onCand);
    setTimeout(done, 4000);
  });
}
async function startSfu(existingPeers) {
  // قانون حریم لابی: تا ورود به اتاق کامل نشده، هیچ session/trackی ساخته یا اعلام نمی‌شود.
  if (!joinedRoom) throw new Error("not-joined");
  var ice = await api("/api/ice");
  var pcConfig = { iceServers: ice.iceServers, bundlePolicy: "max-bundle" };
  if (typeof RTCRtpScriptTransform === "undefined") pcConfig.encodedInsertableStreams = true;
  pc = new RTCPeerConnection(pcConfig);
  senders = {};
  pc.ontrack = function (e) {
    var owner = midOwner.get(String(e.transceiver.mid));
    if (owner && !e.transceiver._e2eeAttached) {
      e.transceiver._e2eeAttached = true;
      attachTransform("receiver", e.receiver, { op: "decrypt", senderId: owner.id,
        slot: owner.slot, kind: e.track.kind });
    }
    var entry = owner && peers.get(owner.id);
    if (!entry) return;
    if (e.track.kind === "video") e.track.enabled = !audioOnly;
    if (owner.slot === "screen") {
      if (!entry.screenTile) {
        var ui = makeTile(entry.name + " · " + t("sharingBadge"), false);
        entry.screenTile = ui; entry.screenTile.tile.classList.add("spot");
        addFullscreenBtn(ui);
        ui.video.muted = true;
        ui.video.srcObject = entry.screenStream;
        ui.empty.style.display = "none";
      }
      entry.screenStream.addTrack(e.track);
      entry.screenTile.video.play().catch(function () {});
    } else {
      entry.stream.addTrack(e.track);
      if (e.track.kind === "video") {
        e.track.enabled = !audioOnly;
        entry.empty.style.display = audioOnly ? "flex" : "none";
      }
      if (e.track.kind === "audio") watchAudio(entry.stream, entry.tile);
      entry.dot.className = "dot on";
      entry.video.play().catch(function () {});
    }
    layout();
  };
  pc.onconnectionstatechange = function () {
    if (!pc) return;
    var s = pc.connectionState;
    if (s === "connected") updateCount();
    if (s === "failed") {
      setStatus(t("connFailed"));
      if (!leaving && ws && ws.readyState === 1) {
        var current = Array.from(peers.values()).map(function (e) {
          return { id: e.id, name: e.name, sessionId: e.sessionId, tracks: e.tracks };
        });
        peers.forEach(function (e) { e.subscribed.clear(); });
        videoPublished = false;
        try { pc.close(); } catch (e) {}
        enqueue(function () { return startSfu(current); })
          .catch(function () { setStatus(t("sfuFailed")); });
      }
    }
    if (s === "disconnected") setStatus(t("reconnecting"));
  };
  var session = await api("/api/session");
  sessionId = session.sessionId;
  var toPublish = [];
  audioPublished = false; videoPublished = false;
  if (localStream) {
    localStream.getTracks().forEach(function (track) {
      if (track.readyState !== "live") return;
      if (track.kind === "audio" && !micPublish) return;
      if (track.kind === "video" && !camPublish) return; // تصویر لابی برای بقیه فرستاده نمی‌شود
      toPublish.push({ track: track, slot: track.kind });
      if (track.kind === "audio") audioPublished = true;
      if (track.kind === "video") videoPublished = true;
    });
  }
  if (screenStream && screenStream.getVideoTracks().length) {
    toPublish.push({ track: screenStream.getVideoTracks()[0], slot: "screen" });
  }
  if (toPublish.length) await publishTracks(toPublish);
  for (var i = 0; i < existingPeers.length; i++) {
    if (existingPeers[i].sessionId && existingPeers[i].tracks.length) {
      await subscribeTo(existingPeers[i]);
    }
  }
}
async function publishTracks(items) {
  if (!joinedRoom) throw new Error("not-joined");
  var localTracks = items.map(function (item) {
    var tr = pc.addTransceiver(item.track, { direction: "sendonly" });
    if (item.track.kind === "video") preferVp8(tr);
    attachTransform("sender", tr.sender, { op: "encrypt", senderId: myId,
      slot: item.slot, kind: item.track.kind });
    senders[item.slot] = tr.sender;
    var p = tr.sender.getParameters();
    if (!p.encodings || !p.encodings.length) p.encodings = [{}];
    p.encodings[0].maxBitrate = item.track.kind === "video" ? 1500000 : 64000;
    tr.sender.setParameters(p).catch(function () {});
    return { transceiver: tr, slot: item.slot };
  });
  // SFU تا وقتی session وصل نشده برای track تازه ۴۲۵ می‌دهد؛ با عقب‌نشینی دوباره تلاش می‌کنیم.
  for (var attempt = 0; ; attempt++) {
    var offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await waitIceGathering();
    try {
      var published = await api("/api/publish", {
        sessionId: sessionId,
        sessionDescription: { type: "offer", sdp: pc.localDescription.sdp },
        tracks: localTracks.map(function (x) { return { mid: x.transceiver.mid, slot: x.slot }; }),
      });
      var failedPub = (published.tracks || []).find(function (x) { return x.errorCode; });
      if (failedPub) throw new Error("track-" + failedPub.errorCode);
      await pc.setRemoteDescription(published.sessionDescription);
      break;
    } catch (e) {
      if (pc.signalingState === "have-local-offer") {
        try { await pc.setLocalDescription({ type: "rollback" }); } catch (e2) {}
      }
      if (attempt >= 6 || String(e.message).indexOf("425") === -1) throw e;
      await new Promise(function (r) { setTimeout(r, 2000 + attempt * 1500); });
    }
  }
}
async function subscribeTo(peer) {
  var entry = ensurePeer(peer);
  if (!entry.sessionId || !entry.tracks.length || !sessionId || !pc) return;
  var fresh = entry.tracks.filter(function (x) { return !entry.subscribed.has(x.trackName); });
  if (!fresh.length) return;
  fresh.forEach(function (x) { entry.subscribed.add(x.trackName); });
  try {
    var res = null;
    for (var attempt = 0; ; attempt++) {
      try {
        res = await api("/api/subscribe", {
          sessionId: sessionId,
          tracks: fresh.map(function (x) {
            return { sessionId: entry.sessionId, trackName: x.trackName };
          }),
        });
        break;
      } catch (e) {
        if (attempt >= 6 || String(e.message).indexOf("425") === -1) throw e;
        await new Promise(function (r) { setTimeout(r, 2000 + attempt * 1500); });
      }
    }
    var failedTrack = (res.tracks || []).find(function (x) { return x.errorCode; });
    if (failedTrack) throw new Error("track-" + failedTrack.errorCode);
    (res.tracks || []).forEach(function (x, idx) {
      if (x.mid !== undefined && fresh[idx]) {
        var slot = fresh[idx].slot || (x.trackName.endsWith("-screen") ? "screen" : fresh[idx].kind);
        midOwner.set(String(x.mid), { id: peer.id, slot: slot });
      }
    });
    if (res.requiresImmediateRenegotiation && res.sessionDescription) {
      await pc.setRemoteDescription(res.sessionDescription);
      pc.getTransceivers().forEach(function (tr) {
        var owner = midOwner.get(String(tr.mid));
        if (owner && !tr._e2eeAttached && tr.receiver) {
          tr._e2eeAttached = true;
          if (tr.receiver.track && tr.receiver.track.kind === "video") preferVp8(tr);
          attachTransform("receiver", tr.receiver, { op: "decrypt",
            senderId: owner.id, slot: owner.slot,
            kind: tr.receiver.track ? tr.receiver.track.kind : "video" });
        }
      });
      var answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await waitIceGathering();
      await api("/api/renegotiate", {
        sessionId: sessionId,
        sessionDescription: { type: "answer", sdp: pc.localDescription.sdp },
      });
    }
  } catch (e) {
    fresh.forEach(function (x) { entry.subscribed.delete(x.trackName); });
    entry.dot.className = "dot off";
    // track طرف مقابل ممکن است هنوز روی SFU فعال نشده باشد؛ دوباره تلاش می‌کنیم.
    entry.retryCount = (entry.retryCount || 0) + 1;
    if (entry.retryCount <= 20 && peers.has(entry.id)) {
      setTimeout(function () {
        enqueue(function () { return subscribeTo({ id: entry.id }); });
      }, 3000);
    } else {
      setStatus(t("peerFailed", { name: entry.name }));
    }
  }
}
var MEDIA_CONSTRAINTS = {
  audio: { echoCancellation: true, noiseSuppression: true },
  video: { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 }, facingMode: "user" }
};
async function getKind(kind) {
  var c = {}; c[kind] = Object.assign({}, MEDIA_CONSTRAINTS[kind]);
  if (kind === "video") c.video.facingMode = facing;
  var stream = await navigator.mediaDevices.getUserMedia(c);
  return stream.getTracks()[0];
}
async function getMedia() {
  // صدا و تصویر جدا و همان لحظه‌ی ورود، هم‌زمان خواسته می‌شوند؛ رد شدن یکی دیگری را از بین نمی‌برد.
  var stream = new MediaStream();
  var results = await Promise.allSettled([getKind("audio"), getKind("video")]);
  for (var r of results) if (r.status === "fulfilled") stream.addTrack(r.value);
  return stream.getTracks().length ? stream : null;
}
function mediaErrorText(kind, e) {
  var what = kind === "video" ? t("camWord") : t("micWord");
  if (e && (e.name === "NotAllowedError" || e.name === "SecurityError")) return t("denied", { what: what });
  if (e && (e.name === "NotFoundError" || e.name === "OverconstrainedError")) return t("notFound", { what: what });
  if (e && e.name === "NotReadableError") return t("busy", { what: what });
  return t("openFailed", { what: what });
}
function track(kind) {
  return localStream ? localStream.getTracks().find(function (x) { return x.kind === kind; }) : null;
}
function sendState() {
  if (!ws || ws.readyState !== 1) return;
  var a = track("audio"), v = track("video");
  ws.send(JSON.stringify({ type: "state", state: {
    micOn: !!(micPublish && a && a.enabled), camOn: !!(camPublish && !audioOnly && v && v.enabled),
    audioOnly: audioOnly, sharing: !!screenStream,
  } }));
}
function syncButtons() {
  var a = track("audio"), v = track("video");
  $("micBtn").className = micPublish && a && a.enabled ? "" : "off";
  $("micBtn").setAttribute("aria-pressed", micPublish && a && a.enabled ? "true" : "false");
  // دکمه‌ی دوربین ساده است: خاموش یعنی نه ارسال، نه پیش‌نمایش خودت.
  var camOn = !!(camPublish && v && v.readyState === "live" && v.enabled && !audioOnly);
  $("camBtn").className = camOn ? "" : "off";
  $("camBtn").setAttribute("aria-pressed", camOn ? "true" : "false");
  $("camBtn").setAttribute("aria-label", t("camera"));
  var camLabel = $("camBtn").querySelector("small");
  if (camLabel) camLabel.textContent = t("camShort");
  if (localEmpty) localEmpty.style.display =
    v && v.readyState === "live" && v.enabled ? "none" : "flex";
  var flipBtn = $("flipBtn");
  if (flipBtn) flipBtn.style.display =
    v && v.readyState === "live" && v.enabled ? "flex" : "none";
  syncMore();
}
function syncMore() {
  var sb = $("screenBtn"), ab = $("audioOnlyBtn"), lb = $("lockBtn");
  if (!sb) return;
  sb.classList.toggle("active", !!screenStream);
  $("screenState").textContent = screenStream ? t("on") : t("off");
  sb.querySelector("span").textContent = screenStream ? t("screenStop") : t("screenShare");
  ab.classList.toggle("active", audioOnly);
  $("audioOnlyState").textContent = audioOnly ? t("on") : t("off");
  var ub = $("usageToggleBtn");
  if (ub) {
    ub.hidden = !isHost;
    ub.classList.toggle("active", !usageHidden);
    $("usageToggleState").textContent = usageHidden ? t("off") : t("on");
  }
  lb.hidden = !isHost;
  lb.classList.toggle("active", roomLocked);
  $("lockState").textContent = roomLocked ? t("on") : t("off");
  $("hostSettingsBtn").hidden = !isHost;
  $("hostSettingsState").textContent =
    t("maxPeople") + ": " + (roomSettings ? roomSettings.maxPeers : 40);
  $("muteAllBtn").hidden = !isMod();
  $("moreHint").textContent = isHost ? t("youAreHost") : (myPresenter ? t("youPresenter") : "");
}
function applyRoomSettings(s) {
  if (!s) return;
  roomSettings = {
    locked: !!s.locked,
    maxPeers: Math.min(40, Math.max(2, Math.floor(Number(s.maxPeers)) || 40)),
    chatOn: s.chatOn !== false,
    e2ee: !!s.e2ee,
    publicRoom: !!s.publicRoom,
    hasPassword: !!s.hasPassword,
    doorColor: DOOR_HEX[s.doorColor] ? s.doorColor : "pink",
  };
  applyDoorColor(roomSettings.doorColor);
  roomLocked = roomSettings.locked;
  $("chatBtn").style.display = roomSettings.chatOn ? "" : "none";
  if (!roomSettings.chatOn) { $("chatSheet").hidden = true; $("floatChat").classList.remove("show"); }
  syncMore(); syncSettingsSheet();
}
function currentSettings() {
  var s = settingsMode === "room" ? roomSettings : presetSettings;
  return s || { locked: false, maxPeers: 40, chatOn: true, e2ee: false, publicRoom: false };
}
function syncSettingsSheet() {
  var s = currentSettings();
  $("settingsHint").textContent =
    t(settingsMode === "room" ? "settingsHintHost" : "settingsHintLobby");
  $("setLockBtn").classList.toggle("active", s.locked);
  $("setLockState").textContent = s.locked ? t("on") : t("off");
  $("setChatBtn").classList.toggle("active", s.chatOn);
  $("setChatState").textContent = s.chatOn ? t("on") : t("off");
  $("maxVal").textContent = s.maxPeers;
  document.querySelectorAll("#doorSwatches button").forEach(function (b) {
    b.classList.toggle("active", b.dataset.door === (s.doorColor || "pink"));
  });
  $("setE2eeBtn").classList.toggle("active", !!s.e2ee);
  $("setE2eeState").textContent = s.e2ee ? t("on") : t("off");
  // وسط تماس عوض نمی‌شود؛ فقط سازنده‌ی اتاق در لابی انتخابش می‌کند.
  $("setE2eeBtn").disabled = settingsMode === "room";
  $("setE2eeBtn").style.opacity = settingsMode === "room" ? ".55" : "";
  $("roomTypeRow").style.display = s.e2ee ? "" : "none";
  $("typePrivate").textContent = t("typePrivate");
  $("typePublic").textContent = t("typePublic");
  $("typePrivate").style.background = s.publicRoom ? "#232323" : "var(--amber)";
  $("typePrivate").style.color = s.publicRoom ? "var(--amber)" : "var(--amber-ink)";
  $("typePublic").style.background = s.publicRoom ? "var(--amber)" : "#232323";
  $("typePublic").style.color = s.publicRoom ? "var(--amber-ink)" : "var(--amber)";
  if (s.e2ee) $("settingsHint").textContent =
    t(s.publicRoom ? "typePublicHint" : "typePrivateHint");
  if (document.activeElement !== $("roomPasswordInput")) {
    $("roomPasswordInput").value = settingsMode === "lobby" ? lobbyPassword : "";
    $("roomPasswordInput").placeholder =
      settingsMode === "room" && s.hasPassword ? "••••••" : t("roomPasswordPh");
  }
}
function changeSettings(patch) {
  var s = Object.assign({}, currentSettings(), patch);
  s.maxPeers = Math.min(40, Math.max(2, s.maxPeers));
  if (settingsMode === "room") {
    if (!isHost) return;
    applyRoomSettings(s);
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "settings", settings: s }));
    }
  } else {
    presetSettings = s;
    syncSettingsSheet();
  }
}
function renderPeople() {
  var list = $("peopleList");
  if (!list) return;
  list.textContent = "";
  function row(name, tags, kickId, entry) {
    var div = document.createElement("div"); div.className = "person";
    var nm = document.createElement("span"); nm.className = "nm"; nm.textContent = name;
    div.appendChild(nm);
    (tags || []).forEach(function (tag) {
      if (!tag) return;
      var tg = document.createElement("span"); tg.className = "tag"; tg.textContent = tag;
      div.appendChild(tg);
    });
    if (kickId && isHost && entry) {
      var presBtn = document.createElement("button");
      presBtn.type = "button"; presBtn.className = "presenterBtn";
      presBtn.textContent = entry.presenter ? t("removePresenter") : t("makePresenter");
      presBtn.onclick = function () {
        if (ws && ws.readyState === 1) {
          ws.send(JSON.stringify({ type: "presenter", id: kickId, on: !entry.presenter }));
        }
      };
      div.appendChild(presBtn);
    }
    if (kickId && isHost) {
      var hostBtn = document.createElement("button");
      hostBtn.type = "button"; hostBtn.className = "transfer";
      hostBtn.textContent = t("makeHost");
      hostBtn.onclick = function () {
        if (ws && ws.readyState === 1) {
          ws.send(JSON.stringify({ type: "transfer-host", id: kickId }));
        }
      };
      div.appendChild(hostBtn);
      var btn = document.createElement("button"); btn.type = "button"; btn.textContent = t("kick");
      btn.onclick = function () {
        if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "kick", id: kickId }));
      };
      div.appendChild(btn);
    }
    list.appendChild(div);
  }
  row(myName + " (" + t("you") + ")",
      [isHost ? t("hostTag") : "", myPresenter ? t("presenterTag") : "",
       myStatus ? statusIcon(myStatus) + " " + statusLabel(myStatus) : ""], null, null);
  peers.forEach(function (entry, id) {
    row(entry.name,
      [id === hostId ? t("hostTag") : "", entry.presenter ? t("presenterTag") : "",
       entry.status ? statusIcon(entry.status) + " " + statusLabel(entry.status) : "",
       entry.handUp ? "✋" : ""], id, entry);
  });
}

// ---------- کلاس: نظرسنجی، پرسش‌وپاسخ، یادداشت، تخته، وضعیت ----------
function isMod() { return isHost || myPresenter; }
function statusIcon(st) {
  return { agree: "👍", disagree: "👎", faster: "⏩", slower: "🐢", away: "🚶" }[st] || "";
}
function statusLabel(st) {
  return t({ agree: "stAgree", disagree: "stDisagree", faster: "stFaster",
             slower: "stSlower", away: "stAway" }[st] || "statusLabel");
}
function wsSend(obj) { if (ws && ws.readyState === 1) ws.send(JSON.stringify(obj)); }
function openClass(pane) {
  $("moreSheet").hidden = true;
  $("classSheet").hidden = false;
  if (pane) switchClassPane(pane);
  syncClassUi();
}
function switchClassPane(pane) {
  document.querySelectorAll("#classTabs button").forEach(function (b) {
    b.classList.toggle("active", b.dataset.pane === pane);
  });
  ["poll", "qa", "notes", "board"].forEach(function (name) {
    $("pane-" + name).hidden = name !== pane;
  });
  $("classSheet").classList.toggle("boardMode", pane === "board");
  if (pane === "board") redrawBoard();
}
function syncClassUi() {
  if (!$("classSheet")) return;
  $("pollCreate").hidden = !isMod();
  var notes = $("notesText");
  notes.readOnly = !isMod();
  $("notesHint").textContent = t(isMod() ? "notesHostHint" : "notesReadHint");
  $("boardShowBtn").hidden = !isMod();
  $("boardClearBtn").hidden = !isMod();
  document.querySelectorAll("#statusRow button").forEach(function (b) {
    b.classList.toggle("active", b.dataset.status === myStatus);
  });
  renderPoll(); renderQa();
  if ($("muteAllBtn")) $("muteAllBtn").hidden = !isMod();
}
function renderPoll() {
  var view = $("pollView");
  if (!view) return;
  view.textContent = "";
  if (!classPoll) {
    var none = document.createElement("p"); none.className = "hint";
    none.textContent = t("pollNone"); view.appendChild(none); return;
  }
  var q = document.createElement("div"); q.className = "pollQ";
  q.textContent = classPoll.question; view.appendChild(q);
  var total = classPoll.counts.reduce(function (a, b) { return a + b; }, 0);
  classPoll.options.forEach(function (opt, idx) {
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "pollOpt" + (classPoll.myVote === idx ? " mine" : "");
    var bar = document.createElement("span"); bar.className = "bar";
    bar.style.width = (total ? Math.round(classPoll.counts[idx] / total * 100) : 0) + "%";
    var row = document.createElement("span"); row.className = "row";
    var label = document.createElement("span");
    label.textContent = (classPoll.myVote === idx ? "✓ " : "") + opt;
    var count = document.createElement("span");
    count.textContent = classPoll.counts[idx] +
      (total ? " · " + Math.round(classPoll.counts[idx] / total * 100) + "%" : "");
    row.appendChild(label); row.appendChild(count);
    btn.appendChild(bar); btn.appendChild(row);
    btn.disabled = !classPoll.open;
    btn.onclick = function () { wsSend({ type: "poll-vote", choice: idx }); };
    view.appendChild(btn);
  });
  var meta = document.createElement("p"); meta.className = "hint";
  meta.textContent = t("pollVotes", { n: total }) +
    (classPoll.open ? "" : " · " + t("pollClosed"));
  view.appendChild(meta);
  if (isMod()) {
    var actions = document.createElement("div"); actions.className = "actions";
    if (classPoll.open) {
      var closeBtn = document.createElement("button");
      closeBtn.textContent = t("pollClose");
      closeBtn.onclick = function () { wsSend({ type: "poll-close" }); };
      actions.appendChild(closeBtn);
    }
    var clearBtn = document.createElement("button");
    clearBtn.className = "ghost"; clearBtn.textContent = t("pollClear");
    clearBtn.onclick = function () { wsSend({ type: "poll-close", clear: true }); };
    actions.appendChild(clearBtn);
    view.appendChild(actions);
  }
}
function renderQa() {
  var list = $("qaList");
  if (!list) return;
  list.textContent = "";
  if (!classQa || !classQa.length) {
    var none = document.createElement("p"); none.className = "hint";
    none.textContent = t("qaNone"); list.appendChild(none); return;
  }
  classQa.forEach(function (item) {
    var div = document.createElement("div");
    div.className = "qaItem" + (item.answered ? " answered" : "");
    var who = document.createElement("div"); who.className = "who";
    who.textContent = item.from === myId ? t("you") : item.name;
    var txt = document.createElement("div"); txt.className = "txt";
    txt.textContent = item.text;
    div.appendChild(who); div.appendChild(txt);
    if (item.answered) {
      var done = document.createElement("div"); done.className = "who";
      done.textContent = t("qaAnswered"); div.appendChild(done);
    } else if (isMod()) {
      var row = document.createElement("div"); row.className = "row";
      var ans = document.createElement("button"); ans.type = "button";
      ans.textContent = t("qaAnswer");
      ans.onclick = function () { wsSend({ type: "qa-answer", id: item.id }); };
      var dis = document.createElement("button"); dis.type = "button";
      dis.textContent = t("qaDismiss");
      dis.onclick = function () { wsSend({ type: "qa-dismiss", id: item.id }); };
      row.appendChild(ans); row.appendChild(dis); div.appendChild(row);
    }
    list.appendChild(div);
  });
}
function applyClassroom(c) {
  if (!c) return;
  classPoll = c.poll || null;
  classQa = Array.isArray(c.qa) ? c.qa : [];
  if (typeof c.notes === "string") $("notesText").value = c.notes;
  boardStrokes = Array.isArray(c.board) ? c.board : [];
  redrawBoard(); syncClassUi();
}
function drawStroke(ctx, stroke, w, h) {
  if (!stroke.points || stroke.points.length < 2) return;
  ctx.strokeStyle = stroke.color || "#ffb84d";
  ctx.lineWidth = stroke.width || 3;
  ctx.lineCap = "round"; ctx.lineJoin = "round";
  ctx.beginPath();
  ctx.moveTo(stroke.points[0][0] * w, stroke.points[0][1] * h);
  stroke.points.slice(1).forEach(function (pt) { ctx.lineTo(pt[0] * w, pt[1] * h); });
  ctx.stroke();
}
function redrawBoard() {
  var canvas = $("boardCanvas");
  if (!canvas) return;
  var ctx = canvas.getContext("2d");
  ctx.fillStyle = "#101010"; ctx.fillRect(0, 0, canvas.width, canvas.height);
  boardStrokes.forEach(function (st) { drawStroke(ctx, st, canvas.width, canvas.height); });
}
function sharingActive() {
  if (screenStream) return true;
  var found = false;
  peers.forEach(function (entry) { if (entry.screenTile) found = true; });
  return found;
}
function syncFloatChat() {
  var box = $("floatChat");
  if (!box) return;
  var sharing = sharingActive();
  if (!sharing && wasSharing) floatDismissed = false;
  wasSharing = sharing;
  var show = sharing && !floatDismissed && roomSettings.chatOn &&
             document.body.classList.contains("incall");
  box.classList.toggle("show", !!show);
  if (show) {
    unread = 0; $("chatUnread").classList.remove("show");
    var list = $("floatList"); list.scrollTop = list.scrollHeight;
  }
}

function connectWs(isReconnect) {
  var proto = location.protocol === "https:" ? "wss:" : "ws:";
  var sock = new WebSocket(proto + "//" + location.host + "/ws/" + room);
  ws = sock;
  sock.onopen = function () {
    if (ws !== sock) { try { sock.close(); } catch (e) {} return; }
    var resumeToken = null;
    try { resumeToken = sessionStorage.getItem("khras-resume:" + room); } catch (e) {}
    sock.send(JSON.stringify({ type: "join", name: myName, settings: presetSettings,
      roomPassword: lobbyPassword, resumeToken: resumeToken,
      e2eePub: e2eeIdentity ? e2eeIdentity.pubJwk : null,
      e2eeSig: e2eeIdentity ? e2eeIdentity.sig : null,
      e2eePlain: plainMode || plainConsent,
      e2eeCapable: e2eeSupported }));
  };
  sock.onmessage = function (ev) {
    if (ws !== sock) return;
    var msg;
    try { msg = JSON.parse(ev.data); } catch (e) { return; }
    if (msg.type === "welcome") {
      joinedRoom = true; // از اینجا به بعد انتشار مجاز است، نه در لابی
      myId = msg.id; myToken = msg.token; myJoinedAt = msg.joinedAt || Date.now();
      if (msg.resumeToken) {
        try { sessionStorage.setItem("khras-resume:" + room, msg.resumeToken); } catch (e) {}
      }
      isHost = !!msg.host; hostId = msg.hostId; roomLocked = !!msg.locked;
      myPresenter = !!msg.presenter; applyClassroom(msg.classroom);
      usageInfo = isHost ? (msg.usage || null) : null; renderUsage();
      applyRoomSettings(msg.settings);
      reconnectDelay = 1000;
      msg.peers.forEach(ensurePeer);
      if (Array.isArray(msg.history)) {
        $("chatList").textContent = "";
        if (!msg.history.length) {
          var emptyDiv = document.createElement("div");
          emptyDiv.id = "chatEmpty"; emptyDiv.textContent = t("chatEmpty");
          $("chatList").appendChild(emptyDiv);
        }
        msg.history.forEach(function (h) { addChat(h, true); });
      }
      $("pendingSheet").hidden = true;
      updateCount(); syncButtons(); sendState(); syncE2eeBadge();
      if (handUp) ws.send(JSON.stringify({ type: "hand", up: true }));
      if (myStatus) ws.send(JSON.stringify({ type: "status", status: myStatus }));
      if (roomIsE2ee() && !e2eeSupported && !plainConsent) {
        // اتاق رمزنگاری‌شده است ولی کلید/پشتیبانی نداریم: هشدار و انتخاب صریح،
        // پیش از هر انتشار رسانه. ادامه‌ی بی‌صدا وجود ندارد.
        pendingWelcome = { peers: msg.peers, isReconnect: isReconnect };
        askPlainContinue("e2eeWarnUnsupported")
          .then(function (continuePlain) {
            var pending = pendingWelcome; pendingWelcome = null;
            if (!continuePlain) { leaving = true; location.href = location.pathname; return; }
            // وسط تماس برگشت به باز ممکن نیست؛ با رضایت صریح دوباره وارد می‌شویم
            // تا میزبان/بقیه از اول نشان «بدون رمزنگاری» را ببینند.
            plainConsent = true; plainMode = true;
            pendingWelcome = null;
            syncE2eeBadge();
            var oldSock = ws; ws = null; joinedRoom = false;
            if (oldSock) { try { oldSock.close(); } catch (e) {} }
            connectWs(true);
          });
      } else {
        if (roomIsE2ee() && plainConsent) plainMode = true;
        syncE2eeBadge();
        scheduleRotate();
        beginSfu(msg.peers, isReconnect);
      }
      clearInterval(pingTimer);
      pingTimer = setInterval(function () {
        if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "ping" }));
      }, 30000);
    }
    else if (msg.type === "peer-joined") {
      ensurePeer(msg.peer); updateCount(); syncE2eeBadge();
      setStatus(t("peerJoined", { name: msg.peer.name }));
      scheduleRotate(); // دوره‌ی تازه: تازه‌وارد گذشته را نمی‌خواند
    }
    else if (msg.type === "password-wrong" || msg.type === "password-rate") {
      $("passwordHint").textContent =
        t(msg.type === "password-rate" ? "passwordRate" : "passwordWrong");
      $("passwordSheet").hidden = false;
      setTimeout(function () { $("passwordInput").focus(); }, 250);
    }
    else if (msg.type === "pending") {
      $("pendingText").textContent = t("pendingText");
      $("pendingSheet").hidden = false;
      syncE2eeBadge();
      if (!e2eeSupported && !plainConsent) {
        askPlainContinue("e2eeWarnUnsupported").then(function (continuePlain) {
          if (!continuePlain) { leaving = true; location.href = location.pathname; return; }
          plainConsent = true; plainMode = true;
          if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "e2ee-plain" }));
        });
      }
    }
    else if (msg.type === "rejected") {
      $("pendingSheet").hidden = true;
      leaving = true;
      setStatus(t("rejectedMsg"));
      setTimeout(function () { location.href = location.pathname; }, 2600);
    }
    else if (msg.type === "approval-timeout") {
      $("pendingSheet").hidden = true;
      leaving = true;
      setStatus(t("approvalTimeout"));
      setTimeout(function () { location.href = location.pathname; }, 2600);
    }
    else if (msg.type === "host-left") {
      $("pendingSheet").hidden = true;
      leaving = true;
      setStatus(t("hostLeftMsg"));
      setTimeout(function () { location.href = location.pathname; }, 2600);
    }
    else if (msg.type === "banned") {
      kickedOut = true; leaving = true;
      try { sessionStorage.removeItem("khras-resume:" + room); } catch (e) {}
      setStatus(t("bannedMsg"));
      setTimeout(function () { location.reload(); }, 2600);
    }
    else if (msg.type === "password-too-short") { setStatus(t("passwordTooShort")); }
    else if (msg.type === "approve-blocked") { setStatus(t("approveBlocked")); }
    else if (msg.type === "plain-rejected") { setStatus(t("plainRejected")); }
    else if (msg.type === "join-queue") { renderApproveQueue(msg.queue || []); }
    else if (msg.type === "e2ee-epoch") { handleEpochMsg(msg); }
    else if (msg.type === "e2ee-plain") {
      var plainEntry = peers.get(msg.id);
      if (plainEntry) plainEntry.e2eePlain = true;
      markPlainSender(msg.id);
      syncE2eeBadge();
      scheduleRotate();
    }
    else if (msg.type === "peer-published") {
      ensurePeer(msg.peer);
      enqueue(function () { return subscribeTo(msg.peer); });
    }
    else if (msg.type === "peer-left") {
      var entry = peers.get(msg.id);
      if (entry) {
        if (entry.screenTile) entry.screenTile.tile.remove();
        entry.tile.remove(); peers.delete(msg.id);
        setStatus(t("peerLeft", { name: entry.name }));
      }
      updateCount(); syncE2eeBadge();
      scheduleRotate(); // دوره‌ی تازه: رفته آینده را نمی‌خواند
    }
    else if (msg.type === "peer-state") {
      var e2 = peers.get(msg.id);
      if (e2) {
        e2.state = msg.state || {};
        if (e2.state.sharing && !e2.screenTile) {
          // اشتراک صفحه اعلام شده ولی کاشی نیامده: دوباره مشترک شو
          (e2.tracks || []).forEach(function (x) {
            if (x.slot === "screen") e2.subscribed.delete(x.trackName);
          });
          enqueue(function () { return subscribeTo({ id: e2.id }); });
        }
        if (!e2.state.sharing && e2.screenTile) {
          e2.screenTile.tile.remove(); e2.screenTile = null; e2.screenStream = new MediaStream();
        }
        e2.empty.style.display = (e2.state.camOn === false || e2.state.audioOnly) ? "flex" : "none";
        setBadges(e2); layout();
      }
    }
    else if (msg.type === "chat") { addChat(msg); }
    else if (msg.type === "sync") {
      if (msg.settings) applyRoomSettings(msg.settings);
      if (msg.hostId) {
        hostId = msg.hostId; isHost = hostId === myId; syncMore(); renderPeople();
      }
      if (isHost && msg.usage) usageInfo = msg.usage;
      if (!isHost) usageInfo = null;
      renderUsage();
      var seen = new Set();
      (msg.peers || []).forEach(function (peer) {
        seen.add(peer.id);
        ensurePeer(peer);
        var entryNow = peers.get(peer.id);
        if (peer.sessionId && peer.tracks.length && entryNow &&
            peer.tracks.some(function (x) { return !entryNow.subscribed.has(x.trackName); })) {
          enqueue(function () { return subscribeTo(peer); });
        }
      });
      peers.forEach(function (entry, id) {
        if (!seen.has(id)) {
          if (entry.screenTile) entry.screenTile.tile.remove();
          entry.tile.remove(); peers.delete(id);
        }
      });
      updateCount();
    }
    else if (msg.type === "chat-rate") { setStatus(t("chatRate")); }
    else if (msg.type === "chat-e2ee-required") { setStatus(t("e2eeChatWaitKey")); }
    else if (msg.type === "reaction") { showReaction(msg.from, msg.emoji); }
    else if (msg.type === "hand") {
      var e3 = msg.from === myId ? null : peers.get(msg.from);
      if (e3) { e3.handUp = !!msg.up; setBadges(e3); }
      if (msg.from !== myId) setStatus(t(msg.up ? "handUpMsg" : "handDownMsg", { name: msg.name }));
    }
    else if (msg.type === "room-settings") {
      var wasLocked = roomLocked;
      var wasPublic = roomSettings.publicRoom;
      applyRoomSettings(msg.settings);
      syncE2eeBadge();
      if (wasPublic !== roomSettings.publicRoom) scheduleRotate();
      if (roomLocked !== wasLocked) {
        setStatus(t(roomLocked ? "lockedNow" : "unlockedNow"));
      }
    }
    else if (msg.type === "room-locked") {
      roomLocked = !!msg.locked; roomSettings.locked = roomLocked; syncMore();
    }
    else if (msg.type === "chat-off") { setStatus(t("chatOffMsg")); }
    else if (msg.type === "usage") {
      if (isHost && msg.usage) { usageInfo = msg.usage; renderUsage(); }
    }
    else if (msg.type === "host-changed") {
      hostId = msg.hostId; isHost = hostId === myId; syncMore(); renderPeople();
      if (!isHost) { usageInfo = null; }
      renderUsage();
      if (isHost) setStatus(t("youAreHost"));
      else if (msg.name) setStatus(t("hostNow", { name: msg.name }));
      scheduleRotate();
    }
    else if (msg.type === "full") { setStatus(t("roomFull", { max: msg.max })); leaving = true; }
    else if (msg.type === "locked") { setStatus(t("roomLockedJoin")); leaving = true; }
    else if (msg.type === "usage-cap") { setStatus(t("usageCap")); leaving = true; }
    else if (msg.type === "peer-status") {
      if (msg.id === myId) { myStatus = msg.status || ""; }
      var se = peers.get(msg.id);
      if (se) { se.status = msg.status || ""; setBadges(se); }
      syncClassUi(); renderPeople();
    }
    else if (msg.type === "presenter-changed") {
      if (msg.id === myId) {
        myPresenter = !!msg.on;
        setStatus(t(msg.on ? "youPresenter" : "presenterOff", { name: myName }));
      } else {
        var pe = peers.get(msg.id);
        if (pe) { pe.presenter = !!msg.on; setBadges(pe); }
        setStatus(t(msg.on ? "presenterOn" : "presenterOff", { name: msg.name }));
      }
      syncMore(); syncClassUi(); renderPeople();
    }
    else if (msg.type === "mute-all") {
      var mt = track("audio");
      if (mt && mt.enabled) {
        mt.enabled = false; micPublish = false;
        syncButtons(); sendState();
      }
      setStatus(t("mutedBy", { name: msg.name }));
    }
    else if (msg.type === "poll") {
      var hadPoll = !!classPoll;
      classPoll = msg.poll || null;
      renderPoll();
      if (classPoll && classPoll.open && !hadPoll && $("classSheet").hidden) {
        setStatus(t("pollBy", { name: classPoll.by || "" }) + ": " + classPoll.question);
      }
    }
    else if (msg.type === "qa-item") {
      var qi = classQa.findIndex(function (q) { return q.id === msg.item.id; });
      if (qi >= 0) classQa[qi] = msg.item; else classQa.push(msg.item);
      renderQa();
      if (isMod() && msg.item.from !== myId && !msg.item.answered) {
        setStatus(t("qa") + ": " + msg.item.name);
      }
    }
    else if (msg.type === "qa-removed") {
      classQa = classQa.filter(function (q) { return q.id !== msg.id; });
      renderQa();
    }
    else if (msg.type === "qa-sync") { classQa = msg.qa || []; renderQa(); }
    else if (msg.type === "notes") { $("notesText").value = msg.text || ""; }
    else if (msg.type === "board-stroke") {
      boardStrokes.push(msg.stroke);
      if (boardStrokes.length > 500) boardStrokes = boardStrokes.slice(-500);
      var bc = $("boardCanvas");
      if (bc && !$("pane-board").hidden) {
        drawStroke(bc.getContext("2d"), msg.stroke, bc.width, bc.height);
      }
    }
    else if (msg.type === "board-clear") { boardStrokes = []; redrawBoard(); }
    else if (msg.type === "board-show") {
      openClass("board");
      setStatus(t("boardShown", { name: msg.by || "" }));
    }
    else if (msg.type === "classroom-e2ee") { setStatus(t("classroomE2ee")); }
    else if (msg.type === "kicked") {
      kickedOut = true; leaving = true;
      try { sessionStorage.removeItem("khras-resume:" + room); } catch (e) {}
      setStatus(t("kicked"));
      setTimeout(function () { location.reload(); }, 2600);
    }
  };
  sock.onclose = function () {
    if (ws !== sock) return; // سوکت قدیمی نباید اتصال تازه را خراب کند
    joinedRoom = false;
    if (!$("passwordSheet").hidden) return; // منتظر رمز کاربر می‌مانیم
    clearInterval(pingTimer);
    if (leaving || kickedOut || !document.body.classList.contains("incall")) return;
    setStatus(t("reconnecting"));
    peers.forEach(function (entry) {
      if (entry.screenTile) entry.screenTile.tile.remove();
      entry.tile.remove();
    });
    peers.clear(); midOwner.clear();
    if (pc) { try { pc.close(); } catch (e) {} pc = null; }
    sessionId = null;
    updateCount();
    setTimeout(function () { connectWs(true); }, reconnectDelay);
    reconnectDelay = Math.min(reconnectDelay * 2, 15000);
  };
}
function syncLobby() {
  $("lobbyMic").classList.toggle("active", lobbyMicOn);
  $("lobbyMicState").textContent = lobbyMicOn ? t("on") : t("off");
  $("lobbyCam").classList.toggle("active", lobbyCamOn);
  $("lobbyCamState").textContent = lobbyCamOn ? t("on") : t("off");
  var v = track("video");
  var showPreview = !!(lobbyCamOn && v && v.readyState === "live" && v.enabled);
  $("lobbyFlipBtn").style.display = showPreview ? "flex" : "none";
  $("preview").style.display = showPreview ? "block" : "none";
  $("previewEmpty").style.display = showPreview ? "none" : "flex";
}
$("lobbyMic").onclick = function () {
  lobbyMicOn = !lobbyMicOn; micPublish = lobbyMicOn;
  var a = track("audio"); if (a) a.enabled = lobbyMicOn;
  syncLobby();
};
$("lobbyCam").onclick = async function () {
  if (lobbyCamBusy) return;
  lobbyCamBusy = true;
  try {
    if (lobbyReady) await lobbyReady;
    if (lobbyCamOn) {
      // خاموش: ترک واقعاً متوقف و حذف می‌شود تا پیش‌نمایش برود و چیزی منتشر نشود.
      lobbyCamOn = false; camPublish = false; camWasOn = false;
      var v = track("video");
      if (v) { v.stop(); if (localStream) localStream.removeTrack(v); }
      $("preview").srcObject = localStream;
    } else {
      // روشن: اجازه/ترک تازه گرفته می‌شود و پیش‌نمایش برمی‌گردد؛ ورود با همین وضعیت منتشر می‌کند.
      setStatus(t("openingCam"));
      var fresh = await getKind("video");
      if (!localStream) localStream = new MediaStream();
      var old = track("video"); if (old) { old.stop(); localStream.removeTrack(old); }
      fresh.enabled = true;
      localStream.addTrack(fresh);
      lobbyCamOn = true; camPublish = true; camWasOn = true;
      $("preview").srcObject = localStream;
      $("preview").play().catch(function () {});
      setStatus("");
    }
  } catch (e) {
    lobbyCamOn = false; camPublish = false;
    setStatus(mediaErrorText("video", e));
  } finally {
    lobbyCamBusy = false;
    syncLobby();
  }
};
// لابی پیش از ورود: getUserMedia فقط برای پیش‌نمایش محلی است. در لابی هیچ
// WebSocket، session، publish یا اعلام trackی وجود ندارد؛ انتشار فقط بعد از
// welcome اتاق و بر اساس وضعیت کلیدهای لابی شروع می‌شود.
lobbyReady = (async function () {
  localStream = await getMedia();
  var a = track("audio");
  if (a) { a.enabled = lobbyMicOn; micPublish = lobbyMicOn; }
  else { lobbyMicOn = false; micPublish = false; }
  if (localStream && track("video")) {
    $("preview").srcObject = localStream;
    $("preview").play().catch(function () {});
  } else { lobbyCamOn = false; camPublish = false; }
  syncLobby();
})();

var DOOR_HEX = { pink: "#ff8fb8", mint: "#3fd9a4", sky: "#4db2f0",
  lavender: "#9a7be0", peach: "#ff9a4d", lemon: "#ffd21f" };
function sceneMap() {
  var box = $("joinBox"), img = $("doorScene");
  if (!box || !img) return null;
  var w = box.clientWidth, h = Math.max(0, box.clientHeight - 210);
  var scale = Math.max(w / 1440, h / 810);
  var dw = 1440 * scale, dh = 810 * scale;
  return { ox: (w - dw) / 2, oy: (h - dh) * 0.38, dw: dw, dh: dh };
}
function placeSceneOverlays() {
  var m = sceneMap(); if (!m) return;
  var door = { x: 0.379, y: 0.248, w: 0.132, h: 0.462 };
  ["doorTint", "doorLight", "doorPanel"].forEach(function (id) {
    var el = $(id);
    el.style.left = (m.ox + door.x * m.dw) + "px";
    el.style.top = (m.oy + door.y * m.dh) + "px";
    el.style.width = (door.w * m.dw) + "px";
    el.style.height = (door.h * m.dh) + "px";
  });
}
function applyDoorColor(name) {
  var tint = $("doorTint");
  if (!tint) return;
  $("doorPanel").style.background = "linear-gradient(100deg,#ffffff," +
    (DOOR_HEX[name] || DOOR_HEX.pink) + " 65%)";
  if (!name || name === "pink" || !DOOR_HEX[name]) { tint.style.display = "none"; return; }
  tint.style.background = DOOR_HEX[name];
  tint.style.display = "block";
  placeSceneOverlays();
}
window.addEventListener("resize", placeSceneOverlays);
document.querySelectorAll("#doorSwatches button").forEach(function (b) {
  b.onclick = function () {
    changeSettings({ doorColor: b.dataset.door });
    applyDoorColor(b.dataset.door);
  };
});
function playDoorOpen() {
  return new Promise(function (resolve) {
    placeSceneOverlays();
    $("joinBox").classList.add("opening");
    setTimeout(resolve, 950);
  });
}
var laughCount = 0;
function bumpLaugh() {
  laughCount += 1;
  var meter = $("laughMeter");
  meter.hidden = false;
  $("laughFill").style.height = Math.min(100, laughCount / 20 * 100) + "%";
  if (laughCount >= 20) {
    laughCount = 0;
    setTimeout(function () { $("laughFill").style.height = "0%"; }, 600);
    setStatus(t("laughFull"));
    var colors = ["#ff8fb8", "#5eead4", "#ffe066", "#b79ced", "#7be495"];
    for (var i = 0; i < 70; i++) {
      var c = document.createElement("div");
      c.className = "confetti";
      c.style.left = Math.random() * 100 + "vw";
      c.style.background = colors[i % colors.length];
      c.style.animationDelay = (Math.random() * 0.5) + "s";
      document.body.appendChild(c);
      setTimeout(function (el) { el.remove(); }, 3200, c);
    }
  }
}
placeSceneOverlays();
if (typeof room === "string" && room) {
  fetch("/api/door?room=" + encodeURIComponent(room))
    .then(function (r) { return r.json(); })
    .then(function (d) { if (d && d.doorColor) applyDoorColor(d.doorColor); })
    .catch(function () {});
}
$("joinBtn").onclick = async function () {
  if ($("joinBtn").disabled) return; // دوبار کلیک = دوبار ورود نمی‌شود
  $("joinBtn").disabled = true;
  if (lobbyPassword && lobbyPassword.length < 4) {
    setStatus(t("passwordTooShort"));
    $("joinBtn").disabled = false;
    return;
  }
  if (e2eeWanted() && !e2eeSupported && !plainConsent) {
    var continuePlain = await askPlainContinue("e2eeWarnUnsupported");
    if (!continuePlain) { $("joinBtn").disabled = false; return; }
    plainConsent = true;
  }
  if (e2eeSupported) {
    try {
      var identity = await prepareE2eeIdentity();
      if (!identity) throw new Error("no-identity");
    } catch (e) {
      // ساخت کلید نشد: بی‌صدا باز ادامه نمی‌دهیم؛ مسیر هشدار «بدون رمزنگاری».
      e2eeIdentity = null;
      e2eeSupported = false;
      if (e2eeWanted() && !plainConsent) {
        var continuePlain2 = await askPlainContinue("e2eeWarnUnsupported");
        if (!continuePlain2) { $("joinBtn").disabled = false; return; }
        plainConsent = true;
      }
    }
  }
  myName = cleanName($("name").value) || t("guest");
  try { localStorage.setItem("tamas-name", myName); } catch (e) {}
  setStatus(t("gettingMedia"));
  if (lobbyReady) await lobbyReady;
  if (!localStream) localStream = await getMedia();
  if (!localStream) setStatus(t("listenOnly"));
  // وضعیت نهایی لابی، تنها مبنای انتشار بعد از ورود است.
  var lobbyAudio = track("audio"), lobbyVideo = track("video");
  micPublish = !!(lobbyMicOn && lobbyAudio && lobbyAudio.readyState === "live");
  if (lobbyAudio) lobbyAudio.enabled = micPublish;
  camPublish = !!(lobbyCamOn && lobbyVideo && lobbyVideo.readyState === "live");
  if (lobbyVideo && lobbyVideo.readyState === "live") lobbyVideo.enabled = camPublish;
  await playDoorOpen();
  document.body.classList.add("incall");
  $("joinBox").hidden = true;
  $("grid").hidden = false;
  $("controls").style.display = "flex";
  var me = makeTile(myName + " (" + t("you") + ")", true);
  localTile = me.tile; localEmpty = me.empty; localVideo = me.video;
  if (localStream) {
    me.video.srcObject = localStream; me.video.play().catch(function () {});
    watchAudio(localStream, me.tile);
  }
  syncButtons();
  layout();
  syncE2eeBadge();
  connectWs(false);
};
async function toggleKind(kind) {
  if (kind === "video" && audioOnly) { setAudioOnly(false); return; }
  var tr = track(kind);
  if (kind === "video" && tr && tr.readyState === "live") {
    // خاموش کردن دوربین هم ارسال به بقیه را قطع می‌کند هم پیش‌نمایش خودت را
    // (آواتار می‌بینی)؛ روشن کردن هر دو را برمی‌گرداند.
    if (camPublish && tr.enabled) {
      camPublish = false; camWasOn = false;
      tr.enabled = false;
      if (senders.video) senders.video.replaceTrack(null).catch(function () {});
      syncButtons(); sendState(); setStatus("");
    } else {
      camPublish = true; camWasOn = true;
      tr.enabled = true;
      syncButtons(); sendState(); setStatus("");
      if (pc && sessionId) {
        if (videoPublished && senders.video) {
          senders.video.replaceTrack(tr).catch(function () {
            enqueue(function () { return publishTracks([{ track: tr, slot: "video" }]); })
              .catch(function () { setStatus(t("publishFailed")); });
          });
        } else {
          videoPublished = true;
          enqueue(function () { return publishTracks([{ track: tr, slot: "video" }]); })
            .catch(function () { videoPublished = false; setStatus(t("publishFailed")); });
        }
      }
    }
    return;
  }
  if (kind === "audio" && tr && tr.readyState === "live" && !audioPublished) {
    micPublish = true; tr.enabled = true;
    syncButtons(); sendState();
    if (pc && sessionId) {
      audioPublished = true;
      enqueue(function () { return publishTracks([{ track: tr, slot: "audio" }]); })
        .catch(function () { audioPublished = false; setStatus(t("publishFailed")); });
    }
    return;
  }
  if (tr && tr.readyState === "live") {
    tr.enabled = !tr.enabled;
    if (kind === "audio") micPublish = tr.enabled;
    if (kind === "video") camWasOn = tr.enabled;
    syncButtons(); sendState(); return;
  }
  setStatus(kind === "video" ? t("openingCam") : t("openingMic"));
  var fresh;
  try { fresh = await getKind(kind); }
  catch (e) { setStatus(mediaErrorText(kind, e)); syncButtons(); return; }
  if (!localStream) localStream = new MediaStream();
  if (tr) localStream.removeTrack(tr);
  localStream.addTrack(fresh);
  if (localVideo && localVideo.srcObject !== localStream) localVideo.srcObject = localStream;
  if (localVideo) localVideo.play().catch(function () {});
  if (kind === "audio") watchAudio(localStream, localTile);
  syncButtons(); sendState(); updateCount();
  if (kind === "audio") { micPublish = true; audioPublished = true; }
  if (kind === "video") { camPublish = true; videoPublished = true; }
  if (pc && sessionId) {
    enqueue(function () { return publishTracks([{ track: fresh, slot: kind }]); })
      .catch(function () { setStatus(t("publishFailed")); });
  }
}
$("micBtn").onclick = function () { toggleKind("audio"); };
$("camBtn").onclick = function () { toggleKind("video"); };
async function toggleScreen() {
  if (screenStream) { stopScreen(); return; }
  if (!navigator.mediaDevices || !navigator.mediaDevices.getDisplayMedia) {
    setStatus(t("screenUnsupported")); return;
  }
  var stream;
  try { stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false }); }
  catch (e) {
    setStatus(e && e.name === "NotSupportedError" ? t("screenUnsupported") : t("screenDenied"));
    return;
  }
  screenStream = stream;
  var ui = makeTile(myName + " · " + t("sharingBadge"), false);
  screenTile = ui; ui.tile.classList.add("spot");
  addFullscreenBtn(ui);
  ui.empty.style.display = "none";
  ui.video.srcObject = stream; ui.video.muted = true;
  ui.video.play().catch(function () {});
  var vt = stream.getVideoTracks()[0];
  if (vt) vt.onended = function () { stopScreen(); };
  layout(); syncButtons(); sendState();
  setStatus(t("screenStarted"));
  if (pc && sessionId && vt) {
    enqueue(function () { return publishTracks([{ track: vt, slot: "screen" }]); })
      .catch(function () { setStatus(t("publishFailed")); });
  }
}
function stopScreen() {
  if (!screenStream) return;
  screenStream.getTracks().forEach(function (x) { x.onended = null; x.stop(); });
  screenStream = null;
  if (screenTile) { screenTile.tile.remove(); screenTile = null; }
  layout(); syncButtons(); sendState();
  setStatus(t("screenEnded"));
}
$("screenBtn").onclick = function () { $("moreSheet").hidden = true; toggleScreen(); };
var flipBusy = false;
function camSettings(tr) { try { return tr.getSettings ? tr.getSettings() : {}; } catch (e) { return {}; } }
async function acquireCam(constraints) {
  var stream = await navigator.mediaDevices.getUserMedia({ video: Object.assign(
    { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 } }, constraints) });
  return stream.getVideoTracks()[0] || null;
}
async function flipCamera() {
  if (flipBusy) return;
  var current = track("video");
  if (!current || current.readyState !== "live") { setStatus(t("flipFailed")); return; }
  flipBusy = true;
  var btns = document.querySelectorAll(".flipFab");
  btns.forEach(function (b) { b.disabled = true; });
  var wasEnabled = current.enabled;
  var curId = camSettings(current).deviceId || "";
  var next = facing === "user" ? "environment" : "user";
  // نامزدها: اول دوربین دیگری با شناسه‌ی دقیق (facingMode پیشنهادی روی خیلی
  // گوشی‌ها همان دوربین قبلی را برمی‌گرداند و چرخش بی‌اثر می‌شد)، بعد جهت دقیق.
  var attempts = [];
  try {
    var devs = (await navigator.mediaDevices.enumerateDevices())
      .filter(function (d) { return d.kind === "videoinput" && d.deviceId && d.deviceId !== curId; });
    var wantBack = next === "environment";
    devs.sort(function (a, b) {
      var score = function (d) {
        var l = (d.label || "").toLowerCase();
        var back = /back|rear|environment|world/.test(l), front = /front|user|facetime|selfie/.test(l);
        return (wantBack ? back : front) ? 0 : 1;
      };
      return score(a) - score(b);
    });
    devs.forEach(function (d) { attempts.push({ deviceId: { exact: d.deviceId } }); });
  } catch (e) {}
  attempts.push({ facingMode: { exact: next } });
  var fresh = null, stoppedCurrent = false;
  for (var round = 0; round < 2 && !fresh; round++) {
    for (var i = 0; i < attempts.length && !fresh; i++) {
      try {
        var cand = await acquireCam(attempts[i]);
        if (!cand) continue;
        var cid = camSettings(cand).deviceId || "";
        if (cid && curId && cid === curId) { cand.stop(); continue; }
        fresh = cand;
      } catch (e) { /* دوربین مشغول/ناسازگار؛ تلاش بعدی */ }
    }
    if (!fresh && !stoppedCurrent) {
      // بعضی گوشی‌ها تا دوربین فعلی آزاد نشود دوربین دوم را نمی‌دهند.
      current.stop(); stoppedCurrent = true;
    }
  }
  if (!fresh) {
    // برگرداندن دوربین قبلی تا تصویر از دست نرود.
    try { fresh = await acquireCam(curId ? { deviceId: { exact: curId } } : { facingMode: facing }); }
    catch (e) { try { fresh = await acquireCam({ facingMode: { ideal: facing } }); } catch (e2) {} }
    if (fresh) {
      next = facing;
      setStatus(t("flipFailed"));
    }
  }
  if (!fresh) {
    if (localStream) localStream.removeTrack(current);
    setStatus(t("flipFailed"));
    flipBusy = false;
    btns.forEach(function (b) { b.disabled = false; });
    syncButtons(); syncLobby();
    return;
  }
  var actual = camSettings(fresh).facingMode;
  if (actual === "user" || actual === "environment") next = actual;
  fresh.enabled = wasEnabled;
  if (localStream) { localStream.removeTrack(current); localStream.addTrack(fresh); }
  if (!stoppedCurrent) current.stop();
  facing = next;
  if (localTile) localTile.classList.toggle("rear", facing !== "user");
  $("preview").classList.toggle("rear", facing !== "user");
  if (localVideo) { localVideo.srcObject = localStream; localVideo.play().catch(function () {}); }
  if (!$("joinBox").hidden) { $("preview").srcObject = localStream; $("preview").play().catch(function () {}); }
  if (senders.video && camPublish && !audioOnly) {
    try { await senders.video.replaceTrack(fresh); }
    catch (e) {
      enqueue(function () { return publishTracks([{ track: fresh, slot: "video" }]); })
        .catch(function () { setStatus(t("publishFailed")); });
    }
  }
  flipBusy = false;
  btns.forEach(function (b) { b.disabled = false; });
  syncButtons(); syncLobby(); sendState();
}
$("lobbyFlipBtn").onclick = function () { flipCamera(); };
function setAudioOnly(on) {
  audioOnly = on;
  var v = track("video");
  // فقط صدا: تصویر نه ارسال می‌شود نه پیش‌نمایشش می‌ماند؛ برگشت، وضعیت قبلی را برمی‌گرداند.
  if (on) {
    camWasOn = camPublish;
    if (v) v.enabled = false;
    if (senders.video) senders.video.replaceTrack(null).catch(function () {});
  } else if (camWasOn && v && v.readyState === "live") {
    camPublish = true; v.enabled = true;
    if (videoPublished && senders.video) {
      senders.video.replaceTrack(v).catch(function () {});
    } else if (pc && sessionId) {
      videoPublished = true;
      enqueue(function () { return publishTracks([{ track: v, slot: "video" }]); })
        .catch(function () { videoPublished = false; setStatus(t("publishFailed")); });
    }
  }
  peers.forEach(function (entry) {
    entry.stream.getVideoTracks().forEach(function (x) { x.enabled = !on; });
    if (entry.screenStream) {
      entry.screenStream.getVideoTracks().forEach(function (x) { x.enabled = !on; });
    }
    entry.empty.style.display = on ? "flex" : (entry.state && entry.state.camOn === false ? "flex" : "none");
  });
  syncButtons(); sendState();
  setStatus(t(on ? "audioOnlyOn" : "audioOnlyOff"));
}
$("audioOnlyBtn").onclick = function () { $("moreSheet").hidden = true; setAudioOnly(!audioOnly); };
async function addChat(msg, isHistory) {
  var list = $("chatList");
  var empty = $("chatEmpty");
  if (empty) empty.remove();
  var div = document.createElement("div");
  div.className = "msg" + (msg.from === myId ? " me" : "");
  var who = document.createElement("div"); who.className = "who";
  who.textContent = msg.from === myId ? t("you") : msg.name;
  var txt = document.createElement("div"); txt.className = "txt";
  if (msg.enc) {
    var decrypted = await KhrasE2EE.decryptChat(msg.enc);
    txt.textContent = decrypted !== null ? decrypted : t("e2eeChatLocked");
    if (decrypted === null) lockedChats.push({ msg: msg, el: div });
  } else {
    txt.textContent = msg.text;
  }
  div.appendChild(who); div.appendChild(txt);
  list.appendChild(div);
  list.scrollTop = list.scrollHeight;
  var floatList = $("floatList");
  if (floatList) {
    floatList.appendChild(div.cloneNode(true));
    while (floatList.children.length > 40) floatList.firstChild.remove();
    floatList.scrollTop = floatList.scrollHeight;
  }
  if (!isHistory && $("chatSheet").hidden &&
      !$("floatChat").classList.contains("show") && msg.from !== myId) {
    unread += 1;
    var badge = $("chatUnread");
    badge.textContent = unread > 9 ? "9+" : String(unread);
    badge.classList.add("show");
  }
}
async function sendChat(fromInput) {
  var input = (fromInput && fromInput.value !== undefined) ? fromInput : $("chatInput");
  var text = input.value.trim().slice(0, 500);
  if (!text || !ws || ws.readyState !== 1) return;
  if (roomIsE2ee() && !plainMode) {
    var enc = await KhrasE2EE.encryptChat(text);
    if (!enc) { setStatus(t("e2eeChatWaitKey")); return; }
    ws.send(JSON.stringify({ type: "chat", enc: enc }));
  } else {
    ws.send(JSON.stringify({ type: "chat", text: text }));
  }
  input.value = "";
}
$("chatSend").onclick = function () { sendChat(); };
$("chatInput").addEventListener("keydown", function (e) { if (e.key === "Enter") sendChat(); });
function fitChatSheet() {
  // با باز شدن کیبورد، شیت بالای کیبورد می‌نشیند و آخرین پیام پنهان نمی‌ماند
  var sheet = $("chatSheet").querySelector(".sheet");
  var vv = window.visualViewport;
  if (!vv) { sheet.style.height = ""; sheet.style.bottom = ""; return; }
  sheet.style.height = Math.min(vv.height * 0.92, 560) + "px";
  sheet.style.bottom = Math.max(0, window.innerHeight - vv.height - vv.offsetTop) + "px";
  var list = $("chatList"); list.scrollTop = list.scrollHeight;
}
if (window.visualViewport) {
  window.visualViewport.addEventListener("resize", function () {
    if (!$("chatSheet").hidden) fitChatSheet();
  });
}
$("chatBtn").onclick = function () {
  if (sharingActive()) {
    floatDismissed = $("floatChat").classList.contains("show");
    $("floatChat").classList.remove("min");
    syncFloatChat();
    if (!floatDismissed) setTimeout(function () { $("floatInput").focus(); }, 150);
    return;
  }
  $("chatSheet").hidden = false;
  unread = 0; $("chatUnread").classList.remove("show");
  fitChatSheet();
  var list = $("chatList"); list.scrollTop = list.scrollHeight;
  setTimeout(function () { $("chatInput").focus(); }, 250);
};
$("chatBackdrop").onclick = function () { $("chatSheet").hidden = true; };
function showReaction(fromId, emoji) {
  bumpLaugh();
  var tile = fromId === myId ? localTile : (peers.get(fromId) || {}).tile;
  if (!tile) return;
  var span = document.createElement("span");
  span.className = "fly"; span.textContent = emoji;
  span.style.insetInlineStart = (35 + Math.random() * 30) + "%";
  tile.appendChild(span);
  setTimeout(function () { span.remove(); }, 2500);
}
$("reactBtn").onclick = function () { $("reactBar").classList.toggle("show"); };
document.querySelectorAll("#reactBar [data-emoji]").forEach(function (btn) {
  btn.onclick = function () {
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "reaction", emoji: btn.dataset.emoji }));
    }
  };
});
$("handBtn").onclick = function () {
  handUp = !handUp;
  $("handBtn").classList.toggle("active", handUp);
  if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "hand", up: handUp }));
};
$("classBtn").onclick = function () { openClass(); };
$("muteAllBtn").onclick = function () {
  wsSend({ type: "mute-all" });
  $("moreSheet").hidden = true;
};
$("closeClassBtn").onclick = function () { $("classSheet").hidden = true; };
$("classBackdrop").onclick = function () { $("classSheet").hidden = true; };
document.querySelectorAll("#classTabs button").forEach(function (b) {
  b.onclick = function () { switchClassPane(b.dataset.pane); };
});
document.querySelectorAll("#statusRow button").forEach(function (b) {
  b.onclick = function () {
    myStatus = myStatus === b.dataset.status ? "" : b.dataset.status;
    wsSend({ type: "status", status: myStatus });
    syncClassUi(); renderPeople();
  };
});
$("pollStartBtn").onclick = function () {
  var question = $("pollQuestion").value.trim();
  var options = $("pollOptions").value.split("\\n")
    .map(function (o) { return o.trim(); }).filter(Boolean).slice(0, 6);
  if (!question || options.length < 2) return;
  wsSend({ type: "poll-create", question: question, options: options });
  $("pollQuestion").value = ""; $("pollOptions").value = "";
};
function sendQa() {
  var text = $("qaInput").value.trim().slice(0, 500);
  if (!text) return;
  wsSend({ type: "qa-submit", text: text });
  $("qaInput").value = "";
  if (!isMod()) setStatus(t("qaSent"));
}
$("qaSend").onclick = sendQa;
$("qaInput").addEventListener("keydown", function (e) { if (e.key === "Enter") sendQa(); });
$("notesText").addEventListener("input", function () {
  if (!isMod()) return;
  clearTimeout(notesTimer);
  notesTimer = setTimeout(function () {
    wsSend({ type: "notes-set", text: $("notesText").value.slice(0, 4000) });
  }, 600);
});
$("boardShowBtn").onclick = function () { wsSend({ type: "board-show" }); };
$("boardClearBtn").onclick = function () { wsSend({ type: "board-clear" }); };
["#ffb84d", "#ffffff", "#7be495", "#6ec3ff", "#ff8a7a"].forEach(function (color) {
  var sw = document.createElement("button");
  sw.type = "button"; sw.className = "swatch" + (color === boardColor ? " active" : "");
  sw.style.background = color; sw.setAttribute("aria-label", color);
  sw.onclick = function () {
    boardColor = color;
    document.querySelectorAll("#boardTools .swatch").forEach(function (x) {
      x.classList.toggle("active", x === sw);
    });
  };
  $("boardTools").insertBefore(sw, $("boardShowBtn"));
});
(function setupBoard() {
  var canvas = $("boardCanvas");
  var drawing = false, points = [], lastSent = 0;
  function pos(ev) {
    var r = canvas.getBoundingClientRect();
    return [Math.min(1, Math.max(0, (ev.clientX - r.left) / r.width)),
            Math.min(1, Math.max(0, (ev.clientY - r.top) / r.height))];
  }
  function flush(force) {
    if (points.length < 2) return;
    if (!force && Date.now() - lastSent < 80 && points.length < 24) return;
    var stroke = { points: points, color: boardColor, width: 5 };
    boardStrokes.push(stroke);
    wsSend({ type: "board-stroke", points: points, color: boardColor, width: 5 });
    points = [points[points.length - 1]];
    lastSent = Date.now();
  }
  canvas.addEventListener("pointerdown", function (ev) {
    drawing = true; points = [pos(ev)];
    canvas.setPointerCapture(ev.pointerId);
    ev.preventDefault();
  });
  canvas.addEventListener("pointermove", function (ev) {
    if (!drawing) return;
    var pt = pos(ev);
    var prev = points[points.length - 1];
    points.push(pt);
    drawStroke(canvas.getContext("2d"),
      { points: [prev, pt], color: boardColor, width: 5 },
      canvas.width, canvas.height);
    flush(false);
  });
  function end() { if (drawing) { drawing = false; flush(true); points = []; } }
  canvas.addEventListener("pointerup", end);
  canvas.addEventListener("pointercancel", end);
})();
$("floatClose").onclick = function () {
  floatDismissed = true; syncFloatChat();
};
$("floatMin").onclick = function () { $("floatChat").classList.toggle("min"); };
$("floatSend").onclick = function () { sendChat($("floatInput")); };
$("floatInput").addEventListener("keydown", function (e) {
  if (e.key === "Enter") sendChat($("floatInput"));
});
$("moreBtn").onclick = function () { syncMore(); renderPeople(); $("moreSheet").hidden = false; };
$("moreBackdrop").onclick = function () { $("moreSheet").hidden = true; };
$("closeMoreBtn").onclick = function () { $("moreSheet").hidden = true; };
$("lockBtn").onclick = function () {
  if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "lock", locked: !roomLocked }));
};
$("usageToggleBtn").onclick = function () {
  if (!isHost) return;
  var showAgain = usageHidden;
  setUsageHidden(!usageHidden);
  if (showAgain) $("moreSheet").hidden = true;
};
$("lobbySettingsBtn").onclick = function () {
  settingsMode = "lobby"; syncSettingsSheet(); $("settingsSheet").hidden = false;
};
$("hostSettingsBtn").onclick = function () {
  if (!isHost) return;
  settingsMode = "room"; syncSettingsSheet();
  $("moreSheet").hidden = true; $("settingsSheet").hidden = false;
};
$("settingsBackdrop").onclick = function () { $("settingsSheet").hidden = true; };
$("closeSettingsBtn").onclick = function () { $("settingsSheet").hidden = true; };
$("setLockBtn").onclick = function () {
  changeSettings({ locked: !currentSettings().locked });
};
$("setChatBtn").onclick = function () {
  changeSettings({ chatOn: !currentSettings().chatOn });
};
$("setE2eeBtn").onclick = function () {
  if (settingsMode === "room") return; // وسط تماس عوض نمی‌شود
  var next = !currentSettings().e2ee;
  changeSettings({ e2ee: next });
  syncE2eeBadge();
};
var approveQueue = [];
function renderApproveQueue(queue) {
  var had = approveQueue.length;
  approveQueue = queue;
  var card = $("approveCard");
  if (!queue.length || !isHost) {
    card.hidden = true;
    document.body.classList.remove("approve-open");
    return;
  }
  var first = queue[0];
  $("approveWho").textContent = t("approveWho", { name: first.name }) +
    (queue.length > 1 ? t("approveQueue", { n: queue.length }) : "");
  $("approveSub").textContent = t(first.e2eePlain || !first.e2eeCapable
    ? "approveSubPlain" : "approveSub");
  card.hidden = false;
  document.body.classList.add("approve-open");
  // پیام تکراری درخواست ورود حذف می‌شود؛ کارت خودش همان پیام است.
  var toast = $("toast");
  if (toast.querySelector("span").textContent === t("joinRequestToast")) {
    toast.classList.remove("show");
    clearTimeout(toastTimer);
  }
  if (queue.length > had) {
    $("status").textContent = t("joinRequestToast");
    try { if (navigator.vibrate) navigator.vibrate(200); } catch (e) {}
    try {
      var ctx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
      var osc = ctx.createOscillator(), gain = ctx.createGain();
      osc.frequency.value = 880; gain.gain.value = 0.08;
      osc.connect(gain); gain.connect(ctx.destination);
      osc.start(); osc.stop(ctx.currentTime + 0.18);
    } catch (e) {}
  }
}
$("approveYes").onclick = function () {
  if (approveQueue.length && ws && ws.readyState === 1) {
    ws.send(JSON.stringify({ type: "approve", id: approveQueue[0].id }));
  }
};
$("approveNo").onclick = function () {
  if (approveQueue.length && ws && ws.readyState === 1) {
    ws.send(JSON.stringify({ type: "reject", id: approveQueue[0].id }));
  }
};
$("roomPasswordInput").addEventListener("change", function () {
  var value = $("roomPasswordInput").value;
  if (value && value.length < 4) { setStatus(t("passwordTooShort")); return; }
  if (settingsMode === "lobby") {
    lobbyPassword = value;
    presetSettings.hasPassword = !!value;
  } else if (isHost && ws && ws.readyState === 1) {
    ws.send(JSON.stringify({ type: "set-password", password: value }));
    setStatus(t("passwordSaved"));
  }
});
$("passwordGo").onclick = function () {
  lobbyPassword = $("passwordInput").value;
  $("passwordSheet").hidden = true;
  leaving = false;
  connectWs(false);
};
$("passwordInput").addEventListener("keydown", function (e) {
  if (e.key === "Enter") $("passwordGo").click();
});
$("passwordCancel").onclick = function () {
  leaving = true;
  location.href = location.pathname;
};
$("pendingCancel").onclick = function () {
  leaving = true;
  location.href = location.pathname;
};
$("typePrivate").onclick = function () {
  changeSettings({ e2ee: true, publicRoom: false });
  syncE2eeBadge();
};
$("typePublic").onclick = function () {
  changeSettings({ e2ee: true, publicRoom: true });
  syncE2eeBadge();
};
$("e2eeWarnContinue").onclick = function () { closeE2eeWarn(true); };
$("e2eeWarnCancel").onclick = function () { closeE2eeWarn(false); };
$("maxMinus").onclick = function () {
  changeSettings({ maxPeers: currentSettings().maxPeers - 1 });
};
$("maxPlus").onclick = function () {
  changeSettings({ maxPeers: currentSettings().maxPeers + 1 });
};
/* --- رمزنگاری سرتاسری (E2EE) ---
   راز اتاق فقط در بخش # لینک است و هرگز به سرور فرستاده نمی‌شود.
   کلید هر دوره را توزیع‌کننده (میزبانِ توانمند، وگرنه قدیمی‌ترین عضو توانمند)
   می‌سازد و برای هر نفر جدا با ECDH می‌فرستد؛ سرور فقط بسته‌ی رمز را می‌بیند. */
var roomSecret = null;
try {
  var fragMatch = location.hash.match(/[#&]k=([A-Za-z0-9_-]{20,64})/);
  if (fragMatch) {
    var secretBytes = KhrasE2EE.b64uDecode(fragMatch[1]);
    if (secretBytes.length === 32) roomSecret = secretBytes;
  }
} catch (e) {}
var e2eeSupported = (typeof RTCRtpScriptTransform !== "undefined") ||
  !!(window.RTCRtpSender && RTCRtpSender.prototype.createEncodedStreams);
var e2eeWorker = null;
var e2eeIdentity = null;       // { privateKey, pubJwk, sig }
var plainConsent = false;      // کاربر بعد از هشدار، ادامه‌ی بدون رمزنگاری را انتخاب کرد
var plainMode = false;         // من در این اتاق بدون رمزنگاری‌ام
var epochReady = false;
var epochSeqOut = 0;          // شماره‌ی یکنواخت توزیع کلید دوره (ضد بازپخش)
var epochSeqIn = {};          // آخرین شماره‌ی پذیرفته از هر توزیع‌کننده
var rotateTimer = null;
var pendingWelcome = null;
var lockedChats = [];          // { msg, el } پیام‌هایی که هنوز کلیدشان نیامده

function e2eeWanted() { return !!(presetSettings && presetSettings.e2ee); }
function roomIsE2ee() { return !!(roomSettings && roomSettings.e2ee); }
function canEncrypt() { return roomIsE2ee() && e2eeSupported && !plainMode; }

function ensureE2eeWorker() {
  if (e2eeWorker || typeof RTCRtpScriptTransform === "undefined") return e2eeWorker;
  try { e2eeWorker = new Worker("/e2ee-worker.js"); } catch (e) { e2eeWorker = null; }
  return e2eeWorker;
}
function workerPost(msg) {
  var w = ensureE2eeWorker();
  if (w) { try { w.postMessage(msg); } catch (e) {} }
}
function setEpochEverywhere(epochId, keyBytes) {
  KhrasE2EE.setEpoch(epochId, keyBytes);
  workerPost({ type: "epoch", epoch: epochId, key: KhrasE2EE.b64uEncode(keyBytes) });
  epochReady = true;
  syncE2eeBadge();
  retryLockedChats();
}
function markPlainSender(id) {
  KhrasE2EE.setPlainSender(id, true);
  workerPost({ type: "plain", id: id, plain: true });
}

async function prepareE2eeIdentity() {
  // جفت‌کلید روی همین گوشی ساخته می‌شود؛ کلید خصوصی هرگز از گوشی بیرون نمی‌رود.
  if (e2eeIdentity || !e2eeSupported) return e2eeIdentity;
  // کلید خصوصی غیرقابل‌استخراج است؛ فقط کلید عمومی بیرون می‌رود.
  var pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  var pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  e2eeIdentity = {
    privateKey: pair.privateKey,
    pubJwk: { kty: "EC", crv: "P-256", x: pubJwk.x, y: pubJwk.y },
    sig: null,
  };
  return e2eeIdentity;
}
async function verifyPeerPub(peer) {
  // لنگر اعتماد تأیید میزبان است: سرور فقط عضو تأییدشده را معرفی می‌کند و
  // کلید دوره فقط برای همان کلید عمومیِ تأییدشده رمز می‌شود.
  return !!(peer && peer.e2eePub && peer.e2eePub.x && peer.e2eePub.y);
}
async function wrapKeyFor(peer, epochId, epochKey) {
  var theirPub = await crypto.subtle.importKey("jwk", peer.e2eePub,
    { name: "ECDH", namedCurve: "P-256" }, false, []);
  var shared = await crypto.subtle.deriveBits(
    { name: "ECDH", public: theirPub }, e2eeIdentity.privateKey, 256);
  var wrapRaw = await KhrasE2EE.hkdf(new Uint8Array(shared), "epoch-wrap:" + epochId, 16);
  var wrapKey = await crypto.subtle.importKey("raw", wrapRaw, "AES-GCM", false, ["encrypt"]);
  var iv = crypto.getRandomValues(new Uint8Array(12));
  var ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, wrapKey, epochKey);
  return { iv: KhrasE2EE.b64uEncode(iv), ct: KhrasE2EE.b64uEncode(new Uint8Array(ct)) };
}
async function unwrapEpoch(msg, senderPeer) {
  var theirPub = await crypto.subtle.importKey("jwk", senderPeer.e2eePub,
    { name: "ECDH", namedCurve: "P-256" }, false, []);
  var shared = await crypto.subtle.deriveBits(
    { name: "ECDH", public: theirPub }, e2eeIdentity.privateKey, 256);
  var wrapRaw = await KhrasE2EE.hkdf(new Uint8Array(shared), "epoch-wrap:" + msg.epoch, 16);
  var wrapKey = await crypto.subtle.importKey("raw", wrapRaw, "AES-GCM", false, ["decrypt"]);
  var pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: KhrasE2EE.b64uDecode(msg.iv) }, wrapKey,
    KhrasE2EE.b64uDecode(msg.ct));
  return new Uint8Array(pt);
}

// توزیع‌کننده‌ی کلید دوره: میزبان اگر توانمند و دارای راز باشد، وگرنه
// قدیمی‌ترین عضو توانمندِ دارای راز. همه همین حساب را می‌کنند.
function distributorId() {
  var candidates = [];
  if (canEncrypt() && e2eeIdentity) candidates.push({ id: myId, joinedAt: myJoinedAt || 0, host: isHost });
  peers.forEach(function (entry) {
    if (entry.e2eeCapable && !entry.e2eePlain && entry.e2eePub) {
      candidates.push({ id: entry.id, joinedAt: entry.joinedAt || 0, host: entry.id === hostId });
    }
  });
  if (!candidates.length) return null;
  var host = candidates.find(function (c) { return c.host; });
  if (host) return host.id;
  candidates.sort(function (a, b) { return a.joinedAt - b.joinedAt; });
  return candidates[0].id;
}
function scheduleRotate() {
  if (!roomIsE2ee() || plainMode) return;
  clearTimeout(rotateTimer);
  rotateTimer = setTimeout(function () { rotateEpoch().catch(function () {}); }, 350);
}
async function rotateEpoch() {
  if (!canEncrypt() || !e2eeIdentity || !ws || ws.readyState !== 1) return;
  if (distributorId() !== myId) return;
  var epochId = crypto.getRandomValues(new Uint32Array(1))[0];
  var epochKey = crypto.getRandomValues(new Uint8Array(32));
  setEpochEverywhere(epochId, epochKey);
  var seq = ++epochSeqOut;
  var targets = [];
  peers.forEach(function (entry) { targets.push(entry); });
  for (var i = 0; i < targets.length; i++) {
    var entry = targets[i];
    if (entry.e2eePlain || !entry.e2eePub) continue;
    try {
      if (!(await verifyPeerPub(entry))) continue; // کلید عمومی جعلی کلید دوره نمی‌گیرد
      var wrapped = await wrapKeyFor(entry, epochId, epochKey);
      if (ws && ws.readyState === 1) {
        ws.send(JSON.stringify({ type: "e2ee-epoch", to: entry.id,
          epoch: epochId, seq: seq, iv: wrapped.iv, ct: wrapped.ct }));
      }
    } catch (e) { /* خرابی یک گیرنده، بقیه را از کلید دوره محروم نمی‌کند */ }
  }
  updateVerifyCode();
}
async function handleEpochMsg(msg) {
  if (!canEncrypt() || !e2eeIdentity) return;
  var sender = peers.get(msg.from);
  if (!sender || !sender.e2eePub) return;
  if (distributorId() !== msg.from) return; // فقط توزیع‌کننده کلید دوره می‌دهد
  // بازپخش بسته‌ی قدیمی همان توزیع‌کننده رد می‌شود؛ نبود شماره یعنی مشتری قدیمی.
  var hasSeq = Number.isInteger(msg.seq) && msg.seq >= 0;
  if (hasSeq && msg.seq <= (epochSeqIn[msg.from] || 0)) return;
  if (!(await verifyPeerPub(sender))) return;
  try {
    var epochKey = await unwrapEpoch(msg, sender);
    if (epochKey.length === 32) {
      if (hasSeq) epochSeqIn[msg.from] = msg.seq;
      setEpochEverywhere(msg.epoch, epochKey);
      updateVerifyCode();
    }
  } catch (e) { /* بسته‌ی خراب/جعلی نادیده گرفته می‌شود */ }
}
async function updateVerifyCode() {
  var el = $("verifyCode");
  if (!el) return;
  if (!roomIsE2ee() || plainMode || !e2eeIdentity) { el.textContent = ""; return; }
  var pubs = [e2eeIdentity.pubJwk.x + "." + e2eeIdentity.pubJwk.y];
  peers.forEach(function (entry) {
    if (entry.e2eePub && !entry.e2eePlain) pubs.push(entry.e2eePub.x + "." + entry.e2eePub.y);
  });
  pubs.sort();
  var digest = await crypto.subtle.digest("SHA-256", KhrasE2EE.utf8(pubs.join("|")));
  var n = new DataView(digest).getUint32(0) % 1000000;
  el.textContent = t("verifyCode") + ": " + String(n).padStart(6, "0");
}

function anyPlainMember() {
  if (plainMode) return true;
  var found = false;
  peers.forEach(function (entry) { if (entry.e2eePlain) found = true; });
  return found;
}
function syncE2eeBadge() {
  var badge = $("e2eeBadge");
  if (!badge) return;
  var inCall = document.body.classList.contains("incall");
  var show = inCall || e2eeWanted();
  badge.hidden = !show;
  if (!show) return;
  var text, cls;
  if (!$("pendingSheet").hidden) { text = t("e2eeWaitBadge"); cls = "wait"; }
  else if (inCall && !roomIsE2ee()) { text = t("e2eeOffBadge"); cls = "plain"; }
  else if (anyPlainMember()) { text = t("e2eePlainBadge"); cls = "plain"; }
  else if (epochReady) {
    text = t(roomSettings && roomSettings.publicRoom ? "e2eePublicBadge" : "e2eeOnBadge");
    cls = "on";
  }
  else { text = t("e2eeWaitBadge"); cls = "wait"; }
  badge.textContent = text;
  badge.className = cls;
}

function attachTransform(kind, senderOrReceiver, opts) {
  if (!canEncrypt()) return true;
  function failClosed() {
    // خرابی رمزنگاری = قطع همان مسیر، نه ارسال/دریافت باز.
    setStatus(t("e2eeFailed"));
    if (kind === "sender" && senderOrReceiver.replaceTrack) {
      senderOrReceiver.replaceTrack(null).catch(function () {});
    } else if (senderOrReceiver.track) {
      senderOrReceiver.track.enabled = false;
    }
    return false;
  }
  try {
    if (typeof RTCRtpScriptTransform !== "undefined") {
      var worker = ensureE2eeWorker();
      if (worker) {
        // کلید فعلی دوره باید پیش از اولین فریم به Worker رسیده باشد.
        var epochId = KhrasE2EE.currentEpoch();
        if (epochId !== null && e2eeEpochBytes) {
          workerPost({ type: "epoch", epoch: epochId, key: KhrasE2EE.b64uEncode(e2eeEpochBytes) });
        }
        peers.forEach(function (entry) {
          if (entry.e2eePlain) workerPost({ type: "plain", id: entry.id, plain: true });
        });
        senderOrReceiver.transform = new RTCRtpScriptTransform(worker, opts);
        return true;
      }
    }
    if (senderOrReceiver.createEncodedStreams) {
      var streams = senderOrReceiver.createEncodedStreams();
      var transform = new TransformStream({
        transform: async function (frame, controller) {
          var data = new Uint8Array(frame.data);
          var out = opts.op === "encrypt"
            ? await KhrasE2EE.encryptFrame(opts, data, frame.type === "key")
            : await KhrasE2EE.decryptFrame(opts, data);
          if (out) {
            frame.data = out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
            controller.enqueue(frame);
          }
        },
      });
      streams.readable.pipeThrough(transform).pipeTo(streams.writable)
        .catch(function () { failClosed(); });
      return true;
    }
    return failClosed(); // هیچ مسیر رمزنگاری نیست: باز نمی‌فرستیم
  } catch (e) {
    return failClosed();
  }
}
var e2eeEpochBytes = null;
var origSetEpochEverywhere = setEpochEverywhere;
setEpochEverywhere = function (epochId, keyBytes) {
  e2eeEpochBytes = keyBytes;
  origSetEpochEverywhere(epochId, keyBytes);
};
function preferVp8(transceiver) {
  if (!roomIsE2ee() && !e2eeWanted()) return;
  try {
    var caps = RTCRtpSender.getCapabilities("video");
    if (!caps || !caps.codecs) return;
    var vp8 = caps.codecs.filter(function (c) {
      return /vp8|rtx|red|ulpfec/i.test(c.mimeType);
    });
    if (vp8.length && transceiver.setCodecPreferences) {
      transceiver.setCodecPreferences(vp8);
    }
  } catch (e) {}
}

// هشدار مرورگر ناسازگار / نداشتن کلید: ادامه فقط با انتخاب صریح کاربر.
var e2eeWarnResolve = null;
function askPlainContinue(reasonKey) {
  return new Promise(function (resolve) {
    e2eeWarnResolve = resolve;
    $("e2eeWarnText").textContent = t(reasonKey);
    $("e2eeWarnSheet").hidden = false;
  });
}
function closeE2eeWarn(continuePlain) {
  $("e2eeWarnSheet").hidden = true;
  if (e2eeWarnResolve) { var r = e2eeWarnResolve; e2eeWarnResolve = null; r(continuePlain); }
}
function beginSfu(peerList, isReconnect) {
  enqueue(function () { return startSfu(peerList); })
    .then(function () { if (isReconnect) setStatus(t("reconnected")); })
    .catch(function () { setStatus(t("sfuFailed")); });
}
async function retryLockedChats() {
  var still = [];
  for (var i = 0; i < lockedChats.length; i++) {
    var item = lockedChats[i];
    var text = await KhrasE2EE.decryptChat(item.msg.enc);
    if (text !== null) {
      var txtEl = item.el.querySelector(".txt");
      if (txtEl) txtEl.textContent = text;
    } else still.push(item);
  }
  lockedChats = still;
}

/* --- سازنده‌ی کیو‌آر داخلی (حالت بایت، تصحیح خطای M، نسخه‌های ۱ تا ۱۰) ---
   این پیاده‌سازی فشرده برای همین پروژه نوشته شده و کد شخص ثالثی در آن نیست؛
   فقط ثابت‌های جدولی استاندارد QR (سطح M) استفاده شده‌اند.
   لینک اتاق هیچ‌وقت به سرویس بیرونی فرستاده نمی‌شود؛ کیو‌آر روی خود گوشی ساخته می‌شود. */
var QR_EC_PER_BLOCK = [10,16,26,18,24,16,18,22,22,26];       // نسخه‌ی ۱..۱۰، سطح M
var QR_BLOCKS = [1,1,1,2,2,4,4,4,5,5];
var QR_ALIGN = [[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50]];
var QR_REMAINDER = [0,7,7,7,7,7,0,0,0,0];
var GF_EXP = [], GF_LOG = [];
(function () { var x = 1; for (var i = 0; i < 255; i++) { GF_EXP[i] = x; GF_LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; } })();
function gfMul(a, b) { return a && b ? GF_EXP[(GF_LOG[a] + GF_LOG[b]) % 255] : 0; }
function rsDivisor(deg) {
  var res = []; for (var i = 0; i < deg - 1; i++) res.push(0); res.push(1);
  var root = 1;
  for (var i = 0; i < deg; i++) {
    for (var j = 0; j < res.length; j++) {
      res[j] = gfMul(res[j], root);
      if (j + 1 < res.length) res[j] ^= res[j + 1];
    }
    root = gfMul(root, 2);
  }
  return res;
}
function rsRemainder(data, div) {
  var res = div.map(function () { return 0; });
  data.forEach(function (b) {
    var factor = b ^ res.shift(); res.push(0);
    div.forEach(function (coef, i) { res[i] ^= gfMul(coef, factor); });
  });
  return res;
}
function qrRawModules(ver) {
  var result = (16 * ver + 128) * ver + 64;
  if (ver >= 2) {
    var numAlign = Math.floor(ver / 7) + 2;
    result -= (25 * numAlign - 10) * numAlign - 55;
    if (ver >= 7) result -= 36;
  }
  return result;
}
function qrMatrix(text) {
  var bytes = Array.prototype.slice.call(new TextEncoder().encode(text));
  var ver = 0, dataCw = 0;
  for (var v = 1; v <= 10; v++) {
    var totalCw = Math.floor(qrRawModules(v) / 8);
    var dcw = totalCw - QR_EC_PER_BLOCK[v - 1] * QR_BLOCKS[v - 1];
    var lenBits = v <= 9 ? 8 : 16;
    if (4 + lenBits + bytes.length * 8 <= dcw * 8) { ver = v; dataCw = dcw; break; }
  }
  if (!ver) return null;
  var bits = [];
  function push(val, len) { for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); }
  push(4, 4); push(bytes.length, ver <= 9 ? 8 : 16);
  bytes.forEach(function (b) { push(b, 8); });
  var cap = dataCw * 8;
  push(0, Math.min(4, cap - bits.length));
  while (bits.length % 8) bits.push(0);
  for (var pad = 0xec; bits.length < cap; pad ^= 0xec ^ 0x11) push(pad, 8);
  var data = [];
  for (var i = 0; i < bits.length; i += 8) {
    var byte = 0; for (var j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    data.push(byte);
  }
  // بلوک‌ها و درهم‌تنیدن
  var numBlocks = QR_BLOCKS[ver - 1], ecLen = QR_EC_PER_BLOCK[ver - 1];
  var shortLen = Math.floor(dataCw / numBlocks), longCount = dataCw % numBlocks;
  var div = rsDivisor(ecLen), blocks = [], k = 0;
  for (var b = 0; b < numBlocks; b++) {
    var len = shortLen + (b >= numBlocks - longCount ? 1 : 0);
    var block = data.slice(k, k + len); k += len;
    blocks.push({ data: block, ec: rsRemainder(block, div) });
  }
  var out = [];
  var maxLen = Math.max.apply(null, blocks.map(function (x) { return x.data.length; }));
  for (var i = 0; i < maxLen; i++) blocks.forEach(function (x) { if (i < x.data.length) out.push(x.data[i]); });
  for (var i = 0; i < ecLen; i++) blocks.forEach(function (x) { out.push(x.ec[i]); });

  var size = ver * 4 + 17;
  var mod = [], fn = [];
  for (var y = 0; y < size; y++) { mod.push(new Array(size).fill(false)); fn.push(new Array(size).fill(false)); }
  function set(x, y, dark) { if (0 <= x && x < size && 0 <= y && y < size) { mod[y][x] = !!dark; fn[y][x] = true; } }
  for (var i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  function finder(cx, cy) {
    for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) {
      var d = Math.max(Math.abs(dx), Math.abs(dy));
      set(cx + dx, cy + dy, d !== 2 && d !== 4);
    }
  }
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  var aligns = QR_ALIGN[ver - 1];
  aligns.forEach(function (cy) { aligns.forEach(function (cx) {
    var corner = (cx === aligns[0] && cy === aligns[0]) ||
                 (cx === aligns[0] && cy === aligns[aligns.length - 1]) ||
                 (cx === aligns[aligns.length - 1] && cy === aligns[0]);
    if (corner) return;
    for (var dy = -2; dy <= 2; dy++) for (var dx = -2; dx <= 2; dx++)
      set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }); });
  // رزرو اطلاعات قالب و ماژول تیره
  for (var i = 0; i < 9; i++) { fn[8][i] = true; fn[i][8] = true; }
  for (var i = 0; i < 8; i++) { fn[8][size - 1 - i] = true; fn[size - 1 - i][8] = true; }
  set(8, size - 8, true);
  if (ver >= 7) {
    var rem = ver;
    for (var i = 0; i < 12; i++) rem = (rem << 1) ^ (((rem >>> 11) & 1) * 0x1f25);
    var vbits = (ver << 12) | rem;
    for (var i = 0; i < 18; i++) {
      var dark = ((vbits >>> i) & 1) !== 0;
      set(size - 11 + (i % 3), Math.floor(i / 3), dark);
      set(Math.floor(i / 3), size - 11 + (i % 3), dark);
    }
  }
  // چیدن داده با ماسک انتخابی؛ هر ماسک معتبر است، بهترین را با جریمه‌ی ساده برمی‌داریم
  var dataBits = [];
  out.forEach(function (byte) { for (var i = 7; i >= 0; i--) dataBits.push((byte >>> i) & 1); });
  for (var i = 0; i < QR_REMAINDER[ver - 1]; i++) dataBits.push(0);
  function maskBit(mask, x, y) {
    switch (mask) {
      case 0: return (x + y) % 2 === 0;
      case 1: return y % 2 === 0;
      case 2: return x % 3 === 0;
      case 3: return (x + y) % 3 === 0;
      case 4: return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
      case 5: return (x * y) % 2 + (x * y) % 3 === 0;
      case 6: return ((x * y) % 2 + (x * y) % 3) % 2 === 0;
      default: return ((x + y) % 2 + (x * y) % 3) % 2 === 0;
    }
  }
  function drawData(mask) {
    var idx = 0;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (var vert = 0; vert < size; vert++) {
        for (var j = 0; j < 2; j++) {
          var x = right - j;
          var upward = ((right + 1) & 2) === 0;
          var y = upward ? size - 1 - vert : vert;
          if (!fn[y][x]) {
            var dark = idx < dataBits.length ? dataBits[idx++] === 1 : false;
            mod[y][x] = dark !== maskBit(mask, x, y);
          }
        }
      }
    }
  }
  function drawFormat(mask) {
    var data = mask;  // سطح M = 00
    var rem = data;
    for (var i = 0; i < 10; i++) rem = (rem << 1) ^ (((rem >>> 9) & 1) * 0x537);
    var bitsFmt = ((data << 10) | rem) ^ 0x5412;
    function bit(i) { return ((bitsFmt >>> i) & 1) !== 0; }
    for (var i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
    for (var i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (var i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (var i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    set(8, size - 8, true);
  }
  function penalty() {
    var score = 0, dark = 0;
    for (var y = 0; y < size; y++) {
      var run = 1;
      for (var x = 0; x < size; x++) {
        if (mod[y][x]) dark++;
        if (x > 0 && mod[y][x] === mod[y][x - 1]) { run++; if (run === 5) score += 3; else if (run > 5) score++; }
        else run = 1;
        if (x > 0 && y > 0 && mod[y][x] === mod[y][x - 1] && mod[y][x] === mod[y - 1][x] && mod[y][x] === mod[y - 1][x - 1]) score += 3;
      }
    }
    var total = size * size;
    score += Math.floor(Math.abs(dark * 20 - total * 10) / total) * 10;
    return score;
  }
  var bestMask = 0, bestScore = Infinity;
  for (var mask = 0; mask < 8; mask++) {
    drawData(mask); drawFormat(mask);
    var sc = penalty();
    if (sc < bestScore) { bestScore = sc; bestMask = mask; }
  }
  drawData(bestMask); drawFormat(bestMask);
  return mod;
}
function drawQr(text) {
  var canvas = $("qrCanvas"), ctx = canvas.getContext("2d");
  var matrix = qrMatrix(text);
  ctx.fillStyle = "#ffffff"; ctx.fillRect(0, 0, canvas.width, canvas.height);
  if (!matrix) return;
  var n = matrix.length, quiet = 4, cell = canvas.width / (n + quiet * 2);
  ctx.fillStyle = "#000000";
  for (var y = 0; y < n; y++) for (var x = 0; x < n; x++)
    if (matrix[y][x]) ctx.fillRect((x + quiet) * cell, (y + quiet) * cell, Math.ceil(cell), Math.ceil(cell));
}
function copyText(text, doneMsg) {
  function done() { setStatus(doneMsg); setTimeout(function () { if (document.body.classList.contains("incall")) updateCount(); }, 4300); }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, function () { fallback(); });
  } else fallback();
  function fallback() {
    var ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    var copied = false;
    try { copied = document.execCommand("copy"); } catch (e) {}
    ta.remove();
    if (copied) done(); else prompt(t("roomLink"), text);
  }
}
function openShare() {
  $("moreSheet").hidden = true;
  $("shareCode").textContent = room;
  document.querySelector("#shareSheet .hint").textContent = t("shareHint");
  $("nativeShareBtn").hidden = !navigator.share;
  drawQr(location.href);
  $("shareSheet").hidden = false;
}
function closeShare() { $("shareSheet").hidden = true; }
$("shareBackdrop").onclick = closeShare;
$("closeShareBtn").onclick = closeShare;
document.addEventListener("keydown", function (e) {
  if (e.key === "Escape") {
    closeShare(); $("chatSheet").hidden = true; $("moreSheet").hidden = true;
    $("reactBar").classList.remove("show");
  }
});
$("copyLinkBtn").onclick = function () { copyText(location.href, t("copied")); };
$("copyCodeBtn").onclick = function () { copyText(room, t("copied")); };
$("nativeShareBtn").onclick = async function () {
  try { await navigator.share({ title: t("appName"), url: location.href }); } catch (e) {}
};
$("shareBtn").onclick = openShare;
$("leaveBtn").onclick = function () { leaving = true; location.reload(); };
</script>
</body>
</html>`;

