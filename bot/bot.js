// Khras invite bot — /khras [room name] posts a fresh room link in the chat.
// ربات دعوت خراس — با /khras لینک اتاق تازه در همان چت می‌فرستد.
// Secrets (Worker secrets only, never in code/git): BOT_TOKEN, APP_URL,
// WEBHOOK_SECRET (mandatory; must match setWebhook's secret_token).
// Optional var: BOT_USERNAME (without @) — when set, /khras@ThatName is
// accepted; commands addressed to other bots are always ignored. When it is
// unset, only the bare /khras form is accepted.
const CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

// Best-effort, per-isolate state (a Worker isolate may be recycled; this only
// blunts Telegram retries and command spam, it is not a durable store).
const seenUpdates = new Map(); // update_id -> timestamp
const chatHits = new Map(); // chat_id -> [timestamps]
const RATE_MAX = 5; // commands per chat per minute
const RATE_WINDOW_MS = 60_000;

function roomCode() {
  const rnd = new Uint32Array(12);
  crypto.getRandomValues(rnd);
  let code = "";
  for (let i = 0; i < 12; i++) code += CHARS[rnd[i] % CHARS.length];
  return code;
}

// Strip control characters and bidi overrides/isolates so a room title or a
// display name cannot visually reorder the bot's own message. ZWNJ (U+200C,
// needed for Persian) is deliberately kept.
function clean(value, max) {
  return String(value || "")
    .replace(/[\u0000-\u001f\u007f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);
}

// Constant-time comparison: hash both sides first so neither length nor the
// position of the first difference leaks through timing.
async function secretMatches(given, expected) {
  const enc = new TextEncoder();
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(String(given || ""))),
    crypto.subtle.digest("SHA-256", enc.encode(String(expected || ""))),
  ]);
  const x = new Uint8Array(a), y = new Uint8Array(b);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

// APP_URL must be a bare https origin (the app is served from the root):
// no credentials, query, fragment, or path — anything else is a config error,
// never a link we post into a chat.
function appBase(env) {
  let u;
  try { u = new URL(String(env.APP_URL || "")); } catch (e) { return null; }
  if (u.protocol !== "https:" || u.username || u.password || u.search || u.hash) return null;
  if (u.pathname !== "/" && u.pathname !== "") return null;
  if (!u.hostname.includes(".")) return null;
  return u.origin;
}

function isDuplicate(updateId) {
  if (typeof updateId !== "number") return false;
  const now = Date.now();
  if (seenUpdates.has(updateId)) return true;
  seenUpdates.set(updateId, now);
  if (seenUpdates.size > 2000) {
    for (const [id, ts] of seenUpdates) {
      if (now - ts > 10 * 60_000 || seenUpdates.size > 2000) seenUpdates.delete(id);
      if (seenUpdates.size <= 2000) break;
    }
  }
  return false;
}

function rateLimited(chatId) {
  const now = Date.now();
  const hits = (chatHits.get(chatId) || []).filter((t) => now - t < RATE_WINDOW_MS);
  if (hits.length >= RATE_MAX) { chatHits.set(chatId, hits); return true; }
  hits.push(now);
  chatHits.set(chatId, hits);
  if (chatHits.size > 5000) {
    for (const [id, ts] of chatHits) {
      if (!ts.length || now - ts[ts.length - 1] >= RATE_WINDOW_MS) chatHits.delete(id);
      if (chatHits.size <= 5000) break;
    }
  }
  return false;
}

async function send(env, payload) {
  let res;
  try {
    res = await fetch("https://api.telegram.org/bot" + env.BOT_TOKEN + "/sendMessage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  } catch (e) {
    console.error("telegram sendMessage network error");
    return false;
  }
  let ok = res.ok;
  try {
    const data = await res.json();
    if (data && data.ok === false) ok = false;
  } catch (e) { /* non-JSON body: res.ok decides */ }
  if (!ok) console.error("telegram sendMessage failed, status=" + res.status);
  return ok;
}

export default {
  async fetch(request, env) {
    if (request.method !== "POST") return new Response("ok");
    // Fail closed: without a webhook secret anyone could forge updates and
    // make the bot post links, so an unset secret is a config error, not
    // an invitation to run unauthenticated.
    if (!env.WEBHOOK_SECRET) {
      console.error("WEBHOOK_SECRET is not set; refusing updates");
      return new Response("bot not configured", { status: 500 });
    }
    const given = request.headers.get("X-Telegram-Bot-Api-Secret-Token");
    if (!given || !(await secretMatches(given, env.WEBHOOK_SECRET))) {
      return new Response("forbidden", { status: 403 });
    }
    if (!env.BOT_TOKEN) {
      console.error("BOT_TOKEN is not set; refusing updates");
      return new Response("bot not configured", { status: 500 });
    }
    let update;
    try { update = await request.json(); } catch (e) { return new Response("ok"); }
    if (isDuplicate(update && update.update_id)) return new Response("ok");
    const msg = update.message;
    if (!msg || !msg.chat || typeof msg.text !== "string") return new Response("ok");

    const parts = msg.text.trim().split(/\s+/);
    const [rawCmd, addressedTo] = parts[0].split("@", 2);
    const cmd = rawCmd.toLowerCase();
    if (cmd !== "/start" && cmd !== "/help" && cmd !== "/khras" && cmd !== "/new") {
      return new Response("ok");
    }
    // /khras@OtherBot is for another bot in the group: stay silent. With
    // BOT_USERNAME set we accept our own suffix; without it, bare only.
    if (addressedTo !== undefined) {
      const own = String(env.BOT_USERNAME || "").replace(/^@/, "").toLowerCase();
      if (!own || addressedTo.toLowerCase() !== own) return new Response("ok");
    }
    if (rateLimited(msg.chat.id)) return new Response("ok");
    const reply = { chat_id: msg.chat.id, reply_to_message_id: msg.message_id };

    if (cmd === "/start" || cmd === "/help") {
      await send(env, { ...reply,
        text: "سلام! برای ساخت اتاق تماس خراس بنویس:\n/khras\nیا با اسم دلخواه:\n/khras شب‌نشینی\n" +
          "توجه: اتاق به‌صورت پیش‌فرض رمزنگاری سرتاسری (E2EE) ندارد؛ اولین نفری که وارد شود میزبان می‌شود و تنظیمات اتاق، از جمله روشن‌کردن E2EE و رمز اتاق، دست اوست." });
      return new Response("ok");
    }

    const base = appBase(env);
    if (!base) {
      console.error("APP_URL is not a valid https origin; refusing to post a link");
      return new Response("bot not configured", { status: 500 });
    }
    const title = clean(parts.slice(1).join(" "), 40);
    const who = clean(msg.from && msg.from.first_name, 24);
    const lines = ["📞 اتاق خراس آماده‌ست" + (title ? " — «" + title + "»" : "")];
    if (who) lines.push(who + " دعوتتان کرده؛ دکمه را بزنید و وارد شوید.");
    lines.push("⚠️ توجه: این اتاق به‌صورت پیش‌فرض رمزنگاری سرتاسری (E2EE) ندارد. " +
      "اولین نفری که وارد شود میزبان می‌شود و تنظیمات اتاق، از جمله روشن‌کردن E2EE و گذاشتن رمز، دست اوست؛ " +
      "اگر می‌خواهی تنظیمات دست خودت باشد، اول خودت وارد شو.");
    await send(env, { ...reply,
      text: lines.join("\n"),
      reply_markup: { inline_keyboard: [[
        { text: "ورود به تماس", url: base + "/?room=" + roomCode() },
      ]] },
    });
    return new Response("ok");
  },
};
