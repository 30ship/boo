// Local test for bot/bot.js with a fake Telegram API. No network, no real token.
// تست محلی ربات با تلگرام جعلی؛ بدون شبکه و بدون توکن واقعی.
// اجرا: node test/bot.mjs   (شکست = خروجی ۱)
import assert from "node:assert/strict";
import bot from "../bot/bot.js";

const sent = [];
let telegramStatus = 200;
globalThis.fetch = async (url, opts) => {
  sent.push({ url, body: JSON.parse(opts.body) });
  return new Response(JSON.stringify({ ok: telegramStatus === 200 }),
    { status: telegramStatus });
};

let seq = 0;
const env = { BOT_TOKEN: "test-token", APP_URL: "https://example.workers.dev", WEBHOOK_SECRET: "s3cret" };
function post(text, { secret = "s3cret", chat = -1000 - (++seq), updateId = 10000 + seq,
                      from = "دوست", useEnv = env } = {}) {
  const headers = {};
  if (secret !== null) headers["X-Telegram-Bot-Api-Secret-Token"] = secret;
  return bot.fetch(new Request("https://bot.example/", {
    method: "POST",
    headers,
    body: JSON.stringify({ update_id: updateId, message: {
      message_id: 7, chat: { id: chat }, from: { first_name: from }, text,
    } }),
  }), useEnv);
}

let passed = 0;
function check(name, fn) {
  try { fn(); passed++; console.log("PASS " + name); }
  catch (e) { console.error("FAIL " + name + ": " + e.message); process.exitCode = 1; }
}

// --- happy path + E2EE warning ---
sent.length = 0;
let r = await post("/khras شب‌نشینی");
check("khras sends one message with title, fresh link, reply id", () => {
  assert.equal(r.status, 200);
  assert.equal(sent.length, 1);
  assert.ok(sent[0].body.text.includes("شب‌نشینی"));
  const url = sent[0].body.reply_markup.inline_keyboard[0][0].url;
  assert.match(url, /^https:\/\/example\.workers\.dev\/\?room=[A-Z2-9]{12}$/);
  assert.equal(sent[0].body.reply_to_message_id, 7);
});
check("message warns room is not E2EE by default, first joiner hosts", () => {
  assert.ok(sent[0].body.text.includes("پیش‌فرض رمزنگاری سرتاسری (E2EE) ندارد"));
  assert.ok(sent[0].body.text.includes("اولین نفری که وارد شود میزبان"));
});

// --- webhook secret: mandatory, fail closed ---
sent.length = 0;
r = await post("/khras", { secret: "wrong-secret" });
check("wrong secret rejected 403, nothing sent", () => {
  assert.equal(r.status, 403); assert.equal(sent.length, 0);
});
sent.length = 0;
r = await post("/khras", { secret: null });
check("missing secret header rejected 403, nothing sent", () => {
  assert.equal(r.status, 403); assert.equal(sent.length, 0);
});
sent.length = 0;
r = await post("/khras", { useEnv: { ...env, WEBHOOK_SECRET: undefined } });
check("unset WEBHOOK_SECRET refuses updates (500), nothing sent", () => {
  assert.equal(r.status, 500); assert.equal(sent.length, 0);
});
sent.length = 0;
r = await post("/khras", { useEnv: { ...env, BOT_TOKEN: undefined } });
check("unset BOT_TOKEN refuses updates (500), nothing sent", () => {
  assert.equal(r.status, 500); assert.equal(sent.length, 0);
});

// --- commands addressed to other bots ---
sent.length = 0;
r = await post("/khras@OtherBot");
check("/khras@OtherBot ignored when BOT_USERNAME unset", () => {
  assert.equal(r.status, 200); assert.equal(sent.length, 0);
});
sent.length = 0;
await post("/khras@OtherBot", { useEnv: { ...env, BOT_USERNAME: "KhrasBot" } });
check("/khras@OtherBot ignored when BOT_USERNAME set to ours", () => {
  assert.equal(sent.length, 0);
});
sent.length = 0;
await post("/khras@khrasbot", { useEnv: { ...env, BOT_USERNAME: "KhrasBot" } });
check("/khras@OurBot (any case) accepted", () => assert.equal(sent.length, 1));

// --- dedup by update_id ---
sent.length = 0;
const dupChat = -555001;
await post("/khras", { chat: dupChat, updateId: 424242 });
r = await post("/khras", { chat: dupChat, updateId: 424242 });
check("same update_id processed once (Telegram retry dedup)", () => {
  assert.equal(r.status, 200); assert.equal(sent.length, 1);
});

// --- title / name cleaning: bidi overrides stripped, Persian kept ---
sent.length = 0;
await post("/khras \u202eEvil\u202c شب‌نشینی\u2066x\u2069", { from: "دوست\u202e" });
check("bidi controls stripped from title and name", () => {
  assert.equal(sent.length, 1);
  assert.ok(!/[\u202a-\u202e\u2066-\u2069\u200e\u200f]/.test(sent[0].body.text),
    "no bidi controls in sent text: " + JSON.stringify(sent[0].body.text));
  assert.ok(sent[0].body.text.includes("شب‌نشینی"), "Persian title kept (ZWNJ intact)");
});

// --- APP_URL strict validation ---
for (const bad of ["http://example.workers.dev", "https://example.workers.dev/path",
                   "https://example.workers.dev/?x=1", "https://user:pw@example.workers.dev",
                   "https://localhost", "not a url", ""]) {
  sent.length = 0;
  r = await post("/khras", { useEnv: { ...env, APP_URL: bad } });
  check("invalid APP_URL refused, no link posted: " + JSON.stringify(bad), () => {
    assert.equal(r.status, 500); assert.equal(sent.length, 0);
  });
}

// --- rate limit per chat ---
sent.length = 0;
const spamChat = -555002;
for (let i = 0; i < 8; i++) await post("/khras", { chat: spamChat, updateId: 500000 + i });
check("rate limit caps one chat at 5 commands/minute", () => {
  assert.equal(sent.length, 5);
});
sent.length = 0;
await post("/khras", { chat: -555003, updateId: 500100 });
check("rate limit is per chat, other chats unaffected", () => assert.equal(sent.length, 1));

// --- Telegram send failure is noticed, handler still answers ok ---
sent.length = 0;
telegramStatus = 403;
r = await post("/khras");
telegramStatus = 200;
check("telegram send failure does not crash handler", () => {
  assert.equal(r.status, 200); assert.equal(sent.length, 1);
});

// --- misc ---
sent.length = 0;
await post("سلام");
check("plain messages ignored", () => assert.equal(sent.length, 0));
sent.length = 0;
await post("/start");
check("help explains /khras and the E2EE default", () => {
  assert.equal(sent.length, 1);
  assert.ok(sent[0].body.text.includes("/khras"));
  assert.ok(sent[0].body.text.includes("E2EE"));
});

if (process.exitCode) { console.error("BOT TEST FAILED"); process.exit(1); }
console.log("BOT TEST OK (" + passed + " checks)");
