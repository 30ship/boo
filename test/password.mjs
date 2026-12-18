// تست امنیت رمز اتاق خراس: PBKDF2، سقف تلاش واقعی (مسدود شدن بررسی رمز)،
// جداسازی منبع‌ها و مهاجرت رکورد قدیمی.
// بخش واحد همیشه اجرا می‌شود؛ بخش سرتاسری با دادن نشانی ورکر:
//   node test/password.mjs http://127.0.0.1:8787
// برای تست «بعد از پنجره باز می‌شود» ورکر محلی را با پنجره‌ی کوتاه بالا بیاورید:
//   wrangler dev --var PW_WINDOW_MS:4000 --var SFU_APP_ID:test --var SFU_APP_SECRET:test
import { CallRoom } from "../src/worker.js";

let passed = 0, failed = 0;
function check(name, ok) {
  console.log((ok ? "PASS" : "FAIL") + " " + name);
  if (ok) passed++; else failed++;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function fakeRoom(env = {}) {
  const store = new Map();
  const ctx = {
    storage: {
      get: async (k) => store.get(k),
      put: async (k, v) => { store.set(k, v); },
      delete: async (k) => { store.delete(k); },
    },
    getWebSockets: () => [],
  };
  return { room: new CallRoom(ctx, env), store };
}

// --- واحد: قالب هش PBKDF2 ---
{
  const { room, store } = fakeRoom();
  await room.setRoomPassword("s3cret-room");
  const rec = store.get("pwHash");
  check("hash record is PBKDF2 v2", rec.v === 2 && rec.algo === "PBKDF2-SHA256");
  check("iterations = 100000 (Workers cap)", rec.iter === 100000);
  check("salt 16 bytes hex", /^[0-9a-f]{32}$/.test(rec.salt));
  check("hash 32 bytes hex, no plaintext", /^[0-9a-f]{64}$/.test(rec.hash) &&
    !JSON.stringify(rec).includes("s3cret"));
  check("correct password accepted", await room.checkRoomPassword("s3cret-room"));
  check("wrong password rejected", !(await room.checkRoomPassword("s3cret-roon")));
  check("empty password rejected", !(await room.checkRoomPassword("")));
  // نمک تصادفی: همان رمز، رکورد متفاوت
  const a = fakeRoom(); await a.room.setRoomPassword("s3cret-room");
  check("random salt per room", a.store.get("pwHash").salt !== rec.salt &&
    a.store.get("pwHash").hash !== rec.hash);
}

// --- واحد: رکورد قدیمی SHA-256 خوانده و مهاجرت می‌شود ---
{
  const { room, store } = fakeRoom();
  const salt = "0123456789abcdef0123456789abcdef";
  const digest = await crypto.subtle.digest("SHA-256",
    new TextEncoder().encode(salt + ":old-pass"));
  const hash = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  store.set("pwHash", { salt, hash });
  check("legacy wrong rejected, not migrated",
    !(await room.checkRoomPassword("nope")) && store.get("pwHash").v === undefined);
  check("legacy correct accepted", await room.checkRoomPassword("old-pass"));
  const rec = store.get("pwHash");
  check("legacy migrated to PBKDF2", rec.v === 2 && rec.algo === "PBKDF2-SHA256");
  check("migrated record still verifies", await room.checkRoomPassword("old-pass"));
}

// --- واحد: سقف هر منبع، جداسازی منبع‌ها، سقف کل اتاق، پایان پنجره ---
{
  const { room } = fakeRoom({ PW_WINDOW_MS: "1200", PW_MAX_PER_SOURCE: "3", PW_MAX_PER_ROOM: "5" });
  check("gate open initially", !(await room.pwGate("srcA")).blocked);
  for (let i = 0; i < 3; i++) await room.pwRecordFailure("srcA");
  const gateA = await room.pwGate("srcA");
  check("source blocked at limit", gateA.blocked && gateA.retryAfterMs > 0);
  check("other source not blocked by per-source limit",
    !(await room.pwGate("srcB")).blocked);
  await room.pwRecordFailure("srcB");
  await room.pwRecordFailure("srcC");
  check("room-wide backstop blocks everyone at room limit",
    (await room.pwGate("srcD")).blocked);
  await sleep(1300);
  check("gate reopens after window", !(await room.pwGate("srcA")).blocked);
  // ورود موفق سابقه‌ی همان منبع را پاک می‌کند
  for (let i = 0; i < 2; i++) await room.pwRecordFailure("srcA");
  await room.pwClearSource("srcA");
  await room.pwRecordFailure("srcA");
  await room.pwRecordFailure("srcA");
  check("success clears source history", !(await room.pwGate("srcA")).blocked);
  // قالب قدیمی تلاش‌ها (آرایه) به‌عنوان سابقه‌ی اتاق خوانده می‌شود
  const old = fakeRoom({ PW_MAX_PER_ROOM: "5" });
  old.store.set("pwAttempts", [Date.now(), Date.now(), Date.now(), Date.now(), Date.now()]);
  check("legacy attempts array counts toward room backstop",
    (await old.room.pwGate("anyone")).blocked);
  // تغییر رمز، قفل تلاش‌ها را پاک می‌کند
  await room.pwRecordFailure("srcA");
  check("blocked before password change", (await room.pwGate("srcA")).blocked);
  await room.setRoomPassword("new-pass");
  check("password change clears attempt lock", !(await room.pwGate("srcA")).blocked);
}

// --- سرتاسری (اختیاری): ورکر واقعی با پنجره‌ی کوتاه ---
const base = (process.argv[2] || "").replace(/\/$/, "");
if (base) {
  const wsBase = base.replace(/^http/, "ws");
  const roomCode = () => "PW" + Math.random().toString(36).slice(2, 12).toUpperCase();
  function attempt(room, name, roomPassword, settings) {
    return new Promise((resolve) => {
      const ws = new WebSocket(`${wsBase}/ws/${room}`);
      const inbox = [];
      // سوکتِ welcome باز می‌ماند (میزبان نباید برود وگرنه مهمان سازنده می‌شود).
      const done = (v) => { if (v.type !== "welcome") { try { ws.close(); } catch (e) {} } resolve(v); };
      const timer = setTimeout(() => done({ type: "timeout", inbox }), 8000);
      ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        inbox.push(msg);
        if (["welcome", "password-wrong", "password-rate"].includes(msg.type)) {
          clearTimeout(timer); done({ ...msg, inbox, ws });
        }
      };
      ws.onerror = () => { clearTimeout(timer); done({ type: "error", inbox }); };
      ws.onopen = () => ws.send(JSON.stringify(
        { type: "join", name, roomPassword, settings }));
    });
  }

  // کاربر واقعی با رمز درست در تلاش اول وارد می‌شود
  {
    const room = roomCode();
    const host = await attempt(room, "میزبان", "room-pass-1", {});
    check("e2e host creates password room", host.type === "welcome");
    const guest = await attempt(room, "مهمان", "room-pass-1");
    check("e2e legit first try joins", guest.type === "welcome");
    guest.ws && guest.ws.close(); host.ws && host.ws.close();
    await sleep(300);
  }

  // حدس‌زدن: بعد از سقف، رمز درست هم بررسی نمی‌شود؛ بعد از پنجره باز می‌شود
  {
    const room = roomCode();
    const host = await attempt(room, "میزبان", "room-pass-2", {});
    check("e2e host creates second room", host.type === "welcome");
    const empty = await attempt(room, "مهمان", "");
    check("e2e empty password asks, not counted", empty.type === "password-wrong");
    let wrongs = 0, last = null;
    for (let i = 0; i < 10; i++) {
      last = await attempt(room, "مهمان", "guess-" + i);
      if (last.type === "password-wrong") wrongs++;
    }
    check("e2e 10 wrong guesses answered wrong", wrongs === 10);
    const correctDuring = await attempt(room, "مهمان", "room-pass-2");
    check("e2e correct password BLOCKED during window",
      correctDuring.type === "password-rate" && correctDuring.retryAfterMs > 0);
    const wrongDuring = await attempt(room, "مهمان", "guess-more");
    check("e2e further guesses blocked without checking",
      wrongDuring.type === "password-rate");
    await sleep((correctDuring.retryAfterMs || 4000) + 400);
    const correctAfter = await attempt(room, "مهمان", "room-pass-2");
    check("e2e correct password works after window", correctAfter.type === "welcome");
    correctAfter.ws && correctAfter.ws.close(); host.ws && host.ws.close();
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
