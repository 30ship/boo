// تست قوانین میزبان و تنظیمات اتاق خراس (پروتکل WebSocket، بدون مدیا).
// اجرا: node test/host-settings.mjs https://<worker>.workers.dev
const base = (process.argv[2] || "https://tamas.example.workers.dev").replace(/\/$/, "");
const wsBase = base.replace(/^http/, "ws");
let passed = 0, failed = 0;
function check(name, ok) {
  console.log((ok ? "PASS" : "FAIL") + " " + name);
  if (ok) passed++; else failed++;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function roomCode() {
  return "HS" + Math.random().toString(36).slice(2, 12).toUpperCase();
}
function client(room, name, settings) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${wsBase}/ws/${room}`);
    const inbox = [], waiters = [];
    const api = {
      ws, inbox, welcome: null,
      send: (obj) => ws.send(JSON.stringify(obj)),
      waitFor: (pred, ms = 6000) => {
        const hit = inbox.find(pred);
        if (hit) return Promise.resolve(hit);
        return new Promise((res, rej) => {
          const w = { pred, res };
          waiters.push(w);
          setTimeout(() => rej(new Error("timeout waiting")), ms);
        });
      },
      close: () => { try { ws.close(); } catch (e) {} },
    };
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      inbox.push(msg);
      if (msg.type === "welcome") api.welcome = msg;
      for (let i = waiters.length - 1; i >= 0; i--) {
        if (waiters[i].pred(msg)) { waiters[i].res(msg); waiters.splice(i, 1); }
      }
    };
    ws.onerror = () => reject(new Error("ws error"));
    ws.onopen = () => {
      api.send({ type: "join", name, settings });
      resolve(api);
    };
  });
}
async function join(room, name, settings) {
  const c = await client(room, name, settings);
  await c.waitFor((m) => m.type === "welcome" || m.type === "locked" || m.type === "full");
  return c;
}

// ۱) تنظیمات پیش‌فرض سازنده: قفل از اول + چت خاموش + سقف ۲
{
  const room = roomCode();
  const host = await join(room, "میزبان", { locked: true, maxPeers: 2, chatOn: false });
  check("creator is host", host.welcome && host.welcome.host === true);
  check("preset settings in welcome",
    host.welcome.settings.locked === true &&
    host.welcome.settings.maxPeers === 2 &&
    host.welcome.settings.chatOn === false);
  const guest = await join(room, "مهمان");
  check("preset lock blocks joiner",
    guest.inbox.some((m) => m.type === "locked") && !guest.welcome);
  host.send({ type: "chat", text: "سلام" });
  const off = await host.waitFor((m) => m.type === "chat-off").catch(() => null);
  check("preset chat-off rejects chat", !!off);
  host.send({ type: "lock", locked: false });
  await host.waitFor((m) => m.type === "room-settings" && m.settings.locked === false);
  const guest2 = await join(room, "مهمان۲");
  check("unlock lets joiner in", !!guest2.welcome && guest2.welcome.host === false);
  const third = await join(room, "سوم");
  check("preset max=2 enforced",
    third.inbox.some((m) => m.type === "full" && m.max === 2) && !third.welcome);
  host.close(); guest.close(); guest2.close(); third.close();
}

// ۲) غیرمیزبان: قفل/تنظیمات/اخراج/واگذاری رد می‌شود؛ تنظیمات ارسالی هنگام ورود نادیده است
{
  const room = roomCode();
  const host = await join(room, "میزبان");
  const guest = await join(room, "مهمان", { locked: true, maxPeers: 2, chatOn: false });
  check("joiner preset ignored",
    guest.welcome.settings.locked === false && guest.welcome.settings.maxPeers === 40);
  guest.send({ type: "lock", locked: true });
  guest.send({ type: "settings", settings: { locked: true, maxPeers: 2 } });
  guest.send({ type: "kick", id: host.welcome.id });
  guest.send({ type: "transfer-host", id: guest.welcome.id });
  await sleep(700);
  check("non-host attempts forbidden x4",
    guest.inbox.filter((m) => m.type === "forbidden").length >= 4);
  check("room still unlocked after attacks",
    !host.inbox.some((m) => m.type === "room-locked" && m.locked));
  const third = await join(room, "سوم");
  check("third can still join", !!third.welcome);
  host.close(); guest.close(); third.close();
}

// ۳) واگذاری دستی میزبانی
{
  const room = roomCode();
  const a = await join(room, "الف");
  await sleep(60);
  const b = await join(room, "ب");
  a.send({ type: "transfer-host", id: b.welcome.id });
  const changed = await b.waitFor((m) => m.type === "host-changed");
  check("explicit transfer", changed.hostId === b.welcome.id);
  a.send({ type: "lock", locked: true });
  const forb = await a.waitFor((m) => m.type === "forbidden").catch(() => null);
  check("old host loses controls", !!forb);
  b.send({ type: "lock", locked: true });
  const locked = await a.waitFor(
    (m) => m.type === "room-settings" && m.settings.locked === true).catch(() => null);
  check("new host gains controls", !!locked);
  a.close(); b.close();
}

// ۴) رفتن میزبان بدون واگذاری: قدیمی‌ترین عضو میزبان می‌شود
{
  const room = roomCode();
  const a = await join(room, "میزبان");
  await sleep(80);
  const b = await join(room, "قدیمی");
  await sleep(80);
  const c = await join(room, "تازه");
  a.close();
  const changed = await c.waitFor((m) => m.type === "host-changed").catch(() => null);
  check("longest-present inherits host", !!changed && changed.hostId === b.welcome.id);
  b.send({ type: "settings", settings: { maxPeers: 3 } });
  const applied = await c.waitFor(
    (m) => m.type === "room-settings" && m.settings.maxPeers === 3).catch(() => null);
  check("inherited host can change settings", !!applied);
  b.close(); c.close();
}

console.log(`\n${passed}/${passed + failed} passed`);
process.exit(failed ? 1 : 0);
