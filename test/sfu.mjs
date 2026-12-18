// تست زنده‌ی نسخه‌ی SFU: صفحه، حضور در اتاق، و endpointهای پروکسی SFU.
// صدا/تصویر واقعی فقط با گوشی واقعی تست می‌شود؛ اینجا تا مرز SDP جعلی جلو می‌رویم.
// اجرا: node test/sfu.mjs https://<your-worker>.workers.dev
// بدون نشانی، تست رد می‌شود (SKIP)؛ با نشانی، هر شکست خروجی ۱ می‌دهد.
const base = (process.argv[2] || "").replace(/\/$/, "");
if (!base) {
  console.log("SKIP sfu: no worker URL given (node test/sfu.mjs https://<your-worker>.workers.dev)");
  process.exit(0);
}
try { new URL(base); } catch (e) {
  console.error("FAIL sfu: not a valid URL: " + base);
  process.exit(1);
}

let passed = 0, failed = 0;
function check(name, ok, detail = "") {
  console.log((ok ? "PASS " : "FAIL ") + name + (detail ? " — " + detail : ""));
  if (ok) passed++; else failed++;
}
const room = "TEST" + Math.random().toString(36).slice(2, 10).toUpperCase();
const wsBase = base.replace(/^http/, "ws");
const timeout = setTimeout(() => { console.error("FAIL sfu: TIMEOUT"); process.exit(1); }, 90000);

function client(name) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${wsBase}/ws/${room}`);
    const inbox = [], waiters = [];
    const failTimer = setTimeout(() => reject(new Error("ws open timeout: " + name)), 15000);
    ws.onerror = () => { clearTimeout(failTimer); reject(new Error("ws error: " + name)); };
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      inbox.push(msg);
      for (let i = waiters.length - 1; i >= 0; i--) {
        if (waiters[i].pred(msg)) { waiters[i].resolve(msg); waiters.splice(i, 1); }
      }
    };
    ws.onopen = () => {
      clearTimeout(failTimer);
      ws.send(JSON.stringify({ type: "join", name }));
      resolve({
        ws, inbox,
        waitFor: (pred, label) => inbox.find(pred)
          ? Promise.resolve(inbox.find(pred))
          : new Promise((res, rej) => {
              waiters.push({ pred, resolve: res });
              setTimeout(() => rej(new Error("timeout waiting: " + label)), 15000);
            }),
      });
    };
  });
}

async function api(path, body) {
  const { token, ...rest } = body;
  const res = await fetch(base + path, {
    method: "POST",
    headers: { "Content-Type": "application/json",
               ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: JSON.stringify(rest),
  });
  let data = null;
  try { data = await res.json(); } catch (e) {}
  return { status: res.status, data };
}

let a, b;
try {
  const page = await fetch(base + "/?room=" + room);
  const html = await page.text();
  check("room page serves 200 with Persian title",
    page.status === 200 && html.includes("اتاق تماس گروهی"), "status=" + page.status);

  a = await client("الف");
  const welcomeA = await a.waitFor((m) => m.type === "welcome", "welcome A");
  check("A welcomed alone with a token",
    Array.isArray(welcomeA.peers) && welcomeA.peers.length === 0 && !!welcomeA.token && !!welcomeA.id,
    "peers=" + (welcomeA.peers || []).length);

  b = await client("ب");
  const welcomeB = await b.waitFor((m) => m.type === "welcome", "welcome B");
  check("B welcomed and sees A",
    (welcomeB.peers || []).some((p) => p.id === welcomeA.id) && !!welcomeB.token);
  const joined = await a.waitFor((m) => m.type === "peer-joined", "peer-joined");
  check("A saw peer-joined for B", joined.peer && joined.peer.id === welcomeB.id);

  const authA = { room, id: welcomeA.id, token: welcomeA.token };
  const bad = await api("/api/session", { room, id: welcomeA.id, token: "wrong" });
  check("unauthorized api/session rejected 403", bad.status === 403, "status=" + bad.status);

  const ice = await api("/api/ice", authA);
  const schemes = (ice.data?.iceServers || []).flatMap((s) =>
    (Array.isArray(s.urls) ? s.urls : [s.urls]).map((u) => String(u).split(":")[0]));
  check("api/ice returns ICE servers", ice.status === 200 && schemes.length > 0,
    "status=" + ice.status + " schemes=" + schemes.join(","));

  const session = await api("/api/session", authA);
  check("api/session creates a real SFU session",
    (session.status === 200 || session.status === 201) && !!session.data?.sessionId, "status=" + session.status);

  const pub = await api("/api/publish", {
    ...authA,
    sessionId: session.data?.sessionId,
    sessionDescription: { type: "offer", sdp: "v=0\r\nfake-sdp\r\n" },
    tracks: [{ mid: "0", slot: "audio" }],
  });
  check("publish with fake SDP is an SFU error, not a worker 500",
    pub.status >= 400 && pub.status !== 500,
    "status=" + pub.status + " error=" + (pub.data?.errorCode || pub.data?.error || "-"));

  // پیام published جعلی از مرورگر نباید اعلام شود (نام track را سرور می‌سازد).
  a.ws.send(JSON.stringify({
    type: "published",
    sessionId: "fakesession123",
    tracks: [{ trackName: "evil-audio", kind: "audio" }],
  }));
  await new Promise((r) => setTimeout(r, 800));
  check("fake published announcement ignored",
    !b.inbox.some((m) => m.type === "peer-published"));

  const sub = await api("/api/subscribe", {
    room, id: welcomeB.id, token: welcomeB.token,
    sessionId: session.data?.sessionId,
    tracks: [{ sessionId: "nonexistent-session", trackName: "nope-audio" }],
  });
  check("subscribe to unannounced track rejected 403 (session-locked)",
    sub.status === 403,
    "status=" + sub.status + " error=" + (sub.data?.errorCode || sub.data?.error || "-"));

  b.ws.close();
  const left = await a.waitFor((m) => m.type === "peer-left", "peer-left");
  check("A saw peer-left for B", left.id === welcomeB.id);
} catch (e) {
  check("sfu flow completed without exception", false, e.message);
} finally {
  try { a && a.ws.close(); } catch (e) {}
  try { b && b.ws.close(); } catch (e) {}
  clearTimeout(timeout);
}

console.log(`SFU TEST ${failed ? "FAILED" : "OK"} (${passed} passed, ${failed} failed)`);
process.exit(failed ? 1 : 0);
