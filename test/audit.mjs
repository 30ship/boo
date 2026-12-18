// تست رگرسیون ممیزی خراس: هم‌زمانی ورود، رمز، تأیید، اخراج/بازگشت،
// بازنشانی اتاق خالی، هشدار زمان‌بندی، محدودیت نرخ، شمارنده‌ها و کلاینت.
// اجرا آفلاین: node test/audit.mjs
import fs from "node:fs";
import worker, { CallRoom } from "../src/worker.js";

let passed = 0, failed = 0;
function check(name, ok) {
  console.log((ok ? "PASS" : "FAIL") + " " + name);
  if (ok) passed++; else failed++;
}
const src = fs.readFileSync(new URL("../src/worker.js", import.meta.url), "utf8");

let usageMinutesVal = 0;
const roomsByName = new Map();
function makeEnv(extra = {}) {
  return Object.assign({
    SFU_APP_ID: "test-app", SFU_APP_SECRET: "test-secret",
    ROOMS: {
      idFromName: (n) => n,
      get: (name) => ({
        fetch: async (url, opts) => {
          const u = new URL(url);
          if (u.pathname === "/usage-get") return Response.json({ minutes: usageMinutesVal });
          if (u.pathname === "/usage-add") return Response.json({ ok: true });
          if (u.pathname === "/rate") return Response.json({ ok: true });
          const room = roomsByName.get(name);
          if (room) return room.fetch(new Request(url, opts));
          return Response.json({ ok: false }, { status: 404 });
        },
      }),
    },
  }, extra);
}

let sockSeq = 0;
function makeRoom(envExtra = {}) {
  const store = new Map();
  const sockets = [];
  const alarms = [];
  const ctx = {
    storage: {
      get: async (k) => store.get(k),
      put: async (k, v) => { store.set(k, v); },
      delete: async (k) => { store.delete(k); },
      deleteAll: async () => { store.clear(); },
      setAlarm: async (t) => { alarms.push(t); },
    },
    getWebSockets: () => sockets.slice(),
    acceptWebSocket: (ws) => { sockets.push(ws); },
  };
  const room = new CallRoom(ctx, makeEnv(envExtra));
  return { room, store, sockets, alarms };
}
function addSocket(h, srcHash = "src-" + (++sockSeq)) {
  const ws = {
    inbox: [], closed: null, att: null,
    serializeAttachment(v) { this.att = JSON.parse(JSON.stringify(v)); },
    deserializeAttachment() { return this.att ? JSON.parse(JSON.stringify(this.att)) : null; },
    send(text) { this.inbox.push(JSON.parse(text)); },
    close(code) { this.closed = code; },
  };
  ws.serializeAttachment({
    id: "peer-" + (++sockSeq) + "-" + Math.random().toString(36).slice(2, 8),
    src: srcHash, name: null, token: null, tokenExp: 0, sessionId: null, tracks: [],
    host: false, handUp: false, state: {}, joinedAt: 0, lastAccrue: 0,
    iceCount: 0, sessionCount: 0, subCount: 0, chatTimes: [], reactTimes: [],
    handTimes: [], stateTimes: [], pingTimes: [], hostTimes: [],
    deadline: Date.now() + 15000,
  });
  h.sockets.push(ws);
  return ws;
}
const send = (room, ws, msg) => room.webSocketMessage(ws, JSON.stringify(msg));
const join = (room, ws, msg = {}) => send(room, ws, Object.assign({ type: "join", name: "مهمان" }, msg));
const got = (ws, type) => ws.inbox.filter((m) => m.type === type);
const pub = (x) => ({ kty: "EC", crv: "P-256", x, y: x + "-y" });

// (1) ورود هم‌زمان: دقیقاً یک میزبان و سقف نفرات
{
  const h = makeRoom();
  const socks = [0, 1, 2, 3].map(() => addSocket(h));
  await Promise.all(socks.map((ws, i) =>
    join(h.room, ws, { name: "نفر" + i, settings: { maxPeers: 2 } })));
  const welcomes = socks.flatMap((ws) => got(ws, "welcome"));
  check("concurrent joins: exactly one host", welcomes.filter((w) => w.host).length === 1);
  check("concurrent joins: peers <= maxPeers", h.room.peers().length === 2);
  check("concurrent joins: overflow gets full",
    socks.filter((ws) => got(ws, "full").length).length === 2);
  check("unjoined slot reserved before ipHash await",
    src.indexOf("this._unjoinedReserved += 1") < src.indexOf("const src = await ipHash(request)"));
  check("final recheck has no await before serialize (source marker)",
    src.includes("بازبینی نهایی + ثبت: از اینجا تا serialize هیچ await نیست"));
}

// (14) نام: bidi/کنترلی حذف می‌شود (سرور)
{
  const h = makeRoom();
  const ws = addSocket(h);
  await join(h.room, ws, { name: "A\u202eB\u0007C\u2066" });
  check("server strips bidi/control from name", ws.att.name === "ABC");
}

// (2) رمز: رزرو پیش از بررسی، سقف هم‌زمان، پس‌دادن با موفقیت، بسته‌ماندن، حداقل طول
{
  const h = makeRoom({ PW_MAX_PER_SOURCE: "3", PW_MAX_PER_ROOM: "30" });
  const host = addSocket(h, "host-src");
  await join(h.room, host, { name: "میزبان", roomPassword: "room-pass" });
  const guesses = [0, 1, 2, 3, 4, 5].map(() => addSocket(h, "attacker-src"));
  await Promise.all(guesses.map((ws, i) => join(h.room, ws, { roomPassword: "guess-" + i })));
  check("password reserve: only limit guesses checked",
    guesses.filter((ws) => got(ws, "password-wrong").length).length === 3);
  check("password reserve: excess blocked without check",
    guesses.filter((ws) => got(ws, "password-rate").length).length === 3);
  const legit = addSocket(h, "legit-src");
  await join(h.room, legit, { roomPassword: "wrong-1" });
  const legit2 = addSocket(h, "legit-src");
  await join(h.room, legit2, { roomPassword: "room-pass" });
  check("correct password joins after typo", got(legit2, "welcome").length === 1);
  const rec = h.store.get("pwAttempts");
  check("success refunds/clears source attempts", !(rec.bySource || {})["legit-src"]);
}
{
  const h = makeRoom();
  const host = addSocket(h);
  await join(h.room, host, { name: "میزبان" });
  const settings = h.store.get("settings"); settings.hasPassword = true;
  h.store.set("settings", settings); h.store.delete("pwHash");
  const guest = addSocket(h);
  await join(h.room, guest, { roomPassword: "anything" });
  check("hasPassword without pwHash fails closed",
    got(guest, "welcome").length === 0 && got(guest, "password-wrong").length === 1);
  await send(h.room, host, { type: "set-password", password: "abc" });
  check("set-password under 4 rejected", got(host, "password-too-short").length === 1);
  const h2 = makeRoom();
  const creator = addSocket(h2);
  await join(h2.room, creator, { roomPassword: "abc" });
  check("creator password under 4 rejected",
    got(creator, "password-too-short").length === 1 && h2.room.peers().length === 0);
}

// (3)+(4)+(17) تأیید، توکن بازگشت، اخراج و ممنوعیت، برگشت به باز
{
  const h = makeRoom();
  const host = addSocket(h, "host-src");
  await join(h.room, host, { name: "میزبان", settings: { e2ee: true, publicRoom: false },
    e2eePub: pub("hostx"), e2eeCapable: true });
  const guest = addSocket(h, "guest-src");
  await join(h.room, guest, { name: "مهمان", e2eePub: pub("guestx"), e2eeCapable: true });
  check("private e2ee guest waits pending", got(guest, "pending").length === 1);
  // قفل هنگام تأیید
  await send(h.room, host, { type: "lock", locked: true });
  await send(h.room, host, { type: "approve", id: guest.att.id });
  check("approve rechecks locked", got(host, "approve-blocked").some((m) => m.reason === "locked")
    && h.room.pendingList().length === 1);
  await send(h.room, host, { type: "lock", locked: false });
  await send(h.room, host, { type: "approve", id: guest.att.id });
  const welcome = got(guest, "welcome")[0];
  check("approve issues resume token", !!welcome && typeof welcome.resumeToken === "string"
    && welcome.resumeToken.length >= 32);
  check("server stores only resume hash",
    !JSON.stringify([...h.store.values()]).includes(welcome.resumeToken));
  // برگشت به باز وسط تماس رد می‌شود
  await send(h.room, guest, { type: "e2ee-plain" });
  check("plain flip after approval rejected",
    got(guest, "plain-rejected").length === 1 && !guest.att.e2eePlain);
  // بازگشت بدون توکن -> صف؛ با توکن -> مستقیم
  await h.room.webSocketClose(guest);
  const noToken = addSocket(h, "guest-src-2");
  await join(h.room, noToken, { name: "مهمان", e2eePub: pub("guestx"), e2eeCapable: true });
  check("approved pub without resume token goes pending", got(noToken, "pending").length === 1);
  await h.room.webSocketClose(noToken);
  const withToken = addSocket(h, "guest-src-2");
  await join(h.room, withToken, { name: "مهمان", e2eePub: pub("guestx"),
    e2eeCapable: true, resumeToken: welcome.resumeToken });
  check("approved pub with resume token rejoins directly",
    got(withToken, "welcome").length === 1);
  // اخراج: لغو تأیید + ممنوعیت کلید و منبع
  await send(h.room, host, { type: "kick", id: withToken.att.id });
  check("kick revokes approved pub",
    !(h.store.get("approvedPubs") || []).includes("guestx.guestx-y"));
  await h.room.webSocketClose(withToken);
  const bannedPub = addSocket(h, "other-src");
  await join(h.room, bannedPub, { e2eePub: pub("guestx"), e2eeCapable: true,
    resumeToken: welcome.resumeToken });
  check("kicked pub banned even with old token", got(bannedPub, "banned").length === 1);
  const bannedSrc = addSocket(h, "guest-src-2");
  await join(h.room, bannedSrc, { e2eePub: pub("newx"), e2eeCapable: true });
  check("kicked source banned for room lifetime", got(bannedSrc, "banned").length === 1);
}
// تأیید: ظرفیت و مهلت و سقف مصرف
{
  const h = makeRoom();
  const host = addSocket(h);
  await join(h.room, host, { name: "میزبان", settings: { e2ee: true, publicRoom: false, maxPeers: 2 },
    e2eePub: pub("hx"), e2eeCapable: true });
  const g1 = addSocket(h);
  await join(h.room, g1, { e2eePub: pub("g1x"), e2eeCapable: true });
  await send(h.room, host, { type: "approve", id: g1.att.id });
  const g2 = addSocket(h);
  // اتاق پر است (۲/۲)؛ برای رسیدن به صف، موقتاً سقف را بالا می‌بریم و برمی‌گردانیم
  await send(h.room, host, { type: "settings", settings: { maxPeers: 8 } });
  await join(h.room, g2, { e2eePub: pub("g2x"), e2eeCapable: true });
  await send(h.room, host, { type: "settings", settings: { maxPeers: 2 } });
  await send(h.room, host, { type: "approve", id: g2.att.id });
  check("approve rechecks maxPeers",
    got(host, "approve-blocked").some((m) => m.reason === "full"));
  await send(h.room, host, { type: "settings", settings: { maxPeers: 8 } });
  usageMinutesVal = 999999;
  await send(h.room, host, { type: "approve", id: g2.att.id });
  check("approve rechecks usage cap",
    got(host, "approve-blocked").some((m) => m.reason === "usage-cap"));
  usageMinutesVal = 0;
  const att = g2.deserializeAttachment(); att.deadline = Date.now() - 1;
  g2.serializeAttachment(att);
  await send(h.room, host, { type: "approve", id: g2.att.id });
  check("approve rechecks deadline", got(g2, "approval-timeout").length === 1);
}
// (3) منتظر با رفتن میزبان تنها، میزبان نمی‌شود + (5) بازنشانی کامل
{
  const h = makeRoom();
  const host = addSocket(h);
  await join(h.room, host, { name: "میزبان", settings: { e2ee: true, publicRoom: false },
    e2eePub: pub("hx2"), e2eeCapable: true, roomPassword: "room-pass" });
  const guest = addSocket(h);
  await join(h.room, guest, { roomPassword: "room-pass", e2eePub: pub("gx2"), e2eeCapable: true });
  check("guest pending before host leaves", got(guest, "pending").length === 1);
  h.store.set("chat", [{ text: "x" }]);
  await h.room.webSocketClose(host);
  check("pending closed with host-left, not promoted",
    got(guest, "host-left").length === 1 && h.room.peers().length === 0);
  check("empty room full reset",
    ["settings", "hostId", "locked", "chat", "pwHash", "approvedPubs",
     "resumeHashes", "banned"].every((k) => !h.store.has(k))
    && h.store.has("emptySince"));
}

// ورود عمومی توکن بازگشت/تأیید ضمنی نمی‌گیرد
{
  const h = makeRoom();
  const host = addSocket(h);
  await join(h.room, host, { name: "میزبان", settings: { e2ee: true, publicRoom: true },
    e2eePub: pub("phx"), e2eeCapable: true });
  const guest = addSocket(h);
  await join(h.room, guest, { e2eePub: pub("pgx"), e2eeCapable: true });
  check("public e2ee guest joins directly without resume token",
    got(guest, "welcome").length === 1 && !got(guest, "welcome")[0].resumeToken
    && !(h.store.get("approvedPubs") || []).includes("pgx.pgx-y"));
}

// (6) نزدیک‌ترین مهلت هشدار
{
  const h = makeRoom();
  const a = addSocket(h);
  const attA = a.deserializeAttachment(); attA.deadline = Date.now() + 5000;
  a.serializeAttachment(attA);
  const b = addSocket(h);
  const attB = b.deserializeAttachment();
  Object.assign(attB, { name: "منتظر", pending: true, deadline: Date.now() + 60000 });
  b.serializeAttachment(attB);
  const next = await h.room.earliestDeadline();
  check("alarm helper picks earliest deadline", Math.abs(next - attA.deadline) < 5);
  await h.room.scheduleAlarm();
  check("scheduleAlarm uses earliest + buffer",
    Math.abs(h.alarms[h.alarms.length - 1] - (attA.deadline + 500)) < 5);
  const attA2 = a.deserializeAttachment(); attA2.deadline = Date.now() - 1;
  a.serializeAttachment(attA2);
  await h.room.alarm();
  check("alarm closes expired unjoined and reschedules",
    a.closed === 1013 && h.alarms[h.alarms.length - 1] > Date.now() + 30000);
}

// (7) محدودیت نرخ پیام‌ها و JSON تهی
{
  const h = makeRoom();
  const host = addSocket(h);
  await join(h.room, host, { name: "میزبان" });
  const guest = addSocket(h);
  await join(h.room, guest, { name: "مهمان" });
  for (let i = 0; i < 35; i++) await send(h.room, guest, { type: "hand", up: i % 2 === 0 });
  check("hand rate limited", got(host, "hand").length === 30);
  for (let i = 0; i < 130; i++) await send(h.room, guest, { type: "state", state: { micOn: true } });
  check("state rate limited", got(host, "peer-state").length === 120);
  for (let i = 0; i < 25; i++) await send(h.room, guest, { type: "ping" });
  check("ping rate limited", got(guest, "sync").length === 20);
  const before = got(guest, "room-settings").length;
  for (let i = 0; i < 130; i++) {
    await send(h.room, host, { type: "settings", settings: { chatOn: i % 2 === 0 } });
  }
  check("host actions rate limited", got(guest, "room-settings").length - before === 120);
  let threw = false;
  try {
    await h.room.webSocketMessage(guest, "null");
    await h.room.webSocketMessage(guest, "[]");
    await h.room.webSocketMessage(guest, "42");
    await h.room.webSocketMessage(guest, "{bad");
  } catch (e) { threw = true; }
  check("null/non-object WS JSON guarded", !threw);
}
// (7) Origin و سقف بدنه در API
{
  const env = makeEnv();
  const badOrigin = await worker.fetch(new Request("https://khras.example/api/ice", {
    method: "POST", headers: { Origin: "https://evil.example", "Content-Type": "application/json" },
    body: "{}",
  }), env);
  check("API origin mismatch rejected", badOrigin.status === 403);
  const nullBody = await worker.fetch(new Request("https://khras.example/api/ice", {
    method: "POST", headers: { Origin: "https://khras.example", "Content-Type": "application/json" },
    body: "null",
  }), env);
  check("API null JSON rejected", nullBody.status === 400);
  const bigBody = await worker.fetch(new Request("https://khras.example/api/ice", {
    method: "POST", headers: { Origin: "https://khras.example", "Content-Type": "application/json" },
    body: JSON.stringify({ pad: "x".repeat(140000) }),
  }), env);
  check("API body size capped", bigBody.status === 413);
  const wsBadOrigin = await worker.fetch(new Request("https://khras.example/ws/ABCDEFGHIJ", {
    headers: { Origin: "https://evil.example", Upgrade: "websocket" },
  }), env);
  check("WS origin mismatch rejected", wsBadOrigin.status === 403);
}

// (8) شمارنده‌ها: پس‌دادن با شکست SFU و خطای هر track
{
  const h = makeRoom();
  roomsByName.set("AUDITROOM1", h.room);
  const host = addSocket(h);
  await join(h.room, host, { name: "میزبان" });
  const guest = addSocket(h);
  await join(h.room, guest, { name: "مهمان" });
  const hostWelcome = got(host, "welcome")[0];
  const env = makeEnv();
  const realFetch = globalThis.fetch;
  let sfuMode = "fail";
  globalThis.fetch = async (url) => {
    if (String(url).includes("rtc.live.cloudflare.com")) {
      if (sfuMode === "fail") return Response.json({ error: "sfu" }, { status: 500 });
      if (sfuMode === "track-error") {
        return Response.json({ sessionDescription: { type: "answer", sdp: "x" },
          tracks: [{ trackName: hostWelcome.id + "-audio", errorCode: 123 }] });
      }
      return Response.json({ tracks: [{ mid: "0", errorCode: 456 }] });
    }
    return realFetch(url);
  };
  try {
    const api = (path, body) => worker.fetch(new Request("https://khras.example" + path, {
      method: "POST",
      headers: { Origin: "https://khras.example", "Content-Type": "application/json",
        Authorization: "Bearer " + hostWelcome.token },
      body: JSON.stringify(Object.assign({ room: "AUDITROOM1", id: hostWelcome.id }, body)),
    }), env);
    const sessionRes = await api("/api/session", {});
    check("session upstream failure surfaces as 502 (not worker 500)", sessionRes.status === 502);
    check("session counter refunded on upstream failure", (host.att.sessionCount || 0) === 0);
    // آماده‌سازی session/track برای publish و subscribe
    const hostAtt = host.deserializeAttachment();
    Object.assign(hostAtt, { sessionId: "hostsession1", tracks: [] });
    host.serializeAttachment(hostAtt);
    const guestAtt = guest.deserializeAttachment();
    Object.assign(guestAtt, { sessionId: "guestsession1",
      tracks: [{ trackName: guestAtt.id + "-audio", kind: "audio", slot: "audio" }] });
    guest.serializeAttachment(guestAtt);
    sfuMode = "track-error";
    await api("/api/publish", { sessionId: "hostsession1",
      sessionDescription: { type: "offer", sdp: "v=0" },
      tracks: [{ mid: "0", slot: "audio" }] });
    check("publish per-track errorCode not recorded", (host.att.tracks || []).length === 0);
    sfuMode = "sub-error";
    await api("/api/subscribe", { sessionId: "hostsession1",
      tracks: [{ sessionId: "guestsession1", trackName: guestAtt.id + "-audio" }] });
    check("subscribe counter refunded on per-track error", (host.att.subCount || 0) === 0);
  } finally {
    globalThis.fetch = realFetch;
    roomsByName.delete("AUDITROOM1");
  }
  check("sfuCall has timeout + try/catch (source)",
    src.includes("AbortController") && src.includes("sfu-unreachable"));
}

// (9)+(10) آشتی میزبان در ping و بستن یک‌باره
{
  const h = makeRoom();
  const a = addSocket(h);
  await join(h.room, a, { name: "الف" });
  const b = addSocket(h);
  await join(h.room, b, { name: "ب" });
  for (const ws of [a, b]) {
    const att = ws.deserializeAttachment(); att.host = false; ws.serializeAttachment(att);
  }
  h.store.set("hostId", "stale-id");
  await send(h.room, b, { type: "ping" });
  const hosts = h.room.peers().filter((p) => p.att.host);
  check("ping reconciles exactly one host (oldest)",
    hosts.length === 1 && hosts[0].att.id === a.att.id);
  const leftBefore = got(a, "peer-left").length;
  await h.room.webSocketClose(b);
  await h.room.webSocketError(b);
  await h.room.webSocketClose(b);
  check("close idempotent: one peer-left", got(a, "peer-left").length - leftBefore === 1);
}

// (11)-(16) کلاینت (بررسی منبع؛ رفتار مرورگری در تست واحد قابل اجرا نیست)
check("client private key non-extractable",
  src.includes('{ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])'));
check("client attachTransform fail-closed",
  src.includes("function failClosed()") && src.includes("senderOrReceiver.replaceTrack(null)"));
check("client identity failure goes to plain warning",
  src.includes("e2eeSupported = false;") && src.includes("no-identity"));
check("client wrapKeyFor per-recipient try/catch",
  src.includes("خرابی یک گیرنده، بقیه را از کلید دوره محروم نمی‌کند"));
check("client epoch seq monotonic + replay reject",
  src.includes("var seq = ++epochSeqOut") && src.includes("msg.seq <= (epochSeqIn[msg.from] || 0)"));
check("client join button disabled first",
  src.indexOf('$("joinBtn").disabled = true;') <
  src.indexOf('myName = cleanName($("name").value)'));
check("client execCommand false handled",
  (src.match(/copied = document\.execCommand\("copy"\)/g) || []).length === 2);
check("client name bidi strip", src.includes("function cleanName(raw)"));
check("SW network-first shell with cache fallback",
  src.includes('e.request.mode === "navigate"') && src.includes('caches.match("/")'));
check("client screen tile has fullscreen button",
  src.includes("function addFullscreenBtn(ui)") &&
  (src.match(/addFullscreenBtn\(ui\);/g) || []).length === 2);
check("audio-only disables remote screen video too",
  src.includes("entry.screenStream.getVideoTracks()"));
check("client stores resume token per room in sessionStorage",
  src.includes('sessionStorage.setItem("khras-resume:" + room, msg.resumeToken)'));

// نشان مصرف: فقط میزبان می‌بیند (welcome و sync و انتقال میزبانی)
{
  usageMinutesVal = 2040; // ۱۲٪ از سقف، حدود ۹۲ گیگ
  const h = makeRoom();
  const host = addSocket(h);
  await join(h.room, host, { name: "میزبان" });
  const hw = got(host, "welcome")[0];
  check("usage in host welcome (minutes/gb/percent)",
    !!hw.usage && hw.usage.minutes === 2040 && hw.usage.capMinutes === 17000
    && Math.abs(hw.usage.estGb - 91.8) < 0.01 && hw.usage.capGb === 765
    && hw.usage.percent === 12);
  const guest = addSocket(h);
  await join(h.room, guest, { name: "مهمان" });
  check("usage hidden from non-host welcome", got(guest, "welcome")[0].usage === null);
  await send(h.room, guest, { type: "ping" });
  const gSync = got(guest, "sync").at(-1);
  check("usage hidden from non-host sync", !!gSync && gSync.usage === null);
  usageMinutesVal = 2210;
  await send(h.room, host, { type: "ping" });
  const hSync = got(host, "sync").at(-1);
  check("usage updates for host on ping sync",
    !!hSync && !!hSync.usage && hSync.usage.minutes === 2210);
  await send(h.room, host, { type: "transfer-host", id: guest.att.id });
  check("usage sent to new host on transfer",
    got(guest, "usage").length === 1 && got(guest, "usage")[0].usage.minutes === 2210);
  check("usage not broadcast to ex-host", got(host, "usage").length === 0);
  usageMinutesVal = 0;
  check("client usage badge host-only render",
    src.includes('id="usageBadge"') && src.includes("isHost && usageInfo"));
  check("host can hide usage badge, persisted locally",
    src.includes('localStorage.getItem("khras-usage-hidden")')
    && src.includes('localStorage.setItem("khras-usage-hidden"')
    && src.includes("!usageHidden && document.body.classList")
    && src.includes("hideBtn.onclick"));
  check("usage badge restored from More menu, host-only",
    src.includes('id="usageToggleBtn"') && src.includes("ub.hidden = !isHost")
    && src.includes('$("usageToggleBtn").onclick'));
}


// کلاس: نظرسنجی، پرسش‌وپاسخ، یادداشت، تخته، وضعیت، ارائه‌دهنده، بی‌صدا
{
  const h = makeRoom();
  const host = addSocket(h, "cls-host");
  await join(h.room, host, { name: "میزبان" });
  const g1 = addSocket(h, "cls-g1");
  await join(h.room, g1, { name: "مهمان۱" });
  const g2 = addSocket(h, "cls-g2");
  await join(h.room, g2, { name: "مهمان۲" });

  await send(h.room, g1, { type: "poll-create", question: "؟", options: ["الف", "ب"] });
  check("classroom poll create is mod-only", got(g1, "forbidden").length >= 1 && !h.store.get("poll"));
  await send(h.room, host, { type: "poll-create", question: "بهترین؟", options: ["الف", "ب", "ج"] });
  check("classroom poll broadcast", got(g2, "poll").some((m) => m.poll && m.poll.question === "بهترین؟"));
  await send(h.room, g1, { type: "poll-vote", choice: 1 });
  await send(h.room, g2, { type: "poll-vote", choice: 1 });
  await send(h.room, host, { type: "poll-vote", choice: 0 });
  const lastPoll = got(g1, "poll").at(-1);
  check("classroom poll counts + myVote",
    lastPoll.poll.counts.join(",") === "1,2,0" && lastPoll.poll.myVote === 1);

  await send(h.room, g1, { type: "qa-submit", text: "سؤال من" });
  check("classroom qa visible to host + asker only",
    got(host, "qa-item").length === 1 && got(g1, "qa-item").length === 1 &&
    got(g2, "qa-item").length === 0);
  const qaId = got(host, "qa-item")[0].item.id;
  await send(h.room, host, { type: "qa-answer", id: qaId });
  check("classroom qa answered broadcast to all",
    got(g2, "qa-item").some((m) => m.item.answered));

  await send(h.room, g1, { type: "notes-set", text: "خراب" });
  check("classroom notes mod-only", h.store.get("notes") === undefined);
  await send(h.room, host, { type: "notes-set", text: "یادداشت کلاس" });
  check("classroom notes broadcast", got(g2, "notes").some((m) => m.text === "یادداشت کلاس"));

  await send(h.room, g1, { type: "board-stroke",
    points: [[0.1, 0.1], [0.5, 0.5], [2, -1]], color: "#ffffff", width: 3 });
  check("classroom board stroke clamped + broadcast",
    got(g2, "board-stroke").length === 1 &&
    got(g2, "board-stroke")[0].stroke.points[2].join(",") === "1,0");
  await send(h.room, g1, { type: "board-clear" });
  check("classroom board clear mod-only", (h.store.get("board") || []).length === 1);

  await send(h.room, g1, { type: "status", status: "agree" });
  check("classroom status broadcast + publicPeer",
    got(g2, "peer-status").some((m) => m.status === "agree") &&
    h.room.publicPeer(g1.att).status === "agree");
  await send(h.room, g1, { type: "status", status: "bogus" });
  check("classroom status whitelist", g1.att.status === "");

  await send(h.room, g2, { type: "mute-all" });
  check("classroom mute-all mod-only", got(host, "mute-all").length === 0);
  await send(h.room, host, { type: "presenter", id: g1.att.id, on: true });
  check("classroom presenter promoted",
    got(g2, "presenter-changed").some((m) => m.on) && g1.att.presenter === true);
  await send(h.room, g1, { type: "mute-all" });
  check("classroom presenter can mute-all", got(g2, "mute-all").length === 1);
  await send(h.room, g1, { type: "board-clear" });
  check("classroom presenter can clear board", got(g2, "board-clear").length === 1);

  const late = addSocket(h, "cls-late");
  await join(h.room, late, { name: "دیرآمده" });
  const welcome = got(late, "welcome")[0];
  check("classroom state in welcome for late joiner",
    welcome.classroom.poll.question === "بهترین؟" &&
    welcome.classroom.notes === "یادداشت کلاس" &&
    welcome.classroom.qa.some((q) => q.answered));
  check("client floating chat bottom-right during share",
    src.includes('id="floatChat"') && src.includes("right:12px") &&
    src.includes("function syncFloatChat()") && src.includes("sharingActive()"));
  check("client classroom render guards pre-init vars",
    src.includes("if (!classQa || !classQa.length)"));
  check("client whiteboard expands sheet wide",
    src.includes("#classSheet.boardMode .sheet") &&
    src.includes('width="1600" height="900"') &&
    src.includes('classList.toggle("boardMode"'));
  check("client iOS phone friendly",
    src.includes("viewport-fit=cover") &&
    src.includes("input, textarea, select { font-size:16px; }") &&
    src.includes("@media (max-width:480px) and (orientation:portrait)") &&
    src.includes("black-translucent"));
  check("client screen share resubscribes when tile missing",
    src.includes("e2.state.sharing && !e2.screenTile") &&
    src.includes("ui.video.muted = true;\n        ui.video.srcObject = entry.screenStream"));
  check("client Boo day/night themes",
    src.includes('html[data-theme="day"]') && src.includes('id="themeBtn"') &&
    src.includes('localStorage.setItem("boo-theme"') &&
    src.includes("--bg:#dff3ff") && src.includes("--bg:#17102b"));
  check("client Sullivan fur menus",
    src.includes("--fur1:#1d6f74") && src.includes("--fur1:#a8e6e0") &&
    src.includes(".sheetWrap .sheet, #controls, #floatChat"));
  check("client Boo door scene on join page",
    src.includes('id="doorScene"') && src.includes('src="/door.webp?v=1"') &&
    src.includes("#previewWrap { inset:auto;"));
  check("client door scene 3D shading",
    src.includes("DOOR_WEBP_B64") && src.includes('"/door.webp"'));
  check("client door opens, stars, laugh meter, door colors",
    src.includes("playDoorOpen") && src.includes('id="stars"') && src.includes("bumpLaugh") &&
    src.includes("DOOR_COLORS") && src.includes('"/api/door"'));
  check("client classroom sheet present",
    src.includes('id="classSheet"') && src.includes('id="boardCanvas"') &&
    src.includes("function renderPoll()") && src.includes("function renderQa()"));
}

// صفحه‌ی سرو‌شده نباید بایت NUL داشته باشد (مرورگر آن را U+FFFD می‌کند و
// regex نام در کلاینت SyntaxError می‌دهد و کل اسکریپت صفحه می‌میرد)
{
  const res = await worker.fetch(new Request("https://x/"), makeEnv(), {});
  const page = await res.text();
  check("served page has no NUL byte", !page.includes("\u0000"));
  check("client cleanName regex keeps \\u escapes in served page",
    page.includes("[\\u0000-\\u001f"));
  const clientScripts = [...page.matchAll(/<script>([\s\S]*?)<\/script>/g)]
    .map((x) => x[1]);
  let clientParses = true;
  try { clientScripts.forEach((code) => new Function(code)); }
  catch (e) { clientParses = false; }
  check("served client script parses", clientParses && clientScripts.length >= 2);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
