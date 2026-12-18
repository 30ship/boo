// تست واحد رمزنگاری سرتاسری خراس: فریم، چت، چرخش دوره، دستکاری، کلید اشتباه.
// هسته مستقیم از src/worker.js خوانده می‌شود تا همان کدِ صفحه و Worker آزموده شود.
import fs from "node:fs";
import assert from "node:assert";

const worker = fs.readFileSync(new URL("../src/worker.js", import.meta.url), "utf8");
const m = worker.match(/const E2EE_CORE_JS = `([\s\S]*?)`;/);
assert(m, "E2EE_CORE_JS not found");
const core = new Function(m[1] + "; return KhrasE2EE;")();
// راز لینک هرگز نباید در پیام‌های سرور باشد: کد صفحه نباید fragment را بفرستد.
assert(!/ws\.send\([^\n]*roomSecret/.test(worker), "room secret must never be sent over WS");
assert(!/fetch\([^\n]*roomSecret/.test(worker), "room secret must never be fetched");

const epochKey = crypto.getRandomValues(new Uint8Array(32));
core.setEpoch(1001, epochKey);
const alice = { senderId: "alice-id", slot: "video", kind: "video" };
const frame = new Uint8Array(200).map((_, i) => (i * 7) % 251);

// فریم کلیدی و معمولی: رمز و باز شدن دقیق
for (const isKey of [true, false]) {
  const enc = await core.encryptFrame(alice, frame, isKey);
  assert(enc && enc.length > frame.length, "encrypted frame exists");
  assert(!Buffer.from(enc).includes(Buffer.from(frame.slice(20, 80))), "plaintext not visible");
  const dec = await core.decryptFrame(alice, enc);
  assert.deepEqual([...dec], [...frame], "roundtrip exact");
}
// صدا (Opus)
const audio = { senderId: "alice-id", slot: "audio", kind: "audio" };
const aEnc = await core.encryptFrame(audio, frame.slice(0, 80), false);
assert.deepEqual([...await core.decryptFrame(audio, aEnc)], [...frame.slice(0, 80)]);

// دستکاری متن رمز و بایت‌های باز: هر دو باید رد شوند
const enc = await core.encryptFrame(alice, frame, true);
const tampered = enc.slice(); tampered[tampered.length - 20] ^= 1;
assert.equal(await core.decryptFrame(alice, tampered), null, "tamper rejected");
const tamperedClear = enc.slice(); tamperedClear[0] ^= 1;
assert.equal(await core.decryptFrame(alice, tamperedClear), null, "clear-byte tamper rejected");

// فرستنده‌ی دیگر با همان دوره نمی‌تواند جعل کند (کلید هر فرستنده جداست)
assert.equal(await core.decryptFrame({ ...alice, senderId: "mallory" }, enc), null);

// فریم باز از فرستنده‌ی رمزنگاری‌شده رد می‌شود؛ از «بدون رمزنگاری» پذیرفته
assert.equal(await core.decryptFrame(alice, frame), null, "plain frame rejected");
core.setPlainSender("bob-id", true);
assert.deepEqual(
  [...await core.decryptFrame({ senderId: "bob-id", slot: "video", kind: "video" }, frame)],
  [...frame], "declared plain sender passes");

// چت: رمز، باز شدن، دستکاری
const chat = await core.encryptChat("سلام خراس 🔐");
assert(chat && !JSON.stringify(chat).includes("سلام"), "chat ciphertext only");
assert.equal(await core.decryptChat(chat), "سلام خراس 🔐");
const badChat = { ...chat, ct: chat.ct.slice(0, -2) + "AA" };
assert.equal(await core.decryptChat(badChat), null, "chat tamper rejected");

// چرخش دوره: کلید تازه، فریم دوره‌ی قبل با کلید تازه خوانده نمی‌شود
const oldEnc = await core.encryptFrame(alice, frame, true);
core.setEpoch(1002, crypto.getRandomValues(new Uint8Array(32)));
const newEnc = await core.encryptFrame(alice, frame, true);
assert.deepEqual([...await core.decryptFrame(alice, newEnc)], [...frame], "new epoch works");
// عضو رفته که فقط کلید دوره‌ی قبل را دارد، دوره‌ی تازه را نمی‌خواند:
const leaver = new Function(m[1] + "; return KhrasE2EE;")();
leaver.setEpoch(1001, epochKey);
assert.equal(await leaver.decryptFrame(alice, newEnc), null, "leaver cannot read new epoch");
assert.deepEqual([...await leaver.decryptFrame(alice, oldEnc)], [...frame], "leaver keeps old epoch");
// تازه‌وارد بدون کلید دوره‌ی قبل، گذشته را نمی‌خواند:
const joiner = new Function(m[1] + "; return KhrasE2EE;")();
assert.equal(await joiner.decryptFrame(alice, oldEnc), null, "joiner cannot read past");
assert.equal(await joiner.decryptChat(chat), null, "joiner cannot read old chat");

// کلید اشتباه کامل
const wrong = new Function(m[1] + "; return KhrasE2EE;")();
wrong.setEpoch(1002, crypto.getRandomValues(new Uint8Array(32)));
assert.equal(await wrong.decryptFrame(alice, newEnc), null, "wrong key fails");

console.log("e2ee unit: all passed");
