<p align="center"><img src="logo.svg" width="84" height="84" alt="Boo logo"></p>

# بو (Boo) 👻

اتاق تماس و کلاس گروهی فارسی/انگلیسی روی Cloudflare — تا ۴۰ نفر، نظرسنجی، پرسش‌وپاسخ، یادداشت مشترک، تخته‌ی سفید، نقش ارائه‌دهنده و چت شناور هنگام اشتراک صفحه.

Boo is a Persian/English group call **classroom** on Cloudflare — up to 40 people, polls, Q&A, shared notes, a whiteboard, a presenter role, mute-all, status feedback, fullscreen screen share, and a floating chat in the bottom-right corner while someone shares their screen.

> Boo is based on [Khras](https://github.com/SPARKY-CR/khras) by SPARKY-CR («خراس» means "conversation" in the Sistani dialect), used under the MIT license — see [LICENSE](LICENSE). The classroom features, 40-person rooms, fullscreen screen share and floating chat were added in this version.

> 🤖 این پروژه صفر تا صد با هوش مصنوعی ساخته شده است.
> This project was built from zero to finish entirely by AI.

[فارسی](#فارسی) · [English](#english)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/30ship/boo)

## فارسی

اتاق تماس صوتی و تصویری گروهیِ خودمان روی Cloudflare — بدون حساب، بدون نصب اپ، فقط با یک لینک. رابط کاربری فارسی و انگلیسی دارد.

این پروژه صفر تا صد با هوش مصنوعی ساخته شده است: طراحی، کد، تست و مستندات.

### چرا؟

سرویس‌های تماس موجودند، اما بعضی جاها فیلترند و تماسشان فیلترشکن می‌خواهد. تماس روی Cloudflare برگزار می‌شود که فیلتر نیست؛ پس برای ورود به تماس فیلترشکن لازم نیست. جزئیات و دلیل‌ها در [سند معماری](ARCHITECTURE.md) است.

### چطور کار می‌کند؟

| بخش | کارش |
|---|---|
| صفحه‌ی اتاق | فارسی/انگلیسی، سبک AMOLED (مشکی واقعی؛ ویدیو برجسته می‌شود و باتری گوشی‌های OLED کمتر مصرف می‌شود)، تمام‌صفحه با دکمه‌های شناور و تصویر خودت کوچک در گوشه؛ منوی اشتراک‌گذاری داخل تماس با کیو‌آر کدِ ساخته‌شده روی خود گوشی (بدون سرویس بیرونی)، کپی لینک و کد اتاق |
| Worker | صفحه، اجازه‌ی ورود و صحبت با SFU از طرف مرورگر؛ کلید محرمانه هرگز به مرورگر نمی‌رسد |
| Durable Object | یک نمونه برای هر اتاق: حضور، اسم‌ها، سقف ۴۰ نفر، معرفی trackها |
| Cloudflare Realtime SFU | مرکز تماس؛ هر گوشی صدا و تصویرش را یک بار می‌فرستد و SFU برای بقیه پخش می‌کند |
| Cloudflare Realtime TURN | راه پشتیبان برای شبکه‌هایی که اتصال مستقیم را نمی‌گذارند؛ اعتبار کوتاه‌عمر از طرف Worker صادر می‌شود |

ورود با لینک یا کد اتاق است؛ کد ساخته‌شده ۱۲ حرف تصادفی و حدس‌نزدنی است. در اتاق عمومی کد مثل دعوت‌نامه است (هرکس آن را داشته باشد مستقیم وارد می‌شود)؛ اتاق خصوصی تأیید میزبان می‌خواهد و رمز اتاق هم می‌تواند رویش باشد. هر نفر بعد از ورود یک توکن کوتاه‌عمر می‌گیرد و فراخوانی‌های API فقط با همان توکن پذیرفته می‌شوند.

### رایگان ماندن

Worker و Durable Object روی پلن رایگان‌اند. SFU و TURN با هم ماهی ۱۰۰۰ گیگابایت ترافیک خروجی رایگان دارند (برای تماس ۵ نفره‌ی باکیفیت حدود ۱۰۰ ساعت در ماه) و بعد از آن هزینه دارد؛ یک سقف مصرف داخلیِ برآوردی (حدود ۱۷٬۰۰۰ دقیقه‌ی شرکت‌کننده در ماه، با فرض تقریباً ۴۵ مگابایت خروجی برای هر دقیقه یعنی حدود ۷۶۵ گیگابایت) پیش از رسیدن به قسمت پولی، ورود تازه را می‌بندد. این سقف اندازه‌گیری واقعی ترافیک کلادفلر نیست؛ مصرف واقعی با کیفیت تصویر، اشتراک صفحه و حالت فقط‌صدا فرق می‌کند، پس سقف ممکن است کمی زودتر یا دیرتر از مصرف واقعی عمل کند. مقدار مصرف ماه (دقیقه، برآورد گیگ و درصد سقف) همیشه بالای صفحه فقط برای میزبان نمایش داده می‌شود و هر ۳۰ ثانیه به‌روز می‌شود؛ میزبان می‌تواند نشان مصرف را پنهان کند و از منوی «بیشتر» برگرداند و این انتخاب روی گوشی خودش ذخیره می‌شود. عدد نمایش‌داده‌شده برآوردی از دقیقه‌های شرکت‌کننده است، نه بایت‌های دقیق صورت‌حساب کلادفلر؛ آمار دقیق مصرف SFU از راه API عمومی در دسترس نیست.

### راه‌اندازی

سه راه، از راحت به فنی:

**راه ۱ — دکمه‌ی یک‌کلیکی (راحت‌ترین):** دکمه‌ی «Deploy to Cloudflare» بالای همین صفحه را بزنید، وارد حساب رایگان Cloudflare خودتان شوید و تأیید کنید. فقط یک قدم دستی می‌ماند: صفحه‌ی راه‌اندازی از شما چهار مقدار می‌خواهد که باید از داشبورد Cloudflare بگیرید و همان‌جا بچسبانید:

| مقدار | از کجا؟ |
|---|---|
| `SFU_APP_ID` و `SFU_APP_SECRET` | داشبورد Cloudflare ← بخش **Realtime** ← ساخت SFU app؛ شناسه و کلید محرمانه همان‌جا نشان داده می‌شود (کلید فقط یک بار دیده می‌شود) |
| `TURN_KEY_ID` و `TURN_KEY_SECRET` (اختیاری ولی پیشنهادی) | همان بخش **Realtime** ← ساخت TURN key |

**راه ۲ — اسکریپت خودکار (یک دستور):** خودش SFU app و کلید TURN می‌سازد، دیپلوی می‌کند و لینک آماده را نشان می‌دهد. فقط یک توکن API کلادفلر با کمترین اجازه‌ها لازم دارد (Workers Scripts: Edit، ‏Cloudflare Realtime: Edit، ‏Account Settings: Read):

```bash
git clone https://github.com/30ship/boo && cd boo
./setup.sh
```

**راه ۳ — دستی:** کلیدها را فقط به‌صورت secret بگذارید، هرگز داخل کد یا فایل کانفیگ:

چون `SFU_APP_ID` و `SFU_APP_SECRET` در `wrangler.toml` اجباری اعلام شده‌اند، دیپلوی اول باید secretها را همراهش ببرد؛ یک فایل موقت بیرون از ریپو بسازید و بعد از دیپلوی پاکش کنید:

```bash
cat > /tmp/khras-secrets.env <<'EOF'
SFU_APP_ID=<...>
SFU_APP_SECRET=<...>
TURN_KEY_ID=<...>        # اختیاری
TURN_KEY_SECRET=<...>    # اختیاری
EOF
chmod 600 /tmp/khras-secrets.env
wrangler deploy --secrets-file /tmp/khras-secrets.env
rm /tmp/khras-secrets.env
```

بعد از دیپلوی اول، عوض‌کردن هر secret با `wrangler secret put <NAME>` انجام می‌شود.

### تست

```bash
node test/bot.mjs        # ربات تلگرام با API جعلی؛ بدون شبکه
node test/e2ee.mjs       # واحد رمزنگاری سرتاسری: فریم، چت، چرخش کلید، دستکاری
node test/password.mjs   # امنیت رمز اتاق: PBKDF2 و سقف تلاش (بخش زنده با دادن نشانی ورکر)
./setup.sh --self-test   # تست آفلاین اسکریپت نصب
node test/sfu.mjs https://<your-worker>.workers.dev            # زنده: صفحه، حضور، API و session واقعی SFU
node test/host-settings.mjs https://<your-worker>.workers.dev  # زنده: قوانین میزبان و تنظیمات اتاق
```

تست‌های زنده صفحه، ورود دو کلاینت به اتاق، احراز هویت API، گرفتن ICE (شامل TURN)، ساخت session واقعی روی SFU و قوانین میزبان را بررسی می‌کنند و با هر شکست خروجی غیرصفر می‌دهند. صدا و تصویر واقعی فقط با گوشی واقعی قابل تست است.

### امکانات

| امکان | توضیح |
|---|---|
| لابی پیش از ورود | پیش‌نمایش محلی و کلید میکروفون/دوربین؛ تصویر خودکار فرستاده نمی‌شود و فقط با روشن کردن دوربین منتشر می‌شود |
| چت داخل تماس | با نشان پیام خوانده‌نشده و تاریخچه‌ی همان اتاق (حداکثر ۱۰۰ پیام؛ با خالی شدن اتاق پاک می‌شود) |
| اشتراک صفحه | با چیدمان برجسته (spotlight)؛ روی مرورگر گوشی که پشتیبانی نکند صادقانه گفته می‌شود |
| واکنش و دست بلند کردن | ایموجی شناور روی کاشی هر نفر |
| گوینده‌ی فعال | حلقه‌ی کهربایی دور کاشی کسی که حرف می‌زند |
| فقط صدا (کم‌مصرف) | تصویر نه فرستاده می‌شود نه گرفته |
| چرخوندن دوربین | جلو/پشت بدون قطع تماس |
| اتصال دوباره‌ی خودکار | قطع شدن شبکه، ورود دوباره به همان اتاق |
| کنترل میزبان | اولین نفری که وارد اتاق شود میزبان است: تنظیمات پیش از ورود (قفل، حداکثر نفرات، چت)، قفل و بیرون کردن و واگذاری میزبانی؛ غیرمیزبان کنترل‌ها را نمی‌بیند و اگر میزبان بدون واگذاری برود، قدیمی‌ترین عضو میزبان می‌شود |
| PWA | قابل نصب روی گوشی؛ فقط پوسته‌ی برنامه کش می‌شود، نه رسانه و API |
| رمزنگاری سرتاسری (اختیاری، پیش‌فرض خاموش) | میزبان در تنظیمات لابی روشنش می‌کند؛ اتاق خصوصی با تأیید میزبان یا عمومی با ورود مستقیم؛ کلید روی گوشی‌ها می‌ماند و با هر ورود/خروج می‌چرخد؛ رمز اتاق اختیاری |
| ورود با کد و چیدمان‌ها | ورود با لینک، کد اتاق یا کیو‌آر؛ چیدمان از ۱ تا ۸ نفر (تصویر شناور، شبکه و حالت برجسته برای اشتراک صفحه) |

### امنیت

- session هر نفر به خودش و اتاقش قفل است؛ انتشار فقط روی session خودت و اشتراک فقط روی trackهای اعلام‌شده‌ی همان اتاق ممکن است. نام trackها را سرور می‌سازد.
- کد اتاق فقط ساخته‌شده و حداقل ۱۰ حرفی پذیرفته می‌شود؛ اتاق خالی بعد از مدتی منقضی می‌شود.
- سقف مصرف داخلی ماهانه پیش از رسیدن به ترافیک پولی، ورود تازه را می‌بندد؛ محدودیت نرخ ورود و API بر اساس IP و اتاق.
- توکن ورود ۶ ساعت اعتبار دارد و در هدر `Authorization: Bearer` فرستاده می‌شود؛ اعتبار TURN یک ساعت است.
- هدرهای امنیتی: CSP، `frame-ancestors 'none'`، `Referrer-Policy: no-referrer`، `nosniff` و Permissions-Policy محدود به خود سایت.
- چت فقط به‌صورت متن نمایش داده می‌شود (بدون اجرای HTML) و سقف طول و نرخ دارد.
- **رمزنگاری سرتاسری (E2EE) اختیاری و پیش‌فرض خاموش است؛** میزبان در تنظیمات لابی روشنش می‌کند. در اتاق رمزنگاری‌شده، صدا، تصویر و چت روی گوشی قفل می‌شوند و کلادفلر فقط بسته‌ی قفل‌شده جابه‌جا می‌کند. هر گوشی جفت‌کلید خودش را می‌سازد و کلید خصوصی از گوشی بیرون نمی‌رود. اتاق **خصوصی** یعنی هر تازه‌وارد تأیید میزبان می‌خواهد و کلید اتاق فقط بعد از تأیید، فقط برای گوشی او فرستاده می‌شود؛ اتاق **عمومی** یعنی هرکس لینک یا کد را داشته باشد مستقیم وارد می‌شود و کلید خودکار می‌رسد. نوع اتاق را میزبان هر وقت می‌تواند عوض کند و با خصوصی شدن، کلید می‌چرخد. با هر ورود و خروج هم کلید عوض می‌شود: تازه‌وارد گذشته و رفته آینده را نمی‌خواند. رمز اتاق اختیاری است و فقط هش PBKDF2 نمک‌دارش روی سرور می‌ماند؛ بعد از ۱۰ تلاش اشتباه از یک منبع (یا ۳۰ تا در کل اتاق) در ۱۰ دقیقه، رمز اصلاً بررسی نمی‌شود تا پنجره بگذرد، پس حدس‌زدن متوقف می‌شود.
- مرورگری که رمزنگاری را پشتیبانی نکند هشدار روشن می‌گیرد و فقط با انتخاب خودش بدون رمزنگاری وارد می‌شود؛ نشان «بدون رمزنگاری سرتاسری» برای همه در اتاق دیده می‌شود و هیچ ورود بی‌صدای بدون قفلی وجود ندارد.
- مرز صادقانه: اسم‌ها، زمان ورود/خروج و IPها برای کلادفلر دیده می‌شوند؛ محتوای صدا، تصویر و چت دیده نمی‌شود. هر شرکت‌کننده می‌تواند از صفحه‌اش فیلم بگیرد. چون صفحه از سرور می‌آید، اعتماد به کد صفحه همان محدودیت همه‌ی E2EEهای تحت وب است؛ کد متن‌باز است تا بررسی شود.

### وضعیت

- نسخه‌ی SFU ساخته و دیپلوی شده است؛ تست خودکار بالا پاس می‌شود.
- تست صدا و تصویر با دو گوشی واقعی (وای‌فای و اینترنت موبایل، بدون فیلترشکن) هنوز انجام نشده است.
- ربات تلگرام برای فرستادن لینک در پوشه‌ی `bot/` آماده است؛ یک Worker جداست (`bot/wrangler.toml`) و به توکن BotFather، نشانی خراس و `WEBHOOK_SECRET` اجباری نیاز دارد (راه‌اندازی در `bot/README.md`). اتاقی که ربات می‌سازد پیش‌فرض E2EE ندارد و اولین واردشونده میزبان و صاحب تنظیمات است؛ ربات همین را در پیامش می‌گوید.
- رمزنگاری سرتاسری، تأیید میزبان، اتاق عمومی/خصوصی و رمز اتاق ساخته و با تست خودکار و مرورگر هدلس سنجیده شده‌اند؛ اندازه‌گیری روی گوشی واقعی ضعیف و سافاری واقعی هنوز مانده است.

### الهام و اعتبار

ایده‌ی این پروژه از [meeting.rs](https://github.com/meeting-rs/meeting.rs) الهام گرفته شده است: یک اتاق ملاقات خصوصی WebRTC روی Cloudflare Workers. تماس یک پیاده‌سازی مستقل است (Worker جاوااسکریپتی + Cloudflare Realtime SFU برای تماس گروهی) و هیچ کدی از meeting.rs کپی نشده است. meeting.rs تحت مجوز GPL-3.0 منتشر شده و کد تماس، کار اصلی خودمان و تحت مجوز MIT است.

### مجوز

MIT — [LICENSE](LICENSE). فونت وزیرمتن تحت مجوز OFL-1.1 است.

---

## English

"Khras" means "conversation" in the Sistani (Zaboli) dialect.

Our own group audio/video call room on Cloudflare — no account, no app install, just a link. The UI is available in Persian and English.

This project was built from zero to finish entirely by AI: design, code, tests, and documentation.

### Why?

Call services already exist, but in some places they are filtered and need a VPN to work. Khras runs on Cloudflare, which is not filtered, so joining a call needs no VPN. Details and reasoning are in the [architecture document](ARCHITECTURE.md) (Persian).

### How it works

| Part | Role |
|---|---|
| Room page | Persian/English, AMOLED style (true black; video stands out and OLED phones use less battery), full-screen with floating controls and a small self-view in the corner; in-call share menu with a QR code generated on the phone itself (no external service), copy link and room code |
| Worker | Serves the page, authorizes entry, and talks to the SFU on the browser's behalf; the secret key never reaches the browser |
| Durable Object | One instance per room: presence, names, 8-person cap, published-track announcements |
| Cloudflare Realtime SFU | The call center; each phone sends its audio/video once and the SFU distributes it to everyone else |
| Cloudflare Realtime TURN | Fallback for networks that block direct connections; short-lived credentials are issued by the Worker |

Entry is by room link or room code; generated codes are 12 random, hard-to-guess characters. In a public room the code is an invite (anyone holding it joins directly); a private room needs host approval and can also have a room password. After joining, each person gets a short-lived token, and API calls are accepted only with that token.

### Staying free

The Worker and Durable Object run on the free plan. SFU and TURN share 1,000 GB/month of free egress (roughly 100 hours of five-person high-quality calls) and cost money beyond that; an internal, estimated usage cap (~17,000 participant-minutes/month, assuming roughly 45 MB of egress per minute, i.e. about 765 GB) stops new joins before paid territory. The cap is not a measurement of real Cloudflare egress; actual usage varies with video quality, screen sharing and audio-only mode, so it may trip a little early or late relative to real usage. The host always sees the current monthly usage (minutes, estimated GB and percent of the cap) at the top of the room, updated every 30 seconds; other participants do not see it. The host can hide the usage badge and bring it back from the More menu, and that choice is stored on their own device. The displayed figure is an estimate derived from participant-minutes, not exact Cloudflare billing bytes; exact SFU usage analytics are not available through a public API.

### Setup

Three ways, easiest first:

**Way 1 — one-click button (easiest):** click "Deploy to Cloudflare" at the top of this page, sign in to your free Cloudflare account, and confirm. One manual step remains: the setup page asks for four values you copy from the Cloudflare dashboard:

| Value | Where from? |
|---|---|
| `SFU_APP_ID` and `SFU_APP_SECRET` | Cloudflare dashboard → **Realtime** → create an SFU app; the ID and secret are shown there (the secret only once) |
| `TURN_KEY_ID` and `TURN_KEY_SECRET` (optional, recommended) | Same **Realtime** section → create a TURN key |

**Way 2 — automatic script (one command):** creates the SFU app and TURN key, deploys, and prints your ready URL. Needs a Cloudflare API token with least-privilege permissions only (Workers Scripts: Edit, Cloudflare Realtime: Edit, Account Settings: Read):

```bash
git clone https://github.com/30ship/boo && cd boo
./setup.sh
```

**Way 3 — manual:** set the keys only as secrets, never in code or config files:

Because `SFU_APP_ID` and `SFU_APP_SECRET` are declared required in `wrangler.toml`, the first deploy must carry the secrets along; use a temporary file outside the repo and delete it after deploying:

```bash
cat > /tmp/khras-secrets.env <<'EOF'
SFU_APP_ID=<...>
SFU_APP_SECRET=<...>
TURN_KEY_ID=<...>        # optional
TURN_KEY_SECRET=<...>    # optional
EOF
chmod 600 /tmp/khras-secrets.env
wrangler deploy --secrets-file /tmp/khras-secrets.env
rm /tmp/khras-secrets.env
```

After the first deploy, change any secret with `wrangler secret put <NAME>`.

### Test

```bash
node test/bot.mjs        # Telegram bot against a fake API; no network
node test/e2ee.mjs       # E2EE unit test: frames, chat, key rotation, tampering
node test/password.mjs   # room-password security: PBKDF2 and attempt caps (live part with a worker URL)
./setup.sh --self-test   # offline setup-script tests
node test/sfu.mjs https://<your-worker>.workers.dev            # live: page, presence, API, real SFU session
node test/host-settings.mjs https://<your-worker>.workers.dev  # live: host rules and room settings
```

The live tests check the page, two clients joining a room, API authentication, ICE retrieval (including TURN), creating a real SFU session, and the host rules, and exit nonzero on any failure. Real audio/video can only be tested on real phones.

### Features

| Feature | What it does |
|---|---|
| Pre-join lobby | Local preview with mic/camera toggles; video is never sent automatically and publishes only when you turn the camera on |
| In-call chat | Unread badge plus room history (last 100 messages; deleted when the room empties) |
| Screen sharing | Spotlight layout; honestly reported as unsupported where the phone browser lacks it |
| Reactions and raise hand | Floating emoji on each person's tile |
| Active speaker | Amber ring around whoever is talking |
| Audio only (data saver) | Video is neither sent nor received |
| Camera flip | Front/back without dropping the call |
| Auto-reconnect | Network drops rejoin the same room |
| Host controls | The first person to enter the room is host: pre-join settings (lock, max participants, chat), lock, remove and hand over host; non-hosts never see the controls, and if the host leaves without handing over, the longest-present member becomes host |
| PWA | Installable; only the app shell is cached, never media or API |
| End-to-end encryption (opt-in, off by default) | The host turns it on in the lobby settings; private room with host approval or public room with direct join; keys stay on phones and rotate on every join/leave; optional room password |
| Join by code & layouts | Join by link, room code, or QR; layouts for 1–8 people (floating self-view, grid, and spotlight for screen sharing) |

### Security

- Each person's SFU session is locked to them and their room; publishing is allowed only on your own session and subscribing only to tracks announced in the same room. Track names are generated by the server.
- Only generated room codes of 10+ characters are accepted; empty rooms expire.
- An internal monthly usage cap stops new rooms before paid egress; join and API rate limits per IP and per room.
- Join tokens last 6 hours and travel in the `Authorization: Bearer` header; TURN credentials last 1 hour.
- Security headers: CSP, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `nosniff`, and a self-only Permissions-Policy.
- Chat renders as text only (no HTML execution) with length and rate caps.
- **End-to-end encryption (E2EE) is opt-in and off by default;** the host turns it on in the lobby settings. In an encrypted room, audio, video and chat are locked on the phone and Cloudflare only moves locked packets. Each phone makes its own key pair and the private key never leaves it. A **private** room means every newcomer needs host approval and the room key is sent only after approval, only to their phone; a **public** room means anyone with the link or code joins directly and gets the key automatically. The host can switch the room type anytime; switching to private rotates the key. The key also rotates on every join and leave: newcomers cannot read the past, leavers cannot read the future. The optional room password is stored only as a salted PBKDF2 hash; after 10 wrong attempts from one source (or 30 across the room) within 10 minutes, the password is not checked at all until the window passes, so guessing stops.
- A browser without encryption support gets a clear warning and joins unencrypted only by its own explicit choice; the "no end-to-end encryption" badge is visible to everyone and there is no silent unencrypted path.
- Honest limits: names, join/leave times and IPs are visible to Cloudflare; audio, video and chat content is not. Any participant can record their screen. Because the page comes from the server, trusting the page code is the same limit as every web E2EE; the code is open source so it can be checked.

### Status

- The SFU version is built and deployed; the automated test above passes.
- Real two-phone audio/video testing (Wi-Fi and mobile data, no VPN) has not been done yet.
- The Telegram invite bot is ready in `bot/`; it is a separate Worker (`bot/wrangler.toml`) needing a BotFather token, your Khras URL, and a mandatory `WEBHOOK_SECRET` (setup in `bot/README.md`). A room it creates is not E2EE by default and the first person to enter is host and owns the settings; the bot says so in its message.
- End-to-end encryption, host approval, public/private rooms and room password are built and checked with automated and headless-browser tests; measuring on a real weak phone and real Safari still remains.

### Inspiration and credit

This project was inspired by [meeting.rs](https://github.com/meeting-rs/meeting.rs) — the idea of a private WebRTC meeting room on Cloudflare Workers. Khras is an independent implementation (a JavaScript Worker + Cloudflare Realtime SFU for group calls), and no code was copied from meeting.rs. meeting.rs is released under GPL-3.0; the Khras code is our own original work under the MIT license.

### License

MIT — [LICENSE](LICENSE). The Vazirmatn font is under the OFL-1.1 license.
