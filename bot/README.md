# ربات تلگرام خراس (Khras Telegram bot)

ربات فقط لینک اتاق می‌سازد و در گروه می‌فرستد؛ خود تماس در مرورگر گوشی باز می‌شود
(ربات نمی‌تواند وارد تماس خود تلگرام شود و دوربین/میکروفون داخل مینی‌اپ قابل اعتماد نیست).

توجه: اتاقی که ربات می‌سازد به‌صورت پیش‌فرض رمزنگاری سرتاسری (E2EE) ندارد و
خود ربات هم همین را در پیامش می‌گوید. اولین نفری که وارد اتاق شود میزبان می‌شود
و تنظیمات اتاق، از جمله روشن‌کردن E2EE و رمز اتاق، دست اوست.

## راه‌اندازی

1. در تلگرام به [@BotFather](https://t.me/BotFather) پیام بدهید و با `/newbot` یک ربات تازه بسازید.
2. سه secret لازم است و هر سه اجباری‌اند؛ ربات بدون `WEBHOOK_SECRET` هیچ آپدیتی را قبول نمی‌کند:

| secret | مقدار |
|---|---|
| `BOT_TOKEN` | توکنی که BotFather می‌دهد |
| `APP_URL` | نشانی خراس، فقط مبدأ https بدون مسیر و کوئری، مثل `https://khras.example.workers.dev` |
| `WEBHOOK_SECRET` | یک رشته‌ی تصادفی بلند، مثل خروجی `openssl rand -hex 32` |

چون این secretها در `bot/wrangler.toml` اجباری اعلام شده‌اند، دیپلوی اول باید
آن‌ها را همراهش ببرد. یک فایل موقت بیرون از ریپو بسازید (هرگز داخل کد یا گیت نه):

```bash
cat > /tmp/khras-bot-secrets.env <<'EOF'
BOT_TOKEN=<token-from-botfather>
APP_URL=https://khras.example.workers.dev
WEBHOOK_SECRET=<random-hex>
EOF
chmod 600 /tmp/khras-bot-secrets.env
cd bot
wrangler deploy --secrets-file /tmp/khras-bot-secrets.env
rm /tmp/khras-bot-secrets.env
```

بعد از دیپلوی اول، عوض‌کردن هر secret با `wrangler secret put <NAME>` در همین پوشه انجام می‌شود.

اختیاری ولی پیشنهادی برای گروه‌ها: نام کاربری ربات را در `bot/wrangler.toml`
به‌صورت var بگذارید تا `/khras@YourBot` هم کار کند (دستور خطاب به ربات‌های دیگر
همیشه نادیده گرفته می‌شود؛ بدون این var فقط `/khras` ساده پذیرفته می‌شود):

```toml
[vars]
BOT_USERNAME = "YourBot"
```

3. وب‌هوک را وصل کنید. توکن و secret را در کوئری نشانی نگذارید (در لاگ‌ها می‌مانند)؛
secret در بدنه‌ی POST می‌رود و توکن از متغیر محیطی خوانده می‌شود:

```bash
read -rs BOT_TOKEN; echo
read -rs WEBHOOK_SECRET; echo
curl -sS -X POST "https://api.telegram.org/bot${BOT_TOKEN}/setWebhook" \
  --data-urlencode "url=https://khras-bot.example.workers.dev/" \
  --data-urlencode "secret_token=${WEBHOOK_SECRET}"
unset BOT_TOKEN WEBHOOK_SECRET
```

نشانی وب‌هوک باید نشانی واقعی Worker ربات شما باشد (خروجی `wrangler deploy` نشانش می‌دهد).

4. ربات را به گروه اضافه کنید؛ هرکس `/khras` بزند (یا `/khras شب‌نشینی` با اسم دلخواه)، لینک اتاق تازه در گروه می‌آید.

---

The bot only creates a room link and posts it in the group; the call itself opens
in the phone browser (a bot cannot join Telegram's own calls, and camera/mic
inside a mini-app is unreliable).

Note: a room the bot creates is **not** end-to-end encrypted by default, and the
bot says so in its message. The first person to enter becomes host and controls
the room settings, including turning E2EE on and setting a room password.

## Setup

1. Message [@BotFather](https://t.me/BotFather) and create a new bot with `/newbot`.
2. Three secrets are required, and all three are mandatory — the bot refuses
   every update when `WEBHOOK_SECRET` is unset:

| Secret | Value |
|---|---|
| `BOT_TOKEN` | the token BotFather gives you |
| `APP_URL` | your Khras URL, a bare https origin with no path or query, e.g. `https://khras.example.workers.dev` |
| `WEBHOOK_SECRET` | a long random string, e.g. the output of `openssl rand -hex 32` |

Because these are declared as required in `bot/wrangler.toml`, the first deploy
must carry them along. Use a temporary file outside the repo (never in code or git):

```bash
cat > /tmp/khras-bot-secrets.env <<'EOF'
BOT_TOKEN=<token-from-botfather>
APP_URL=https://khras.example.workers.dev
WEBHOOK_SECRET=<random-hex>
EOF
chmod 600 /tmp/khras-bot-secrets.env
cd bot
wrangler deploy --secrets-file /tmp/khras-bot-secrets.env
rm /tmp/khras-bot-secrets.env
```

After the first deploy, change any secret with `wrangler secret put <NAME>` from this folder.

Optional but recommended for groups: set the bot username as a var in
`bot/wrangler.toml` so `/khras@YourBot` also works (commands addressed to other
bots are always ignored; without the var only bare `/khras` is accepted):

```toml
[vars]
BOT_USERNAME = "YourBot"
```

3. Point the webhook at the bot worker. Never put the token or secret in a URL
query string (they end up in logs); the secret goes in the POST body and the
token is read from an environment variable:

```bash
read -rs BOT_TOKEN; echo
read -rs WEBHOOK_SECRET; echo
curl -sS -X POST "https://api.telegram.org/bot${BOT_TOKEN}/setWebhook" \
  --data-urlencode "url=https://khras-bot.example.workers.dev/" \
  --data-urlencode "secret_token=${WEBHOOK_SECRET}"
unset BOT_TOKEN WEBHOOK_SECRET
```

The webhook URL must be your bot Worker's real URL (printed by `wrangler deploy`).

4. Add the bot to your group; anyone sending `/khras` (or `/khras movie night` for a titled room) gets a fresh room link.
