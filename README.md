<p align="center"><img src="logo.svg" width="84" height="84" alt="Boo logo"></p>

# Boo 👻

Boo is a Persian/English group call **classroom** on Cloudflare — up to 40 people, polls, Q&A, shared notes, a whiteboard, a presenter role, mute-all, status feedback, fullscreen screen share, and a floating chat in the bottom-right corner while someone shares their screen.

> Boo is based on [Khras](https://github.com/SPARKY-CR/khras) by SPARKY-CR ("Khras" means "conversation" in the Sistani dialect), used under the MIT license — see [LICENSE](LICENSE). The classroom features, 40-person rooms, fullscreen screen share and floating chat were added in this version.

> 🤖 This project was built from zero to finish entirely by AI.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/30ship/boo)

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
