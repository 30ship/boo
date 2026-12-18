#!/usr/bin/env bash
# Khras one-command setup.
#
# Creates a Cloudflare Realtime SFU app + TURN key, deploys the Worker,
# sets the secrets, verifies the workers.dev route answers, and prints your
# call-room URL. Nothing is stored on disk and no secret is ever printed.
#
# You need a Cloudflare API token with only these account permissions
# (least privilege — create it at https://dash.cloudflare.com/profile/api-tokens):
#   - Workers Scripts: Edit
#   - Cloudflare Realtime: Edit   (shown as "Calls Write" in some UIs)
#   - Account Settings: Read
# Then run:  CF_API_TOKEN=<your-token> ./setup.sh
# (or just ./setup.sh and paste the token when asked — input is hidden)
# If your token can see several accounts, pick one with CF_ACCOUNT_ID=<id>
# or answer the prompt. Worker name: KHRAS_WORKER_NAME=<name> (default khras).
#
# Flags: --dry-run (print the steps, call nothing) · --self-test (offline tests)
set -euo pipefail
cd "$(dirname "$0")"

API="https://api.cloudflare.com/client/v4"
WORKER_NAME="${KHRAS_WORKER_NAME:-khras}"
# Pinned so a setup run never silently executes whatever wrangler is newest.
WRANGLER_VERSION="4.176.0"

usage() {
  echo "Usage: ./setup.sh [--dry-run | --self-test]" >&2
  echo "Env: CF_API_TOKEN, CF_ACCOUNT_ID (if token sees several accounts)," >&2
  echo "     KHRAS_WORKER_NAME (default: khras)" >&2
}

MODE="run"
for arg in "$@"; do
  case "$arg" in
    --dry-run|--self-test)
      if [ "$MODE" != "run" ]; then
        echo "Error: give only one of --dry-run / --self-test." >&2; usage; exit 2
      fi
      MODE="${arg#--}"
      ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "Error: unknown flag: $arg" >&2; usage; exit 2
      ;;
  esac
done

# Cloudflare Worker names: lowercase letters, digits, hyphens; must not
# start or end with a hyphen; 1-63 chars.
valid_worker_name() {
  [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]
}
if ! valid_worker_name "$WORKER_NAME"; then
  echo "Error: invalid worker name '$WORKER_NAME'." >&2
  echo "Use lowercase letters, digits and hyphens (not first/last), max 63 chars." >&2
  exit 2
fi

# Quote a value for the dotenv-style secrets file so spaces, quotes, $ and
# backslashes in a secret can never break out of their line.
quote_env_value() {
  local v="$1"
  v=${v//\\/\\\\}
  v=${v//\"/\\\"}
  v=${v//\$/\\\$}
  v=${v//\`/\\\`}
  printf '"%s"' "$v"
}

# Extract id/secret fields from a Cloudflare API JSON response on stdin.
# Prints "<id> <secret>" or nothing. Field names vary by endpoint version.
parse_id_secret() {
  python3 -c '
import json, sys
try:
    r = json.load(sys.stdin).get("result") or {}
except Exception:
    sys.exit(0)
def pick(*keys):
    for k in keys:
        if isinstance(r, dict) and r.get(k):
            return str(r[k])
    return ""
i = pick("uid", "id", "appId", "keyId")
s = pick("secret", "appSecret", "token", "key")
if i and s:
    print(i, s)
'
}

# Print one "<id>\t<name>" line per account in a /accounts response.
parse_accounts() {
  python3 -c '
import json, sys
try:
    r = json.load(sys.stdin).get("result") or []
except Exception:
    sys.exit(0)
for a in r:
    if isinstance(a, dict) and a.get("id"):
        print(str(a["id"]) + "\t" + str(a.get("name") or ""))
'
}

if [ "$MODE" = "self-test" ]; then
  command -v python3 >/dev/null || { echo "python3 is required"; exit 1; }
  out=$(echo '{"result":{"uid":"app123","secret":"s3cr3t"}}' | parse_id_secret)
  [ "$out" = "app123 s3cr3t" ] || { echo "FAIL sfu parse: $out"; exit 1; }
  out=$(echo '{"result":{"keyId":"k9","token":"t9"}}' | parse_id_secret)
  [ "$out" = "k9 t9" ] || { echo "FAIL turn parse: $out"; exit 1; }
  out=$(echo '{"success":false,"errors":[{"message":"nope"}]}' | parse_id_secret)
  [ -z "$out" ] || { echo "FAIL error parse: $out"; exit 1; }
  out=$(echo '{"result":[{"id":"aaa","name":"One"},{"id":"bbb","name":"Two"}]}' | parse_accounts)
  [ "$out" = "$(printf 'aaa\tOne\nbbb\tTwo')" ] || { echo "FAIL accounts parse: $out"; exit 1; }
  valid_worker_name "khras" || { echo "FAIL name khras"; exit 1; }
  valid_worker_name "my-khras-2" || { echo "FAIL name my-khras-2"; exit 1; }
  for bad in "-khras" "khras-" "Khras" "khras_room" "khras room" "" \
             "$(printf 'a%.0s' $(seq 1 64))"; do
    if valid_worker_name "$bad"; then echo "FAIL bad name accepted: '$bad'"; exit 1; fi
  done
  out=$(quote_env_value 'a"b$c\d`e')
  [ "$out" = '"a\"b\$c\\d\`e"' ] || { echo "FAIL quote: $out"; exit 1; }
  echo "SELF-TEST OK"
  exit 0
fi

# Fail before asking for a token or calling any API if the toolchain is absent.
for tool in python3 curl node npx; do
  command -v "$tool" >/dev/null || {
    echo "Error: '$tool' is required but not found in PATH." >&2
    [ "$tool" = node ] || [ "$tool" = npx ] && \
      echo "Install Node.js (which provides node and npx), then re-run ./setup.sh" >&2
    exit 1
  }
done

if [ "$MODE" = "dry-run" ]; then
  cat <<EOF
[dry-run] Would do, in order:
  1. GET  $API/accounts                       (find your account; if several, ask / CF_ACCOUNT_ID)
  2. POST $API/accounts/<id>/calls/apps       {name: $WORKER_NAME}   -> SFU_APP_ID/SECRET
  3. POST $API/accounts/<id>/calls/turn_keys  {name: $WORKER_NAME}   -> TURN_KEY_ID/SECRET
  4. npx --yes wrangler@$WRANGLER_VERSION deploy --name $WORKER_NAME --secrets-file <tmp>
  5. (secrets ride along with the deploy; required-secret Workers need this)
  6. Enable + verify https://$WORKER_NAME.<your-subdomain>.workers.dev answers
No calls made, no secrets touched.
EOF
  exit 0
fi

TOKEN="${CF_API_TOKEN:-}"
if [ -z "$TOKEN" ]; then
  printf "Paste your Cloudflare API token (hidden): "
  read -rs TOKEN; echo
fi
[ -n "$TOKEN" ] || { echo "No token given."; exit 1; }

# api METHOD PATH [JSON] — prints the response body on success. On failure
# prints a friendly explanation (Cloudflare's own error messages, never the
# token) to stderr and returns nonzero. No curl -f: that would swallow the
# error body that explains what went wrong.
api() {
  local method="$1" path="$2" body="${3:-}" out code resp
  local -a args=(-sS -X "$method" "$API$path"
    -H "Authorization: Bearer $TOKEN" -w $'\n%{http_code}')
  if [ -n "$body" ]; then
    args+=(-H "Content-Type: application/json" --data "$body")
  fi
  if ! out=$(curl "${args[@]}"); then
    echo "Error: could not reach the Cloudflare API (network problem?)." >&2
    return 1
  fi
  code="${out##*$'\n'}"
  resp="${out%$'\n'*}"
  if [ "$code" -ge 400 ] 2>/dev/null; then
    echo "Error: Cloudflare API $method $path failed (HTTP $code)." >&2
    printf '%s' "$resp" | python3 -c '
import json, sys
try:
    for e in json.load(sys.stdin).get("errors") or []:
        if isinstance(e, dict) and e.get("message"):
            print("  Cloudflare says: " + str(e["message"]), file=sys.stderr)
except Exception:
    pass
' || true
    if [ "$code" = 401 ] || [ "$code" = 403 ]; then
      echo "  This usually means the token is wrong, expired, or missing a permission." >&2
      echo "  It needs: Workers Scripts: Edit, Cloudflare Realtime: Edit, Account Settings: Read." >&2
    fi
    return 1
  fi
  printf '%s' "$resp"
}

echo "1/6 Finding your Cloudflare account…"
accounts=$(api GET /accounts | parse_accounts) || {
  echo "Could not read accounts. Check the token (see the error above)." >&2; exit 1; }
[ -n "$accounts" ] || {
  echo "The token cannot see any account. Check its permissions (see header)." >&2; exit 1; }

ACCOUNT_ID="${CF_ACCOUNT_ID:-}"
if [ -n "$ACCOUNT_ID" ]; then
  if ! printf '%s\n' "$accounts" | cut -f1 | grep -qx "$ACCOUNT_ID"; then
    echo "Error: CF_ACCOUNT_ID=$ACCOUNT_ID is not among the accounts this token can see:" >&2
    printf '%s\n' "$accounts" | while IFS=$'\t' read -r id name; do
      echo "  $id  $name" >&2
    done
    exit 1
  fi
else
  count=$(printf '%s\n' "$accounts" | wc -l)
  if [ "$count" -eq 1 ]; then
    ACCOUNT_ID=$(printf '%s\n' "$accounts" | cut -f1)
  else
    echo "This token can see $count accounts:"
    printf '%s\n' "$accounts" | nl -w2 -s'. ' | \
      while IFS=$'\t' read -r num_id name; do echo "  $num_id  $name"; done
    if [ -t 0 ]; then
      printf "Which account number should Khras deploy to? "
      read -r choice
      ACCOUNT_ID=""
      if [[ "$choice" =~ ^[0-9]+$ ]]; then
        ACCOUNT_ID=$(printf '%s\n' "$accounts" | sed -n "${choice}p" | cut -f1 || true)
      fi
      # Also accept a pasted account id instead of a number.
      if [ -z "${ACCOUNT_ID:-}" ] && \
         printf '%s\n' "$accounts" | cut -f1 | grep -qx "$choice"; then
        ACCOUNT_ID="$choice"
      fi
      [ -n "${ACCOUNT_ID:-}" ] || { echo "No valid account chosen." >&2; exit 1; }
    else
      echo "Error: several accounts and no terminal to ask on." >&2
      echo "Re-run with CF_ACCOUNT_ID=<one of the ids above>." >&2
      exit 1
    fi
  fi
fi
echo "   Account: $ACCOUNT_ID"

echo "2/6 Creating Realtime SFU app…"
sfu_out=$(api POST "/accounts/$ACCOUNT_ID/calls/apps" "{\"name\":\"$WORKER_NAME\"}" | parse_id_secret) || sfu_out=""
read -r SFU_APP_ID SFU_APP_SECRET <<<"${sfu_out:-}"
[ -n "${SFU_APP_ID:-}" ] && [ -n "${SFU_APP_SECRET:-}" ] || {
  echo "SFU app creation failed. Token needs Cloudflare Realtime: Edit (see error above)." >&2
  exit 1; }

echo "3/6 Creating TURN key (optional fallback)…"
turn_out=$(api POST "/accounts/$ACCOUNT_ID/calls/turn_keys" "{\"name\":\"$WORKER_NAME\"}" | parse_id_secret) || turn_out=""
read -r TURN_KEY_ID TURN_KEY_SECRET <<<"${turn_out:-}"
if [ -z "${TURN_KEY_ID:-}" ] || [ -z "${TURN_KEY_SECRET:-}" ]; then
  echo "   TURN key failed — continuing STUN-only (calls still work on most networks)."
  TURN_KEY_ID=""; TURN_KEY_SECRET=""
fi

echo "4/6 Deploying the Worker with its secrets…"
# wrangler.toml declares required secrets, so a first deploy must carry
# them in a secrets file (secret put only works on an existing Worker).
# The file lives in a private temp dir and is deleted on exit.
for v in "$SFU_APP_ID" "$SFU_APP_SECRET" "$TURN_KEY_ID" "$TURN_KEY_SECRET"; do
  case "$v" in
    *$'\n'*|*$'\r'*) echo "Error: a secret contains a newline; refusing to write it." >&2; exit 1 ;;
  esac
done
SECRETS_DIR=$(mktemp -d)
trap 'rm -rf "$SECRETS_DIR"' EXIT
{
  printf 'SFU_APP_ID=%s\n' "$(quote_env_value "$SFU_APP_ID")"
  printf 'SFU_APP_SECRET=%s\n' "$(quote_env_value "$SFU_APP_SECRET")"
  [ -n "$TURN_KEY_ID" ] && printf 'TURN_KEY_ID=%s\n' "$(quote_env_value "$TURN_KEY_ID")"
  [ -n "$TURN_KEY_SECRET" ] && printf 'TURN_KEY_SECRET=%s\n' "$(quote_env_value "$TURN_KEY_SECRET")"
} > "$SECRETS_DIR/secrets.env"
chmod 600 "$SECRETS_DIR/secrets.env"
CLOUDFLARE_API_TOKEN="$TOKEN" CLOUDFLARE_ACCOUNT_ID="$ACCOUNT_ID" \
  npx --yes "wrangler@$WRANGLER_VERSION" deploy --name "$WORKER_NAME" \
    --secrets-file "$SECRETS_DIR/secrets.env"
echo "5/6 Secrets set with the deploy."

echo "6/6 Verifying the workers.dev route…"
# Make sure the workers.dev route is on (first deploy can otherwise 404
# with error 1042 until the route propagates), then prove it answers.
route_ok=1
api POST "/accounts/$ACCOUNT_ID/workers/scripts/$WORKER_NAME/subdomain" \
  '{"enabled":true}' >/dev/null || route_ok=0
SUBDOMAIN=""
if [ "$route_ok" = 1 ]; then
  SUBDOMAIN=$(api GET "/accounts/$ACCOUNT_ID/workers/subdomain" | python3 -c '
import json, sys
print((json.load(sys.stdin).get("result") or {}).get("subdomain", ""))' || true)
fi

URL=""
if [ -n "$SUBDOMAIN" ]; then
  URL="https://$WORKER_NAME.$SUBDOMAIN.workers.dev"
  # The route can take a few seconds to propagate; retry briefly.
  verified=0
  for _ in 1 2 3 4 5; do
    code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$URL/" || echo 000)
    if [ "$code" = 200 ]; then verified=1; break; fi
    sleep 3
  done
  if [ "$verified" = 1 ]; then
    echo
    echo "Done! Your Khras is live:"
    echo "  $URL"
    echo "Open it, create a room, send the link to your friends."
    exit 0
  fi
  echo "Warning: the Worker deployed, but $URL did not answer with HTTP 200 yet" >&2
  echo "(last status: ${code:-unknown}). The route may still be propagating;" >&2
  echo "wait a minute and open the URL. If it still fails, check the Worker in" >&2
  echo "the Cloudflare dashboard (Workers & Pages -> $WORKER_NAME)." >&2
  exit 1
fi

echo "Warning: the Worker deployed, but its workers.dev subdomain could not be" >&2
echo "verified, so there is no confirmed URL to print. Check Workers & Pages ->" >&2
echo "$WORKER_NAME in the Cloudflare dashboard and enable its workers.dev route." >&2
exit 1
