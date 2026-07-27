#!/usr/bin/env bash
# =============================================================================
# cf-park-domain.sh
# Cloudflare DNS + redirect setup for parked/secondary domains.
# =============================================================================
set -euo pipefail

# ── Load API key (never printed or exported) ──────────────────────────────────
read -rp "Path to API key file [~/.cloudflare/cloudflare-api-key]: " _KEY_FILE
_KEY_FILE="${_KEY_FILE:-${HOME}/.cloudflare/cloudflare-api-key}"
# Expand tilde manually (bash 3.2 safe)
_KEY_FILE="${_KEY_FILE/#\~/$HOME}"

if [[ ! -f "$_KEY_FILE" ]]; then
  echo "ERROR: API key file not found: $_KEY_FILE" >&2
  exit 1
fi
# Read key, strip whitespace/newlines
_CF_TOKEN=$(tr -d '[:space:]' < "$_KEY_FILE")
if [[ -z "$_CF_TOKEN" ]]; then
  echo "ERROR: API key file is empty: $_KEY_FILE" >&2
  exit 1
fi
# File permissions check — warn if world/group readable
_perms=$(stat -f "%A" "$_KEY_FILE" 2>/dev/null || stat -c "%a" "$_KEY_FILE" 2>/dev/null)
if [[ "$_perms" != "600" && "$_perms" != "400" ]]; then
  echo "WARNING: $_KEY_FILE permissions are $_perms — recommend 600." >&2
fi

CF_API="https://api.cloudflare.com/client/v4"
# Token only ever used inside this header variable, never echoed
AUTH_HEADER="Authorization: Bearer ${_CF_TOKEN}"
unset _CF_TOKEN  # clear from memory after use

# ── API helpers ───────────────────────────────────────────────────────────────
cf_get()  { curl -sS -H "$AUTH_HEADER" -H "Content-Type: application/json" "$CF_API$1"; }
cf_post() { curl -sS -X POST -H "$AUTH_HEADER" -H "Content-Type: application/json" -d "$2" "$CF_API$1"; }
cf_put()  { curl -sS -X PUT  -H "$AUTH_HEADER" -H "Content-Type: application/json" -d "$2" "$CF_API$1"; }

# ── Auth test ─────────────────────────────────────────────────────────────────
echo "Verifying API token..." >&2
_auth_test=$(cf_get "/user/tokens/verify")
if ! echo "$_auth_test" | jq -e '.success == true' > /dev/null 2>&1; then
  echo "ERROR: API token invalid or insufficient permissions." >&2
  echo "$_auth_test" | jq -r '.errors[] | "  - \(.message)"' 2>/dev/null || echo "$_auth_test" >&2
  exit 1
fi
_token_status=$(echo "$_auth_test" | jq -r '.result.status // "unknown"')
if [[ "$_token_status" != "active" ]]; then
  echo "ERROR: API token status is '$_token_status' (expected 'active')." >&2
  exit 1
fi
echo "API token OK." >&2
unset _auth_test _token_status

check_ok() {
  local resp="$1" ctx="$2"
  if ! echo "$resp" | jq -e '.success == true' > /dev/null 2>&1; then
    echo "  ERROR ($ctx):"
    echo "$resp" | jq -r '.errors[] | "    - \(.message)"' 2>/dev/null || echo "  $resp"
    return 1
  fi
}

# ── DNS helpers ───────────────────────────────────────────────────────────────
add_dns() {
  local zone_id="$1" payload="$2" label="$3"
  local resp
  resp=$(cf_post "/zones/${zone_id}/dns_records" "$payload")
  if check_ok "$resp" "$label"; then
    echo "    + $label"
  fi
}

# ── Per-domain setup ──────────────────────────────────────────────────────────
setup_parked_domain() {
  local zone_id="$1" domain="$2" primary="$3"

  echo ""
  echo "▶ $domain"

  # ── CNAME (root + www, proxied) ──────────────────────────────────────────
  echo "  DNS:"

  add_dns "$zone_id" \
    "$(jq -n --arg n "$domain"       --arg c "$primary" '{type:"CNAME",name:$n,content:$c,proxied:true,ttl:1}')" \
    "CNAME @ → $primary (proxied)"

  add_dns "$zone_id" \
    "$(jq -n --arg n "www.$domain"   --arg c "$primary" '{type:"CNAME",name:$n,content:$c,proxied:true,ttl:1}')" \
    "CNAME www → $primary (proxied)"

  # ── No-email records ─────────────────────────────────────────────────────
  echo "  No-email:"

  # SPF — blocks sending
  add_dns "$zone_id" \
    "$(jq -n --arg n "$domain"       --arg c '"v=spf1 -all"' '{type:"TXT",name:$n,content:$c,ttl:1}')" \
    "TXT @ v=spf1 -all"

  add_dns "$zone_id" \
    "$(jq -n --arg n "*.$domain"     --arg c '"v=spf1 -all"' '{type:"TXT",name:$n,content:$c,ttl:1}')" \
    "TXT * v=spf1 -all"

  # DMARC — enforces rejection
  add_dns "$zone_id" \
    "$(jq -n --arg n "_dmarc.$domain" --arg c '"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"' '{type:"TXT",name:$n,content:$c,ttl:1}')" \
    "TXT _dmarc DMARC p=reject"

  # Null MX — blocks receiving (RFC 7505)
  add_dns "$zone_id" \
    "$(jq -n --arg n "$domain"       --arg c '.' '{type:"MX",name:$n,content:$c,priority:0,ttl:1}')" \
    "MX @ 0 . (null MX)"

  add_dns "$zone_id" \
    "$(jq -n --arg n "*.$domain"     --arg c '.' '{type:"MX",name:$n,content:$c,priority:0,ttl:1}')" \
    "MX * 0 . (null MX)"

  echo "  ✓ $domain done (redirect rule: set manually in dashboard)"
}

# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║   Cloudflare Parked Domain Setup         ║"
echo "╚══════════════════════════════════════════╝"
echo ""

# ── Primary domain ────────────────────────────────────────────────────────────
read -rp "Primary domain (e.g. example.com): " PRIMARY_DOMAIN
if [[ -z "$PRIMARY_DOMAIN" ]]; then
  echo "ERROR: Primary domain required."
  exit 1
fi

# ── Zone IDs to park ──────────────────────────────────────────────────────────
echo ""
read -rp "Zone IDs to park (comma-separated): " ZONE_ID_INPUT
if [[ -z "$ZONE_ID_INPUT" ]]; then
  echo "ERROR: No zone IDs provided."
  exit 1
fi

ZONE_IDS=$(echo "$ZONE_ID_INPUT" \
  | tr ',' '\n' \
  | sed 's/^[[:space:]]*//' \
  | sed 's/[[:space:]]*$//' \
  | grep -v '^$')

# ── DNS clear warning ─────────────────────────────────────────────────────────
echo ""
echo "┌──────────────────────────────────────────────────────────────────┐"
echo "│  IMPORTANT: Manual DNS cleanup required before continuing        │"
echo "│                                                                  │"
echo "│  For each parked domain, go to Cloudflare DNS and DELETE all     │"
echo "│  existing A, AAAA, CNAME, MX, and TXT records before proceeding. │"
echo "│                                                                  │"
echo "│  This script will only ADD records, never delete.                │"
echo "└──────────────────────────────────────────────────────────────────┘"
echo ""
read -rp "DNS cleared for all domains? Confirm to continue [y/N]: " DNS_CLEAR
[[ "$(echo "$DNS_CLEAR" | tr '[:upper:]' '[:lower:]')" != "y" ]] && { echo "Aborted. Clear DNS first, then re-run."; exit 0; }

# ── Confirm ───────────────────────────────────────────────────────────────────
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Primary:  $PRIMARY_DOMAIN"
echo "  Zone IDs: $(echo "$ZONE_IDS" | tr '\n' ' ')"
echo "  Actions per zone:"
echo "    • CNAME @ + www → $PRIMARY_DOMAIN (proxied)"
echo "    • TXT SPF -all (@ and *)"
echo "    • TXT DMARC p=reject"
echo "    • MX 0 . (@ and *)"
echo "    • Redirect rule: all → https://$PRIMARY_DOMAIN (301)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
read -rp "Proceed? [y/N]: " CONFIRM
[[ "$(echo "$CONFIRM" | tr '[:upper:]' '[:lower:]')" != "y" ]] && { echo "Aborted."; exit 0; }

# ── Process each zone ─────────────────────────────────────────────────────────
FAILED=()
while IFS= read -r zone_id; do
  [[ -z "$zone_id" ]] && continue

  # Look up domain name from zone ID
  zone_resp=$(cf_get "/zones/${zone_id}")
  domain=$(echo "$zone_resp" | jq -r '.result.name // empty')
  if [[ -z "$domain" ]]; then
    echo ""
    echo "  WARNING: zone '$zone_id' not found or inaccessible — skipping."
    echo "$zone_resp" | jq -r '.errors[] | "    - \(.message)"' 2>/dev/null || echo "  $zone_resp"
    FAILED+=("$zone_id (not found)")
    continue
  fi

  setup_parked_domain "$zone_id" "$domain" "$PRIMARY_DOMAIN" || FAILED+=("$domain (error)")

done <<< "$ZONE_IDS"

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "══════════════════════════════════════════"
if [[ ${#FAILED[@]} -gt 0 ]]; then
  echo "Completed with errors:"
  printf '  - %s\n' "${FAILED[@]}"
else
  echo "DNS records done."
fi
echo ""
echo "MANUAL STEP REQUIRED for each parked domain:"
echo "  Cloudflare Dashboard → [domain] → Rules → Redirect Rules → Create Rule"
echo "  Match: All incoming requests"
echo "  Then: Redirect to https://$PRIMARY_DOMAIN (Static, 301)"
echo "══════════════════════════════════════════"
