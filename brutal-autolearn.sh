#!/usr/bin/env bash
# brutal-autolearn: auto-add tcp-brutal v2 rules for TCP proxy clients.
# Covered (auto mode): all local listening TCP ports, e.g. sing-box naive h2
# (3306) + anytls (8443), xray VLESS+xhttp (443 reality, 8964). New proxy
# ports are picked up without editing. Outbound connections are never
# learned: their local side is an ephemeral port, not a listener.
# Hysteria2/TUIC/hysteria are UDP/QUIC (own app-level control) and out of scope.
set -u
# "auto" = follow all local listening TCP ports (recommended). Or pin a list,
# e.g. PORTS="3306 443 8443 8964".
PORTS="auto"
# Never learn from these local ports: SSH/management carry tiny flows that
# need no brutal, and slow scanners love holding them open past the gate.
LEARN_IGNORE_PORTS="22"
# Sockets on these local ports are force-closed once, right after a FRESH
# rule is added, so the client reconnects and the new TCP gets brutal from
# the first SYN. Keep this to proxy ports only: never kick SSH/management
# ports, and "restore" adds (reboot refill, no old sockets anyway) skip it.
KICK_PORTS="3306 443 8443 8964"
# Public default. Our server runs a site-tuned value; do not blindly sync.
DEFAULT_RATE_MBPS="100"
GAIN="20"
# --- GeoIP-based CN-only + per-region rate (P3TERX/GeoLite.mmdb, v4/v6 agnostic) ---
# Policy: only CN prefixes get brutal. Wuhan/Hubei AS9808 gets WUHAN_RATE_MBPS,
# other CN gets DEFAULT_RATE_MBPS. Non-CN is never added; stale non-CN rules are
# purged (kernel + known.list) on every run. While WUHAN_RATE_MBPS equals
# DEFAULT_RATE_MBPS there is nothing to tier on, so rate_for_ip short-circuits
# and skips the ASN/city/subdivision lookups -- give the two different values to
# actually get a second tier.
# DBs: /var/lib/GeoIP/GeoLite2-City.mmdb + GeoLite2-ASN.mmdb (mmdb-bin required).
# Update: monthly cron /etc/cron.d/geoip-update -> /usr/local/bin/geoip-update.sh.
GEOIP_CITY_DB="/var/lib/GeoIP/GeoLite2-City.mmdb"
GEOIP_ASN_DB="/var/lib/GeoIP/GeoLite2-ASN.mmdb"
WUHAN_RATE_MBPS="100"
GEO_MATCH_ASN="9808"
GEO_MATCH_CC="CN"
GEO_MATCH_CITY="Wuhan"
GEO_MATCH_REGION="Hubei"
# Known client IPs: rules are ensured on every run, even before they
# connect, so reconnects get brutal from the very first SYN.
KNOWN_CLIENTS=""
LOG="/var/log/brutal-autolearn.log"
STATE_DIR="/var/lib/brutal-autolearn"
KNOWN_FILE="${STATE_DIR}/known.list"
LAST_SEEN="${STATE_DIR}/last_candidates"
LOCK_FILE="${STATE_DIR}/autolearn.lock"
# --- GeoIP verdict cache ---
# An IP's country and rate tier are stable facts, but re-deriving them cost
# 1-4 mmdblookup forks per IP per run (~440 lookups, ~2200 processes every
# cycle), which pinned ~43% of this 1-vCPU box. Cache the verdict per IP and
# only query GeoIP on a miss. Cache generation is the GeoIP DB mtime, so the
# monthly geoip-update refresh invalidates it automatically -- a stale
# GeoIP DB can never be masked by a stale cache.
CACHE_FILE="${STATE_DIR}/geoip.cache"
CACHE_MAX_AGE=$((45 * 24 * 3600))
declare -A GEO_CC=()
declare -A GEO_RATE=()
GEOIP_GEN=""

mkdir -p "$STATE_DIR" 2>/dev/null
touch "$KNOWN_FILE" 2>/dev/null

log() { echo "$(date "+%F %T") $*" >> "$LOG"; }

# Escape an IP for use as a literal inside a sed BRE. An IP is only ever hex
# digits, ':' and '.', so '.' is the single metacharacter that can appear --
# callers validate the shape before we get here. Pure-bash, no fork.
sed_lit() { printf '%s' "${1//./\\.}"; }

# Single-writer guard. The 5s timer can fire while a slower previous run (or a
# manual run) is still going; two concurrent runs race on the read-modify-write
# of known.list / geoip.cache and append duplicate lines. Skip instead.
exec 9>"$LOCK_FILE" 2>/dev/null || true
if ! flock -n 9 2>/dev/null; then
  echo "$(date "+%F %T") SKIP another autolearn run holds the lock" >> "$LOG"
  exit 0
fi

declare -A KNOWN_SEEN=()
load_known() {
  KNOWN_SEEN=()
  local ip rest
  while read -r ip rest; do
    case "$ip" in ''|\#*) continue;; esac
    KNOWN_SEEN["$ip"]=1
  done < "$KNOWN_FILE" 2>/dev/null
  return 0
}
load_known
forget_ip() {
  [ -n "${KNOWN_SEEN[$1]:-}" ] || return 0
  unset "KNOWN_SEEN[$1]"
  return 0
}
remember_ip() {
  local ip="$1" now
  [ -z "$ip" ] && return 0
  [ -n "${KNOWN_SEEN[$ip]:-}" ] && return 0
  now="$(date +%s)"
  echo "${ip} ${now}" >> "$KNOWN_FILE"
  KNOWN_SEEN["$ip"]=1
}

# Kernel rule table, held as associative arrays. The previous string +
# grep/awk snapshots cost 3 process execs per IP per run (~230 execs across
# 77 rules), which became the dominant cost once the GeoIP cache removed the
# mmdblookup work. Array lookups are pure bash, no forks.
declare -A HAVE_RULE=()
declare -A HAVE_RATE=()
snapshot_rules() {
  HAVE_RULE=()
  HAVE_RATE=()
  local dest ip rate
  # One brutalctl list feeding both tables: they have to agree with each other,
  # and a second netlink dump could observe a different rule set than the first.
  while read -r dest rate _rest; do
    [ -z "$dest" ] && continue
    ip="${dest%%/*}"
    [ -n "$ip" ] || continue
    HAVE_RULE["$ip"]="$dest"
    HAVE_RATE["$ip"]="${rate%%.*}"
  done < <(brutalctl list 2>/dev/null | awk 'NR>1 {print $1, $2}' || true)
  return 0
}
snapshot_rules

# GeoIP availability (fail-open when DB/tool missing: allow with default rate).
GEOIP_OK=0
if [ -f "$GEOIP_CITY_DB" ] && [ -f "$GEOIP_ASN_DB" ] && command -v mmdblookup >/dev/null 2>&1; then
  GEOIP_OK=1
fi

# --- GeoIP verdict cache ---
# Generation stamp = GeoIP DB mtimes. geoip-update rewrites the DBs monthly,
# which changes the stamp and drops the whole cache, so a refreshed DB always
# takes effect on the very next run.
GEO_CACHE_HIT=0
GEO_CACHE_MISS=0
cache_put() {
  # cache_put <ip> <cc|-> <rate|-> ; "-" means "keep whatever is cached".
  local ip="$1" cc="$2" rate="$3"
  [ "$GEOIP_OK" = "1" ] || return 0
  [ -z "$ip" ] && return 0
  [ "$cc"   = "-" ] && cc="${GEO_CC[$ip]:--}"
  [ "$rate" = "-" ] && rate="${GEO_RATE[$ip]:--}"
  GEO_CC["$ip"]="$cc"
  GEO_RATE["$ip"]="$rate"
  if [ ! -f "$CACHE_FILE" ]; then
    echo "#gen $GEOIP_GEN" > "$CACHE_FILE" 2>/dev/null || return 0
  else
    sed -i "/^$(sed_lit "$ip") /d" "$CACHE_FILE" 2>/dev/null || true
  fi
  echo "$ip $cc $rate $(date +%s)" >> "$CACHE_FILE" 2>/dev/null || true
  return 0
}
load_geo_cache() {
  [ "$GEOIP_OK" = "1" ] || return 0
  [ -f "$CACHE_FILE" ] || return 0
  local now age
  now="$(date +%s)"
  if [ "$(head -1 "$CACHE_FILE" 2>/dev/null)" != "#gen $GEOIP_GEN" ]; then
    rm -f "$CACHE_FILE" 2>/dev/null
    return 0
  fi
  age=$(( now - $(stat -c %Y "$CACHE_FILE" 2>/dev/null || echo "$now") ))
  if [ "$age" -gt "$CACHE_MAX_AGE" ]; then
    rm -f "$CACHE_FILE" 2>/dev/null
    return 0
  fi
  local ip cc rate epoch n_lines
  n_lines="$(tail -n +2 "$CACHE_FILE" 2>/dev/null | grep -c . || true)"
  while read -r ip cc rate epoch; do
    case "$ip" in ''|\#*) continue;; esac
    GEO_CC["$ip"]="$cc"
    GEO_RATE["$ip"]="$rate"
    GEO_CACHE_HIT=$((GEO_CACHE_HIT + 1))
  done < <(tail -n +2 "$CACHE_FILE" 2>/dev/null)
  # Self-heal: a pre-flock run may have appended duplicate lines for the same
  # IP. Harmless (last one wins) but it grows the file forever, so rewrite it
  # once from the in-memory verdict when the counts disagree.
  if [ "${#GEO_CC[@]}" -ne "$n_lines" ]; then
    local tmp="${CACHE_FILE}.dedup.$$"
    if { echo "#gen $GEOIP_GEN"; for k in "${!GEO_CC[@]}"; do echo "$k ${GEO_CC[$k]} ${GEO_RATE[$k]:--} 0"; done; } > "$tmp" 2>/dev/null; then
      mv -f "$tmp" "$CACHE_FILE" 2>/dev/null || rm -f "$tmp" 2>/dev/null
      log "GEO-CACHE dedup ${n_lines}->${#GEO_CC[@]} entries"
    else
      rm -f "$tmp" 2>/dev/null
    fi
  fi
  return 0
}
if [ "$GEOIP_OK" = "1" ]; then
  GEOIP_GEN="$(stat -c %Y "$GEOIP_CITY_DB" 2>/dev/null || echo 0)-$(stat -c %Y "$GEOIP_ASN_DB" 2>/dev/null || echo 0)"
  load_geo_cache
fi

# Country code via local GeoIP (empty when unavailable/unknown).
geo_country() {
  local ip="$1" cc
  case "$ip" in
    ::ffff:*) ip="${ip#::ffff:}" ;;
  esac
  if [ "$GEOIP_OK" != "1" ]; then
    echo ""
    return 0
  fi
  cc="${GEO_CC[$ip]:-}"
  if [ -n "$cc" ] && [ "$cc" != "-" ]; then
    echo "$cc"
    return 0
  fi
  cc="$(mmdblookup --file "$GEOIP_CITY_DB" --ip "$ip" country iso_code 2>/dev/null | grep -o '"[^"]*"' | tr -d '"' | head -1 || true)"
  GEO_CACHE_MISS=$((GEO_CACHE_MISS + 1))
  cache_put "$ip" "$cc" "-"
  echo "$cc"
}

is_private() {
  case "$1" in
    # fc00::/7 (ULA) spans first hextets fc00-fdff, so match the fc/fd prefix.
    # Matching the bare hextets fc00/fd00 instead silently misses fd01-fdff.
    127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|::1|fe80:*|fc[0-9a-f]*:*|fd[0-9a-f]*:*|"") return 0;;
    *) return 1;;
  esac
}

# Own addresses (public IP included): server-to-self traffic never needs a
# brutal rule, and adding one only produces FAIL noise.
SELF_IPS="$(hostname -I 2>/dev/null) $(ip -4 addr show scope global 2>/dev/null | awk '{print $2}' | cut -d/ -f1) $(ip -6 addr show scope global 2>/dev/null | awk '{print $2}' | cut -d/ -f1)"
is_self() {
  case " $SELF_IPS " in
    *" $1 "*) return 0;;
    *) return 1;;
  esac
}

# Per-IP target rate via local GeoIP (v4/v6 agnostic, no network calls).
# Wuhan/Hubei + CN + AS9808 -> WUHAN_RATE_MBPS, else DEFAULT_RATE_MBPS.
# Short-circuits: 1 lookup for non-CN, 2 for non-9808, 4 only for candidates.
rate_for_ip() {
  local ip="$1" cc asn city subdiv
  case "$ip" in
    ::ffff:*) ip="${ip#::ffff:}" ;;
  esac
  if [ ! -f "$GEOIP_CITY_DB" ] || [ ! -f "$GEOIP_ASN_DB" ] || ! command -v mmdblookup >/dev/null 2>&1; then
    echo "$DEFAULT_RATE_MBPS"
    return 0
  fi
  # Cached verdict (populated by a previous run or by geo_country earlier in
  # this same run) -- steady state never reaches the mmdblookup forks.
  local cached="${GEO_RATE[$ip]:-}"
  if [ -n "$cached" ] && [ "$cached" != "-" ]; then
    echo "$cached"
    return 0
  fi
  # Both rate tiers are configured to the same value, so the region lookup
  # cannot change the outcome: skip the ASN/city/subdiv queries entirely.
  # Deleting this short-circuit (by giving WUHAN_RATE_MBPS a different value)
  # restores the full per-region path below.
  if [ "$WUHAN_RATE_MBPS" = "$DEFAULT_RATE_MBPS" ]; then
    cache_put "$ip" "-" "$DEFAULT_RATE_MBPS"
    echo "$DEFAULT_RATE_MBPS"
    return 0
  fi
  cc="$(mmdblookup --file "$GEOIP_CITY_DB" --ip "$ip" country iso_code 2>/dev/null | grep -o '"[^"]*"' | tr -d '"' | head -1 || true)"
  if [ "$cc" != "$GEO_MATCH_CC" ]; then
    cache_put "$ip" "$cc" "$DEFAULT_RATE_MBPS"
    GEO_CACHE_MISS=$((GEO_CACHE_MISS + 1))
    echo "$DEFAULT_RATE_MBPS"
    return 0
  fi
  asn="$(mmdblookup --file "$GEOIP_ASN_DB" --ip "$ip" autonomous_system_number 2>/dev/null | grep -o '[0-9]\+' | head -1 || true)"
  if [ "$asn" != "$GEO_MATCH_ASN" ]; then
    cache_put "$ip" "$cc" "$DEFAULT_RATE_MBPS"
    GEO_CACHE_MISS=$((GEO_CACHE_MISS + 1))
    echo "$DEFAULT_RATE_MBPS"
    return 0
  fi
  city="$(mmdblookup --file "$GEOIP_CITY_DB" --ip "$ip" city names en 2>/dev/null | grep -o '"[^"]*"' | tr -d '"' | head -1 || true)"
  subdiv="$(mmdblookup --file "$GEOIP_CITY_DB" --ip "$ip" subdivisions 0 names en 2>/dev/null | grep -o '"[^"]*"' | tr -d '"' | head -1 || true)"
  GEO_CACHE_MISS=$((GEO_CACHE_MISS + 1))
  if [ "$city" = "$GEO_MATCH_CITY" ] || [ "$subdiv" = "$GEO_MATCH_REGION" ]; then
    cache_put "$ip" "$cc" "$WUHAN_RATE_MBPS"
    echo "$WUHAN_RATE_MBPS"
  else
    cache_put "$ip" "$cc" "$DEFAULT_RATE_MBPS"
    echo "$DEFAULT_RATE_MBPS"
  fi
}

# Strip port from a peer endpoint, keeping IPv6 intact (pure bash, no sed):
#   1.2.3.4:5678 -> 1.2.3.4
#   [1.2.3.4]:5678 -> 1.2.3.4
#   [2001:db8::1]:5678 -> 2001:db8::1
endpoint_to_ip() {
  local ep="$1" ip
  case "$ep" in
    \[*\]:*) ip="${ep#[}"; ip="${ip%%]:*}" ;;
    \[*\]) ip="${ep#[}"; ip="${ip%]}" ;;
    *.*:*) ip="${ep%:*}" ;;
    *) ip="$ep" ;;
  esac
  case "$ip" in
    ::ffff:*) ip="${ip#::ffff:}" ;;
  esac
  echo "$ip"
}

# Force-close this client's sockets on proxy ports so it reconnects onto
# brutal immediately. Called once per fresh ADD only (never for "restore").
# Clients (naive/xray/sing-box) reconnect on their own; the blip is seconds.
kick_ip() {
  local ip="$1" p out n
  n=0
  for p in $KICK_PORTS; do
    out="$(ss -K dst "$ip" sport == ":$p" 2>&1)"
    n=$((n + $(echo "$out" | grep -c '^tcp ' || true)))
  done
  log "KICK ${ip} closed=${n} (reconnect onto brutal)"
}

ensure_rule() {
  local ip="$1" src="$2" pfx desired_rate cur_rate cc
  [ -z "$ip" ] && return 0
  # dual-stack listener shows IPv4 clients as ::ffff:a.b.c.d;
  # traffic routes via the IPv4 table, so normalize to plain IPv4.
  case "$ip" in
    ::ffff:*) ip="${ip#::ffff:}" ;;
  esac
  # must be an IPv4 or IPv6 address, never a bare port number
  if ! [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && ! [[ "$ip" == *:* ]]; then
    return 0
  fi
  is_private "$ip" && return 0
  is_self "$ip" && return 0
  if [[ "$ip" == *:* ]]; then pfx="${ip}/128"; else pfx="${ip}/32"; fi
  # CN-only gate: non-China prefixes must not use brutal. Purge stale
  # rule if present (kernel + known.list) and never (re-)add.
  if [ "$GEOIP_OK" = "1" ]; then
    cc="$(geo_country "$ip")"
    if [ "$cc" != "$GEO_MATCH_CC" ]; then
      if [ -n "${HAVE_RULE[$ip]:-}" ]; then
        if brutalctl del "$pfx" >>"$LOG" 2>&1; then
          log "PURGE ${pfx} non-CN (cc=${cc:-unknown}, src=${src})"
        else
          log "FAIL-PURGE ${pfx}"
        fi
        unset "HAVE_RULE[$ip]" "HAVE_RATE[$ip]"
        sed -i "/^$(sed_lit "$ip") /d" "$KNOWN_FILE" 2>/dev/null || true
        forget_ip "$ip"
      fi
      return 0
    fi
  fi
  desired_rate="$(rate_for_ip "$ip")"
  if [ -z "${HAVE_RULE[$ip]:-}" ]; then
    if brutalctl add "$pfx" "$desired_rate" "gain=${GAIN}" >>"$LOG" 2>&1; then
      log "ADD ${pfx} ${desired_rate}Mbps (${src} rate=${desired_rate})"
      HAVE_RULE["$ip"]="$pfx"
      HAVE_RATE["$ip"]="$desired_rate"
      remember_ip "$ip"
      # fresh rule: old sockets are still on the previous CC, kick them so
      # the client reconnects straight onto brutal (skip "restore": after a
      # reboot there are no old sockets to kick).
      if [ "$src" != "restore" ]; then
        kick_ip "$ip"
      fi
    else
      log "FAIL ${pfx}"
    fi
  else
    # already has kernel rule (e.g. after reboot restore gap): make sure it is persisted
    remember_ip "$ip"
    # hot-update rate if GeoIP tier changed (e.g. 100 -> 1000 for Wuhan Mobile).
    # Same-prefix re-add updates rate in place without dropping connections.
    cur_rate="${HAVE_RATE[$ip]:-}"
    if [ -n "$cur_rate" ] && [ "$cur_rate" != "$desired_rate" ]; then
      if brutalctl add "$pfx" "$desired_rate" "gain=${GAIN}" >>"$LOG" 2>&1; then
        log "UPDATE ${pfx} ${cur_rate}->${desired_rate}Mbps (${src} geo-tier)"
        HAVE_RATE["$ip"]="$desired_rate"
      else
        log "FAIL-UPDATE ${pfx}"
      fi
    fi
  fi
}

for ip in $KNOWN_CLIENTS; do
  ensure_rule "$ip" "known"
done

# CN-only sweep: drop kernel rules for non-CN prefixes (covers manual
# adds outside known.list). known.list stragglers are handled by the
# gate inside ensure_rule during the restore loop below.
if [ "$GEOIP_OK" = "1" ]; then
  while read -r kdest; do
    [ -z "$kdest" ] && continue
    kip="${kdest%%/*}"
    kcc="$(geo_country "$kip")"
    if [ "$kcc" != "$GEO_MATCH_CC" ]; then
      if brutalctl del "$kdest" >>"$LOG" 2>&1; then
        log "PURGE ${kdest} non-CN (cc=${kcc:-unknown}, sweep)"
      else
        log "FAIL-PURGE ${kdest}"
      fi
      sed -i "/^$(sed_lit "$kip") /d" "$KNOWN_FILE" 2>/dev/null || true
      forget_ip "$kip"
    fi
  done < <(brutalctl list 2>/dev/null | awk 'NR>1 {print $1}' || true)
  # refresh snapshots after sweep (purge pass above, if any)
  snapshot_rules
fi

# Persistence: re-ensure all previously learned IPs so reconnects get brutal
# from the very first SYN, even after a reboot wiped the kernel table.
if [ -s "$KNOWN_FILE" ]; then
  while read -r ip _rest; do
    [ -z "$ip" ] && continue
    case "$ip" in \#*) continue;; esac
    ensure_rule "$ip" "restore"
  done < "$KNOWN_FILE"
fi

# Self-learning (behavior gate): only the SAME SOCKET still connected on the
# NEXT poll (~10s later) earns a rule. Scanners fail auth in milliseconds and
# churn source ports, so the same IP:port is never seen twice. Genuine proxy
# sessions (naive h2, xray VLESS) hold one TCP for minutes and pass.
# KNOWN_CLIENTS / known.list above bypass this gate.
# Port scope: in "auto" mode every local LISTENING port is watched, so new
# proxy inbounds are covered with zero config; outbound connections can never
# match (their local port is ephemeral, never a listener).
if [ "$PORTS" = "auto" ]; then
  EFFECTIVE_PORTS="$(ss -tlnH 2>/dev/null | awk '{print $4}' | sed -e 's/.*://' | grep -E '^[0-9]+$' | sort -u | tr '\n' ' ')"
else
  EFFECTIVE_PORTS="$PORTS"
fi
if [ -n "$LEARN_IGNORE_PORTS" ]; then
  FILTERED=""
  for p in $EFFECTIVE_PORTS; do
    skip=0
    for q in $LEARN_IGNORE_PORTS; do
      if [ "$p" = "$q" ]; then skip=1; break; fi
    done
    if [ "$skip" = 0 ]; then FILTERED="$FILTERED $p"; fi
  done
  EFFECTIVE_PORTS="$FILTERED"
fi
CUR_SEEN="$(mktemp)"
for port in $EFFECTIVE_PORTS; do
  # $3 = local, $4 = peer ("1.2.3.4:5678", "[2001:db8::1]:5678",
  # "[::ffff:1.2.3.4]:5678"). Keep "LOCALPORT PEER" as the key: the same
  # socket has the same server-side port across polls, rapid reconnects
  # from the same IP with different ports do NOT match, and the port is
  # kept for audit logging.
  ss -tn state established 2>/dev/null \
    | awk -v p=":${port}" '$3 ~ p"$" {print $4}' \
    | sed -e "s/::ffff://g" \
    | sort -u \
    | while read -r ep; do
      [ -z "$ep" ] && continue
      ip="$(endpoint_to_ip "$ep")"
      if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || [[ "$ip" == *:* ]]; then
        is_private "$ip" || echo "${port} ${ep}"
      fi
    done
done | sort -u > "$CUR_SEEN"

if [ -s "$LAST_SEEN" ]; then
  # Process substitution, not a pipe. A piped `while` body runs in a subshell,
  # so every HAVE_RULE / HAVE_RATE / GEO_CACHE_* update ensure_rule makes would
  # be thrown away: one IP seen on two proxy ports gets added and kicked twice,
  # and the cache miss counter can never report the learned path.
  while read -r lport ep; do
    [ -z "$ep" ] && continue
    ip="$(endpoint_to_ip "$ep")"
    ensure_rule "$ip" "learned:${lport}"
  done < <(comm -12 "$LAST_SEEN" "$CUR_SEEN")
fi
mv "$CUR_SEEN" "$LAST_SEEN"

# Cache telemetry: hits should dominate in steady state; a rising miss count
# means known.list grew or the GeoIP DB generation rolled over.
[ "$GEOIP_OK" = "1" ] && log "GEO-CACHE gen=${GEOIP_GEN} hit=${GEO_CACHE_HIT} miss=${GEO_CACHE_MISS} entries=$(wc -l < "$CACHE_FILE" 2>/dev/null || echo 0)"
exit 0
