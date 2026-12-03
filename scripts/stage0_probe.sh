#!/usr/bin/env bash
# ==============================================================================
# toxicvpn - Etap 0: empiryczna weryfikacja srodowiska Debian 13 (trixie)
# Uruchomienie (na testowej VM Debian 13):
#   sudo bash scripts/stage0_probe.sh [opcjonalna_sciezka_do_profilu.conf]
# ==============================================================================
set -euo pipefail

NS_NAME="toxicvpn_stage0_test"
CONF_PATH="${1:-}"

declare -a RESULT_STATUS=()
declare -a RESULT_NAME=()
declare -a RESULT_DETAIL=()

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

record_result() {
    local status="$1"
    local name="$2"
    local detail="$3"
    RESULT_STATUS+=("$status")
    RESULT_NAME+=("$name")
    RESULT_DETAIL+=("$detail")
    case "$status" in
        PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
        WARN) WARN_COUNT=$((WARN_COUNT + 1)) ;;
        FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
    esac
    printf '[%s] %s - %s\n' "$status" "$name" "$detail"
}

cleanup() {
    if ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "$NS_NAME"; then
        ip netns del "$NS_NAME" 2>/dev/null || true
    fi
}
trap cleanup EXIT

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "BLAD: Skrypt musi zostac uruchomiony jako root (np. sudo bash scripts/stage0_probe.sh)." >&2
    exit 1
fi

echo "=== toxicvpn Stage 0 Probe (Debian 13) ==="
echo "Data UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo ""

# ------------------------------------------------------------------------------
# 1. Wersje systemu, pakietow i uslug sieciowych
# ------------------------------------------------------------------------------
echo "--- [1] System, pakiety i uslugi ---"
KERNEL_VER="$(uname -r)"
OS_PRETTY="$(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || echo 'unknown')"
record_result "PASS" "system_info" "OS=${OS_PRETTY}; kernel=${KERNEL_VER}"

if command -v python3 >/dev/null 2>&1; then
    PY_VER="$(python3 --version 2>&1)"
    record_result "PASS" "python3" "$PY_VER"
else
    record_result "FAIL" "python3" "brak python3 w PATH"
fi

if command -v nft >/dev/null 2>&1; then
    NFT_VER="$(nft --version 2>&1)"
    record_result "PASS" "nftables" "$NFT_VER"
else
    record_result "FAIL" "nftables" "brak nft w PATH"
fi

if command -v wg >/dev/null 2>&1; then
    WG_VER="$(wg --version 2>&1)"
    record_result "PASS" "wireguard_tools" "$WG_VER"
else
    record_result "FAIL" "wireguard_tools" "brak wg w PATH"
fi

if WG_QUICK_PATH="$(command -v wg-quick 2>/dev/null)"; then
    record_result "PASS" "wg_quick_bin" "$WG_QUICK_PATH"
else
    WG_QUICK_PATH=""
    record_result "FAIL" "wg_quick_bin" "brak wg-quick w PATH"
fi

if RESOLVCONF_PATH="$(command -v resolvconf 2>/dev/null)"; then
    record_result "PASS" "resolvconf_bin" "$RESOLVCONF_PATH"
else
    record_result "WARN" "resolvconf_bin" "brak resolvconf w PATH (wg-quick moze wymagac openresolv lub systemd-resolved)"
fi

RESOLVED_STATE="$(systemctl is-active systemd-resolved 2>/dev/null || true)"
RESOLVED_STATE="${RESOLVED_STATE:-inactive}"
NM_STATE="$(systemctl is-active NetworkManager 2>/dev/null || true)"
NM_STATE="${NM_STATE:-inactive}"
record_result "PASS" "network_services" "systemd-resolved=${RESOLVED_STATE}; NetworkManager=${NM_STATE}"

for pkg in python3-gi gir1.2-gtk-3.0; do
    if dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
        PKG_VER="$(dpkg-query -W -f='${Version}\n' "$pkg" 2>/dev/null)"
        record_result "PASS" "pkg_${pkg}" "zainstalowany (${PKG_VER})"
    else
        record_result "WARN" "pkg_${pkg}" "niezainstalowany (wymagany dla GUI GTK3)"
    fi
done

POLKIT_FOUND=""
for pkg in polkitd policykit-1-gnome lxpolkit mate-polkit xfce-polkit; do
    if dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
        POLKIT_FOUND="${POLKIT_FOUND}${pkg} "
    fi
done
if [[ -n "$POLKIT_FOUND" ]]; then
    record_result "PASS" "polkit_packages" "znaleziono: ${POLKIT_FOUND% }"
else
    record_result "WARN" "polkit_packages" "nie wykryto standardowych pakietow Polkit / agentow GUI"
fi

echo ""

# ------------------------------------------------------------------------------
# 2. Testy empiryczne nftables i ip rule w izolowanym netns
# ------------------------------------------------------------------------------
echo "--- [2] Testy nftables i policy routing w netns (${NS_NAME}) ---"

if ip netns add "$NS_NAME" 2>/dev/null; then
    ip -n "$NS_NAME" link set lo up
    ip -n "$NS_NAME" link add wg0 type dummy
    ip -n "$NS_NAME" link set wg0 up
    record_result "PASS" "netns_setup" "utworzono ${NS_NAME} z interfejsem dummy wg0"
else
    record_result "FAIL" "netns_setup" "nie udalo sie utworzyc przestrzeni nazw ${NS_NAME}"
fi

# 2a. destroy table (idempotencja gdy nie istnieje i gdy istnieje)
if ip netns exec "$NS_NAME" nft -f - <<'EOF'
destroy table inet toxicvpn_probe
table inet toxicvpn_probe {
}
destroy table inet toxicvpn_probe
EOF
then
    record_result "PASS" "nft_destroy_idempotent" "destroy table inet dziala dla nieistniejacej i istniejacej tabeli"
else
    record_result "FAIL" "nft_destroy_idempotent" "nft odrzucilo destroy table inet toxicvpn_probe"
fi

# 2b. Komentarz na obiekcie table + odczyt nft -j
COMMENT_STR="toxicvpn:v1:profile=test:mode=exclude:ks=1:lan_block=0:ipv6_block=1"
if ip netns exec "$NS_NAME" nft -f - <<EOF
destroy table inet toxicvpn_probe
table inet toxicvpn_probe {
    comment "${COMMENT_STR}"
}
EOF
then
    NFT_JSON="$(ip netns exec "$NS_NAME" nft -j list table inet toxicvpn_probe 2>/dev/null || true)"
    if python3 -c '
import json, sys
data = json.loads(sys.argv[1])
expected = sys.argv[2]
for item in data.get("nftables", []):
    tbl = item.get("table")
    if tbl and tbl.get("name") == "toxicvpn_probe" and tbl.get("comment") == expected:
        sys.exit(0)
sys.exit(1)
' "$NFT_JSON" "$COMMENT_STR" 2>/dev/null; then
        record_result "PASS" "nft_table_comment_json" "komentarz na table inet toxicvpn_probe odczytany poprawnie z nft -j"
    else
        record_result "WARN" "nft_table_comment_json" "nft przyjelo komentarz, ale nft -j nie zwrocilo table.comment (wymagany fallback na regule lo)"
    fi
else
    record_result "WARN" "nft_table_comment_json" "nft nie wspiera comment bezposrednio na table (wymagany fallback na regule lo)"
fi

# 2c-2g. Pelny zestaw lancuchow i regul v5.1 w table inet toxicvpn_probe
if ip netns exec "$NS_NAME" nft -f - <<'EOF'
destroy table inet toxicvpn_probe
table inet toxicvpn_probe {
    chain route_out {
        type route hook output priority mangle; policy accept;
        meta skgid 0 meta mark set 0x100
    }

    chain nat_out {
        type nat hook output priority dstnat; policy accept;
        meta nfproto ipv4 meta mark 0x100 ip daddr != 127.0.0.0/8 udp dport 53 dnat ip to 1.1.1.1:53
    }

    chain filter_out {
        type filter hook output priority filter; policy accept;
        oifname "lo" accept
        oifname "wg0" tcp flags syn / syn,rst tcp option maxseg size set rt mtu
        meta nfproto ipv6 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld2-listener-report } drop
        meta nfproto ipv6 reject with icmpv6 type admin-prohibited
    }

    chain nat_post {
        type nat hook postrouting priority srcnat; policy accept;
        meta mark 0x100 oifname != "lo" oifname != "wg0" masquerade
    }
}
EOF
then
    record_result "PASS" "nft_v51_ruleset" "zaladowano route_out(mangle), nat_out(DNAT DNS), filter_out(MSS ECN + IPv6 NDP/MLD + reject), nat_post(masquerade != lo)"
else
    record_result "FAIL" "nft_v51_ruleset" "blad ladowania zestawu regul v5.1 w table inet toxicvpn_probe"
fi

# 2h. Tablica 51825 (blackhole) i ip -6 rule
if ip -n "$NS_NAME" route replace blackhole default table 51825 metric 1000 2>/dev/null; then
    record_result "PASS" "ip_route_table_51825" "dodano blackhole default table 51825 metric 1000"
else
    record_result "FAIL" "ip_route_table_51825" "nie udalo sie dodac trasy blackhole w tablicy 51825"
fi

if ip -n "$NS_NAME" -6 rule add fwmark 0x100 lookup main pref 100 2>/dev/null; then
    ip -n "$NS_NAME" -6 rule del fwmark 0x100 lookup main pref 100 2>/dev/null || true
    record_result "PASS" "ip6_rule_fwmark" "dodano i usunieto ip -6 rule fwmark 0x100 lookup main pref 100"
else
    record_result "WARN" "ip6_rule_fwmark" "ip -6 rule nie powiodlo sie (IPv6 moze byc wylaczone w jadrze - tryb best-effort)"
fi

echo ""

# ------------------------------------------------------------------------------
# 3. Weryfikacja sysctl rp_filter (host RO + test w netns)
# ------------------------------------------------------------------------------
echo "--- [3] Test sysctl rp_filter ---"
HOST_RP_ALL="$(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null || echo 'unknown')"
HOST_RP_DEF="$(sysctl -n net.ipv4.conf.default.rp_filter 2>/dev/null || echo 'unknown')"
record_result "PASS" "host_rp_filter_read" "all=${HOST_RP_ALL}; default=${HOST_RP_DEF}"

if ip netns exec "$NS_NAME" sysctl -qw net.ipv4.conf.wg0.rp_filter=2 2>/dev/null; then
    NS_RP_WG0="$(ip netns exec "$NS_NAME" sysctl -n net.ipv4.conf.wg0.rp_filter 2>/dev/null || echo 'unknown')"
    if [[ "$NS_RP_WG0" == "2" ]]; then
        record_result "PASS" "netns_rp_filter_set" "ustawiono net.ipv4.conf.wg0.rp_filter=2 bez modyfikacji conf.all"
    else
        record_result "FAIL" "netns_rp_filter_set" "oczekiwano 2, odczytano ${NS_RP_WG0}"
    fi
else
    record_result "FAIL" "netns_rp_filter_set" "nie udalo sie ustawic net.ipv4.conf.wg0.rp_filter=2 w netns"
fi

echo ""

# ------------------------------------------------------------------------------
# 4. Opcjonalna zanonimizowana analiza pliku .conf (bez ujawniania kluczy)
# ------------------------------------------------------------------------------
echo "--- [4] Analiza opcjonalnego pliku .conf ---"
if [[ -n "$CONF_PATH" ]]; then
    if [[ -r "$CONF_PATH" && -f "$CONF_PATH" ]]; then
        CONF_SUMMARY="$(python3 - "$CONF_PATH" <<'PYEOF'
import os
import sys

path = sys.argv[1]
basename = os.path.basename(path)
stem = basename[:-5] if basename.endswith(".conf") else basename

peer_count = 0
has_ipv6_allowed = False
has_ipv4_default = False
has_ipv6_addr = False
has_ipv6_dns = False
directives = []
forbidden = {"preup", "postup", "predown", "postdown", "saveconfig", "table", "fwmark"}
found_forbidden = set()

with open(path, "r", encoding="utf-8", errors="replace") as fh:
    for raw in fh:
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip().lower()
            if sec == "peer":
                peer_count += 1
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key_clean = key.strip()
        key_low = key_clean.lower()
        val_clean = val.strip()
        if key_clean not in directives:
            directives.append(key_clean)
        if key_low in forbidden:
            found_forbidden.add(key_low)
        if key_low == "allowedips":
            parts = [p.strip() for p in val_clean.split(",")]
            if "0.0.0.0/0" in parts:
                has_ipv4_default = True
            if "::/0" in parts:
                has_ipv6_allowed = True
        elif key_low == "address":
            if ":" in val_clean:
                has_ipv6_addr = True
        elif key_low == "dns":
            if ":" in val_clean:
                has_ipv6_dns = True

print(
    f"stem_len={len(stem)}; peers={peer_count}; "
    f"ipv4_default={has_ipv4_default}; ipv6_default={has_ipv6_allowed}; "
    f"ipv6_address={has_ipv6_addr}; ipv6_dns={has_ipv6_dns}; "
    f"directives={','.join(directives)}; "
    f"forbidden={','.join(sorted(found_forbidden)) or 'none'}"
)
PYEOF
)"
        record_result "PASS" "conf_inspect" "$CONF_SUMMARY"
    else
        record_result "FAIL" "conf_inspect" "plik nie istnieje lub brak uprawnien odczytu: ${CONF_PATH}"
    fi
else
    record_result "WARN" "conf_inspect" "pominieto (nie podano opcjonalnej sciezki do pliku .conf)"
fi

echo ""

# ------------------------------------------------------------------------------
# 5. Analiza /usr/bin/wg-quick (PostUp / PreDown / PostDown i trap)
# ------------------------------------------------------------------------------
echo "--- [5] Analiza /usr/bin/wg-quick ---"
if [[ -n "$WG_QUICK_PATH" && -r "$WG_QUICK_PATH" ]]; then
    HOOK_MATCHES="$(grep -nE 'execute_hooks|POST_UP|PRE_DOWN|POST_DOWN|trap ' "$WG_QUICK_PATH" | head -n 15 || true)"
    if [[ -n "$HOOK_MATCHES" ]]; then
        echo "$HOOK_MATCHES"
        record_result "PASS" "wg_quick_hooks" "wykryto obsluge hookow i trap w ${WG_QUICK_PATH}"
    else
        record_result "WARN" "wg_quick_hooks" "nie znaleziono oczekiwanych wzorcow w ${WG_QUICK_PATH}"
    fi
else
    record_result "FAIL" "wg_quick_hooks" "nie mozna odczytac pliku wg-quick"
fi

echo ""

# ------------------------------------------------------------------------------
# 6. Podsumowanie
# ------------------------------------------------------------------------------
echo "=== PODSUMOWANIE STAGE 0 ==="
for i in "${!RESULT_STATUS[@]}"; do
    printf '  %-4s | %-24s | %s\n' "${RESULT_STATUS[$i]}" "${RESULT_NAME[$i]}" "${RESULT_DETAIL[$i]}"
done
echo ""
echo "Wynik laczny: PASS=${PASS_COUNT} WARN=${WARN_COUNT} FAIL=${FAIL_COUNT}"

if [[ "$FAIL_COUNT" -gt 0 ]]; then
    exit 1
fi
exit 0
