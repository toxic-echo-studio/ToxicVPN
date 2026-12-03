#!/usr/bin/env bash
# ==============================================================================
# toxicvpn - Pelny test E2E (Etap 1 + Etap 5) wewnatrz testowej VM Debian 13
# Uruchamiany jako root wewnatrz VM:
#   bash /tmp/toxicvpn-src/scripts/e2e_vm_test.sh /tmp/toxicvpn-src
# ==============================================================================
set -euo pipefail

SRC_DIR="${1:-/tmp/toxicvpn-src}"
TEST_USER="testuser"
APP_DST="/home/${TEST_USER}/apps/toxicvpn"
HELPER="/usr/libexec/toxicvpn-helper"
POLICY="/usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy"

PASS_COUNT=0
FAIL_COUNT=0
CLEANED_UP=0

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '[PASS] %s - %s\n' "$1" "$2"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '[FAIL] %s - %s\n' "$1" "$2" >&2
}

cleanup_trap() {
    if [[ "$CLEANED_UP" -eq 0 && -x "$HELPER" ]]; then
        "$HELPER" emergency-reset >/dev/null 2>&1 || true
    fi
}
trap cleanup_trap EXIT

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "BLAD: Skrypt E2E musi byc uruchomiony jako root w VM." >&2
    exit 1
fi

if [[ "${E2E_ALLOW_DESTRUCTIVE_VM:-0}" != "1" ]]; then
    if [[ ! -f /etc/toxicvpn-test-vm ]]; then
        echo "BLAD: Skrypt E2E wykonuje destrukcyjne operacje na /etc/wireguard i /etc/sudoers.d." >&2
        echo "Brak znacznika dedykowanej VM testowej (/etc/toxicvpn-test-vm). Uruchom w VM z worker_vm_prep.sh albo ustaw E2E_ALLOW_DESTRUCTIVE_VM=1." >&2
        exit 1
    fi
fi

if [[ ! -d "$SRC_DIR" ]]; then
    echo "BLAD: Brak katalogu zrodlowego: ${SRC_DIR}" >&2
    exit 1
fi

echo "=== Przygotowanie VM Debian 13 pod testy E2E ==="
if ! getent hosts deb.debian.org >/dev/null 2>&1; then
    printf 'nameserver 10.0.2.3\nnameserver 1.1.1.1\n' > /etc/resolv.conf
fi
for _ in $(seq 1 10); do
    if getent hosts deb.debian.org >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
if ! DEBIAN_FRONTEND=noninteractive apt-get update -qq 2>/dev/null; then
    rm -rf /var/lib/apt/lists/*
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
fi
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    wireguard-tools nftables openresolv iproute2 sudo python3-gi gir1.2-gtk-3.0 xvfb >/dev/null

if ! id "$TEST_USER" >/dev/null 2>&1; then
    useradd -m -s /bin/bash "$TEST_USER"
fi
groupadd -f wg-split
usermod -aG wg-split "$TEST_USER"

# Czyszczenie stanu po ewentualnym przerwanym poprzednim biegu E2E
if [[ -x "$HELPER" ]]; then
    "$HELPER" emergency-reset >/dev/null 2>&1 || true
fi
rm -f /etc/wireguard/proton-pl-102.conf* /etc/wireguard/proton-ch-01.conf* /etc/sudoers.d/toxicvpn
rm -rf /var/lib/toxicvpn /run/toxicvpn

rm -rf "$APP_DST"
mkdir -p "$(dirname "$APP_DST")"
cp -a "$SRC_DIR" "$APP_DST"
chown -R "${TEST_USER}:${TEST_USER}" "/home/${TEST_USER}/apps"
TEST_UID="$(id -u "$TEST_USER")"
TEST_GID="$(id -g "$TEST_USER")"

# ------------------------------------------------------------------------------
# Blok 1: Bootstrap i version bez roota
# ------------------------------------------------------------------------------
install -o root -g root -m 0755 "${APP_DST}/install/toxicvpn-helper" "$HELPER"
install -o root -g root -m 0644 "${APP_DST}/install/org.toxicecho.toxicvpn.helper.policy" "$POLICY"
install -d -o root -g "$TEST_USER" -m 0750 /var/lib/toxicvpn /var/lib/toxicvpn/profiles

VER_JSON="$(su - "$TEST_USER" -c "${HELPER} version")"
if python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["ok"] is True and d["data"]["api_version"] == 1' "$VER_JSON"; then
    pass "E2E_1_bootstrap_version" "helper zainstalowany, version jako ${TEST_USER} zwrocilo api_version=1"
else
    fail "E2E_1_bootstrap_version" "niepoprawna odpowiedz version: ${VER_JSON}"
fi

# ------------------------------------------------------------------------------
# Blok 2: Tryb wygodny (convenient on) i weryfikacja sudoers
# ------------------------------------------------------------------------------
PKEXEC_UID="$TEST_UID" "$HELPER" convenient on >/dev/null
SUDO_MODE="$(stat -c '%a' /etc/sudoers.d/toxicvpn)"
if [[ "$SUDO_MODE" == "440" ]] && visudo -cf /etc/sudoers.d/toxicvpn >/dev/null 2>&1; then
    ST_JSON="$(su - "$TEST_USER" -c "sudo -n ${HELPER} status")"
    if python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["ok"] is True' "$ST_JSON"; then
        if su - "$TEST_USER" -c "sudo -n ${HELPER} convenient off" >/dev/null 2>&1; then
            fail "E2E_2_convenient_sudoers" "sudo -n pozwolilo na convenient off!"
        else
            pass "E2E_2_convenient_sudoers" "sudoers 0440 + visudo OK; status dozwolony, convenient off odrzucone"
        fi
    else
        fail "E2E_2_convenient_sudoers" "sudo -n status nie zwrocilo ok=true: ${ST_JSON}"
    fi
else
    fail "E2E_2_convenient_sudoers" "bledne uprawnienia (${SUDO_MODE}) lub visudo -cf"
fi

# ------------------------------------------------------------------------------
# Blok 3: Import profilu Proton-style (::/0, komentarze, dluga nazwa) + .VPNbak0
# ------------------------------------------------------------------------------
PRIV1="$(wg genkey)"
PUB1="$(wg genkey | wg pubkey)"
CONF1="# Proton VPN E2E test
[Interface]
# Inline comment preserved
PrivateKey = ${PRIV1}
Address = 10.2.0.2/32, fd00::2/128
DNS = 10.2.0.1, 2001:db8::1

[Peer]
PublicKey = ${PUB1}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.10:51820
"
IMP1_PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"is_import": True, "conf_text": sys.argv[1], "original_filename": "wg-PL-FREE-102.conf", "settings": {"kill_switch": True, "block_ipv6": True, "block_lan": False, "split_mode": "off"}}))' "$CONF1")"
PKEXEC_UID="$TEST_UID" "$HELPER" save proton-pl-102 >/dev/null <<<"$IMP1_PAYLOAD"

M_CONF="$(stat -c '%a' /etc/wireguard/proton-pl-102.conf)"
M_BAK0="$(stat -c '%a' /etc/wireguard/proton-pl-102.conf.VPNbak0)"
M_JSON="$(stat -c '%a:%G' /var/lib/toxicvpn/profiles/proton-pl-102.json)"
M_MAN="$(stat -c '%a:%G' /var/lib/toxicvpn/manifest.json)"
if [[ "$M_CONF" == "600" && "$M_BAK0" == "600" && "$M_JSON" == "640:${TEST_USER}" && "$M_MAN" == "640:${TEST_USER}" ]] && ! grep -rq "$PRIV1" /var/lib/toxicvpn/; then
    pass "E2E_3_import_proton_secrets" "uprawnienia 0600/0640:${TEST_USER}, .VPNbak0 utworzone, zero PrivateKey w /var/lib/toxicvpn/"
else
    fail "E2E_3_import_proton_secrets" "bledne uprawnienia lub wyciek klucza (${M_CONF}, ${M_BAK0}, ${M_JSON}, ${M_MAN})"
fi

# ------------------------------------------------------------------------------
# Blok 3b: Negatywny test bezpieczenstwa (prefix bypass + NUL + adopt + restore + kontrola pozytywna)
# ------------------------------------------------------------------------------
rm -f /tmp/TOXICVPN_PWNED /tmp/TOXICVPN_PWNED_NUL /tmp/TOXICVPN_PWNED_ADOPT /tmp/TOXICVPN_PWNED_RESTORE
EVIL_PREF_PAYLOAD="$(python3 -c 'import json; conf="[Interface]\nPrivateKey = K=\nAddress = 10.2.0.9/32\n# TOXICVPN-DISABLED-DNS: PostUp = touch /tmp/TOXICVPN_PWNED\n[Peer]\nPublicKey = P=\nAllowedIPs = 0.0.0.0/0\n"; print(json.dumps({"is_import": True, "conf_text": conf}))')"
EVIL_NUL_PAYLOAD="$(python3 -c 'import json; conf="[Interface]\nPrivateKey = K=\nAddress = 10.2.0.9/32\nPostU\x00p = touch /tmp/TOXICVPN_PWNED_NUL\n[Peer]\nPublicKey = P=\nAllowedIPs = 0.0.0.0/0\n"; print(json.dumps({"is_import": True, "conf_text": conf}))')"
OUT_PREF="$(PKEXEC_UID="$TEST_UID" "$HELPER" save evil-pref 2>&1 <<<"$EVIL_PREF_PAYLOAD" || true)"
OUT_NUL="$(PKEXEC_UID="$TEST_UID" "$HELPER" save evil-nul 2>&1 <<<"$EVIL_NUL_PAYLOAD" || true)"

# Kontrola pozytywna: import profilu dual-stack DNS musi przejsc i dac sie usunac
GOOD_DUAL_PAYLOAD="$(python3 -c 'import json; conf="[Interface]\nPrivateKey = K=\nAddress = 10.2.0.9/32, fd00::9/128\nDNS = 10.2.0.1, 2001:db8::1\n[Peer]\nPublicKey = P=\nAllowedIPs = 0.0.0.0/0, ::/0\n"; print(json.dumps({"is_import": True, "conf_text": conf}))')"
OUT_GOOD="$(PKEXEC_UID="$TEST_UID" "$HELPER" save good-dual-ctrl 2>&1 <<<"$GOOD_DUAL_PAYLOAD" || true)"
PKEXEC_UID="$TEST_UID" "$HELPER" delete good-dual-ctrl >/dev/null 2>&1 || true

# Sciezka adopt import z pliku na dysku
cat > /etc/wireguard/evil-adopt.conf <<'EOF'
[Interface]
PrivateKey = K=
Address = 10.2.0.9/32
# TOXICVPN-DISABLED-DNS: PostUp = touch /tmp/TOXICVPN_PWNED_ADOPT
[Peer]
PublicKey = P=
AllowedIPs = 0.0.0.0/0
EOF
chmod 600 /etc/wireguard/evil-adopt.conf
OUT_ADOPT="$(PKEXEC_UID="$TEST_UID" "$HELPER" adopt import evil-adopt 2>&1 <<<"{\"source_filename\": \"evil-adopt.conf\"}" || true)"
rm -f /etc/wireguard/evil-adopt.conf

# Sciezka restore (traversal w nazwie backupu + zlosliwa zawartosc backupu)
cp -a /var/lib/toxicvpn/manifest.json /tmp/toxicvpn-manifest-bak.json
cat > /etc/wireguard/proton-pl-102.conf.VPNbak99 <<'EOF'
[Interface]
PrivateKey = K=
Address = 10.2.0.2/32
# TOXICVPN-DISABLED-DNS: PostUp = touch /tmp/TOXICVPN_PWNED_RESTORE
[Peer]
PublicKey = P=
AllowedIPs = 0.0.0.0/0
EOF
chmod 600 /etc/wireguard/proton-pl-102.conf.VPNbak99
python3 - <<'PYEOF'
import json
from pathlib import Path
p = Path("/var/lib/toxicvpn/manifest.json")
d = json.loads(p.read_text(encoding="utf-8"))
d["entries"].append({"step_id": 998, "profile": "proton-pl-102", "backup_file": "proton-pl-102.conf.VPNbak99"})
d["entries"].append({"step_id": 999, "profile": "proton-pl-102", "backup_file": "../evil"})
p.write_text(json.dumps(d), encoding="utf-8")
PYEOF
OUT_REST_CONT="$(PKEXEC_UID="$TEST_UID" "$HELPER" restore proton-pl-102 step 998 2>&1 || true)"
OUT_REST_TRAV="$(PKEXEC_UID="$TEST_UID" "$HELPER" restore proton-pl-102 step 999 2>&1 || true)"
mv -f /tmp/toxicvpn-manifest-bak.json /var/lib/toxicvpn/manifest.json
chown "root:${TEST_USER}" /var/lib/toxicvpn/manifest.json
chmod 640 /var/lib/toxicvpn/manifest.json
rm -f /etc/wireguard/proton-pl-102.conf.VPNbak99

if python3 -c '
import json, sys
p = json.loads(sys.argv[1])
n = json.loads(sys.argv[2])
g = json.loads(sys.argv[3])
a = json.loads(sys.argv[4])
rc = json.loads(sys.argv[5])
rt = json.loads(sys.argv[6])
assert p["ok"] is False and p["error_code"] == "FORBIDDEN_DIRECTIVE", p
assert n["ok"] is False and n["error_code"] == "FORBIDDEN_DIRECTIVE", n
assert g["ok"] is True, g
assert a["ok"] is False and a["error_code"] == "FORBIDDEN_DIRECTIVE", a
assert rc["ok"] is False and rc["error_code"] == "FORBIDDEN_DIRECTIVE", rc
assert rt["ok"] is False and rt["error_code"] == "INVALID_ARGS", rt
' "$OUT_PREF" "$OUT_NUL" "$OUT_GOOD" "$OUT_ADOPT" "$OUT_REST_CONT" "$OUT_REST_TRAV" && \
   [[ ! -e /etc/wireguard/evil-pref.conf && ! -e /etc/wireguard/evil-nul.conf ]] && \
   [[ ! -e /tmp/TOXICVPN_PWNED && ! -e /tmp/TOXICVPN_PWNED_NUL && ! -e /tmp/TOXICVPN_PWNED_ADOPT && ! -e /tmp/TOXICVPN_PWNED_RESTORE ]]; then
    pass "E2E_3b_security_rejects_bypass" "odrzucono FORBIDDEN_DIRECTIVE (save prefix, NUL, adopt, restore), traversal INVALID_ARGS oraz przeszla kontrola pozytywna dual-stack"
else
    fail "E2E_3b_security_rejects_bypass" "blad walidacji E2E_3b: pref=${OUT_PREF} nul=${OUT_NUL} good=${OUT_GOOD} adopt=${OUT_ADOPT} rc=${OUT_REST_CONT} rt=${OUT_REST_TRAV}"
fi

# ------------------------------------------------------------------------------
# Blok 4: Realny up, table inet toxicvpn, rp_filter, utrata regul -> reapply
# ------------------------------------------------------------------------------
WAN_DEV="$(ip -4 route show default | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
RP_ALL_BEFORE="$(sysctl -n net.ipv4.conf.all.rp_filter)"

su - "$TEST_USER" -c "sudo -n ${HELPER} up proton-pl-102" >/dev/null
NFT_COMMENT="$(nft -j list table inet toxicvpn | python3 -c 'import json,sys; d=json.load(sys.stdin); print([x["table"]["comment"] for x in d["nftables"] if "table" in x][0])')"
RP_WG="$(sysctl -n net.ipv4.conf.proton-pl-102.rp_filter)"
RP_WAN="$(sysctl -n net.ipv4.conf.${WAN_DEV}.rp_filter)"
RP_ALL_AFTER="$(sysctl -n net.ipv4.conf.all.rp_filter)"

if grep -q "DEVTYPE=wireguard" /sys/class/net/proton-pl-102/uevent && \
   [[ "$NFT_COMMENT" == "toxicvpn:v1:profile=proton-pl-102:mode=off:ks=1:lan_block=0:ipv6_block=1" ]] && \
   [[ "$RP_WG" == "2" && "$RP_WAN" == "2" && "$RP_ALL_AFTER" == "$RP_ALL_BEFORE" ]]; then
    nft delete table inet toxicvpn
    LOSS_JSON="$(su - "$TEST_USER" -c "sudo -n ${HELPER} status")"
    if python3 -c 'import json,sys; d=json.loads(sys.argv[1])["data"]; assert d["nft_table_present"] is False and d["nft_rule_loss_detected"] is True' "$LOSS_JSON"; then
        su - "$TEST_USER" -c "sudo -n ${HELPER} reapply proton-pl-102" >/dev/null
        RECOVER_JSON="$(su - "$TEST_USER" -c "sudo -n ${HELPER} status")"
        if python3 -c 'import json,sys; d=json.loads(sys.argv[1])["data"]; assert d["nft_table_present"] is True and d["nft_rule_loss_detected"] is False' "$RECOVER_JSON"; then
            pass "E2E_4_up_rpf_loss_reapply" "up OK, rp_filter=2 bez zmiany conf.all, wykryto utrate tabeli i naprawiono przez reapply"
        else
            fail "E2E_4_up_rpf_loss_reapply" "reapply nie przywrocilo statusu tabeli: ${RECOVER_JSON}"
        fi
    else
        fail "E2E_4_up_rpf_loss_reapply" "status nie wykryl utraty regul: ${LOSS_JSON}"
    fi
else
    fail "E2E_4_up_rpf_loss_reapply" "bledny komentarz nft (${NFT_COMMENT}) lub rp_filter (${RP_WG}, ${RP_WAN}, all=${RP_ALL_AFTER})"
fi

# ------------------------------------------------------------------------------
# Blok 5: Realny switch miedzy dwoma profilami
# ------------------------------------------------------------------------------
PRIV2="$(wg genkey)"
PUB2="$(wg genkey | wg pubkey)"
CONF2="[Interface]
PrivateKey = ${PRIV2}
Address = 10.2.0.3/32
DNS = 10.2.0.1

[Peer]
PublicKey = ${PUB2}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.20:51820
"
IMP2_PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"is_import": True, "conf_text": sys.argv[1], "original_filename": "ch-01.conf", "settings": {"kill_switch": True, "block_ipv6": True, "block_lan": False, "split_mode": "off"}}))' "$CONF2")"
PKEXEC_UID="$TEST_UID" "$HELPER" save proton-ch-01 >/dev/null <<<"$IMP2_PAYLOAD"

su - "$TEST_USER" -c "sudo -n ${HELPER} switch proton-ch-01" >/dev/null
SW_COMMENT="$(nft -j list table inet toxicvpn | python3 -c 'import json,sys; d=json.load(sys.stdin); print([x["table"]["comment"] for x in d["nftables"] if "table" in x][0])')"
if [[ ! -d /sys/class/net/proton-pl-102 && -d /sys/class/net/proton-ch-01 && ! -e /run/toxicvpn/switching ]] && [[ "$SW_COMMENT" == *"profile=proton-ch-01"* ]]; then
    pass "E2E_5_switch_profiles" "switch proton-pl-102 -> proton-ch-01 OK, switching posprzatany"
else
    fail "E2E_5_switch_profiles" "niepoprawny stan po switch (${SW_COMMENT})"
fi

# ------------------------------------------------------------------------------
# Blok 6: Split Tunneling (exclude, only_in_tunnel), conf_text=null, wg-split-run
# ------------------------------------------------------------------------------
EX_PAYLOAD='{"is_import": false, "conf_text": null, "reapply_if_active": true, "settings": {"split_mode": "exclude", "fallback_dns": "1.1.1.1"}}'
EX_OUT="$(PKEXEC_UID="$TEST_UID" "$HELPER" save proton-ch-01 <<<"$EX_PAYLOAD")" || { echo "EX_SAVE_ERR: $EX_OUT"; exit 1; }

NFT_EX="$(nft list table inet toxicvpn)"
if ip -4 rule show | grep -q "0x100" && ip -6 rule show | grep -q "0x100" && \
   grep -q "skgid" <<<"$NFT_EX" && grep -q "dnat ip to" <<<"$NFT_EX" && grep -q 'oifname != "lo" oifname != "proton-ch-01" masquerade' <<<"$NFT_EX"; then
    ONLY_PAYLOAD='{"is_import": false, "conf_text": null, "reapply_if_active": true, "settings": {"split_mode": "only_in_tunnel"}}'
    ONLY_OUT="$(PKEXEC_UID="$TEST_UID" "$HELPER" save proton-ch-01 <<<"$ONLY_PAYLOAD")" || { echo "ONLY_SAVE_ERR: $ONLY_OUT"; exit 1; }

    RT_51825="$(ip -4 route show table 51825)"
    R4_SHOW="$(ip -4 rule show)"
    if grep -q "^Table = off" /etc/wireguard/proton-ch-01.conf && \
       grep -q "^# TOXICVPN-DISABLED-DNS: DNS =" /etc/wireguard/proton-ch-01.conf && \
       grep -q "default dev proton-ch-01" <<<"$RT_51825" && \
       grep -q "blackhole default" <<<"$RT_51825" && \
       grep -q "^85:" <<<"$R4_SHOW" && grep -q "^90:" <<<"$R4_SHOW" && grep -q "^100:" <<<"$R4_SHOW"; then
        GRP_OUT="$(su - "$TEST_USER" -c "${APP_DST}/bin/wg-split-run --expect-mode only_in_tunnel -- id -gn")"
        # Weryfikacja /run/toxicvpn/status.json bez sudoers (po convenient off)
        PKEXEC_UID="$TEST_UID" "$HELPER" convenient off >/dev/null
        GRP_NO_SUDO="$(su - "$TEST_USER" -c "${APP_DST}/bin/wg-split-run --expect-mode only_in_tunnel -- id -gn")"
        set +e
        su - "$TEST_USER" -c "${APP_DST}/bin/wg-split-run --expect-mode exclude -- id -gn" >/dev/null 2>&1
        RC_EXPECT_MISMATCH=$?
        set -e
        PKEXEC_UID="$TEST_UID" "$HELPER" convenient on >/dev/null

        su - "$TEST_USER" -c "sudo -n ${HELPER} down proton-ch-01" >/dev/null
        set +e
        su - "$TEST_USER" -c "${APP_DST}/bin/wg-split-run --require-vpn -- id -gn" >/dev/null 2>&1
        RC_BLOCKED=$?
        set -e
        GRP_ALLOW="$(su - "$TEST_USER" -c "${APP_DST}/bin/wg-split-run --allow-without-vpn -- id -gn")"
        if [[ "$GRP_OUT" == "wg-split" && "$GRP_NO_SUDO" == "wg-split" && "$RC_EXPECT_MISMATCH" -eq 77 && "$RC_BLOCKED" -eq 77 && "$GRP_ALLOW" == "wg-split" ]] && \
           ! nft list table inet toxicvpn >/dev/null 2>&1 && \
           ! ip -4 rule show | grep -q "0x100" && \
           [[ -z "$(ip -4 route show table 51825)" && ! -e /run/toxicvpn/status.json ]]; then
            pass "E2E_6_split_and_wg_split_run" "exclude + only_in_tunnel + status.json bez sudoers + --expect-mode (0/0/77/77/0) + down cleanup OK"
        else
            fail "E2E_6_split_and_wg_split_run" "blad wg-split-run lub sprzatania down (out=${GRP_OUT}, rc=${RC_BLOCKED}, allow=${GRP_ALLOW})"
        fi
    else
        fail "E2E_6_split_and_wg_split_run" "brak oczekiwanych tras/regul only_in_tunnel"
    fi
else
    fail "E2E_6_split_and_wg_split_run" "brak oczekiwanych regul exclude"
fi

# ------------------------------------------------------------------------------
# Blok 7: autostart (maks. 1), restore (back 1/2, original), ip link del + emergency-reset
# ------------------------------------------------------------------------------
PKEXEC_UID="$TEST_UID" "$HELPER" autostart proton-pl-102 on >/dev/null
PKEXEC_UID="$TEST_UID" "$HELPER" autostart proton-ch-01 on >/dev/null
AUTO_PL="$(systemctl is-enabled wg-quick@proton-pl-102 2>/dev/null || true)"
AUTO_CH="$(systemctl is-enabled wg-quick@proton-ch-01 2>/dev/null || true)"
PKEXEC_UID="$TEST_UID" "$HELPER" autostart proton-ch-01 off >/dev/null

PKEXEC_UID="$TEST_UID" "$HELPER" restore proton-ch-01 back 1 >/dev/null
PKEXEC_UID="$TEST_UID" "$HELPER" restore proton-ch-01 back 2 >/dev/null
PKEXEC_UID="$TEST_UID" "$HELPER" restore proton-ch-01 original >/dev/null

REST_SPLIT="$(python3 -c 'import json; print(json.load(open("/var/lib/toxicvpn/profiles/proton-ch-01.json"))["split_mode"])')"
su - "$TEST_USER" -c "sudo -n ${HELPER} up proton-ch-01" >/dev/null
ip link del proton-ch-01
"$HELPER" emergency-reset >/dev/null

if [[ "$AUTO_PL" != "enabled" && "$AUTO_CH" == "enabled" && "$REST_SPLIT" == "off" ]] && \
   ! grep -q "^Table = off" /etc/wireguard/proton-ch-01.conf && \
   grep -q "^DNS = 10.2.0.1" /etc/wireguard/proton-ch-01.conf && \
   ! nft list table inet toxicvpn >/dev/null 2>&1 && \
   ! ip -4 rule show | grep -q "0x100" && \
   [[ -z "$(ip -4 route show table 51825)" && ! -e /run/toxicvpn/switching ]]; then
    pass "E2E_7_autostart_restore_emergency" "autostart (max 1), restore back 1/2/original oraz emergency-reset po ip link del OK"
else
    fail "E2E_7_autostart_restore_emergency" "blad autostart/restore/emergency-reset (AUTO_PL=${AUTO_PL}, AUTO_CH=${AUTO_CH}, split=${REST_SPLIT})"
fi

# ------------------------------------------------------------------------------
# Blok 8: Zywy smoke-test GTK3 MainWindow + CSS + SVG + run_diagnostics pod xvfb-run
# ------------------------------------------------------------------------------
if su - "$TEST_USER" -c "xvfb-run -a /usr/bin/python3 - <<'PYEOF'
import sys
from pathlib import Path
sys.path.insert(0, '${APP_DST}')
import gi
gi.require_version('Gtk', '3.0')
gi.require_version('Gdk', '3.0')
from gi.repository import Gdk, Gtk
from core import system_probe
from ui.main_window import MainWindow

app_dir = Path('${APP_DST}')
prov = Gtk.CssProvider()
prov.load_from_path(str(app_dir / 'assets' / 'style.css'))
screen = Gdk.Screen.get_default()
if screen is not None:
    Gtk.StyleContext.add_provider_for_screen(screen, prov, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

app = Gtk.Application(application_id='org.toxicecho.toxicvpn.e2e')
app.register(None)
win = MainWindow(app, app_dir)
win.set_icon_from_file(str(app_dir / 'assets' / 'toxicvpn.svg'))
diag = system_probe.run_diagnostics(app_dir)
assert 'helper' in diag
for _ in range(5):
    while Gtk.events_pending():
        Gtk.main_iteration_do(False)
win.destroy()
print('GTK3_XVFB_OK')
PYEOF
" | grep -q "GTK3_XVFB_OK"; then
    pass "E2E_8_gtk3_xvfb_smoke" "MainWindow + style.css + toxicvpn.svg + run_diagnostics pod xvfb-run OK"
else
    fail "E2E_8_gtk3_xvfb_smoke" "blad inicjalizacji GTK3 pod xvfb-run"
fi

# ------------------------------------------------------------------------------
# Blok 9: Pelna deinstalacja i weryfikacja czystosci systemu
# ------------------------------------------------------------------------------
PKEXEC_UID="$TEST_UID" "$HELPER" convenient off >/dev/null
PKEXEC_UID="$TEST_UID" "$HELPER" delete proton-pl-102 purge >/dev/null
PKEXEC_UID="$TEST_UID" "$HELPER" delete proton-ch-01 purge >/dev/null
rm -f "$HELPER" "$POLICY" /etc/sudoers.d/toxicvpn
rm -rf /var/lib/toxicvpn /run/toxicvpn
gpasswd -d "$TEST_USER" wg-split >/dev/null 2>&1 || true
groupdel wg-split >/dev/null 2>&1 || true
CLEANED_UP=1

if [[ ! -e "$HELPER" && ! -e "$POLICY" && ! -e /var/lib/toxicvpn && ! -e /run/toxicvpn && ! -e /etc/sudoers.d/toxicvpn ]] && \
   ! getent group wg-split >/dev/null 2>&1 && \
   ! nft list table inet toxicvpn >/dev/null 2>&1 && \
   ! ip -4 rule show | grep -q "0x100"; then
    pass "E2E_9_full_uninstall_clean" "pelna deinstalacja i czystosc systemu potwierdzona"
else
    fail "E2E_9_full_uninstall_clean" "pozostaly artefakty po deinstalacji"
fi

echo ""
echo "=== PODSUMOWANIE E2E VM ==="
echo "PASS=${PASS_COUNT} FAIL=${FAIL_COUNT}"
if [[ "$FAIL_COUNT" -ne 0 ]]; then
    exit 1
fi
exit 0
