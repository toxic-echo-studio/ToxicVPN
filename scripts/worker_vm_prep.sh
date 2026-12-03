#!/usr/bin/env bash
# ==============================================================================
# toxicvpn - Helper do rootless QEMU/KVM VM Debian 13 na Worker1 (konto agent)
# Siec wylacznie user-mode NAT (zgodnosc z firewallem IP-MAC w LAN).
#
# Podkomendy:
#   init [sciezka_do_bazowego.qcow2]  - pobiera/kopiuje obraz, tworzy overlay i seed.iso
#   start                             - uruchamia VM w tle (KVM + user-mode NAT)
#   stop                              - zatrzymuje VM (SIGTERM -> SIGKILL fallback)
#   ssh [komenda...]                  - laczy sie po SSH na 127.0.0.1:2222
#   console                           - podpina do konsoli szeregowej VM
#   snapshot-reset                    - odtwarza czysty overlay qcow2 z backing image
# ==============================================================================
set -euo pipefail

VM_DIR="${VM_DIR:-/var/cache/worker/vm/toxicvpn-deb13}"
BASE_IMG="${VM_DIR}/debian-13-genericcloud-amd64.qcow2"
OVERLAY_IMG="${VM_DIR}/overlay.qcow2"
SEED_ISO="${VM_DIR}/seed.iso"
USER_DATA="${VM_DIR}/user-data"
META_DATA="${VM_DIR}/meta-data"
VM_SSH_KEY="${VM_SSH_KEY:-${VM_DIR}/vm_id_ed25519}"

RUNTIME_DIR="${RUNTIME_DIR:-${XDG_RUNTIME_DIR:-${VM_DIR}/run}/toxicvpn-vm}"
CONSOLE_SOCK="${RUNTIME_DIR}/toxicvpn-vm.sock"
PID_FILE="${RUNTIME_DIR}/toxicvpn-vm.pid"
LOG_FILE="${RUNTIME_DIR}/toxicvpn-vm.log"

DEBIAN_CLOUD_URL="${DEBIAN_CLOUD_URL:-https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2}"
SKIP_SHA512_VERIFY="${SKIP_SHA512_VERIFY:-0}"
SKIP_GPG_VERIFY="${SKIP_GPG_VERIFY:-0}"
DEBIAN_CLOUD_KEYRING="${DEBIAN_CLOUD_KEYRING:-/usr/share/keyrings/debian-cloud-images.gpg}"
WARP_PROXY="${WARP_PROXY:-socks5h://127.0.0.1:40000}"

VM_USER="${VM_USER:-root}"
VM_SSH_PORT="${VM_SSH_PORT:-2222}"
VM_RAM_MB="${VM_RAM_MB:-2048}"
VM_CPUS="${VM_CPUS:-2}"
VM_DISK_SIZE="${VM_DISK_SIZE:-12G}"
ENABLE_VNC="${ENABLE_VNC:-0}"
SSH_PUBKEY="${SSH_PUBKEY:-}"

usage() {
    cat <<EOF
Uzycie: $(basename "$0") <podkomenda> [argumenty]

Podkomendy:
  init [lokalny_obraz.qcow2]  Przygotowuje obraz bazowy, overlay qcow2 i seed.iso
  start                       Uruchamia VM Debian 13 (KVM, user-mode NAT, 127.0.0.1:${VM_SSH_PORT})
  stop                        Zatrzymuje dzialajaca VM
  ssh [komenda...]            Laczy sie przez SSH jako ${VM_USER}@127.0.0.1:${VM_SSH_PORT}
  console                     Podpina do konsoli szeregowej (${CONSOLE_SOCK})
  snapshot-reset              Resetuje overlay.qcow2 do czystego stanu z obrazu bazowego

Zmienne srodowiskowe:
  VM_DIR        Katalog roboczy VM (domyslnie: ${VM_DIR})
  ENABLE_VNC    1 = wlacz VNC na 127.0.0.1:1 (domyslnie: 0)
  WARP_PROXY    Proxy SOCKS5 do pobrania obrazu (domyslnie: ${WARP_PROXY}; puste = bez proxy)
  SSH_PUBKEY    Sciezka do klucza publicznego SSH (domyslnie: automatyczne wykrycie z ~/.ssh/*.pub)
EOF
}

require_cmd() {
    local cmd="$1"
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "BLAD: Brak wymaganego polecenia '${cmd}' w PATH." >&2
        echo "Zainstaluj pakiety na hoscie: qemu-system-x86 qemu-utils cloud-image-utils" >&2
        exit 1
    fi
}

is_running() {
    if [[ -f "$PID_FILE" ]]; then
        local pid
        pid="$(cat "$PID_FILE" 2>/dev/null || true)"
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

ensure_ssh_keypair() {
    if [[ -n "$SSH_PUBKEY" && -r "$SSH_PUBKEY" ]]; then
        echo "$SSH_PUBKEY"
        return 0
    fi
    if [[ ! -f "$VM_SSH_KEY" || ! -f "${VM_SSH_KEY}.pub" ]]; then
        require_cmd ssh-keygen
        rm -f "$VM_SSH_KEY" "${VM_SSH_KEY}.pub"
        ssh-keygen -q -t ed25519 -N "" -C "worker1-toxicvpn-vm" -f "$VM_SSH_KEY"
        chmod 600 "$VM_SSH_KEY"
    fi
    echo "${VM_SSH_KEY}.pub"
}

create_overlay() {
    if [[ ! -f "$BASE_IMG" ]]; then
        echo "BLAD: Brak obrazu bazowego ${BASE_IMG}. Uruchom najpierw: $(basename "$0") init" >&2
        exit 1
    fi
    rm -f "$OVERLAY_IMG"
    qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMG" "$OVERLAY_IMG" "$VM_DISK_SIZE"
}

ensure_runtime_dir() {
    case "$RUNTIME_DIR" in
        /|/tmp|/var/tmp|/run|/dev/shm)
            echo "BLAD: RUNTIME_DIR nie moze wskazywac bezposrednio na katalog wspoldzielony (${RUNTIME_DIR}). Uzyj podkatalogu." >&2
            exit 1
            ;;
    esac
    mkdir -p "$RUNTIME_DIR"
    chmod 700 "$RUNTIME_DIR"
}

cmd_init() {
    local local_img="${1:-}"
    require_cmd qemu-img
    require_cmd cloud-localds

    mkdir -p "$VM_DIR"
    ensure_runtime_dir

    if [[ -n "$local_img" ]]; then
        if [[ ! -r "$local_img" ]]; then
            echo "BLAD: Nie mozna odczytac lokalnego obrazu: ${local_img}" >&2
            exit 1
        fi
        cp -f "$local_img" "$BASE_IMG"
        echo "Skopiowano lokalny obraz bazowy do ${BASE_IMG}."
    elif [[ ! -f "$BASE_IMG" ]]; then
        require_cmd curl
        echo "Pobieranie obrazu Debian 13 genericcloud do ${BASE_IMG}..."
        local -a curl_args=(-fL --retry 3)
        if [[ -n "$WARP_PROXY" ]]; then
            curl_args+=(--proxy "$WARP_PROXY")
        fi
        curl "${curl_args[@]}" -o "${BASE_IMG}.part" "$DEBIAN_CLOUD_URL"
        if [[ "$SKIP_SHA512_VERIFY" != "1" ]]; then
            local base_url img_name sums_file sums_sig expected_sha actual_sha
            base_url="${DEBIAN_CLOUD_URL%/*}"
            img_name="$(basename "$DEBIAN_CLOUD_URL")"
            sums_file="${VM_DIR}/SHA512SUMS"
            sums_sig="${VM_DIR}/SHA512SUMS.sign"
            curl "${curl_args[@]}" -o "$sums_file" "${base_url}/SHA512SUMS"
            if [[ "$SKIP_GPG_VERIFY" != "1" ]]; then
                if curl "${curl_args[@]}" -o "$sums_sig" "${base_url}/SHA512SUMS.sign"; then
                    if command -v gpgv >/dev/null 2>&1 && [[ -r "$DEBIAN_CLOUD_KEYRING" ]]; then
                        if ! gpgv --keyring "$DEBIAN_CLOUD_KEYRING" "$sums_sig" "$sums_file"; then
                            echo "BLAD: Niepoprawny podpis GPG pliku SHA512SUMS!" >&2
                            rm -f "${BASE_IMG}.part"
                            exit 1
                        fi
                        echo "Zweryfikowano podpis GPG pliku SHA512SUMS (${DEBIAN_CLOUD_KEYRING})."
                    else
                        echo "UWAGA: Pominieto weryfikacje podpisu SHA512SUMS.sign (brak gpgv lub keyringu ${DEBIAN_CLOUD_KEYRING})." >&2
                    fi
                else
                    echo "UWAGA: Nie udalo sie pobrac SHA512SUMS.sign; weryfikacja ograniczona do SHA512SUMS." >&2
                fi
            fi
            expected_sha="$(awk -v f="$img_name" '$2 == f || $2 == ("*" f) {print $1; exit}' "$sums_file")"
            if [[ -z "$expected_sha" ]]; then
                echo "BLAD: Nie znaleziono sumy SHA512 dla ${img_name} w ${base_url}/SHA512SUMS." >&2
                rm -f "${BASE_IMG}.part"
                exit 1
            fi
            actual_sha="$(sha512sum "${BASE_IMG}.part" | awk '{print $1}')"
            if [[ "$expected_sha" != "$actual_sha" ]]; then
                echo "BLAD: Niezgodna suma SHA512 pobranego obrazu!" >&2
                rm -f "${BASE_IMG}.part"
                exit 1
            fi
            echo "Zweryfikowano sume SHA512 obrazu (${img_name})."
        fi
        mv -f "${BASE_IMG}.part" "$BASE_IMG"
        echo "Pobrano obraz bazowy: ${BASE_IMG}."
    else
        echo "Obraz bazowy juz istnieje: ${BASE_IMG}."
    fi

    local pubkey_file pubkey_line
    pubkey_file="$(ensure_ssh_keypair)"
    pubkey_line="$(head -n 1 "$pubkey_file")"

    cat > "$USER_DATA" <<EOF
#cloud-config
hostname: toxicvpn-deb13
manage_etc_hosts: true
disable_root: false
ssh_authorized_keys:
  - ${pubkey_line}
users:
  - name: root
    ssh_authorized_keys:
      - ${pubkey_line}
  - name: debian
    groups: sudo
    shell: /bin/bash
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    ssh_authorized_keys:
      - ${pubkey_line}
package_update: false
write_files:
  - path: /etc/toxicvpn-test-vm
    permissions: "0644"
    content: |
      toxicvpn-e2e-test-vm=1
EOF

    cat > "$META_DATA" <<EOF
instance-id: toxicvpn-deb13-01
local-hostname: toxicvpn-deb13
EOF

    cloud-localds "$SEED_ISO" "$USER_DATA" "$META_DATA"
    create_overlay

    echo "Inicjalizacja zakonczona:"
    echo "  Obraz bazowy : ${BASE_IMG}"
    echo "  Overlay      : ${OVERLAY_IMG}"
    echo "  Cloud-init   : ${SEED_ISO}"
}

cmd_start() {
    require_cmd qemu-system-x86_64
    ensure_runtime_dir

    if is_running; then
        echo "VM juz dziala (PID $(cat "$PID_FILE"))."
        return 0
    fi

    if [[ ! -f "$OVERLAY_IMG" || ! -f "$SEED_ISO" ]]; then
        echo "BLAD: Brak overlay.qcow2 lub seed.iso w ${VM_DIR}. Uruchom najpierw: $(basename "$0") init" >&2
        exit 1
    fi

    if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
        echo "BLAD: Brak dostepu RW do /dev/kvm. Dodaj uzytkownika do grupy 'kvm' na hoscie." >&2
        exit 1
    fi

    rm -f "$CONSOLE_SOCK"

    local -a qemu_args=(
        -name "toxicvpn-deb13"
        -enable-kvm
        -cpu host
        -smp "$VM_CPUS"
        -m "$VM_RAM_MB"
        -drive "file=${OVERLAY_IMG},format=qcow2,if=virtio"
        -drive "file=${SEED_ISO},format=raw,if=virtio,readonly=on"
        -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:${VM_SSH_PORT}-:22"
        -serial "unix:${CONSOLE_SOCK},server=on,wait=off"
        -pidfile "$PID_FILE"
        -daemonize
    )

    if [[ "$ENABLE_VNC" == "1" ]]; then
        qemu_args+=(-vnc "127.0.0.1:1")
    else
        qemu_args+=(-display none)
    fi

    qemu-system-x86_64 "${qemu_args[@]}" 2>>"$LOG_FILE"
    echo "VM uruchomiona (PID $(cat "$PID_FILE"))."
    echo "  SSH     : ssh -p ${VM_SSH_PORT} ${VM_USER}@127.0.0.1"
    echo "  Konsola : ${CONSOLE_SOCK}"
    if [[ "$ENABLE_VNC" == "1" ]]; then
        echo "  VNC     : 127.0.0.1:5901 (display :1)"
    fi
}

cmd_stop() {
    if ! is_running; then
        echo "VM nie jest uruchomiona."
        rm -f "$PID_FILE" "$CONSOLE_SOCK"
        return 0
    fi

    local pid
    pid="$(cat "$PID_FILE")"
    echo "Zatrzymywanie VM (PID ${pid})..."
    kill -TERM "$pid" 2>/dev/null || true

    local waited=0
    while kill -0 "$pid" 2>/dev/null && [[ "$waited" -lt 15 ]]; do
        sleep 1
        waited=$((waited + 1))
    done

    if kill -0 "$pid" 2>/dev/null; then
        echo "Wymuszanie zatrzymania VM (SIGKILL)..."
        kill -KILL "$pid" 2>/dev/null || true
    fi

    rm -f "$PID_FILE" "$CONSOLE_SOCK"
    echo "VM zatrzymana."
}

cmd_ssh() {
    require_cmd ssh
    local -a ssh_opts=(
        -o StrictHostKeyChecking=no
        -o UserKnownHostsFile=/dev/null
        -o LogLevel=ERROR
        -p "$VM_SSH_PORT"
    )
    if [[ -r "$VM_SSH_KEY" ]]; then
        ssh_opts+=(-i "$VM_SSH_KEY")
    fi
    exec ssh "${ssh_opts[@]}" "${VM_USER}@127.0.0.1" "$@"
}

cmd_console() {
    if [[ ! -S "$CONSOLE_SOCK" ]]; then
        echo "BLAD: Brak socketu konsoli ${CONSOLE_SOCK}. Czy VM dziala?" >&2
        exit 1
    fi
    if command -v socat >/dev/null 2>&1; then
        echo "Laczenie z konsola szeregowa (wyjscie: Ctrl+])..."
        exec socat -,raw,echo=0,escape=0x1d "UNIX-CONNECT:${CONSOLE_SOCK}"
    elif command -v nc >/dev/null 2>&1; then
        echo "Laczenie z konsola szeregowa przez nc (wyjscie: Ctrl+C)..."
        exec nc -U "$CONSOLE_SOCK"
    else
        echo "BLAD: Zainstaluj 'socat' lub 'netcat-openbsd' aby podlaczyc sie do ${CONSOLE_SOCK}." >&2
        exit 1
    fi
}

cmd_snapshot_reset() {
    require_cmd qemu-img
    if is_running; then
        cmd_stop
    fi
    create_overlay
    echo "Zresetowano overlay ${OVERLAY_IMG} do czystego stanu z obrazu bazowego."
}

main() {
    local subcmd="${1:-}"
    if [[ -z "$subcmd" ]]; then
        usage
        exit 1
    fi
    shift

    case "$subcmd" in
        init) cmd_init "$@" ;;
        start) cmd_start ;;
        stop) cmd_stop ;;
        ssh) cmd_ssh "$@" ;;
        console) cmd_console ;;
        snapshot-reset) cmd_snapshot_reset ;;
        -h|--help|help) usage ;;
        *)
            echo "BLAD: Nieznana podkomenda '${subcmd}'." >&2
            usage >&2
            exit 1
            ;;
    esac
}

main "$@"
