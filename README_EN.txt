================================================================================
ToxicVPN - Technical Documentation (EN)
Author: Toxic Echo studio (https://toxic-echo.studio)
Target platform: Debian 13 (trixie) / XFCE (Python 3 + GTK 3)
================================================================================

1. OVERVIEW AND ARCHITECTURE
----------------------------
ToxicVPN is a stateless desktop
application for managing WireGuard VPN tunnels on Linux. Instead of running a
custom networking daemon, it orchestrates native Linux networking primitives:
  - wg-quick and systemd (wg-quick@<profile>.service)
  - nftables (firewall table: table inet toxicvpn)
  - policy routing (ip rule / routing table 51825)
  - system groups (wg-split + sg) for per-process Split Tunneling

Live kernel reads (wg, nft -j, /sys/class/net/, systemctl, ip rule) and
non-secret profile metadata in /var/lib/toxicvpn/ serve as the single source of
truth.

Project directory layout:
  toxicvpn.py                - GTK3 application entry point (org.toxicecho.toxicvpn)
  core/
    constants.py             - frozen constants (fwmark, paths, regexes, limits)
    conf_parser.py           - lossless .conf parser and managed-block generator
    desktop_gen.py           - XFCE Menu / Desktop shortcuts and wg-split-*.desktop
    i18n.py                  - PL/EN i18n engine (stdlib, ~/.config/toxicvpn/ui.json)
    runner.py                - toxicvpn-helper transport (direct / sudo -n / pkexec)
    system_probe.py          - non-root system probing and diagnostics
    validator.py             - validation for profile names, IPv4, MTU, keepalive
  ui/
    main_window.py           - main window, telemetry, banners, Menu and tabs
    profile_editor.py        - profile settings, Raw .conf Editor, Adopt dialog
    split_tunnel_view.py     - Split Tunneling modes, launcher, .desktop generator
    diagnostics_view.py      - environment checks, convenient mode, copyable commands
    backup_dialog.py         - backup timeline viewer from manifest.json
    about_dialog.py          - About dialog (ToxicVPN / Toxic Echo studio)
    helpers.py               - pure UI formatting and action-state logic
  locales/                   - translation catalog (313 keys)
    pl.json                  - Polish translation catalog
    en.json                  - English translation catalog
  assets/
    style.css                - dark GTK3 theme for XFCE
    toxicvpn-logo.png        - application icon and logo (96x96 RGBA)
    toxicvpn.svg             - fallback SVG icon
  bin/
    wg-split-run             - unprivileged wrapper running apps in wg-split group
  install/
    toxicvpn-helper          - single-file root backend (/usr/libexec/toxicvpn-helper)
    org.toxicecho.toxicvpn.helper.policy - Polkit policy (/usr/share/polkit-1/actions/)
  debian/                    - Debian packaging metadata and scripts (toxicvpn)
  packaging/                 - system toxicvpn.desktop file for .deb package
  scripts/
    stage0_probe.sh          - Stage 0 capability probe (nftables/iproute2)
    worker_vm_prep.sh        - Debian 13 test VM setup and lifecycle script
    e2e_vm_test.sh           - automated E2E test suite inside the VM
  tests/                     - unit, helper security, i18n, and UI smoke tests
  docs/                      - SPEC_v5.1.md, CONTRACTS.md, and stage reports


2. SECURITY MODEL AND THREAT BOUNDARIES
---------------------------------------
- Private key isolation:
  WireGuard .conf files containing PrivateKey and PresharedKey stay exclusively
  in /etc/wireguard/ (root:root, 0700/0600). They are never written to
  /var/lib/toxicvpn/ and never printed to helper stdout.
- Zero package management:
  Neither the GUI nor toxicvpn-helper ever invokes apt or dpkg. The Diagnostics
  tab only reports missing packages and renders copyable commands.
- Privilege separation (Polkit vs optional sudoers convenient mode):
  By default, every privileged operation requires Polkit (pkexec) using
  auth_admin (without _keep), so when convenient mode is disabled every
  up, down, switch, and reapply action prompts for the administrator password.
  Optional convenient mode (/etc/sudoers.d/toxicvpn) allows passwordless sudo -n
  only for: status, up, down, switch, reapply.
  Note: when convenient mode is enabled, any process under your user account
  (including a browser running inside wg-split) can toggle the VPN tunnel.
  File-modifying and admin commands (save, adopt, delete, restore, autostart,
  convenient, emergency-reset) ALWAYS require Polkit.
- Session Kill Switch (table inet toxicvpn):
  Protects against leaks while a VPN session is active and during atomic
  profile switching (switch). It is not a permanent boot-time firewall when the
  VPN is turned off.
- IPv6, LAN and forward leak protection:
  - block_ipv6: drops IPv6 leaks (NDP/MLD drop + admin-prohibited).
  - block_ipv6_global: in only_in_tunnel mode blocks IPv6 outside wg-split too.
  - block_lan: blocks RFC1918/link-local/multicast (10.0.0.0/8, 172.16.0.0/12,
    192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32) for
    tunneled traffic (excludes CGNAT 100.64.0.0/10, kept in CGNAT_NETS).
  - block_forward: optional forwarded traffic block (hook forward, e.g.
    Docker, VMs, hotspot) outside the tunnel during active VPN and switching.
  - rp_filter=2 (loose): temporarily applied during active sessions only on the
    tunnel and WAN interfaces.
- Native Split Tunneling limitations (GID wg-split):
  1. Single-instance browsers (Firefox/Chromium) launched outside wg-split will
     attach new launches to the existing process. Use a separate browser profile
     (supported directly by the .desktop shortcut generator).
  2. D-Bus / XDG Desktop Portal and systemd --user services do not inherit the
     wg-split group.
  3. Flatpak / Snap sandboxes may ignore the host session GID.
  4. Files newly created by apps in wg-split receive the wg-split group.
  5. Socketless kernel packets (RST/ICMP) have no skgid and bypass route_out.
  6. After WAN interface changes (Wi-Fi <-> Ethernet roaming), click "Refresh
     rules (reapply)".
- Local DNS stub (127.0.0.53 / 127.0.0.1):
  Split DNS (nat_out on port 53) requires a direct router or tunnel DNS. Local
  stubs in /etc/resolv.conf are detected and reported in Diagnostics.
- Multi-user warning:
  Designed for single-user workstations. If the user's primary group is the
  shared "users" group, Diagnostics shows a warning (other local users could
  read /var/lib/toxicvpn/).


3. SYSTEM REQUIREMENTS AND INSTALLATION
---------------------------------------
Installing from a release .deb package (Debian 13):
  sudo apt install ./toxicvpn_0.3.2_all.deb

Required packages on Debian 13 (trixie) / XFCE (manual source setup):
  sudo apt update && sudo apt install -y \
    wireguard-tools nftables openresolv iproute2 \
    python3-gi gir1.2-gtk-3.0 polkitd pkexec mate-polkit

Debian 13 notes:
  - The official Polkit agent for XFCE is mate-polkit (process name:
    /usr/libexec/polkit-mate-authentication-agent-1).
  - nft and resolvconf are installed under /usr/sbin/; system_probe and the
    helper automatically include /usr/local/sbin:/usr/sbin:/sbin in PATH.

One-time Bootstrap (from the ToxicVPN/ project root):
  1. Install root backend and Polkit policy:
     sudo install -o root -g root -m 0755 install/toxicvpn-helper /usr/libexec/toxicvpn-helper
     sudo install -o root -g root -m 0644 install/org.toxicecho.toxicvpn.helper.policy /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy
  2. Create non-secret metadata directory:
     sudo install -d -o root -g "$(id -gn)" -m 0750 /var/lib/toxicvpn /var/lib/toxicvpn/profiles
  3. Optional Split Tunneling group setup:
     sudo groupadd -f wg-split
     sudo usermod -aG wg-split "$USER"

Important: After adding your user to wg-split, log out and log back in to your
XFCE session so the group becomes active in os.getgroups().

Updating helper and Polkit policy:
  sudo install -o root -g root -m 0755 install/toxicvpn-helper /usr/libexec/toxicvpn-helper
  sudo install -o root -g root -m 0644 install/org.toxicecho.toxicvpn.helper.policy /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy

Launching the application (with system Python 3 having python3-gi):
  /usr/bin/python3 /path/to/ToxicVPN/toxicvpn.py

Application shortcuts (XFCE Menu and Desktop):
  Available from "Menu v" in the main window and in the "Diagnostics & Install"
  tab. Writes toxicvpn.desktop (0644 in ~/.local/share/applications/ and 0755
  with metadata::xfce-exe-checksum on Desktop).


4. GRAPHICAL USER INTERFACE (GUI)
---------------------------------
Top status card:
  - Profile selector, profile kind badge (full-tunnel / custom), status pill
    (DISCONNECTED / CONNECTED / RULES LOST).
  - Buttons: Connect VPN / Disconnect VPN / Switch profile, Refresh rules
    (reapply), Check status (root), and "Menu v".
  - RX/TX telemetry (non-root read from /sys/class/net/) and nftables flag
    badges (KS, IPv6, LAN, Split) parsed from the table inet toxicvpn comment.
  - Expandable "Connection details" (Endpoint, handshake age, Public Key -
    wrapped and selectable).
  - Red alarm banner if table inet toxicvpn disappears while a tunnel is active.

Application menu ("Menu v"):
  - Add/remove XFCE Menu and Desktop shortcuts.
  - Interface language selector: Auto (system), Polski, English. Saved to
    ~/.config/toxicvpn/ui.json; displays a "Restart now" banner (restarts via
    os.execv).
  - "About" dialog with logo, ToxicVPN title, version, revision date, and link to
    https://toxic-echo.studio.

Four tabs:
  1. Profile settings:
     - Import .conf (Proton VPN configs with ::/0 and long names like
       wg-PL-FREE-102.conf are shortened to <= 15 chars, e.g. proton-pl-102,
       preserving Address/AllowedIPs).
     - Adopt existing profiles from /etc/wireguard/ (original file preserved as
       an immutable .VPNbak0 backup).
     - Backups / Rollback: inspect manifest.json timeline, undo 1 or 2 steps,
       restore a selected step or original .VPNbak0.
     - Delete profile: Archive (moves to .toxicvpn-archive/) or Purge.
     - Toggles: Autostart (max 1 profile), Kill Switch, Block LAN, Block IPv6,
       Global IPv6 block, Block forwarded traffic (hook forward), DNS mode
       (Tunnel / Custom IPv4 / System), MTU (1280..1500), PersistentKeepalive
       (0..65535).
  2. Split Tunneling:
     - Modes: off (all traffic via tunnel), exclude (wg-split bypasses via WAN,
       optional Fallback DNS), only_in_tunnel (only wg-split uses VPN).
     - Custom profiles (multi-peer or missing 0.0.0.0/0) have Split Tunneling
       locked.
     - Quick launcher and ~/.local/share/applications/wg-split-*.desktop
       generator (with separate browser profile option and explicit gating flag --expect-mode <exclude|only_in_tunnel>).
  3. Raw .conf Editor:
     - Live-validated user section editor paired with a read-only preview of
       the managed block (# --- BEGIN TOXICVPN MANAGED --- ... # --- END TOXICVPN MANAGED ---).
  4. Diagnostics & Install:
     - Checks: toxicvpn-helper (API v1), Polkit policy, running Polkit agent,
       binaries (wg, wg-quick, nft, resolvconf, pkexec, sg), python3-gi/Gtk 3.0,
       primary group, wg-split group, local DNS stub.
     - Convenient mode (sudoers) toggle with security warning.
     - XFCE Menu / Desktop shortcut controls and copyable admin command blocks
       (apt, bootstrap, update_helper, emergency_reset, uninstall).


5. CLI REFERENCE AND NETWORK CONSTANTS
--------------------------------------
Frozen constants (core/constants.py and docs/CONTRACTS.md):
  - HELPER_API_VERSION = 1
  - HELPER_PATH = /usr/libexec/toxicvpn-helper
  - POLICY_PATH = /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy
  - FWMARK_WG_QUICK = 0xca6c
  - FWMARK_SPLIT = 0x100
  - SPLIT_ROUTE_TABLE = 51825
  - Profile name regex: ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$ (forbidden: all,
    default, lo, tunl0, sit0, gre0, gretap0, erspan0)
  - Forbidden user .conf directives: PreUp, PostUp, PreDown, PostDown,
    SaveConfig, Table, FwMark

toxicvpn-helper subcommands (15 subcommands, JSON output):
  - Unprivileged: version
  - Status / tunnel (Polkit or convenient sudo -n):
    status [profile], up <profile>, down <profile>, switch <profile>, reapply <profile>
  - Modification / admin (always Polkit pkexec or root):
    save <profile>, adopt <scan|import ...>, delete <profile> <archive|purge>,
    restore <profile> <original|back <1|2>|step <id>>,
    autostart <profile> <on|off>, convenient <on|off>, emergency-reset
  - systemd / wg-quick hooks (root only):
    hook-up <profile>, hook-down <profile>

User wrapper bin/wg-split-run:
  Usage:
    wg-split-run [--require-vpn | --allow-without-vpn | --expect-mode <exclude|only_in_tunnel>] -- <cmd> [args...]
  Behavior:
    - Verifies wg-split group existence and membership in os.getgroups().
    - Without override flags, defaults to fail-closed: if any managed profile
      uses only_in_tunnel, requires an active WireGuard interface (and active
      nftables table when convenient mode is enabled).
    - Exit code 77 (SPLIT_GATING_EXIT_CODE): launch blocked by VPN gating or
      missing nftables rules.
    - Exit code 2: CLI syntax error. Exit code 1: wg-split group error.


6. EMERGENCY RECOVERY, UNINSTALL AND TESTS
------------------------------------------
Emergency recovery (immediately remove firewall table and routing rules):
  sudo /usr/libexec/toxicvpn-helper emergency-reset

Emergency 1-liner without helper:
  sudo nft destroy table inet toxicvpn 2>/dev/null || true
  while sudo ip -4 rule del fwmark 0x100 2>/dev/null; do :; done
  while sudo ip -6 rule del fwmark 0x100 2>/dev/null; do :; done
  sudo ip -4 route flush table 51825 2>/dev/null || true

Full uninstall:
  # Note: if you enabled profile autostart in the GUI, disable it before uninstalling
  # (or run the loop below / sudo systemctl disable --now wg-quick@<profile>)
  # so systemd will not try to invoke the removed toxicvpn-helper on reboot.
  for u in /etc/systemd/system/multi-user.target.wants/wg-quick@*.service; do [ -e "$u" ] && sudo systemctl disable --now "$(basename "$u")" 2>/dev/null || true; done
  sudo /usr/libexec/toxicvpn-helper emergency-reset 2>/dev/null || true
  sudo rm -f /usr/libexec/toxicvpn-helper \
    /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy \
    /etc/sudoers.d/toxicvpn
  sudo rm -rf /var/lib/toxicvpn /run/toxicvpn
  sudo groupdel wg-split 2>/dev/null || true
  rm -f ~/.local/share/applications/toxicvpn.desktop \
    "$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/toxicvpn.desktop"
  # Original configs prior to adoption/import remain in /etc/wireguard/*.conf.VPNbak0

Local unit tests (stdlib unittest, zero system modifications):
  ./.venv/bin/python -m py_compile toxicvpn.py ui/*.py core/*.py install/toxicvpn-helper bin/wg-split-run
  ./.venv/bin/python -m unittest discover -s tests -v

E2E tests on Debian 13 test VM (QEMU/KVM):
  ./scripts/worker_vm_prep.sh init
  ./scripts/worker_vm_prep.sh start
  # inside VM as root:
  bash /tmp/toxicvpn-src/scripts/e2e_vm_test.sh /tmp/toxicvpn-src
  # after tests:
  ./scripts/worker_vm_prep.sh stop


7. CHANGELOG
------------
0.3.2 (2026-12-05):
  - Recovery of orphaned managed profiles (TOXICVPN MANAGED block without metadata in
    /var/lib/toxicvpn) via the adopt dialog; metadata is also mirrored to
    /etc/wireguard/.toxicvpn-archive/state/.
  - postinst: migration from wg-gui, no owner reset of an existing /var/lib/toxicvpn,
    automatic metadata restore from the mirror.
  - postrm (purge): restores original .conf files from VPNbak0 before removing state.
  - Package ships /usr/share/toxicvpn/install/ (Diagnostics commands), no __pycache__, depends on sudo.
  - GUI shows the directive blocking adoption; helper errors go to ~/.cache/toxicvpn/last_error.log.

0.3.1 (2026-12-05):
  - UI: shortened the Polish desktop shortcut button label in Split Tunneling
    ("Utwórz skrót").
  - Bumped application version to 0.3.1 and updated revision date (2026-12-05).

0.3.0 (2026-12-03):
  - Full refactoring and consistency verification for ToxicVPN v0.3.0.
  - Renamed from wg-gui to ToxicVPN.
  - Updated system paths and project files.
  - Added --expect-mode flag to wg-split-run.

0.2.0 (2026-12-01):
  - Debian packaging layout added under debian/ and packaging/toxicvpn.desktop;
    helper path updated from /usr/local/libexec/wg-gui-helper to
    /usr/libexec/wg-gui-helper; added GPL-3.0-or-later LICENSE.
  - Security and reliability fixes:
    - cmd_switch: attempts rollback to previous profile on start failure and
      keeps the switching table (fail-closed) if rollback also fails;
      idempotent no-op when switching to an already active profile.
    - cmd_reapply and UI: reject reapply on inactive profiles (INVALID_ARGS).
    - cmd_up: reject starting a second managed tunnel.
    - only_in_tunnel: unconditional filter_post drop for wg-split traffic
      leaving outside the tunnel (TunnelVision mitigation regardless of KS).
    - Added block_forward profile option (hook forward) with both-variant
      description in Profile Settings.
    - Split CGNAT_NETS (100.64.0.0/10) out of LAN_NETS in CONTRACTS.md.
    - Dead PID detection for /run/wg-gui/switching, per-[Peer]
      PersistentKeepalive handling, stricter .conf parser, hook.lock
      synchronization in reapply/save/emergency-reset, adopt import rollback,
      skip redundant backup on no-op save, #!/usr/bin/python3 -I shebang.
  - UI: Added revision date to the About dialog.
================================================================================
