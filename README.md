Polish technical documentation: [README_PL.txt](README_PL.txt)

# ToxicVPN (`wg-gui`) - WireGuard Configurator and Monitor for Debian 13 (trixie) / XFCE

**ToxicVPN** (by **Toxic Echo studio**, <https://toxic-echo.studio>) is a stateless desktop application (Python 3 + GTK 3, PL / EN interface with `Auto / Polski / English` selection in `Menu ▾`) that orchestrates native Linux networking primitives: `wg-quick`, `systemd` (`wg-quick@<profile>.service`), `nftables` (`table inet wg_gui`), and policy routing (`ip rule` / routing table `51825`).

## 1. Philosophy and Honest Threat-Model Boundaries

- **Stateless design:** The application does not run a custom networking daemon. Live kernel reads (`wg`, `nft -j`, `/sys/class/net/`, `systemctl`, `ip rule`) and non-secret profile metadata in `/var/lib/wg-gui/` serve as the single source of truth.
- **Zero package management:** Neither the GUI nor `wg-gui-helper` ever invokes `apt` or `dpkg`. The Diagnostics tab only detects missing packages and provides copyable commands.
- **Privilege separation:** Private keys remain strictly inside `/etc/wireguard/` (`root:root`, `0700`/`0600`) and never enter `/var/lib/wg-gui/` or helper `stdout`.
- **Session Kill Switch:** `table inet wg_gui` prevents traffic leaks during an active VPN session (and during atomic `switch`). It is not a permanent boot-time firewall when the VPN is off.
- **IPv6, LAN and forward leak protection:**
  - `block_ipv6` drops IPv6 leaks (NDP/MLD drop + admin-prohibited); `block_ipv6_global` extends the block outside `wg-split` in `only_in_tunnel` mode.
  - `block_lan` blocks `LAN_NETS` (RFC1918, link-local, multicast) for tunneled traffic; `CGNAT_NETS` (`100.64.0.0/10`) is separated from `LAN_NETS` so CGNAT/overlay ranges do not bypass the Kill Switch.
  - `block_forward` (optional) blocks forwarded traffic (`hook forward`, e.g. Docker, VMs, hotspot) outside the tunnel interface during active VPN and `switch`.
- **Convenient mode (`sudoers`, optional):** Allows passwordless `sudo -n` solely for `status`, `up`, `down`, `switch`, and `reapply`. The Polkit policy uses `auth_admin` (without `_keep`), so when convenient mode is disabled, every tunnel operation asks for an administrator password. When convenient mode is enabled, **any process running under the user account** (including a browser inside `wg-split`) can start or stop the tunnel. File-modifying and admin commands (`save`, `adopt`, `delete`, `restore`, `autostart`, `convenient`, `emergency-reset`) always require Polkit (`pkexec`).
- **Native Split Tunneling limitations (`sg wg-split`):**
  1. Single-instance browsers (Firefox/Chromium) attach new windows to an existing process outside `wg-split` - use a separate browser profile (supported directly in the `.desktop` generator).
  2. D-Bus / XDG Desktop Portal and `systemd --user` services do not inherit the `wg-split` group.
  3. Flatpak / Snap sandboxes may ignore the host session GID.
  4. New files created by apps in `wg-split` receive the `wg-split` group.
  5. Socketless kernel packets (e.g. RST/ICMP) have no `skgid`.
  6. After WAN interface changes (Wi-Fi / Ethernet roaming), click **Refresh rules (`reapply`)**.
- **Local DNS stub (`127.0.0.53` / `127.0.0.1`):** Split DNS (`nat_out` on port 53) requires a direct router or tunnel DNS; local stubs in `/etc/resolv.conf` are detected and reported in Diagnostics.
- **Target environment:** Single-user workstation (Debian 13 / XFCE). If the user's primary group is the shared `users` group, the app displays a warning.

---

## 2. Required Packages (Debian 13 / XFCE)

```bash
sudo apt update && sudo apt install -y \
  wireguard-tools nftables openresolv iproute2 \
  python3-gi gir1.2-gtk-3.0 polkitd pkexec mate-polkit
```

---

## 3. Installation

### Option A: From a release `.deb` package (Debian 13)
```bash
sudo apt install ./toxicvpn_0.2.0-1_all.deb
```

### Option B: Manual one-time Bootstrap from source
From the `wg-gui/` project root:

```bash
# 1. Install the single-file root backend and Polkit policy
sudo install -o root -g root -m 0755 install/wg-gui-helper /usr/libexec/wg-gui-helper
sudo install -o root -g root -m 0644 install/org.wggui.helper.policy /usr/share/polkit-1/actions/org.wggui.helper.policy

# 2. Non-secret metadata directory (root:<your_primary_group>)
sudo install -d -o root -g "$(id -gn)" -m 0750 /var/lib/wg-gui /var/lib/wg-gui/profiles

# 3. Optional for Split Tunneling: create wg-split group and add your user
sudo groupadd -f wg-split
sudo usermod -aG wg-split "$USER"
```

> **Important:** After adding your user to the `wg-split` group, **log out and log back in to your XFCE session** so the group becomes active in `os.getgroups()`.

---

## 4. Running and Daily Usage

If installed from `.deb`, launch `toxicvpn` from the XFCE menu or terminal. When running from source, use the system Python 3 (with `python3-gi` / GTK 3):

```bash
/usr/bin/python3 /path/to/wg-gui/wg-gui.py
```

- **Importing Proton VPN configs (2026):** *Profile settings* tab -> *Import .conf*. Profiles with `::/0` in `AllowedIPs` and long names (e.g. `wg-PL-FREE-102.conf`) are automatically shortened to a safe `<= 15`-character name (`proton-pl-102`) without altering `AllowedIPs` or `Address`.
- **Adopting existing `/etc/wireguard/` profiles:** *Profile settings* tab -> *Adopt from /etc/wireguard*. The original file is preserved as an immutable `.VPNbak0` backup.
- **Split Tunneling and `.desktop` shortcuts:** The *Split Tunneling* tab lets you choose a mode (`off`, `exclude`, `only_in_tunnel`), launch apps via `bin/wg-split-run`, and generate shortcuts in `~/.local/share/applications/wg-split-*.desktop` (with explicit `--require-vpn` or `--allow-without-vpn` / `--expect-mode` flags).

---

## 5. Emergency Recovery

When you need to immediately drop the `wg-gui` firewall and restore routing:

```bash
sudo /usr/libexec/wg-gui-helper emergency-reset
```

Emergency 1-liner without the helper:

```bash
sudo nft destroy table inet wg_gui 2>/dev/null || true
while sudo ip -4 rule del fwmark 0x100 2>/dev/null; do :; done
while sudo ip -6 rule del fwmark 0x100 2>/dev/null; do :; done
sudo ip -4 route flush table 51825 2>/dev/null || true
```

---

## 6. Full Uninstall

> **Note before uninstalling:** If you enabled profile autostart (`wg-quick@<profile>.service`), disable it in the GUI first (or use the loop below / `sudo systemctl disable --now wg-quick@<profile>` if you also keep unmanaged profiles on the host). Otherwise `systemd` will try to invoke the removed `wg-gui-helper` on reboot.

```bash
# 1. Disable wg-quick@* autostart, stop tunnels and remove rules
for u in /etc/systemd/system/multi-user.target.wants/wg-quick@*.service; do [ -e "$u" ] && sudo systemctl disable --now "$(basename "$u")" 2>/dev/null || true; done
sudo /usr/libexec/wg-gui-helper emergency-reset 2>/dev/null || true
sudo rm -f /usr/libexec/wg-gui-helper \
  /usr/share/polkit-1/actions/org.wggui.helper.policy \
  /etc/sudoers.d/wg-gui
sudo rm -rf /var/lib/wg-gui /run/wg-gui
sudo groupdel wg-split 2>/dev/null || true

# 2. Optional removal of user shortcuts (XFCE Menu and Desktop)
rm -f ~/.local/share/applications/toxicvpn.desktop ~/.local/share/applications/wg-gui.desktop \
  "$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/toxicvpn.desktop" \
  "$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/wg-gui.desktop"

# 3. Original files prior to adoption/import remain in /etc/wireguard/*.conf.VPNbak0
```

---

## 7. Local Tests and E2E on Debian 13 VM

### Unit and security tests (no external dependencies, stdlib `unittest`):
```bash
./.venv/bin/python -m unittest discover -s tests -v
```

### E2E verification on a Debian 13 test VM (QEMU/KVM):
1. Initialize and start the VM (user-mode NAT `127.0.0.1:2222-:22`):
   ```bash
   ./scripts/worker_vm_prep.sh init
   ./scripts/worker_vm_prep.sh start
   ```
2. Run the E2E suite inside the VM as `root`:
   ```bash
   bash /tmp/wg-gui-src/scripts/e2e_vm_test.sh /tmp/wg-gui-src
   ```
3. Stop the VM after testing:
   ```bash
   ./scripts/worker_vm_prep.sh stop
   ```

---

## 8. Building the `.deb` Package (Debian 13)

The repository includes a `debian/` directory ready to build the `toxicvpn` package:

```bash
dpkg-buildpackage -us -uc
```

---

## 9. Changelog

### `0.2.0` (2026-12-01)
- **Debian packaging and helper path:** Added `debian/` (`control`, `rules`, `install`, `links`, `postinst`, `postrm`, `changelog`, `copyright`) and `packaging/toxicvpn.desktop`; moved the default helper path to `/usr/libexec/wg-gui-helper`; added `GPL-3.0-or-later` `LICENSE`.
- **Security and reliability fixes:**
  - `cmd_switch`: attempts rollback to the previous profile on start failure and keeps the `switching` table (fail-closed) if rollback also fails instead of opening WAN traffic; idempotent no-op when switching to an already active profile.
  - `cmd_reapply` and UI: reject `reapply` on inactive profiles (`INVALID_ARGS`).
  - `cmd_up`: reject starting a second managed tunnel.
  - `only_in_tunnel`: unconditional `drop` in `filter_post` for `wg-split` traffic leaving outside the tunnel (TunnelVision mitigation regardless of `kill_switch`).
  - Added `block_forward` profile option (`hook forward` for containers/VMs/hotspot) with descriptions for both variants in Profile Settings.
  - Split `CGNAT_NETS` (`100.64.0.0/10`) out of `LAN_NETS` in `CONTRACTS.md` and firewall generation.
  - Dead PID detection in `/run/wg-gui/switching`, per-`[Peer]` `PersistentKeepalive` handling, stricter `.conf` parser, `hook.lock` synchronization in `reapply`/`save`/`emergency-reset`, `adopt import` rollback, skip redundant backup on no-op `save`, `#!/usr/bin/python3 -I` shebang.
- **UI:** Added revision date to the *About* dialog.
