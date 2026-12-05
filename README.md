# ToxicVPN

[Polski](#polski) | [English](#english)

[README_PL.txt](README_PL.txt) | [README_EN.txt](README_EN.txt)

## Screenshots / Zrzuty ekranu

| Profile Settings / Ustawienia profilu | Split Tunneling | Diagnostics & Install / Diagnostyka i instalacja |
| :---: | :---: | :---: |
| ![Profile Settings](docs/screenshots/profile-settings.png) | ![Split Tunneling](docs/screenshots/split-tunneling.png) | ![Diagnostics & Install](docs/screenshots/diagnostics.png) |

---

## Polski

**ToxicVPN - Dokumentacja techniczna (PL)**
Autor: Toxic Echo studio (https://toxic-echo.studio)
Docelowa platforma: Debian 13 (trixie) / XFCE (Python 3 + GTK 3)

### 1. PRZEGLĄD I ARCHITEKTURA
ToxicVPN to bezstanowa aplikacja desktopowa do zarządzania tunelami WireGuard na Linuksie. Zamiast własnego daemona sieciowego wykorzystuje natywne mechanizmy systemu:
- `wg-quick` oraz `systemd` (`wg-quick@<profil>.service`)
- `nftables` (tabela zapory: `table inet toxicvpn`)
- policy routing (`ip rule` / tablica routingu `51825`)
- grupy systemowe (`wg-split` + `sg`) dla Split Tunnelingu na poziomie procesów

Źródłem prawdy o stanie sieci są odczyty na żywo z jądra (`wg`, `nft -j`, `/sys/class/net/`, `systemctl`, `ip rule`) oraz nietajne metadane profili w `/var/lib/toxicvpn/`.

**Struktura katalogów projektu:**
- `toxicvpn.py` - punkt wejścia GTK3 (`org.toxicecho.toxicvpn`)
- `core/`
  - `constants.py` - zamrożone stałe (fwmark, ścieżki, regexy, limity)
  - `conf_parser.py` - parser i generator bloków .conf (lossless)
  - `desktop_gen.py` - skróty Menu XFCE / Pulpitu i `wg-split-*.desktop`
  - `i18n.py` - system tłumaczeń PL/EN (stdlib, `~/.config/toxicvpn/ui.json`)
  - `runner.py` - wywołania `toxicvpn-helper` (direct / `sudo -n` / `pkexec`)
  - `system_probe.py` - odczyty bez roota i diagnostyka środowiska
  - `validator.py` - walidacja nazw profili, IPv4, MTU, keepalive
- `ui/`
  - `main_window.py` - okno główne, telemetria, banery, Menu i zakładki
  - `profile_editor.py` - ustawienia profilu, Edytor Raw .conf, dialog adopcji
  - `split_tunnel_view.py` - tryby Split Tunnelingu, launcher, generator .desktop
  - `diagnostics_view.py` - diagnostyka środowiska, tryb wygodny, polecenia
  - `backup_dialog.py` - historia kopii zapasowych z `manifest.json`
  - `about_dialog.py` - okno O programie (ToxicVPN / Toxic Echo studio)
  - `helpers.py` - czysta logika formatowania i stanów przycisków
- `locales/` - katalog tłumaczeń (313 kluczy)
  - `pl.json` - katalog tłumaczeń polskich
  - `en.json` - katalog tłumaczeń angielskich
- `assets/`
  - `style.css` - ciemny motyw GTK3 pod XFCE
  - `toxicvpn-logo.png` - ikona i logo aplikacji (96x96 RGBA)
  - `toxicvpn.svg` - ikona zapasowa (fallback SVG)
- `bin/`
  - `wg-split-run` - bezrootowy wrapper uruchamiający aplikacje w `wg-split`
- `install/`
  - `toxicvpn-helper` - jednoplikowy backend roota (`/usr/libexec/toxicvpn-helper`)
  - `org.toxicecho.toxicvpn.helper.policy` - polityka Polkit (`/usr/share/polkit-1/actions/`)
- `debian/` - metadane i skrypty pakietowania .deb (`toxicvpn`)
- `packaging/` - systemowy plik `toxicvpn.desktop` dla pakietu .deb
- `scripts/`
  - `stage0_probe.sh` - sonda Etapu 0 (nftables/iproute2)
  - `worker_vm_prep.sh` - przygotowanie i obsługa testowej VM Debian 13
  - `e2e_vm_test.sh` - automatyczne testy E2E wewnątrz VM
- `tests/` - testy jednostkowe, bezpieczeństwa, i18n i smoke UI
- `docs/` - specyfikacja SPEC_v5.1.md, CONTRACTS.md i raporty

### 2. MODEL BEZPIECZEŃSTWA I GRANICE ZAGROŻEŃ
- **Izolacja kluczy prywatnych:** Pliki .conf z kluczami PrivateKey i PresharedKey pozostają wyłącznie w `/etc/wireguard/` (root:root, 0700/0600). Nigdy nie trafiają do `/var/lib/toxicvpn/` ani na standardowe wyjście (stdout) helpera.
- **Brak wywołań apt/dpkg:** Ani GUI, ani `toxicvpn-helper` nigdy nie instalują pakietów. Zakładka Diagnostyka jedynie wykrywa braki i generuje polecenia do ręcznego wklejenia.
- **Podział uprawnień (Polkit vs tryb wygodny sudoers):** Domyślnie każda operacja roota wymaga autoryzacji Polkit (`pkexec`) z akcją `auth_admin` (bez `_keep`), więc przy wyłączonym trybie wygodnym każde uruchomienie, zatrzymanie lub przełączenie tunelu pyta o hasło administratora. Opcjonalny tryb wygodny (`/etc/sudoers.d/toxicvpn`) pozwala wywoływać bez hasła (`sudo -n`) wyłącznie: `status`, `up`, `down`, `switch`, `reapply`. Uwaga: w trybie wygodnym każdy proces działający na koncie użytkownika może włączyć lub wyłączyć tunel. Operacje modyfikujące pliki i system ZAWSZE wymagają Polkit.
- **Sesyjny Kill Switch (`table inet toxicvpn`):** Zapora chroni przed wyciekami ruchu podczas aktywnej sesji VPN oraz podczas atomowego przełączania (`switch`). Nie jest to permanentna zapora boot-time przy wyłączonym VPN.
- **Ochrona przed wyciekami IPv6, LAN i ruchem forward:**
  - `block_ipv6`: blokuje wycieki IPv6 (NDP/MLD drop + admin-prohibited).
  - `block_ipv6_global`: w trybie `only_in_tunnel` blokuje IPv6 również poza `wg-split`.
  - `block_lan`: blokuje sieci RFC1918/link-local/multicast dla ruchu tunelowanego (bez CGNAT 100.64.0.0/10).
  - `block_forward`: opcjonalna blokada ruchu przekazywanego (`hook forward`) poza interfejs tunelu podczas aktywnego VPN i switch.
  - `rp_filter=2` (loose): tymczasowo ustawiany na czas sesji wyłącznie na interfejsie tunelu i WAN.
- **Ograniczenia natywnego Split Tunnelingu (GID `wg-split`):**
  1. Przeglądarki jednoinstancyjne uruchomione już poza `wg-split` przejmują kolejne okno do istniejącego procesu. Należy użyć osobnego profilu przeglądarki.
  2. D-Bus / XDG Desktop Portal oraz usługi `systemd --user` nie dziedziczą grupy `wg-split`.
  3. Kontenery Flatpak / Snap mogą ignorować GID sesji gospodarza.
  4. Nowo tworzone pliki przez aplikacje w `wg-split` otrzymują grupę `wg-split`.
  5. Pakiety jądra bez gniazda (RST/ICMP) nie mają skgid i nie podlegają regule route_out.
  6. Po zmianie interfejsu WAN należy użyć przycisku "Odśwież reguły (reapply)".
- **Lokalny stub DNS (127.0.0.53 / 127.0.0.1):** Split DNS (`nat_out` na porcie 53) wymaga bezpośredniego DNS routera lub tunelu. Obecność stuba w `/etc/resolv.conf` jest wykrywana w Diagnostyce.
- **Środowisko wieloużytkownikowe:** Aplikacja jest przeznaczona dla stacji roboczej jednoużytkownikowej. Jeśli grupa główna użytkownika to współdzielona grupa "users", Diagnostyka wyświetla ostrzeżenie.

### 3. WYMAGANIA SYSTEMOWE I INSTALACJA
**Instalacja z gotowej paczki .deb z Releases (Debian 13):**
```bash
sudo apt install ./toxicvpn_0.3.2_all.deb
```

**Weryfikacja podpisu GPG paczki `.deb` (opcjonalnie, zalecane):**
- Klucz publiczny: [KEYS.asc](KEYS.asc) (dostępny także jako załącznik w Releases)
- Fingerprint: `55B1 F5E9 342F 388E 6F06 483C 34A8 5D45 4D1F D3BC`
```bash
curl -fsSLO https://github.com/toxic-echo-studio/ToxicVPN/releases/download/v0.3.2/KEYS.asc
gpg --import KEYS.asc
gpg --verify toxicvpn_0.3.2_all.deb.asc toxicvpn_0.3.2_all.deb
```

**Wymagane pakiety na Debian 13 (trixie) / XFCE (ręczna instalacja ze źródeł):**
```bash
sudo apt update && sudo apt install -y \
  wireguard-tools nftables openresolv iproute2 \
  python3-gi gir1.2-gtk-3.0 polkitd pkexec mate-polkit
```

**Jednorazowy Bootstrap (z katalogu głównego projektu ToxicVPN/):**
```bash
# 1. Instalacja backendu roota i polityki Polkit:
sudo install -o root -g root -m 0755 install/toxicvpn-helper /usr/libexec/toxicvpn-helper
sudo install -o root -g root -m 0644 install/org.toxicecho.toxicvpn.helper.policy /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy

# 2. Utworzenie katalogu nietajnych metadanych:
sudo install -d -o root -g "$(id -gn)" -m 0750 /var/lib/toxicvpn /var/lib/toxicvpn/profiles

# 3. Opcjonalnie dla Split Tunnelingu:
sudo groupadd -f wg-split
sudo usermod -aG wg-split "$USER"
```
Ważne: Po dodaniu użytkownika do grupy `wg-split` wyloguj się i zaloguj ponownie do sesji XFCE.

**Aktualizacja samego helpera i polityki Polkit:**
```bash
sudo install -o root -g root -m 0755 install/toxicvpn-helper /usr/libexec/toxicvpn-helper
sudo install -o root -g root -m 0644 install/org.toxicecho.toxicvpn.helper.policy /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy
```

**Uruchamianie aplikacji:**
```bash
/usr/bin/python3 /ścieżka/do/ToxicVPN/toxicvpn.py
```

### 4. OBSŁUGA INTERFEJSU GRAFICZNEGO (GUI)
**Górne okno statusu:**
- Wybór profilu, odznaka typu, pigułka statusu.
- Przyciski: Włącz VPN / Wyłącz VPN / Przełącz profil, Odśwież reguły (reapply), Sprawdź status (root) oraz "Menu v".
- Telemetria RX/TX oraz pigułki flag nftables (KS, IPv6, LAN, Split).
- Rozwijana sekcja "Szczegóły połączenia".
- Baner alarmowy w razie utraty `table inet toxicvpn` przy aktywnym tunelu.

**Menu aplikacji ("Menu v"):**
- Dodawanie/usuwanie skrótu w Menu XFCE oraz na Pulpicie.
- Wybór języka interfejsu: Auto (systemowy), Polski, English.
- Okno "O programie" (AboutDialog) z logo, nazwą ToxicVPN, wersją, datą rewizji i linkiem.

**Cztery zakładki:**
1. **Ustawienia profilu:** Import plików .conf, adopcja istniejących plików z `/etc/wireguard/`, kopie zapasowe / cofnij, usuwanie profilu (archiwizacja lub purge). Przełączniki: Autostart, Kill Switch, Blokuj LAN, Blokuj IPv6, Globalna blokada IPv6, Blokuj ruch przekazywany (forward), tryb DNS, MTU, PersistentKeepalive.
2. **Split Tunneling:** Tryby: `off`, `exclude`, `only_in_tunnel`. Profile niestandardowe mają Split Tunneling zablokowany. Szybki launcher oraz generator skrótów `wg-split-*.desktop` (z flagą `--expect-mode`).
3. **Edytor Raw .conf:** Edycja sekcji użytkownika z walidacją na żywo oraz podglądem RO bloku zarządzanego (`# --- BEGIN TOXICVPN MANAGED ---` ... `# --- END TOXICVPN MANAGED ---`).
4. **Diagnostyka i instalacja:** Kontrole środowiska, przełącznik trybu wygodnego (sudoers), skróty Menu XFCE / Pulpit oraz gotowe do skopiowania bloki komend.

### 5. REFERENCJA CLI I STAŁE SIECIOWE
**Zamrożone stałe:**
- `HELPER_API_VERSION = 1`
- `HELPER_PATH = /usr/libexec/toxicvpn-helper`
- `POLICY_PATH = /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy`
- `FWMARK_WG_QUICK = 0xca6c`
- `FWMARK_SPLIT = 0x100`
- `SPLIT_ROUTE_TABLE = 51825`
- Zakazane dyrektywy użytkownika w .conf: PreUp, PostUp, PreDown, PostDown, SaveConfig, Table, FwMark.

**Podkomendy toxicvpn-helper (15 podkomend, wyjście JSON):**
- Bez roota: `version`
- Status / tunel: `status [profil]`, `up <profil>`, `down <profil>`, `switch <profil>`, `reapply <profil>`
- Modyfikacja / administracja: `save <profil>`, `adopt <scan|import ...>`, `delete <profil> <archive|purge>`, `restore <profil> <original|back <1|2>|step <id>>`, `autostart <profil> <on|off>`, `convenient <on|off>`, `emergency-reset`
- Haki systemd / wg-quick: `hook-up <profil>`, `hook-down <profil>`

**Wrapper użytkownika bin/wg-split-run:**
Składnia: `wg-split-run [--require-vpn | --allow-without-vpn | --expect-mode <exclude|only_in_tunnel>] -- <komenda> [argumenty...]`
Kod wyjścia 77: uruchomienie zablokowane przez gating VPN lub brak reguł nftables.

### 6. TRYB RATUNKOWY, DEINSTALACJA I TESTY
**Tryb ratunkowy:**
```bash
sudo /usr/libexec/toxicvpn-helper emergency-reset
```

**Pełna deinstalacja:**
```bash
for u in /etc/systemd/system/multi-user.target.wants/wg-quick@*.service; do [ -e "$u" ] && sudo systemctl disable --now "$(basename "$u")" 2>/dev/null || true; done
sudo /usr/libexec/toxicvpn-helper emergency-reset 2>/dev/null || true
sudo rm -f /usr/libexec/toxicvpn-helper \
  /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy \
  /etc/sudoers.d/toxicvpn
sudo rm -rf /var/lib/toxicvpn /run/toxicvpn
sudo groupdel wg-split 2>/dev/null || true
rm -f ~/.local/share/applications/toxicvpn.desktop \
  "$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/toxicvpn.desktop"
```

**Testy lokalne:**
```bash
./.venv/bin/python -m py_compile toxicvpn.py ui/*.py core/*.py install/toxicvpn-helper bin/wg-split-run
./.venv/bin/python -m unittest discover -s tests -v
```

**Testy E2E na testowej VM Debian 13 (QEMU/KVM):**
```bash
./scripts/worker_vm_prep.sh init
./scripts/worker_vm_prep.sh start
# wewnątrz VM jako root:
bash /tmp/toxicvpn-src/scripts/e2e_vm_test.sh /tmp/toxicvpn-src
# po testach:
./scripts/worker_vm_prep.sh stop
```

### 7. BUDOWA PACZKI .DEB
```bash
dpkg-buildpackage -us -uc
```

### 8. HISTORIA ZMIAN
**0.3.2 (2026-12-05):**
- Odzyskiwanie osieroconych profili zarządzanych (blok `TOXICVPN MANAGED` bez metadanych w `/var/lib/toxicvpn`) przez okno adopcji; metadane są dodatkowo kopiowane do `/etc/wireguard/.toxicvpn-archive/state/`.
- `postinst`: migracja z `wg-gui`, brak resetu właściciela istniejącego `/var/lib/toxicvpn`, automatyczne odtwarzanie metadanych z kopii.
- `postrm` (purge): przywraca oryginalne pliki `.conf` z `VPNbak0` przed usunięciem stanu.
- Paczka zawiera `/usr/share/toxicvpn/install/` (komendy z zakładki Diagnostyka), brak `__pycache__`, zależność od `sudo`.
- GUI: komunikat wskazuje dyrektywę blokującą adopcję; błędy helpera trafiają do `~/.cache/toxicvpn/last_error.log`.

**0.3.1 (2026-12-05):**
- UI: skrócono etykietę przycisku tworzenia skrótu w sekcji Split Tunneling (`Utwórz skrót`).
- Podniesiono wersję aplikacji do `0.3.1` oraz datę rewizji (`2026-12-05`).

**0.3.0 (2026-12-03):**
- Pełna refaktoryzacja i weryfikacja spójności pod ToxicVPN v0.3.0.
- Zmiana nazwy z wg-gui na ToxicVPN.
- Aktualizacja ścieżek systemowych i plików projektu.
- Dodanie flagi `--expect-mode` do `wg-split-run`.

**0.2.0 (2026-12-01):**
- Przygotowanie pakietowania Debian (.deb) w katalogu `debian/` oraz `packaging/toxicvpn.desktop`; przeniesienie helpera do `/usr/libexec/wg-gui-helper`; dodanie licencji GPL-3.0-or-later.
- Poprawki bezpieczeństwa i stabilności: `cmd_switch` (fail-closed), `cmd_reapply` (blokada na nieaktywnym), `cmd_up` (blokada drugiego tunelu), `only_in_tunnel` (bezwarunkowy drop w filter_post), opcja `block_forward`, rozdzielenie LAN_NETS i CGNAT_NETS.
- Wykrywanie martwego PID w `/run/wg-gui/switching`, obsługa PersistentKeepalive per Peer, ściślejszy parser .conf, synchronizacja hook.lock.
- UI: dodano datę rewizji w oknie O programie.

---

## English

**ToxicVPN - Technical Documentation (EN)**
Author: Toxic Echo studio (https://toxic-echo.studio)
Target platform: Debian 13 (trixie) / XFCE (Python 3 + GTK 3)

### 1. OVERVIEW AND ARCHITECTURE
ToxicVPN is a stateless desktop application for managing WireGuard VPN tunnels on Linux. Instead of running a custom networking daemon, it orchestrates native Linux networking primitives:
- `wg-quick` and `systemd` (`wg-quick@<profile>.service`)
- `nftables` (firewall table: `table inet toxicvpn`)
- policy routing (`ip rule` / routing table `51825`)
- system groups (`wg-split` + `sg`) for per-process Split Tunneling

Live kernel reads (`wg`, `nft -j`, `/sys/class/net/`, `systemctl`, `ip rule`) and non-secret profile metadata in `/var/lib/toxicvpn/` serve as the single source of truth.

**Project directory layout:**
- `toxicvpn.py` - GTK3 application entry point (`org.toxicecho.toxicvpn`)
- `core/`
  - `constants.py` - frozen constants (fwmark, paths, regexes, limits)
  - `conf_parser.py` - lossless .conf parser and managed-block generator
  - `desktop_gen.py` - XFCE Menu / Desktop shortcuts and `wg-split-*.desktop`
  - `i18n.py` - PL/EN i18n engine (stdlib, `~/.config/toxicvpn/ui.json`)
  - `runner.py` - `toxicvpn-helper` transport (direct / `sudo -n` / `pkexec`)
  - `system_probe.py` - non-root system probing and diagnostics
  - `validator.py` - validation for profile names, IPv4, MTU, keepalive
- `ui/`
  - `main_window.py` - main window, telemetry, banners, Menu and tabs
  - `profile_editor.py` - profile settings, Raw .conf Editor, Adopt dialog
  - `split_tunnel_view.py` - Split Tunneling modes, launcher, .desktop generator
  - `diagnostics_view.py` - environment checks, convenient mode, copyable commands
  - `backup_dialog.py` - backup timeline viewer from `manifest.json`
  - `about_dialog.py` - About dialog (ToxicVPN / Toxic Echo studio)
  - `helpers.py` - pure UI formatting and action-state logic
- `locales/` - translation catalog (313 keys)
  - `pl.json` - Polish translation catalog
  - `en.json` - English translation catalog
- `assets/`
  - `style.css` - dark GTK3 theme for XFCE
  - `toxicvpn-logo.png` - application icon and logo (96x96 RGBA)
  - `toxicvpn.svg` - fallback SVG icon
- `bin/`
  - `wg-split-run` - unprivileged wrapper running apps in `wg-split` group
- `install/`
  - `toxicvpn-helper` - single-file root backend (`/usr/libexec/toxicvpn-helper`)
  - `org.toxicecho.toxicvpn.helper.policy` - Polkit policy (`/usr/share/polkit-1/actions/`)
- `debian/` - Debian packaging metadata and scripts (`toxicvpn`)
- `packaging/` - system `toxicvpn.desktop` file for .deb package
- `scripts/`
  - `stage0_probe.sh` - Stage 0 capability probe (nftables/iproute2)
  - `worker_vm_prep.sh` - Debian 13 test VM setup and lifecycle script
  - `e2e_vm_test.sh` - automated E2E test suite inside the VM
- `tests/` - unit, helper security, i18n, and UI smoke tests
- `docs/` - SPEC_v5.1.md, CONTRACTS.md, and stage reports

### 2. SECURITY MODEL AND THREAT BOUNDARIES
- **Private key isolation:** WireGuard .conf files containing PrivateKey and PresharedKey stay exclusively in `/etc/wireguard/` (root:root, 0700/0600). They are never written to `/var/lib/toxicvpn/` and never printed to helper stdout.
- **Zero package management:** Neither the GUI nor `toxicvpn-helper` ever invokes apt or dpkg. The Diagnostics tab only reports missing packages and renders copyable commands.
- **Privilege separation (Polkit vs optional sudoers convenient mode):** By default, every privileged operation requires Polkit (`pkexec`) using `auth_admin` (without `_keep`), so when convenient mode is disabled every up, down, switch, and reapply action prompts for the administrator password. Optional convenient mode (`/etc/sudoers.d/toxicvpn`) allows passwordless `sudo -n` only for: `status`, `up`, `down`, `switch`, `reapply`. Note: when convenient mode is enabled, any process under your user account can toggle the VPN tunnel. File-modifying and admin commands ALWAYS require Polkit.
- **Session Kill Switch (`table inet toxicvpn`):** Protects against leaks while a VPN session is active and during atomic profile switching (`switch`). It is not a permanent boot-time firewall when the VPN is turned off.
- **IPv6, LAN and forward leak protection:**
  - `block_ipv6`: drops IPv6 leaks (NDP/MLD drop + admin-prohibited).
  - `block_ipv6_global`: in `only_in_tunnel` mode blocks IPv6 outside `wg-split` too.
  - `block_lan`: blocks RFC1918/link-local/multicast for tunneled traffic (excludes CGNAT 100.64.0.0/10).
  - `block_forward`: optional forwarded traffic block (`hook forward`) outside the tunnel during active VPN and switching.
  - `rp_filter=2` (loose): temporarily applied during active sessions only on the tunnel and WAN interfaces.
- **Native Split Tunneling limitations (GID `wg-split`):**
  1. Single-instance browsers launched outside `wg-split` will attach new launches to the existing process. Use a separate browser profile.
  2. D-Bus / XDG Desktop Portal and `systemd --user` services do not inherit the `wg-split` group.
  3. Flatpak / Snap sandboxes may ignore the host session GID.
  4. Files newly created by apps in `wg-split` receive the `wg-split` group.
  5. Socketless kernel packets (RST/ICMP) have no skgid and bypass route_out.
  6. After WAN interface changes, click "Refresh rules (reapply)".
- **Local DNS stub (127.0.0.53 / 127.0.0.1):** Split DNS (`nat_out` on port 53) requires a direct router or tunnel DNS. Local stubs in `/etc/resolv.conf` are detected and reported in Diagnostics.
- **Multi-user warning:** Designed for single-user workstations. If the user's primary group is the shared "users" group, Diagnostics shows a warning.

### 3. SYSTEM REQUIREMENTS AND INSTALLATION
**Installing from a release .deb package (Debian 13):**
```bash
sudo apt install ./toxicvpn_0.3.2_all.deb
```

**Verifying the `.deb` GPG signature (optional, recommended):**
- Public key: [KEYS.asc](KEYS.asc) (also attached in GitHub Releases)
- Fingerprint: `55B1 F5E9 342F 388E 6F06 483C 34A8 5D45 4D1F D3BC`
```bash
curl -fsSLO https://github.com/toxic-echo-studio/ToxicVPN/releases/download/v0.3.2/KEYS.asc
gpg --import KEYS.asc
gpg --verify toxicvpn_0.3.2_all.deb.asc toxicvpn_0.3.2_all.deb
```

**Required packages on Debian 13 (trixie) / XFCE (manual source setup):**
```bash
sudo apt update && sudo apt install -y \
  wireguard-tools nftables openresolv iproute2 \
  python3-gi gir1.2-gtk-3.0 polkitd pkexec mate-polkit
```

**One-time Bootstrap (from the ToxicVPN/ project root):**
```bash
# 1. Install root backend and Polkit policy:
sudo install -o root -g root -m 0755 install/toxicvpn-helper /usr/libexec/toxicvpn-helper
sudo install -o root -g root -m 0644 install/org.toxicecho.toxicvpn.helper.policy /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy

# 2. Create non-secret metadata directory:
sudo install -d -o root -g "$(id -gn)" -m 0750 /var/lib/toxicvpn /var/lib/toxicvpn/profiles

# 3. Optional Split Tunneling group setup:
sudo groupadd -f wg-split
sudo usermod -aG wg-split "$USER"
```
Important: After adding your user to `wg-split`, log out and log back in to your XFCE session.

**Updating helper and Polkit policy:**
```bash
sudo install -o root -g root -m 0755 install/toxicvpn-helper /usr/libexec/toxicvpn-helper
sudo install -o root -g root -m 0644 install/org.toxicecho.toxicvpn.helper.policy /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy
```

**Launching the application:**
```bash
/usr/bin/python3 /path/to/ToxicVPN/toxicvpn.py
```

### 4. GRAPHICAL USER INTERFACE (GUI)
**Top status card:**
- Profile selector, profile kind badge, status pill.
- Buttons: Connect VPN / Disconnect VPN / Switch profile, Refresh rules (reapply), Check status (root), and "Menu v".
- RX/TX telemetry and nftables flag badges (KS, IPv6, LAN, Split).
- Expandable "Connection details".
- Red alarm banner if `table inet toxicvpn` disappears while a tunnel is active.

**Application menu ("Menu v"):**
- Add/remove XFCE Menu and Desktop shortcuts.
- Interface language selector: Auto (system), Polski, English.
- "About" dialog with logo, ToxicVPN title, version, revision date, and link.

**Four tabs:**
1. **Profile settings:** Import .conf, Adopt existing profiles from `/etc/wireguard/`, Backups / Rollback, Delete profile (Archive or Purge). Toggles: Autostart, Kill Switch, Block LAN, Block IPv6, Global IPv6 block, Block forwarded traffic (hook forward), DNS mode, MTU, PersistentKeepalive.
2. **Split Tunneling:** Modes: `off`, `exclude`, `only_in_tunnel`. Custom profiles have Split Tunneling locked. Quick launcher and `wg-split-*.desktop` generator (with explicit gating flag `--expect-mode`).
3. **Raw .conf Editor:** Live-validated user section editor paired with a read-only preview of the managed block (`# --- BEGIN TOXICVPN MANAGED ---` ... `# --- END TOXICVPN MANAGED ---`).
4. **Diagnostics & Install:** Environment checks, Convenient mode (sudoers) toggle, XFCE Menu / Desktop shortcut controls and copyable admin command blocks.

### 5. CLI REFERENCE AND NETWORK CONSTANTS
**Frozen constants:**
- `HELPER_API_VERSION = 1`
- `HELPER_PATH = /usr/libexec/toxicvpn-helper`
- `POLICY_PATH = /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy`
- `FWMARK_WG_QUICK = 0xca6c`
- `FWMARK_SPLIT = 0x100`
- `SPLIT_ROUTE_TABLE = 51825`
- Forbidden user .conf directives: PreUp, PostUp, PreDown, PostDown, SaveConfig, Table, FwMark.

**toxicvpn-helper subcommands (15 subcommands, JSON output):**
- Unprivileged: `version`
- Status / tunnel: `status [profile]`, `up <profile>`, `down <profile>`, `switch <profile>`, `reapply <profile>`
- Modification / admin: `save <profile>`, `adopt <scan|import ...>`, `delete <profile> <archive|purge>`, `restore <profile> <original|back <1|2>|step <id>>`, `autostart <profile> <on|off>`, `convenient <on|off>`, `emergency-reset`
- systemd / wg-quick hooks: `hook-up <profile>`, `hook-down <profile>`

**User wrapper bin/wg-split-run:**
Usage: `wg-split-run [--require-vpn | --allow-without-vpn | --expect-mode <exclude|only_in_tunnel>] -- <cmd> [args...]`
Exit code 77: launch blocked by VPN gating or missing nftables rules.

### 6. EMERGENCY RECOVERY, UNINSTALL AND TESTS
**Emergency recovery:**
```bash
sudo /usr/libexec/toxicvpn-helper emergency-reset
```

**Full uninstall:**
```bash
for u in /etc/systemd/system/multi-user.target.wants/wg-quick@*.service; do [ -e "$u" ] && sudo systemctl disable --now "$(basename "$u")" 2>/dev/null || true; done
sudo /usr/libexec/toxicvpn-helper emergency-reset 2>/dev/null || true
sudo rm -f /usr/libexec/toxicvpn-helper \
  /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy \
  /etc/sudoers.d/toxicvpn
sudo rm -rf /var/lib/toxicvpn /run/toxicvpn
sudo groupdel wg-split 2>/dev/null || true
rm -f ~/.local/share/applications/toxicvpn.desktop \
  "$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/toxicvpn.desktop"
```

**Local unit tests:**
```bash
./.venv/bin/python -m py_compile toxicvpn.py ui/*.py core/*.py install/toxicvpn-helper bin/wg-split-run
./.venv/bin/python -m unittest discover -s tests -v
```

**E2E tests on Debian 13 test VM (QEMU/KVM):**
```bash
./scripts/worker_vm_prep.sh init
./scripts/worker_vm_prep.sh start
# inside VM as root:
bash /tmp/toxicvpn-src/scripts/e2e_vm_test.sh /tmp/toxicvpn-src
# after tests:
./scripts/worker_vm_prep.sh stop
```

### 7. BUILDING THE .DEB PACKAGE
```bash
dpkg-buildpackage -us -uc
```

### 8. CHANGELOG
**0.3.1 (2026-12-05):**
- UI: shortened the Polish desktop shortcut button label in Split Tunneling (`Utwórz skrót`).
- Bumped application version to `0.3.1` and updated revision date (`2026-12-05`).

**0.3.0 (2026-12-03):**
- Full refactoring and consistency verification for ToxicVPN v0.3.0.
- Renamed from wg-gui to ToxicVPN.
- Updated system paths and project files.
- Added `--expect-mode` flag to `wg-split-run`.

**0.2.0 (2026-12-01):**
- Debian packaging layout added under `debian/` and `packaging/toxicvpn.desktop`; helper path updated to `/usr/libexec/wg-gui-helper`; added GPL-3.0-or-later LICENSE.
- Security and reliability fixes: `cmd_switch` (fail-closed), `cmd_reapply` (reject on inactive), `cmd_up` (reject second tunnel), `only_in_tunnel` (unconditional drop in filter_post), added `block_forward` option, split CGNAT_NETS out of LAN_NETS.
- Dead PID detection in `/run/wg-gui/switching`, per-Peer PersistentKeepalive handling, stricter .conf parser, hook.lock synchronization.
- UI: Added revision date to the About dialog.
