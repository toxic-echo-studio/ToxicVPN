================================================================================
ToxicVPN - Dokumentacja techniczna (PL)
Autor: Toxic Echo studio (https://toxic-echo.studio)
Docelowa platforma: Debian 13 (trixie) / XFCE (Python 3 + GTK 3)
================================================================================

1. PRZEGLĄD I ARCHITEKTURA
--------------------------
ToxicVPN to bezstanowa aplikacja desktopowa do zarządzania tunelami WireGuard
na Linuksie. Zamiast własnego daemona sieciowego wykorzystuje natywne
mechanizmy systemu:
  - wg-quick oraz systemd (wg-quick@<profil>.service)
  - nftables (tabela zapory: table inet toxicvpn)
  - policy routing (ip rule / tablica routingu 51825)
  - grupy systemowe (wg-split + sg) dla Split Tunnelingu na poziomie procesów

Źródłem prawdy o stanie sieci są odczyty na żywo z jądra (wg, nft -j,
/sys/class/net/, systemctl, ip rule) oraz nietajne metadane profili w
/var/lib/toxicvpn/.

Struktura katalogów projektu:
  toxicvpn.py                - punkt wejścia GTK3 (org.toxicecho.toxicvpn)
  core/
    constants.py             - zamrożone stałe (fwmark, ścieżki, regexy, limity)
    conf_parser.py           - parser i generator bloków .conf (lossless)
    desktop_gen.py           - skróty Menu XFCE / Pulpitu i wg-split-*.desktop
    i18n.py                  - system tłumaczeń PL/EN (stdlib, ~/.config/toxicvpn/ui.json)
    runner.py                - wywołania toxicvpn-helper (direct / sudo -n / pkexec)
    system_probe.py          - odczyty bez roota i diagnostyka środowiska
    validator.py             - walidacja nazw profili, IPv4, MTU, keepalive
  ui/
    main_window.py           - okno główne, telemetria, banery, Menu i zakładki
    profile_editor.py        - ustawienia profilu, Edytor Raw .conf, dialog adopcji
    split_tunnel_view.py     - tryby Split Tunnelingu, launcher, generator .desktop
    diagnostics_view.py      - diagnostyka środowiska, tryb wygodny, polecenia
    backup_dialog.py         - historia kopii zapasowych z manifest.json
    about_dialog.py          - okno O programie (ToxicVPN / Toxic Echo studio)
    helpers.py               - czysta logika formatowania i stanów przycisków
  locales/                   - katalog tłumaczeń (313 kluczy)
    pl.json                  - katalog tłumaczeń polskich
    en.json                  - katalog tłumaczeń angielskich
  assets/
    style.css                - ciemny motyw GTK3 pod XFCE
    toxicvpn-logo.png        - ikona i logo aplikacji (96x96 RGBA)
    toxicvpn.svg             - ikona zapasowa (fallback SVG)
  bin/
    wg-split-run             - bezrootowy wrapper uruchamiający aplikacje w wg-split
  install/
    toxicvpn-helper          - jednoplikowy backend roota (/usr/libexec/toxicvpn-helper)
    org.toxicecho.toxicvpn.helper.policy - polityka Polkit (/usr/share/polkit-1/actions/)
  debian/                    - metadane i skrypty pakietowania .deb (toxicvpn)
  packaging/                 - systemowy plik toxicvpn.desktop dla pakietu .deb
  scripts/
    stage0_probe.sh          - sonda Etapu 0 (nftables/iproute2)
    worker_vm_prep.sh        - przygotowanie i obsługa testowej VM Debian 13
    e2e_vm_test.sh           - automatyczne testy E2E wewnątrz VM
  tests/                     - testy jednostkowe, bezpieczeństwa, i18n i smoke UI
  docs/                      - specyfikacja SPEC_v5.1.md, CONTRACTS.md i raporty


2. MODEL BEZPIECZEŃSTWA I GRANICE ZAGROŻEŃ
------------------------------------------
- Izolacja kluczy prywatnych:
  Pliki .conf z kluczami PrivateKey i PresharedKey pozostają wyłącznie w
  /etc/wireguard/ (root:root, 0700/0600). Nigdy nie trafiają do /var/lib/toxicvpn/
  ani na standardowe wyjście (stdout) helpera.
- Brak wywołań apt/dpkg:
  Ani GUI, ani toxicvpn-helper nigdy nie instalują pakietów. Zakładka
  Diagnostyka jedynie wykrywa braki i generuje polecenia do ręcznego wklejenia.
- Podział uprawnień (Polkit vs tryb wygodny sudoers):
  Domyślnie każda operacja roota wymaga autoryzacji Polkit (pkexec) z akcją
  auth_admin (bez _keep), więc przy wyłączonym trybie wygodnym każde
  uruchomienie, zatrzymanie lub przełączenie tunelu (up/down/switch/reapply)
  pyta o hasło administratora.
  Opcjonalny tryb wygodny (/etc/sudoers.d/toxicvpn) pozwala wywoływać bez hasła
  (sudo -n) wyłącznie: status, up, down, switch, reapply.
  Uwaga: w trybie wygodnym każdy proces działający na koncie użytkownika (w tym
  przeglądarka w grupie wg-split) może włączyć lub wyłączyć tunel.
  Operacje modyfikujące pliki i system (save, adopt, delete, restore, autostart,
  convenient, emergency-reset) ZAWSZE wymagają Polkit.
- Sesyjny Kill Switch (table inet toxicvpn):
  Zapora chroni przed wyciekami ruchu podczas aktywnej sesji VPN oraz podczas
  atomowego przełączania (switch). Nie jest to permanentna zapora boot-time przy
  wyłączonym VPN.
- Ochrona przed wyciekami IPv6, LAN i ruchem forward:
  - block_ipv6: blokuje wycieki IPv6 (NDP/MLD drop + admin-prohibited).
  - block_ipv6_global: w trybie only_in_tunnel blokuje IPv6 również poza wg-split.
  - block_lan: blokuje sieci RFC1918/link-local/multicast (10.0.0.0/8,
    172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4,
    255.255.255.255/32) dla ruchu tunelowanego (bez CGNAT 100.64.0.0/10,
    wydzielonego do CGNAT_NETS).
  - block_forward: opcjonalna blokada ruchu przekazywanego (hook forward, np.
    Docker, VM, hotspot) poza interfejs tunelu podczas aktywnego VPN i switch.
  - rp_filter=2 (loose): tymczasowo ustawiany na czas sesji wyłącznie na
    interfejsie tunelu i WAN.
- Ograniczenia natywnego Split Tunnelingu (GID wg-split):
  1. Przeglądarki jednoinstancyjne (Firefox/Chromium) uruchomione już poza
     wg-split przejmują kolejne okno do istniejącego procesu. Należy użyć
     osobnego profilu przeglądarki (generator .desktop posiada taką opcję).
  2. D-Bus / XDG Desktop Portal oraz usługi systemd --user nie dziedziczą
     grupy wg-split.
  3. Kontenery Flatpak / Snap mogą ignorować GID sesji gospodarza.
  4. Nowo tworzone pliki przez aplikacje w wg-split otrzymują grupę wg-split.
  5. Pakiety jądra bez gniazda (RST/ICMP) nie mają skgid i nie podlegają
     regule route_out.
  6. Po zmianie interfejsu WAN (roaming Wi-Fi <-> Ethernet) należy użyć
     przycisku "Odśwież reguły (reapply)".
- Lokalny stub DNS (127.0.0.53 / 127.0.0.1):
  Split DNS (nat_out na porcie 53) wymaga bezpośredniego DNS routera lub
  tunelu. Obecność stuba w /etc/resolv.conf jest wykrywana w Diagnostyce.
- Środowisko wieloużytkownikowe:
  Aplikacja jest przeznaczona dla stacji roboczej jednoużytkownikowej. Jeśli
  grupa główna użytkownika to współdzielona grupa "users", Diagnostyka wyświetla
  ostrzeżenie (inni lokalni użytkownicy mogą czytać /var/lib/toxicvpn/).


3. WYMAGANIA SYSTEMOWE I INSTALACJA
-----------------------------------
Instalacja z gotowej paczki .deb z Releases (Debian 13):
  sudo apt install ./toxicvpn_0.3.2_all.deb

Wymagane pakiety na Debian 13 (trixie) / XFCE (ręczna instalacja ze źródeł):
  sudo apt update && sudo apt install -y \
    wireguard-tools nftables openresolv iproute2 \
    python3-gi gir1.2-gtk-3.0 polkitd pkexec mate-polkit

Uwaga dotycząca Debiana 13:
  - Oficjalnym agentem Polkit w XFCE jest mate-polkit (proces działający jako
    /usr/libexec/polkit-mate-authentication-agent-1).
  - Narzędzia nft oraz resolvconf leżą w /usr/sbin/; system_probe i helper
    automatycznie rozszerzają PATH o /usr/local/sbin:/usr/sbin:/sbin.

Jednorazowy Bootstrap (z katalogu głównego projektu ToxicVPN/):
  1. Instalacja backendu roota i polityki Polkit:
     sudo install -o root -g root -m 0755 install/toxicvpn-helper /usr/libexec/toxicvpn-helper
     sudo install -o root -g root -m 0644 install/org.toxicecho.toxicvpn.helper.policy /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy
  2. Utworzenie katalogu nietajnych metadanych:
     sudo install -d -o root -g "$(id -gn)" -m 0750 /var/lib/toxicvpn /var/lib/toxicvpn/profiles
  3. Opcjonalnie dla Split Tunnelingu:
     sudo groupadd -f wg-split
     sudo usermod -aG wg-split "$USER"

Ważne: Po dodaniu użytkownika do grupy wg-split wyloguj się i zaloguj ponownie
do sesji XFCE, aby grupa stała się aktywna w os.getgroups().

Aktualizacja samego helpera i polityki Polkit:
  sudo install -o root -g root -m 0755 install/toxicvpn-helper /usr/libexec/toxicvpn-helper
  sudo install -o root -g root -m 0644 install/org.toxicecho.toxicvpn.helper.policy /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy

Uruchamianie aplikacji (systemowym Pythonem 3 z python3-gi):
  /usr/bin/python3 /ścieżka/do/ToxicVPN/toxicvpn.py

Skróty aplikacji (Menu XFCE i Pulpit):
  Dostępne w "Menu v" w oknie głównym oraz w zakładce "Diagnostyka i instalacja".
  Zapisują plik toxicvpn.desktop (0644 w ~/.local/share/applications/ oraz 0755
  z sumą zaufania metadata::xfce-exe-checksum na Pulpicie).


4. OBSŁUGA INTERFEJSU GRAFICZNEGO (GUI)
----------------------------------------
Górne okno statusu:
  - Wybór profilu, odznaka typu (full-tunnel / niestandardowy), pigułka statusu
    (ROZŁĄCZONO / POŁĄCZONO / UTRATA REGUŁ).
  - Przyciski: Włącz VPN / Wyłącz VPN / Przełącz profil, Odśwież reguły (reapply),
    Sprawdź status (root) oraz "Menu v".
  - Telemetria RX/TX (odczyt bez roota z /sys/class/net/) oraz pigułki flag
    nftables (KS, IPv6, LAN, Split) odczytywane z komentarza table inet toxicvpn.
  - Rozwijana sekcja "Szczegóły połączenia" (Endpoint, wiek handshake, Public Key
    - z zawijaniem i możliwością zaznaczania tekstu).
  - Baner alarmowy w razie utraty table inet toxicvpn przy aktywnym tunelu.

Menu aplikacji ("Menu v"):
  - Dodawanie/usuwanie skrótu w Menu XFCE oraz na Pulpicie.
  - Wybór języka interfejsu: Auto (systemowy), Polski, English. Preferencja
    zapisywana jest w ~/.config/toxicvpn/ui.json; po zmianie pojawia się baner
    "Uruchom ponownie teraz" (restart przez os.execv).
  - Okno "O programie" (AboutDialog) z logo, nazwą ToxicVPN, wersją, datą
    rewizji i linkiem do https://toxic-echo.studio.

Cztery zakładki:
  1. Ustawienia profilu:
     - Import plików .conf (profile Proton VPN z ::/0 i długimi nazwami typu
       wg-PL-FREE-102.conf są automatycznie skracane do <= 15 znaków, np.
       proton-pl-102, bez utraty Address/AllowedIPs).
     - Adopcja istniejących plików z /etc/wireguard/ (z zachowaniem oryginału
       jako nienaruszalnej kopii .VPNbak0).
     - Kopie zapasowe / Cofnij: przeglądanie manifest.json, cofanie o 1 lub 2
       kroki, przywrócenie wybranego kroku lub oryginału .VPNbak0.
     - Usuwanie profilu: Archiwizacja (przeniesienie do .toxicvpn-archive/) lub
       trwałe usunięcie (purge).
     - Przełączniki: Autostart (maks. 1 profil), Kill Switch, Blokuj LAN,
       Blokuj IPv6, Globalna blokada IPv6, Blokuj ruch przekazywany (forward),
       tryb DNS (Tunel / Własny IPv4 / Systemowy), MTU (1280..1500),
       PersistentKeepalive (0..65535).
  2. Split Tunneling:
     - Tryby: off (cały ruch przez tunel), exclude (wg-split idzie po WAN,
       opcjonalny Fallback DNS), only_in_tunnel (tylko wg-split przez VPN).
     - Profile niestandardowe (custom - multi-peer lub bez 0.0.0.0/0) mają
       Split Tunneling zablokowany.
     - Szybki launcher oraz generator skrótów ~/.local/share/applications/wg-split-*.desktop
       (z opcją osobnego profilu przeglądarki i jawną flagą gatingu --expect-mode).
  3. Edytor Raw .conf:
     - Edycja sekcji użytkownika z walidacją na żywo oraz podglądem RO bloku
       zarządzanego (# --- BEGIN TOXICVPN MANAGED --- ... # --- END TOXICVPN MANAGED ---).
  4. Diagnostyka i instalacja:
     - Kontrole: toxicvpn-helper (API v1), polityka Polkit, agent Polkit w sesji,
       binarki (wg, wg-quick, nft, resolvconf, pkexec, sg), python3-gi/Gtk 3.0,
       grupa główna użytkownika, grupa wg-split, stub DNS.
     - Przełącznik trybu wygodnego (sudoers) z ostrzeżeniem bezpieczeństwa.
     - Skróty Menu XFCE / Pulpit oraz gotowe do skopiowania bloki komend
       (apt, bootstrap, update_helper, emergency_reset, uninstall).


5. REFERENCJA CLI I STAŁE SIECIOWE
----------------------------------
Zamrożone stałe (core/constants.py i docs/CONTRACTS.md):
  - HELPER_API_VERSION = 1
  - HELPER_PATH = /usr/libexec/toxicvpn-helper
  - POLICY_PATH = /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy
  - FWMARK_WG_QUICK = 0xca6c
  - FWMARK_SPLIT = 0x100
  - SPLIT_ROUTE_TABLE = 51825
  - Nazwa profilu: ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$ (zakazane: all, default,
    lo, tunl0, sit0, gre0, gretap0, erspan0)
  - Zakazane dyrektywy użytkownika w .conf: PreUp, PostUp, PreDown, PostDown,
    SaveConfig, Table, FwMark

Podkomendy toxicvpn-helper (15 podkomend, wyjście JSON):
  - Bez roota: version
  - Status / tunel (Polkit lub tryb wygodny sudo -n):
    status [profil], up <profil>, down <profil>, switch <profil>, reapply <profil>
  - Modyfikacja / administracja (zawsze Polkit pkexec lub root):
    save <profil>, adopt <scan|import ...>, delete <profil> <archive|purge>,
    restore <profil> <original|back <1|2>|step <id>>,
    autostart <profil> <on|off>, convenient <on|off>, emergency-reset
  - Haki systemd / wg-quick (tylko root):
    hook-up <profil>, hook-down <profil>

Wrapper użytkownika bin/wg-split-run:
  Składnia:
    wg-split-run [--require-vpn | --allow-without-vpn | --expect-mode <exclude|only_in_tunnel>] -- <komenda> [argumenty...]
  Zachowanie:
    - Sprawdza obecność grupy wg-split i aktywność w bieżącej sesji (os.getgroups).
    - Bez flagi działa fail-closed: jeśli dowolny profil ma only_in_tunnel,
      wymaga aktywnego interfejsu WireGuard (oraz tabeli nftables w trybie
      wygodnym).
    - Kod wyjścia 77 (SPLIT_GATING_EXIT_CODE): uruchomienie zablokowane przez
      gating VPN lub brak reguł nftables.
    - Kod wyjścia 2: błąd składni CLI. Kod wyjścia 1: problem z grupą wg-split.


6. TRYB RATUNKOWY, DEINSTALACJA I TESTY
---------------------------------------
Tryb ratunkowy (natychmiastowe zdjęcie zapory i reguł routingu):
  sudo /usr/libexec/toxicvpn-helper emergency-reset

Awaryjny 1-liner bez helpera:
  sudo nft destroy table inet toxicvpn 2>/dev/null || true
  while sudo ip -4 rule del fwmark 0x100 2>/dev/null; do :; done
  while sudo ip -6 rule del fwmark 0x100 2>/dev/null; do :; done
  sudo ip -4 route flush table 51825 2>/dev/null || true

Pełna deinstalacja:
  # Uwaga: jeśli włączyłeś autostart profilu w GUI, wyłącz go przed usunięciem
  # (lub wyłącz poniższą pętlą / przez: sudo systemctl disable --now wg-quick@<profil>),
  # aby systemd nie próbował po restarcie wywoływać usuniętego toxicvpn-helper.
  for u in /etc/systemd/system/multi-user.target.wants/wg-quick@*.service; do [ -e "$u" ] && sudo systemctl disable --now "$(basename "$u")" 2>/dev/null || true; done
  sudo /usr/libexec/toxicvpn-helper emergency-reset 2>/dev/null || true
  sudo rm -f /usr/libexec/toxicvpn-helper \
    /usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy \
    /etc/sudoers.d/toxicvpn
  sudo rm -rf /var/lib/toxicvpn /run/toxicvpn
  sudo groupdel wg-split 2>/dev/null || true
  rm -f ~/.local/share/applications/toxicvpn.desktop \
    "$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/toxicvpn.desktop"
  # Oryginalne pliki sprzed adopcji/importu pozostają w /etc/wireguard/*.conf.VPNbak0

Testy lokalne (stdlib unittest, bez zmian w systemie):
  ./.venv/bin/python -m py_compile toxicvpn.py ui/*.py core/*.py install/toxicvpn-helper bin/wg-split-run
  ./.venv/bin/python -m unittest discover -s tests -v

Testy E2E na testowej VM Debian 13 (QEMU/KVM):
  ./scripts/worker_vm_prep.sh init
  ./scripts/worker_vm_prep.sh start
  # wewnątrz VM jako root:
  bash /tmp/toxicvpn-src/scripts/e2e_vm_test.sh /tmp/toxicvpn-src
  # po testach:
  ./scripts/worker_vm_prep.sh stop


7. HISTORIA ZMIAN
-----------------
0.3.2 (2026-12-05):
  - Odzyskiwanie osieroconych profili zarządzanych (blok TOXICVPN MANAGED bez metadanych w
    /var/lib/toxicvpn) przez okno adopcji; metadane kopiowane też do
    /etc/wireguard/.toxicvpn-archive/state/.
  - postinst: migracja z wg-gui, brak resetu właściciela istniejącego /var/lib/toxicvpn,
    automatyczne odtwarzanie metadanych z kopii.
  - postrm (purge): przywraca oryginalne pliki .conf z VPNbak0 przed usunięciem stanu.
  - Paczka zawiera /usr/share/toxicvpn/install/ (komendy z Diagnostyki), brak __pycache__, zależność od sudo.
  - GUI wskazuje dyrektywę blokującą adopcję; błędy helpera trafiają do ~/.cache/toxicvpn/last_error.log.

0.3.1 (2026-12-05):
  - UI: skrócono etykietę przycisku tworzenia skrótu w sekcji Split Tunneling
    ("Utwórz skrót").
  - Podniesiono wersję aplikacji do 0.3.1 oraz datę rewizji (2026-12-05).

0.3.0 (2026-12-03):
  - Pełna refaktoryzacja i weryfikacja spójności pod ToxicVPN v0.3.0.
  - Zmiana nazwy z wg-gui na ToxicVPN.
  - Aktualizacja ścieżek systemowych i plików projektu.
  - Dodanie flagi --expect-mode do wg-split-run.

0.2.0 (2026-12-01):
  - Przygotowanie pakietowania Debian (.deb) w katalogu debian/ oraz
    packaging/toxicvpn.desktop; przeniesienie helpera do
    /usr/libexec/wg-gui-helper; dodanie licencji GPL-3.0-or-later (LICENSE).
  - Poprawki bezpieczeństwa i stabilności:
    - cmd_switch: próba powrotu do poprzedniego profilu przy błędzie startu,
      a w razie niepowodzenia pozostawienie tabeli switching (fail-closed);
      idempotentny no-op dla już aktywnego profilu.
    - cmd_reapply i UI: blokada wywołania na nieaktywnym profilu (INVALID_ARGS).
    - cmd_up: blokada uruchomienia drugiego zarządzanego tunelu.
    - only_in_tunnel: bezwarunkowy drop w filter_post dla ruchu wg-split poza
      tunelem (ochrona przed TunnelVision niezależnie od flagi kill_switch).
    - Opcja block_forward (hook forward) z opisem obu wariantów w ustawieniach.
    - Rozdzielenie LAN_NETS i CGNAT_NETS (100.64.0.0/10) w kontrakcie i zaporze.
    - Wykrywanie martwego PID w /run/wg-gui/switching, obsługa
      PersistentKeepalive per [Peer], ściślejszy parser .conf, synchronizacja
      hook.lock w reapply/save/emergency-reset, rollback w adopt import,
      pomijanie zbędnego backupu przy save bez zmian, shebang #!/usr/bin/python3 -I.
  - UI: dodano datę rewizji w oknie O programie oraz pełne polskie znaki
    diakrytyczne w README_PL.txt.
================================================================================
