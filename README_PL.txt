================================================================================
ToxicVPN (wg-gui) - Dokumentacja techniczna (PL)
Autor: Toxic Echo studio (https://toxic-echo.studio)
Docelowa platforma: Debian 13 (trixie) / XFCE (Python 3 + GTK 3)
================================================================================

1. PRZEGLAD I ARCHITEKTURA
--------------------------
ToxicVPN (wewnetrzna nazwa pakietu i backendu: wg-gui) to bezstanowa aplikacja
desktopowa do zarzadzania tunelami WireGuard na Linuksie. Zamiast wlasnego
daemona sieciowego wykorzystuje natywne mechanizmy systemu:
  - wg-quick oraz systemd (wg-quick@<profil>.service)
  - nftables (tabela zapory: table inet wg_gui)
  - policy routing (ip rule / tablica routingu 51825)
  - grupy systemowe (wg-split + sg) dla Split Tunnelingu na poziomie procesow

Zrodlem prawdy o stanie sieci sa odczyty na zywo z jadra (wg, nft -j,
/sys/class/net/, systemctl, ip rule) oraz nietajne metadane profili w
/var/lib/wg-gui/.

Struktura katalogow projektu:
  wg-gui.py                  - punkt wejscia GTK3 (org.toxicecho.toxicvpn)
  core/
    constants.py             - zamrozone stale (fwmark, sciezki, regexy, limity)
    conf_parser.py           - parser i generator blokow .conf (lossless)
    desktop_gen.py           - skroty Menu XFCE / Pulpitu i wg-split-*.desktop
    i18n.py                  - system tlumaczen PL/EN (stdlib, ~/.config/toxicvpn/ui.json)
    runner.py                - wywolania wg-gui-helper (direct / sudo -n / pkexec)
    system_probe.py          - odczyty bez roota i diagnostyka srodowiska
    validator.py             - walidacja nazw profili, IPv4, MTU, keepalive
  ui/
    main_window.py           - okno glowne, telemetria, banery, Menu i zakladki
    profile_editor.py        - ustawienia profilu, Edytor Raw .conf, dialog adopcji
    split_tunnel_view.py     - tryby Split Tunnelingu, launcher, generator .desktop
    diagnostics_view.py      - diagnostyka srodowiska, tryb wygodny, polecenia
    backup_dialog.py         - historia kopii zapasowych z manifest.json
    about_dialog.py          - okno O programie (ToxicVPN / Toxic Echo studio)
    helpers.py               - czysta logika formatowania i stanow przyciskow
  locales/
    pl.json                  - katalog tlumaczen polskich (291 kluczy)
    en.json                  - katalog tlumaczen angielskich (291 kluczy)
  assets/
    style.css                - ciemny motyw GTK3 pod XFCE
    toxicvpn-logo.png        - ikona i logo aplikacji (96x96 RGBA)
    wg-gui.svg               - ikona zapasowa (fallback SVG)
  bin/
    wg-split-run             - bezrootowy wrapper uruchamiajacy aplikacje w wg-split
  install/
    wg-gui-helper            - jednoplikowy backend roota (/usr/local/libexec/wg-gui-helper)
    org.wggui.helper.policy  - polityka Polkit (/usr/share/polkit-1/actions/)
  scripts/
    stage0_probe.sh          - sonda Etapu 0 (nftables/iproute2)
    worker_vm_prep.sh        - przygotowanie i obsluga testowej VM Debian 13
    e2e_vm_test.sh           - automatyczne testy E2E wewnatrz VM
  tests/                     - testy jednostkowe, bezpieczenstwa, i18n i smoke UI
  docs/                      - specyfikacja SPEC_v5.1.md, CONTRACTS.md i raporty


2. MODEL BEZPIECZENSTWA I GRANICE ZAGROZEN
------------------------------------------
- Izolacja kluczy prywatnych:
  Pliki .conf z kluczami PrivateKey i PresharedKey pozostaja wylacznie w
  /etc/wireguard/ (root:root, 0700/0600). Nigdy nie trafiaja do /var/lib/wg-gui/
  ani na standardowe wyjscie (stdout) helpera.
- Brak wywolan apt/dpkg:
  Ani GUI, ani wg-gui-helper nigdy nie instaluja pakietow. Zakladka
  Diagnostyka jedynie wykrywa braki i generuje polecenia do recznego wklejenia.
- Podzial uprawnien (Polkit vs tryb wygodny sudoers):
  Domyslnie kazda operacja roota wymaga autoryzacji Polkit (pkexec) z akcja
  auth_admin (bez _keep), wiec przy wylaczonym trybie wygodnym kazde
  uruchomienie, zatrzymanie lub przelaczenie tunelu (up/down/switch/reapply)
  pyta o haslo administratora.
  Opcjonalny tryb wygodny (/etc/sudoers.d/wg-gui) pozwala wywolywac bez hasla
  (sudo -n) wylacznie: status, up, down, switch, reapply.
  Uwaga: w trybie wygodnym kazdy proces dzialajacy na koncie uzytkownika (w tym
  przegladarka w grupie wg-split) moze wlaczyc lub wylaczyc tunel.
  Operacje modyfikujace pliki i system (save, adopt, delete, restore, autostart,
  convenient, emergency-reset) ZAWSZE wymagaja Polkit.
- Sesyjny Kill Switch (table inet wg_gui):
  Zapora chroni przed wyciekami ruchu podczas aktywnej sesji VPN oraz podczas
  atomowego przelaczania (switch). Nie jest to permanentna zapora boot-time przy
  wylaczonym VPN.
- Ochrona przed wyciekami IPv6 i LAN:
  - block_ipv6: blokuje wycieki IPv6 (NDP/MLD drop + admin-prohibited).
  - block_ipv6_global: w trybie only_in_tunnel blokuje IPv6 rowniez poza wg-split.
  - block_lan: blokuje sieci RFC1918/CGNAT (10.0.0.0/8, 172.16.0.0/12,
    192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/4,
    255.255.255.255/32) dla ruchu tunelowanego.
  - rp_filter=2 (loose): tymczasowo ustawiany na czas sesji wylacznie na
    interfejsie tunelu i WAN.
- Ograniczenia natywnego Split Tunnelingu (GID wg-split):
  1. Przegladarki jednoinstancyjne (Firefox/Chromium) uruchomione juz poza
     wg-split przejmuja kolejne okno do istniejacego procesu. Nalezy uzyc
     osobnego profilu przegladarki (generator .desktop posiada taka opcje).
  2. D-Bus / XDG Desktop Portal oraz uslugi systemd --user nie dziedzicza
     grupy wg-split.
  3. Kontenery Flatpak / Snap moga ignorowac GID sesji gospodarza.
  4. Nowo tworzone pliki przez aplikacje w wg-split otrzymuja grupe wg-split.
  5. Pakiety jadra bez gniazda (RST/ICMP) nie maja skgid i nie podlegaja
     regule route_out.
  6. Po zmianie interfejsu WAN (roaming Wi-Fi <-> Ethernet) nalezy uzyc
     przycisku "Odswiez reguly (reapply)".
- Lokalny stub DNS (127.0.0.53 / 127.0.0.1):
  Split DNS (nat_out na porcie 53) wymaga bezposredniego DNS routera lub
  tunelu. Obecność stuba w /etc/resolv.conf jest wykrywana w Diagnostyce.
- Srodowisko wielouzytkownikowe:
  Aplikacja jest przeznaczona dla stacji roboczej jednouzytkownikowej. Jesli
  grupa glowna uzytkownika to wspoldzielona grupa "users", Diagnostyka wyswietla
  ostrzezenie (inni lokalni uzytkownicy moga czytac /var/lib/wg-gui/).


3. WYMAGANIA SYSTEMOWE I INSTALACJA
-----------------------------------
Wymagane pakiety na Debian 13 (trixie) / XFCE:
  sudo apt update && sudo apt install -y \
    wireguard-tools nftables openresolv iproute2 \
    python3-gi gir1.2-gtk-3.0 polkitd pkexec mate-polkit

Uwaga dotyczaca Debiana 13:
  - Oficjalnym agentem Polkit w XFCE jest mate-polkit (proces dzialajacy jako
    /usr/libexec/polkit-mate-authentication-agent-1).
  - Narzedzia nft oraz resolvconf leza w /usr/sbin/; system_probe i helper
    automatycznie rozszerzaja PATH o /usr/local/sbin:/usr/sbin:/sbin.

Jednorazowy Bootstrap (z katalogu glownego projektu wg-gui/):
  1. Instalacja backendu roota i polityki Polkit:
     sudo install -o root -g root -m 0755 install/wg-gui-helper /usr/local/libexec/wg-gui-helper
     sudo install -o root -g root -m 0644 install/org.wggui.helper.policy /usr/share/polkit-1/actions/org.wggui.helper.policy
  2. Utworzenie katalogu nietajnych metadanych:
     sudo install -d -o root -g "$(id -gn)" -m 0750 /var/lib/wg-gui /var/lib/wg-gui/profiles
  3. Opcjonalnie dla Split Tunnelingu:
     sudo groupadd -f wg-split
     sudo usermod -aG wg-split "$USER"

Wazne: Po dodaniu uzytkownika do grupy wg-split wyloguj sie i zaloguj ponownie
do sesji XFCE, aby grupa stala sie aktywna w os.getgroups().

Aktualizacja samego helpera i polityki Polkit:
  sudo install -o root -g root -m 0755 install/wg-gui-helper /usr/local/libexec/wg-gui-helper
  sudo install -o root -g root -m 0644 install/org.wggui.helper.policy /usr/share/polkit-1/actions/org.wggui.helper.policy

Uruchamianie aplikacji (systemowym Pythonem 3 z python3-gi):
  /usr/bin/python3 /sciezka/do/wg-gui/wg-gui.py

Skroty aplikacji (Menu XFCE i Pulpit):
  Dostepne w "Menu v" w oknie glownym oraz w zakladce "Diagnostyka i instalacja".
  Zapisuja plik toxicvpn.desktop (0644 w ~/.local/share/applications/ oraz 0755
  z suma zaufania metadata::xfce-exe-checksum na Pulpicie) i automatycznie
  sprzataja starsze pliki wg-gui.desktop.


4. OBSLUGA INTERFEJSU GRAFICZNEGO (GUI)
----------------------------------------
Gorne okno statusu:
  - Wybor profilu, odznaka typu (full-tunnel / niestandardowy), pigulka statusu
    (ROZLACZONO / POLACZONO / UTRATA REGUL).
  - Przyciski: Wlacz VPN / Wylacz VPN / Przelacz profil, Odswiez reguly (reapply),
    Sprawdz status (root) oraz "Menu v".
  - Telemetria RX/TX (odczyt bez roota z /sys/class/net/) oraz pigulki flag
    nftables (KS, IPv6, LAN, Split) odczytywane z komentarza table inet wg_gui.
  - Rozwijana sekcja "Szczegoly polaczenia" (Endpoint, wiek handshake, Public Key
    - z zawijaniem i mozliwoscia zaznaczania tekstu).
  - Baner alarmowy w razie utraty table inet wg_gui przy aktywnym tunelu.

Menu aplikacji ("Menu v"):
  - Dodawanie/usuwanie skrotu w Menu XFCE oraz na Pulpicie.
  - Wybor jezyka interfejsu: Auto (systemowy), Polski, English. Preferencja
    zapisywana jest w ~/.config/toxicvpn/ui.json; po zmianie pojawia sie baner
    "Uruchom ponownie teraz" (restart przez os.execv).
  - Okno "O programie" (AboutDialog) z logo, nazwa ToxicVPN i linkiem do
    https://toxic-echo.studio.

Cztery zakladki:
  1. Ustawienia profilu:
     - Import plikow .conf (profile Proton VPN z ::/0 i dlugimi nazwami typu
       wg-PL-FREE-102.conf sa automatycznie skracane do <= 15 znakow, np.
       proton-pl-102, bez utraty Address/AllowedIPs).
     - Adopcja istniejacych plikow z /etc/wireguard/ (z zachowaniem oryginalu
       jako nienaruszalnej kopii .VPNbak0).
     - Kopie zapasowe / Cofnij: przegladanie manifest.json, cofanie o 1 lub 2
       kroki, przywrocenie wybranego kroku lub oryginalu .VPNbak0.
     - Usuwanie profilu: Archiwizacja (przeniesienie do .wg-gui-archive/) lub
       trwale usuniecie (purge).
     - Przelaczniki: Autostart (maks. 1 profil), Kill Switch, Blokuj LAN,
       Blokuj IPv6, Globalna blokada IPv6, tryb DNS (Tunel / Wlasny IPv4 /
       Systemowy), MTU (1280..1500), PersistentKeepalive (0..65535).
  2. Split Tunneling:
     - Tryby: off (caly ruch przez tunel), exclude (wg-split idzie po WAN,
       opcjonalny Fallback DNS), only_in_tunnel (tylko wg-split przez VPN).
     - Profile niestandardowe (custom - multi-peer lub bez 0.0.0.0/0) maja
       Split Tunneling zablokowany.
     - Szybki launcher oraz generator skrotow ~/.local/share/applications/wg-split-*.desktop
       (z opcja osobnego profilu przegladarki i jawna flaga gatingu).
  3. Edytor Raw .conf:
     - Edycja sekcji uzytkownika z walidacja na zywo oraz podgladem RO bloku
       zarzadzanego (# --- BEGIN WG-GUI MANAGED --- ... # --- END WG-GUI MANAGED ---).
  4. Diagnostyka i instalacja:
     - Kontrole: wg-gui-helper (API v1), polityka Polkit, agent Polkit w sesji,
       binarki (wg, wg-quick, nft, resolvconf, pkexec, sg), python3-gi/Gtk 3.0,
       grupa glowna uzytkownika, grupa wg-split, stub DNS.
     - Przelacznik trybu wygodnego (sudoers) z ostrzezeniem bezpieczenstwa.
     - Skroty Menu XFCE / Pulpit oraz gotowe do skopiowania bloki komend
       (apt, bootstrap, update_helper, emergency_reset, uninstall).


5. REFERENCJA CLI I STALE SIECIOWE
----------------------------------
Zamrozone stale (core/constants.py i docs/CONTRACTS.md):
  - HELPER_API_VERSION = 1
  - HELPER_PATH = /usr/local/libexec/wg-gui-helper
  - POLICY_PATH = /usr/share/polkit-1/actions/org.wggui.helper.policy
  - FWMARK_WG_QUICK = 0xca6c
  - FWMARK_SPLIT = 0x100
  - SPLIT_ROUTE_TABLE = 51825
  - Nazwa profilu: ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$ (zakazane: all, default,
    lo, tunl0, sit0, gre0, gretap0, erspan0)
  - Zakazane dyrektywy uzytkownika w .conf: PreUp, PostUp, PreDown, PostDown,
    SaveConfig, Table, FwMark

Podkomendy wg-gui-helper (15 podkomend, wyjscie JSON):
  - Bez roota: version
  - Status / tunel (Polkit lub tryb wygodny sudo -n):
    status [profil], up <profil>, down <profil>, switch <profil>, reapply <profil>
  - Modyfikacja / administracja (zawsze Polkit pkexec lub root):
    save <profil>, adopt <scan|import ...>, delete <profil> <archive|purge>,
    restore <profil> <original|back <1|2>|step <id>>,
    autostart <profil> <on|off>, convenient <on|off>, emergency-reset
  - Haki systemd / wg-quick (tylko root):
    hook-up <profil>, hook-down <profil>

Wrapper uzytkownika bin/wg-split-run:
  Skladnia:
    wg-split-run [--require-vpn | --allow-without-vpn] -- <komenda> [argumenty...]
  Zachowanie:
    - Sprawdza obecnosc grupy wg-split i aktywnosc w biezacej sesji (os.getgroups).
    - Bez flagi dziala fail-closed: jesli dowolny profil ma only_in_tunnel,
      wymaga aktywnego interfejsu WireGuard (oraz tabeli nftables w trybie
      wygodnym).
    - Kod wyjscia 77 (SPLIT_GATING_EXIT_CODE): uruchomienie zablokowane przez
      gating VPN lub brak regul nftables.
    - Kod wyjscia 2: blad skladni CLI. Kod wyjscia 1: problem z grupa wg-split.


6. TRYB RATUNKOWY, DEINSTALACJA I TESTY
---------------------------------------
Tryb ratunkowy (natychmiastowe zdjecie zapory i regul routingu):
  sudo /usr/local/libexec/wg-gui-helper emergency-reset

Awaryjny 1-liner bez helpera:
  sudo nft destroy table inet wg_gui 2>/dev/null || true
  while sudo ip -4 rule del fwmark 0x100 2>/dev/null; do :; done
  while sudo ip -6 rule del fwmark 0x100 2>/dev/null; do :; done
  sudo ip -4 route flush table 51825 2>/dev/null || true

Pelna deinstalacja:
  # Uwaga: jesli wlaczyles autostart profilu w GUI, wylacz go przed usunieciem
  # (lub wylacz ponizsza petla / przez: sudo systemctl disable --now wg-quick@<profil>),
  # aby systemd nie probowal po restarcie wywolywac usunietego wg-gui-helper.
  for u in /etc/systemd/system/multi-user.target.wants/wg-quick@*.service; do [ -e "$u" ] && sudo systemctl disable --now "$(basename "$u")" 2>/dev/null || true; done
  sudo /usr/local/libexec/wg-gui-helper emergency-reset 2>/dev/null || true
  sudo rm -f /usr/local/libexec/wg-gui-helper \
    /usr/share/polkit-1/actions/org.wggui.helper.policy \
    /etc/sudoers.d/wg-gui
  sudo rm -rf /var/lib/wg-gui /run/wg-gui
  sudo groupdel wg-split 2>/dev/null || true
  rm -f ~/.local/share/applications/toxicvpn.desktop \
    ~/.local/share/applications/wg-gui.desktop \
    "$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/toxicvpn.desktop" \
    "$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/wg-gui.desktop"
  # Oryginalne pliki sprzed adopcji/importu pozostaja w /etc/wireguard/*.conf.VPNbak0

Testy lokalne (stdlib unittest, bez zmian w systemie):
  ./.venv/bin/python -m py_compile wg-gui.py ui/*.py core/*.py install/wg-gui-helper bin/wg-split-run
  ./.venv/bin/python -m unittest discover -s tests -v

Testy E2E na testowej VM Debian 13 (Worker1):
  ./scripts/worker_vm_prep.sh init
  ./scripts/worker_vm_prep.sh start
  # wewnatrz VM jako root:
  bash /tmp/wg-gui-src/scripts/e2e_vm_test.sh /tmp/wg-gui-src
  # po testach:
  ./scripts/worker_vm_prep.sh stop
================================================================================
