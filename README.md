# ToxicVPN (`wg-gui`) - Konfigurator i Monitor WireGuard dla Debian 13 (trixie) / XFCE

**ToxicVPN** (by **Toxic Echo studio**, <https://toxic-echo.studio>) to bezstanowa aplikacja desktopowa (Python 3 + GTK 3, interfejs PL / EN z wyborem `Auto / Polski / English` w `Menu ▾`) zarządzająca natywnymi mechanizmami sieciowymi Linuksa: `wg-quick`, `systemd` (`wg-quick@<profil>.service`), `nftables` (`table inet wg_gui`) oraz policy routingiem (`ip rule` / tablica `51825`).

## 1. Filozofia i uczciwe granice modelu zagrożeń

- **Bezstanowość:** Aplikacja nie utrzymuje własnego daemona sieciowego. Źródłem prawdy są odczyty na żywo z jądra (`wg`, `nft -j`, `/sys/class/net/`, `systemctl`, `ip rule`) oraz nietajne metadane profili w `/var/lib/wg-gui/`.
- **Zero zarządzania pakietami:** Ani GUI, ani `wg-gui-helper` nigdy nie wywołują `apt` ani `dpkg`. Zakładka Diagnostyka wyłącznie pokazuje brakujące pakiety i gotowe polecenia do skopiowania.
- **Rozdział uprawnień:** Klucze prywatne pozostają wyłącznie w `/etc/wireguard/` (`root:root`, `0700`/`0600`) i nigdy nie trafiają do `/var/lib/wg-gui/` ani na `stdout` helpera.
- **Sesyjny Kill Switch:** Tabela `table inet wg_gui` chroni przed wyciekami podczas aktywnej sesji (i podczas atomowego `switch`). Nie jest to permanentna zapora boot-time przy wyłączonym VPN.
- **Tryb wygodny (`sudoers`, opcjonalny):** Pozwala wywoływać `status`, `up`, `down`, `switch`, `reapply` przez `sudo -n` bez hasła. Polityka Polkit używa `auth_admin` (bez `_keep`), więc przy wyłączonym trybie wygodnym każda z tych operacji wymaga podania hasła administratora. Przy włączonym trybie wygodnym **każdy proces na koncie użytkownika** (w tym przeglądarka uruchomiona w `wg-split`) może włączyć lub wyłączyć tunel. Komendy modyfikujące pliki (`save`, `adopt`, `delete`, `restore`, `autostart`, `convenient`, `emergency-reset`) zawsze wymagają Polkit (`pkexec`).
- **Ograniczenia natywnego Split Tunnelingu (`sg wg-split`):**
  1. Przeglądarki jednoinstancyjne (Firefox/Chromium) przejmują istniejący proces spoza `wg-split` - użyj osobnego profilu przeglądarki (generator `.desktop` ma do tego dedykowaną opcję).
  2. D-Bus / XDG Desktop Portal oraz usługi `systemd --user` nie dziedziczą grupy `wg-split`.
  3. Aplikacje Flatpak / Snap mogą ignorować GID sesji gospodarza.
  4. Nowe pliki tworzone przez aplikacje w `wg-split` otrzymują grupę `wg-split`.
  5. Pakiety generowane przez jądro bez gniazda (np. RST/ICMP) nie mają `skgid`.
  6. Po zmianie interfejsu WAN (roaming Wi-Fi / Ethernet) kliknij **Odśwież reguły (`reapply`)**.
- **Lokalny stub DNS (`127.0.0.53` / `127.0.0.1`):** Tryb Split DNS (`nat_out` na porcie 53) wymaga bezpośredniego DNS routera lub tunelu; lokalne stuby w `/etc/resolv.conf` są wykrywane i raportowane w Diagnostyce.
- **Środowisko docelowe:** Stacja robocza jednoużytkownikowa (Debian 13 / XFCE). Jeśli grupa główna użytkownika to współdzielona grupa `users`, aplikacja wyświetla ostrzeżenie.

---

## 2. Wymagane pakiety (Debian 13 / XFCE)

```bash
sudo apt update && sudo apt install -y \
  wireguard-tools nftables openresolv iproute2 \
  python3-gi gir1.2-gtk-3.0 polkitd pkexec mate-polkit
```

---

## 3. Jednorazowy Bootstrap

Z katalogu głównego projektu `wg-gui/`:

```bash
# 1. Instalacja jednoplikowego backendu roota i polityki Polkit
sudo install -o root -g root -m 0755 install/wg-gui-helper /usr/libexec/wg-gui-helper
sudo install -o root -g root -m 0644 install/org.wggui.helper.policy /usr/share/polkit-1/actions/org.wggui.helper.policy

# 2. Katalog nietajnych metadanych (root:<twoja_grupa_glowna>)
sudo install -d -o root -g "$(id -gn)" -m 0750 /var/lib/wg-gui /var/lib/wg-gui/profiles

# 3. Opcjonalnie pod Split Tunneling: utworzenie grupy wg-split i dodanie uzytkownika
sudo groupadd -f wg-split
sudo usermod -aG wg-split "$USER"
```

> **Ważne:** Po dodaniu użytkownika do grupy `wg-split` **wyloguj się i zaloguj ponownie do sesji XFCE**, aby grupa stała się aktywna w `os.getgroups()`.

---

## 4. Uruchamianie i codzienna obsługa

Uruchamiaj systemowym Pythonem 3 (który posiada `python3-gi` / GTK 3):

```bash
/usr/bin/python3 /sciezka/do/wg-gui/wg-gui.py
```

- **Import profili Proton VPN (2026):** Zakładka *Ustawienia profilu* -> *Importuj .conf*. Profile z `::/0` w `AllowedIPs` oraz długimi nazwami (np. `wg-PL-FREE-102.conf`) są automatycznie skracane do bezpiecznej nazwy `<= 15` znaków (`proton-pl-102`) bez modyfikowania linii `AllowedIPs` i `Address`.
- **Adopcja istniejących profili z `/etc/wireguard/`:** Zakładka *Ustawienia profilu* -> *Adoptuj z /etc/wireguard*. Oryginalny plik jest zachowywany jako nienaruszalna kopia `.VPNbak0`.
- **Split Tunneling i skróty `.desktop`:** Zakładka *Split Tunneling* pozwala wybrać tryb (`off`, `exclude`, `only_in_tunnel`), uruchomić aplikację przez `bin/wg-split-run` oraz wygenerować skrót w `~/.local/share/applications/wg-split-*.desktop` (z jawną flagą `--require-vpn` lub `--allow-without-vpn`).

---

## 5. Tryb ratunkowy

Gdy potrzebujesz natychmiastowo zdjąć zaporę `wg-gui` i przywrócić routing:

```bash
sudo /usr/libexec/wg-gui-helper emergency-reset
```

Awaryjny 1-liner bez helpera:

```bash
sudo nft destroy table inet wg_gui 2>/dev/null || true
while sudo ip -4 rule del fwmark 0x100 2>/dev/null; do :; done
while sudo ip -6 rule del fwmark 0x100 2>/dev/null; do :; done
sudo ip -4 route flush table 51825 2>/dev/null || true
```

---

## 6. Pełna deinstalacja

> **Uwaga przed usunięciem:** jeśli miałeś włączony autostart profilu (`wg-quick@<profil>.service`), wyłącz go najpierw w GUI (albo użyj pętli poniżej / `sudo systemctl disable --now wg-quick@<profil>`, jeśli masz na hoście też inne niezarządzane profile). W przeciwnym razie `systemd` po restarcie spróbuje uruchomić profil z hakiem `hook-up` wskazującym na usunięty `wg-gui-helper`.

```bash
# 1. Wyłączenie autostartu wg-quick@*, zatrzymanie tuneli i usunięcie reguł
for u in /etc/systemd/system/multi-user.target.wants/wg-quick@*.service; do [ -e "$u" ] && sudo systemctl disable --now "$(basename "$u")" 2>/dev/null || true; done
sudo /usr/libexec/wg-gui-helper emergency-reset 2>/dev/null || true
sudo rm -f /usr/libexec/wg-gui-helper \
  /usr/share/polkit-1/actions/org.wggui.helper.policy \
  /etc/sudoers.d/wg-gui
sudo rm -rf /var/lib/wg-gui /run/wg-gui
sudo groupdel wg-split 2>/dev/null || true

# 2. Opcjonalne usunięcie skrótów aplikacji użytkownika (Menu XFCE i Pulpit)
rm -f ~/.local/share/applications/toxicvpn.desktop ~/.local/share/applications/wg-gui.desktop \
  "$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/toxicvpn.desktop" \
  "$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/wg-gui.desktop"

# 3. Oryginalne pliki sprzed adopcji/importu znajdują się w /etc/wireguard/*.conf.VPNbak0
```

---

## 7. Testy lokalne oraz E2E na VM Debian 13

### Testy jednostkowe i bezpieczeństwa (bez zależności zewnętrznych, stdlib `unittest`):
```bash
./.venv/bin/python -m unittest discover -s tests -v
```

### Weryfikacja E2E na testowej VM Debian 13 (Worker1):
1. Przygotowanie i start VM (user-mode NAT `127.0.0.1:2222-:22`):
   ```bash
   ./scripts/worker_vm_prep.sh init
   ./scripts/worker_vm_prep.sh start
   ```
2. Uruchomienie testu E2E wewnątrz VM jako `root`:
   ```bash
   bash /tmp/wg-gui-src/scripts/e2e_vm_test.sh /tmp/wg-gui-src
   ```
3. Zatrzymanie VM po testach:
   ```bash
   ./scripts/worker_vm_prep.sh stop
   ```

---

## 8. Budowa pakietu `.deb` (Debian 13)

Repozytorium zawiera katalog `debian/` przygotowany pod budowę pakietu `toxicvpn` (`dpkg-buildpackage -us -uc`).

---

## 9. Historia zmian

### `0.2.0` (2026-12-01)
- **Pakietowanie Debian i ścieżka helpera:** dodano strukturę `debian/` (`control`, `rules`, `install`, `links`, `postinst`, `postrm`, `changelog`, `copyright`) oraz `packaging/toxicvpn.desktop`; przeniesiono domyślną ścieżkę helpera na `/usr/libexec/wg-gui-helper`; dodano licencję `GPL-3.0-or-later` (`LICENSE`).
- **Poprawki bezpieczeństwa i stabilności:**
  - `cmd_switch`: próba powrotu do poprzedniego profilu po błędzie startu nowego tunelu, a w razie niepowodzenia pozostawienie przejściowej tabeli `switching` (fail-closed) zamiast otwierania ruchu przez WAN; idempotentny no-op przy przełączaniu na już aktywny profil.
  - `cmd_reapply` i UI: blokada wykonania na nieaktywnym profilu (`INVALID_ARGS`).
  - `cmd_up`: blokada uruchomienia drugiego zarządzanego tunelu.
  - `only_in_tunnel`: bezwarunkowy `drop` w `filter_post` dla ruchu `wg-split` poza tunelem (ochrona przed TunnelVision niezależnie od `kill_switch`).
  - Nowa opcja profilu `block_forward` (`hook forward` dla ruchu kontenerów/VM/hotspota) z opisem obu wariantów w ustawieniach.
  - Rozdzielenie `LAN_NETS` i `CGNAT_NETS` (`100.64.0.0/10`) w kontrakcie i zaporze.
  - Wykrywanie martwego PID w `/run/wg-gui/switching`, obsługa `PersistentKeepalive` per `[Peer]`, ściślejszy parser `.conf`, synchronizacja `hook.lock` w `reapply`/`save`/`emergency-reset`, rollback w `adopt import`, pomijanie zbędnego backupu przy `save` bez zmian, shebang `#!/usr/bin/python3 -I`.
- **UI:** dodano datę rewizji w oknie *O programie*.
