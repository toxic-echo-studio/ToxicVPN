# toxicvpn - Specyfikacja Techniczna v5.1 (Single Source of Truth)

**Projekt:** `toxicvpn` (bezstanowy konfigurator i monitor WireGuard dla Debian 13 / XFCE)  
**Wersja specyfikacji:** `5.1`  
**Wersja API helpera:** `HELPER_API_VERSION = 1`  
**Platforma docelowa:** Debian GNU/Linux 13 (`trixie`), środowisko graficzne XFCE, Python 3.11+, GTK 3 (`PyGObject`), `nftables`, `systemd`, `wireguard-tools` (`wg-quick`).

---

## 1. Cel i założenia architektoniczne

1. **Bezstanowość aplikacji desktopowej:**
   - `toxicvpn` jest bezstanowym konfiguratorem i monitorem napisanym w Pythonie 3 + GTK 3.
   - Aplikacja nie utrzymuje własnego daemona sieciowego w tle i nie zarządza samodzielnie stanem tunelu. Konfiguruje wyłącznie natywne mechanizmy systemowe: `wg-quick`, `systemd` (`wg-quick@<profil>.service`), `nftables` (`table inet toxicvpn`) oraz policy routing (`ip rule` / `ip route`).
   - Jedynym źródłem prawdy o bieżącym stanie tunelu i reguł są odczyty na żywo z jądra i systemu (`wg`, `nft -j`, `systemctl`, `ip rule`) oraz nietajne metadane profili w `/var/lib/toxicvpn/`.
   - Wszystkie operacje blokujące (wywołania `pkexec`/`sudo`, odczyty stanu, przełączanie profili) wykonywane są w wątkach roboczych `threading.Thread`, a aktualizacje interfejsu GTK 3 odbywają się wyłącznie w głównej pętli przez `GLib.idle_add`.
2. **Zakaz zarządzania pakietami systemowymi:**
   - Aplikacja i helper nigdy nie wywołują `apt`, `apt-get`, `dpkg` ani nie instalują pakietów systemowych. Braki zależności są jedynie diagnozowane i raportowane użytkownikowi.
3. **Model jednoużytkownikowy:**
   - Aplikacja zakłada standardową stację roboczą z jednym użytkownikiem głównym posiadającym własną grupę podstawową (`<user>:<user>`).
   - Jeśli grupa główna użytkownika uruchamiającego instalator lub GUI to współdzielona grupa `users`, wyświetlane jest wyraźne ostrzeżenie o poszerzonym dostępie do nietajnych metadanych w `/var/lib/toxicvpn/`.
4. **Obsługiwane typy profili WireGuard:**
   - **`full_tunnel` (pełne wsparcie):** dokładnie 1 sekcja `[Peer]`, `AllowedIPs` zawiera `0.0.0.0/0` (dopuszczalne jest równoczesne `::/0` oraz adresy IPv6 w `Address` i `DNS` - pełna kompatybilność z profilami Proton VPN 2026).
   - **`custom` (wsparcie ograniczone):** profile z wieloma sekcjami `[Peer]` lub bez `0.0.0.0/0` w `AllowedIPs`. Są dopuszczone z czytelnym ostrzeżeniem w GUI i zablokowanym Split Tunnelingiem (`split_mode` wymuszone na `"off"`).

---

## 2. Podział uprawnień i komponentów

### 2.1. Backend uprzywilejowany (`toxicvpn-helper`)
- Ścieżka instalacji: `/usr/libexec/toxicvpn-helper`.
- Format: pojedynczy plik Python 3 korzystający wyłącznie z biblioteki standardowej (zero zewnętrznych zależności z `pip`/`site-packages`).
- Uprawnienia pliku: `root:root`, tryb `0755`.
- Kontrakt wersji: `HELPER_API_VERSION = 1`. GUI weryfikuje zgodność wersji przez `toxicvpn-helper version` przy starcie.
- Autoryzacja domyślna: Polkit (`/usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy`) z polityką `auth_admin`.
- Opcjonalny tryb wygodny (`convenient`): wpis w `/etc/sudoers.d/toxicvpn` (weryfikowany przez `visudo -cf` przed atomowym zapisem), zezwalający wyłącznie na podkomendy operacyjne (`status`, `up`, `down`, `switch`, `reapply`), bez prawa do modyfikacji konfiguracji, importu, usuwania ani `emergency-reset`.

### 2.2. Przestrzeń sekretów (`/etc/wireguard/`)
- Katalog `/etc/wireguard/`: właściciel `root:root`, tryb `0700`.
- Pliki profili `<profil>.conf` oraz kopie zapasowe: `root:root`, tryb `0600`.
- Kopia pierwotna `<profil>.conf.VPNbak0`: tworzona przy pierwszym imporcie/adopcji i oznaczona jako **nienaruszalna** (nigdy nie jest nadpisywana ani usuwana przy rotacji).
- Kopie krokowe `<profil>.conf.VPNbak<N>`: tworzone przed każdą modyfikacją profilu z retencją **10 ostatnich** kopii krokowych (najstarsze powyżej limitu są usuwane przy zachowaniu `.VPNbak0`).
- Archiwum usuniętych profili: `/etc/wireguard/.toxicvpn-archive/` (`root:root`, `0700`), dokąd trafiają pliki podczas `delete` zamiast nieodwracalnego kasowania.

### 2.3. Nietajne metadane (`/var/lib/toxicvpn/`)
- Katalog `/var/lib/toxicvpn/` i podkatalog `profiles/`: `root:<user_primary_group>`, tryb `0750`.
- Pliki `/var/lib/toxicvpn/profiles/<profil>.json` oraz `/var/lib/toxicvpn/manifest.json`: `root:<user_primary_group>`, tryb `0640`.
- **Bezwzględna zasada:** w `/var/lib/toxicvpn/` nigdy nie są zapisywane `PrivateKey`, `PresharedKey` ani pełna treść plików `.conf`. Przechowywane są wyłącznie opcje bezpieczeństwa, ustawienia sieciowe, nazwa źródłowa i historia kroków.

### 2.4. Stan ulotny i blokady (`/run/toxicvpn/`)
- Katalog `/run/toxicvpn/`: `root:root`, tryb `0700`.
- Osobne blokady plikowe (`flock`):
  - `/run/toxicvpn/ctl.lock` - serializacja poleceń sterujących (`up`, `down`, `switch`, `reapply`, `save`, `adopt`, `delete`, `restore`, `autostart`, `convenient`, `emergency-reset`).
  - `/run/toxicvpn/hook.lock` - serializacja wywołań `hook-up` i `hook-down` z poziomu `wg-quick` (rozdzielenie zapobiega zakleszczeniu, gdy `up`/`down`/`switch` wywołuje `systemctl`, który uruchamia `wg-quick`, a ten wywołuje `hook-up`/`hook-down`).
- Pliki stanu `rp_filter`: `/run/toxicvpn/rp_filter_<dev>.json` (`root:root`, `0600`).
  - Zapis jest **idempotentny**: plik tworzony jest wyłącznie wtedy, gdy jeszcze nie istnieje (chroni oryginalną wartość sprzed pierwszego uruchomienia tunelu).
  - `net.ipv4.conf.<dev>.rp_filter=2` (loose reverse path filtering) ustawiane jest wyłącznie na interfejsie tunelu `<iface>` oraz wykrytym interfejsie wyjściowym `<wan_dev>`, **bez dotykania** `net.ipv4.conf.all.rp_filter`.
  - Przy sprzątaniu w `hook-down` / `emergency-reset` przywracana jest oryginalna wartość z `rp_filter_<dev>.json`, a plik stanu jest usuwany.
- Znacznik przełączania: `/run/toxicvpn/switching` (szczegóły w Poprawce A, sekcja 4.1).

---

## 3. Architektura sieciowa (`nftables` i policy routing)

### 3.1. Tabela i łańcuchy `table inet toxicvpn`
Wszystkie reguły zapory są atomowo ładowane do dedykowanej tabeli `table inet toxicvpn` (poprzedzone `destroy table inet toxicvpn` lub atomową podmianą w jednym skrypcie `nft -f -`):

| Łańcuch | Typ / Hook | Priorytet | Przeznaczenie |
|---|---|---|---|
| `route_out` | `type route hook output` | `-150` (`mangle`) | Znakowanie pakietów aplikacji z grupy `wg-split` (`meta skgid <gid> meta mark set 0x100`) pod policy routing |
| `nat_out` | `type nat hook output` | `-100` (`dstnat`) | Przekierowanie zapytań DNS (UDP/TCP 53) dla trybu `only_in_tunnel` (DNAT do `TUNNEL_DNS`) lub `exclude` |
| `filter_out` | `type filter hook output` | `0` (`filter`) | Kill Switch, blokada IPv6 (NDP/MLD + `admin-prohibited`), opcjonalna blokada LAN (`block_lan`), MSS clamping |
| `nat_post` | `type nat hook postrouting` | `100` (`srcnat`) | Maskarada pakietów wykluczonych wychodzących przez WAN w trybie `exclude` |
| `filter_in` | `type filter hook input` | `0` (`filter`) | Ochrona ruchu przychodzącego (akceptacja `established,related`, `lo`, opcjonalne filtrowanie przy `block_lan` / IPv6) |

### 3.2. Znaczniki, tablica routingu i sieci LAN
- `FWMARK_WG_QUICK = 0xca6c` - standardowy znacznik `wg-quick` dla zaszyfrowanego ruchu UDP do endpointu WireGuard.
- `FWMARK_SPLIT = 0x100` - znacznik pakietów procesów należących do grupy `wg-split`.
- `SPLIT_ROUTE_TABLE = 51825` - dedykowana tablica routingu dla trybu `only_in_tunnel`:
  - W trybie `only_in_tunnel` ruch domyślny idzie przez WAN (`main`), natomiast pakiety z `fwmark 0x100` kierowane są przez `ip rule` do tablicy `51825`.
  - Tablica `51825` zawiera trasę domyślną przez `<iface>` oraz zapasową trasę `blackhole default metric 1000`, która uniemożliwia wyciek ruchu na WAN w razie nagłego zniknięcia interfejsu tunelu.
- Zbiór sieci lokalnych/specjalnych `LAN_NETS` i `CGNAT_NETS`:
  ```text
  LAN_NETS = {
      10.0.0.0/8,
      172.16.0.0/12,
      192.168.0.0/16,
      169.254.0.0/16,
      224.0.0.0/4,
      255.255.255.255/32
  }
  CGNAT_NETS = {
      100.64.0.0/10
  }
  ```
- Blokada IPv6 (gdy `block_ipv6 = true` lub aktywny globalny Kill Switch IPv6):
  - Pakiety NDP/MLD (ICMPv6 typy 130, 131, 132, 133, 134, 135, 136, 143) dostają ciche `drop` (bez generowania odpowiedzi zwrotnych i pętli w LAN).
  - Pozostały blokowany ruch IPv6 wychodzący dostaje `meta nfproto ipv6 reject with icmpv6 type admin-prohibited`, co natychmiast sygnalizuje aplikacjom brak IPv6 i przyspiesza fallback na IPv4 (Happy Eyeballs) bez wielosekundowych timeoutów.

### 3.3. Bezstratny parser plików `.conf`
- Parser rozpoznaje nazwy sekcji i kluczy bez rozróżniania wielkości liter (case-insensitive), zachowując oryginalne komentarze, kolejność i niezarządzane linie.
- **Zakazane obce dyrektywy** (odrzucane z błędem `FORBIDDEN_DIRECTIVE` poza blokiem zarządzanym):
  `preup`, `postup`, `predown`, `postdown`, `saveconfig`, `table`, `fwmark`.
- Blok zarządzany przez helper:
  - Ograniczony znacznikami `# --- BEGIN TOXICVPN MANAGED ---` oraz `# --- END TOXICVPN MANAGED ---`.
  - Przy każdym `save` / `adopt` blok jest w całości deterministycznie regenerowany przez helper (wpisy `PostUp`, `PreDown`, `PostDown` wywołujące `/usr/libexec/toxicvpn-helper hook-up %i` i `hook-down %i`, ewentualne `Table = off` w trybie `only_in_tunnel`, `MTU`, `PersistentKeepalive`).
- Bezstratne wyłączanie DNS:
  - Gdy `dns_mode` wymaga wyłączenia lub zastąpienia oryginalnej linii `DNS = ...` z profilu (np. w trybie `only_in_tunnel`, `custom` lub `system`), oryginalna linia nie jest kasowana, lecz prefiksowana łańcuchem `# TOXICVPN-DISABLED-DNS: `. Pozwala to w każdej chwili bezstratnie odzyskać oryginalny adres DNS tunelu.

---

## 4. Pięć obowiązkowych poprawek v5.1

Wszystkie poniższe ustalenia są wiążące i jednoznaczne.

### 4.1. Poprawka A: Atomowe przełączanie profili (`switch` vs `hook-down`)
1. Przed zatrzymaniem starego profilu podczas `toxicvpn-helper switch <nowy>`, helper tworzy plik znacznikowy `/run/toxicvpn/switching`:
   - Właściciel i uprawnienia: `root:root`, tryb `0600`.
   - Zawartość: JSON `{"pid": <int>, "timestamp": "<ISO-8601 UTC>", "target_profile": "<nowy>"}`.
   - Plik jest gwarantowanie usuwany w bloku `finally:` funkcji `switch`.
2. Podczas zatrzymywania starego profilu `hook-down` sprawdza istnienie `/run/toxicvpn/switching` przez `os.open(..., O_RDONLY | O_NOFOLLOW)` i `fstat` (weryfikacja: regular file, właściciel `uid == 0`, brak symlinku).
3. Gdy plik `/run/toxicvpn/switching` jest poprawny:
   - `hook-down` czyści `ip rule` (IPv4 i IPv6), tablicę `51825` oraz przywraca `rp_filter`,
   - `hook-down` **NIE usuwa `table inet toxicvpn`**.
   - Dzięki temu przejściowy Kill Switch pozostaje aktywny przez całe okno przełączania, aż do atomowej podmiany tabeli w `hook-up` nowego profilu.
4. Jeśli uruchomienie nowego profilu nie powiedzie się (blok `except` w `switch`), funkcja `switch` wykonuje kontrolowane sprzątanie (lub przywraca stan bezpieczny zgodnie z polityką Kill Switch) i usuwa `/run/toxicvpn/switching` w `finally:`.

### 4.2. Poprawka B: Jednoznaczna strategia IPv6
1. Parser `.conf` **NIE modyfikuje** linii `AllowedIPs` ani `Address` w pliku profilu WireGuard (nawet jeśli zawierają `::/0` lub adresy IPv6).
2. Blokada ruchu IPv6 jest egzekwowana wyłącznie przez reguły `nftables` w `table inet toxicvpn`.
3. W trybie `split_mode == "exclude"`, `hook-up` dodaje w trybie best-effort (gdy jądro ma włączone IPv6 i brak błędu `EAFNOSUPPORT` / wyłączonego stosu) regułę:
   ```bash
   ip -6 rule add fwmark 0x100 lookup main pref 100
   ```
   Pozwala to wykluczonym aplikacjom korzystać z natywnego IPv6 po WAN nawet wtedy, gdy plik `.conf` zawiera `AllowedIPs = 0.0.0.0/0, ::/0`.
4. Reguła `ip -6 rule` dla `fwmark 0x100` jest obowiązkowo czyszczona w `hook-down` oraz `emergency-reset`.

### 4.3. Poprawka C: Detale reguł `nftables` i rozdzielczość GID / DNS
1. **MSS Clamping odporny na ECN:**
   ```nft
   oifname "<iface>" tcp flags syn / syn,rst tcp option maxseg size set rt mtu
   ```
2. **Numeryczne GID grupy `wg-split`:**
   - Dla obu trybów Split Tunnelingu (`exclude` oraz `only_in_tunnel`) `hook-up` przed wygenerowaniem reguł rozwiązuje GID w Pythonie przez `grp.getgrnam("wg-split").gr_gid` i wstawia w regule wartość numeryczną:
     ```nft
     meta skgid <gid> meta mark set 0x100
     ```
   - Jeśli grupa systemowa `wg-split` nie istnieje, `hook-up` odmawia uruchomienia z błędem `SPLIT_GROUP_MISSING` przed załadowaniem jakichkolwiek reguł do `nftables`.
3. **Warunek `oifname != "lo"` w `nat_post` dla trybu `exclude`:**
   ```nft
   meta mark 0x100 oifname != "lo" oifname != "<iface>" masquerade
   ```
   Zapobiega przypadkowej maskaradzie ruchu pętli zwrotnej `lo`.
4. **Źródło `TUNNEL_DNS` w trybie `only_in_tunnel`:**
   - `hook-up` pobiera docelowy adres DNS z `/var/lib/toxicvpn/profiles/<profil>.json`:
     - gdy `dns_mode == "custom"`: używa pola `custom_dns`,
     - gdy `dns_mode == "tunnel"`: używa pola `tunnel_dns`.
   - Jeśli wybrane pole jest puste (`null`), `hook-up` stosuje fallback: parsuje pierwszą linię `# TOXICVPN-DISABLED-DNS: ` z pliku `/etc/wireguard/<profil>.conf` i wyciąga pierwszy poprawny adres IPv4. Brak poprawnego adresu IPv4 kończy `hook-up` błędem przed załadowaniem reguł DNAT.

### 4.4. Poprawka D: Gating uruchamiania w `bin/wg-split-run`
1. Skrypt `bin/wg-split-run` obsługuje jawne flagi sterujące przed separatorem `--`:
   - `--require-vpn`: wymaga aktywnego interfejsu WireGuard; w przeciwnym razie blokuje uruchomienie aplikacji z kodem wyjścia `77`.
   - `--allow-without-vpn`: zezwala na uruchomienie aplikacji nawet przy nieaktywnym VPN (przeznaczone dla trybu `exclude`).
2. Generator plików `.desktop` (`desktop_gen.py`) **zawsze jawnie wpisuje odpowiednią flagę**:
   - `--require-vpn` przy generowaniu skrótu dla trybu `only_in_tunnel`,
   - `--allow-without-vpn` przy generowaniu skrótu dla trybu `exclude`,
   - `--expect-mode <exclude|only_in_tunnel>` przy generowaniu skrótu z wymuszonym trybem.
3. Jeśli użytkownik wywoła `wg-split-run -- <cmd>` bez żadnej z tych flag, obowiązuje **bezpieczny fallback fail-closed**: jeśli którykolwiek zarządzany profil w `/var/lib/toxicvpn/profiles/*.json` ma `split_mode == "only_in_tunnel"`, a żaden interfejs WireGuard nie jest aktywny, `wg-split-run` blokuje start aplikacji z kodem `77`.

### 4.5. Poprawka E: Jednoznaczna sygnatura podkomendy `restore`
Podkomenda `restore` w `toxicvpn-helper` zawsze przyjmuje jawnie nazwę profilu jako pierwszy argument:
- `toxicvpn-helper restore <profil> original` - przywraca nienaruszalną kopię `<profil>.conf.VPNbak0`.
- `toxicvpn-helper restore <profil> back <N>` - przywraca kopię krokową o `N` kroków wstecz z historii manifestu dla `<profil>`.
- `toxicvpn-helper restore <profil> step <STEP_ID>` - przywraca konkretny wpis o identyfikatorze `step_id` należący do `<profil>`.

---

## 5. Model bezpieczeństwa `toxicvpn-helper`

1. **Walidacja nazwy profilu:**
   - Regex: `^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$` (maksymalnie 15 znaków - limit `IFNAMSIZ - 1` w jądrze Linux).
   - Czarna lista nazw zabronionych: `all`, `default`, `lo`, `tunl0`, `sit0`, `gre0`, `gretap0`, `erspan0`.
   - Sprawdzenie kolizji: zakaz nadpisywania lub aktywacji profilu o nazwie istniejącego w systemie interfejsu sieciowego niebędącego interfejsem WireGuard (`CONFLICT_IFACE`).
2. **Bezpieczny odczyt plików:**
   - Wszystkie operacje odczytu na plikach potencjalnie kontrolowanych lub wrażliwych używają `os.open(path, os.O_RDONLY | os.O_NOFOLLOW)` oraz weryfikacji `os.fstat(fd)` (`stat.S_ISREG`, uprawnienia, właściciel). Eliminuje to ataki symlinkowe i TOCTOU.
3. **Tożsamość użytkownika:**
   - W trybie Polkit tożsamość wywołującego użytkownika pobierana jest wyłącznie ze zmiennej `PKEXEC_UID` (zweryfikowanej w bazie `pwd.getpwuid`), nigdy z `USER`, `SUDO_USER` przy `pkexec` ani `HOME`.
4. **Walidacja danych sieciowych:**
   - Adresy IPv4 walidowane wyłącznie przez `ipaddress.IPv4Address(...)`.
   - Nazwy interfejsów sieciowych (np. `<wan_dev>`) walidowane przez regex `^[a-zA-Z0-9_.-]{1,15}$`.
   - Zero użycia `shell=True` w `subprocess.run`; wszystkie argumenty przekazywane jako listy stringów.
5. **Atomowy zapis plików:**
   - Zapis do pliku tymczasowego w tym samym katalogu tworzonego przez `os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)` (lub docelowe `0o640` + `fchown` dla `/var/lib/toxicvpn/`), `os.fsync(fd)`, zamknięcie, `os.replace(tmp_path, dst_path)` oraz `os.fsync(dir_fd)` na katalogu nadrzędnym.
6. **Weryfikacja `sudoers`:**
   - Przed zapisem `/etc/sudoers.d/toxicvpn` (w trybie `convenient on`) plik tymczasowy jest obowiązkowo sprawdzany przez `visudo -cf <tmp_path>`. Błąd walidacji przerywa operację bez modyfikacji `/etc/sudoers.d/`.
