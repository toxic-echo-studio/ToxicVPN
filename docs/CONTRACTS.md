# toxicvpn - Zamrożone Kontrakty API i Struktur Danych

**Wersja dokumentu:** `1.0` (zgodna ze Specyfikacją `v5.1`)  
**Wersja API helpera:** `HELPER_API_VERSION = 1`

Ten dokument definiuje zamrożone stałe, schematy plików JSON oraz kontrakty CLI dla `toxicvpn-helper` i `wg-split-run`. Zmiana dowolnego z poniższych pól lub kodów wymaga podbicia wersji schematu lub `HELPER_API_VERSION`.

---

## 1. Stałe globalne

```python
HELPER_API_VERSION = 1
HELPER_PATH = "/usr/libexec/toxicvpn-helper"

FWMARK_WG_QUICK = 0xca6c
FWMARK_SPLIT = 0x100
SPLIT_ROUTE_TABLE = 51825

PROFILE_NAME_REGEX = r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$"
IFACE_NAME_REGEX = r"^[a-zA-Z0-9_.-]{1,15}$"
SOURCE_FILENAME_REGEX = r"^[a-zA-Z0-9][a-zA-Z0-9 _.()+#-]*\.conf$"

FORBIDDEN_PROFILE_NAMES = (
    "all",
    "default",
    "lo",
    "tunl0",
    "sit0",
    "gre0",
    "gretap0",
    "erspan0",
)

FORBIDDEN_CONF_DIRECTIVES = (
    "preup",
    "postup",
    "predown",
    "postdown",
    "saveconfig",
    "table",
    "fwmark",
)

MANAGED_BLOCK_BEGIN = "# --- BEGIN TOXICVPN MANAGED ---"
MANAGED_BLOCK_END = "# --- END TOXICVPN MANAGED ---"
DISABLED_DNS_PREFIX = "# TOXICVPN-DISABLED-DNS: "

LAN_NETS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
)
CGNAT_NETS = (
    "100.64.0.0/10",
)
```

---

## 2. Format komentarza metadanych w `table inet toxicvpn`

### 2.1. Dokładny format stringu
```text
toxicvpn:v1:profile=<P>:mode=<off|exclude|only_in_tunnel|switching>:ks=<0|1>:lan_block=<0|1>:ipv6_block=<0|1>
```

Przykłady:
- `toxicvpn:v1:profile=proton-pl:mode=off:ks=1:lan_block=0:ipv6_block=1`
- `toxicvpn:v1:profile=proton-pl:mode=exclude:ks=1:lan_block=1:ipv6_block=1`
- `toxicvpn:v1:profile=proton-pl:mode=only_in_tunnel:ks=1:lan_block=0:ipv6_block=1`
- `toxicvpn:v1:profile=proton-pl:mode=switching:ks=1:lan_block=0:ipv6_block=1`

### 2.2. Lokalizacja komentarza w `nftables` (zamrożona po Etapie 0)
- **Położenie jedyne i obowiązkowe:** bezpośrednio na obiekcie tabeli `table inet toxicvpn` (zweryfikowane empirycznie na Debian 13 / `nftables v1.1.3` w `docs/STAGE0_REPORT.md`):
  ```nft
  table inet toxicvpn {
      comment "toxicvpn:v1:profile=proton-pl:mode=exclude:ks=1:lan_block=0:ipv6_block=1"
      ...
  }
  ```
- Parser komendy `status` odczytuje obiekt `table` z wyniku `nft -j list table inet toxicvpn` i parsuje pole `table.comment`.

---

## 3. Schemat `/var/lib/toxicvpn/profiles/<profil>.json`

Plik nietajnych metadanych pojedynczego profilu (`root:<user_primary_group>`, `0640`). Nigdy nie zawiera kluczy prywatnych.

| Pole | Typ JSON | Wartość domyślna / dozwolone wartości | Opis |
|---|---|---|---|
| `schema_version` | `int` | `1` (stała) | Wersja schematu pliku profilu |
| `profile` | `str` | Zgodne z `PROFILE_NAME_REGEX` | Nazwa profilu / interfejsu WG |
| `original_filename` | `str \| null` | `null` | Oryginalna nazwa zaimportowanego pliku `.conf` |
| `profile_kind` | `str` | `"full_tunnel" \| "custom"` | Klasyfikacja profilu (1 `[Peer]` + `0.0.0.0/0` vs niestandardowy) |
| `kill_switch` | `bool` | `true` | Czy aktywny jest Kill Switch `nftables` |
| `block_ipv6` | `bool` | `true` | Czy blokować ruch IPv6 podczas aktywnego tunelu |
| `block_ipv6_global` | `bool` | `false` | Czy utrzymywać globalną blokadę IPv6 |
| `block_lan` | `bool` | `false` | Czy blokować ruch do `LAN_NETS` |
| `block_forward` | `bool` | `false` | Czy blokować ruch przekazywany (`hook forward`, np. Docker/VM/hotspot) poza tunel |
| `split_mode` | `str` | `"off" \| "exclude" \| "only_in_tunnel"` (domyślnie `"off"`) | Tryb Split Tunnelingu (wymuszone `"off"` dla `custom`) |
| `dns_mode` | `str` | `"tunnel" \| "custom" \| "system"` (domyślnie `"tunnel"`) | Tryb obsługi DNS |
| `tunnel_dns` | `str \| null` | IPv4 lub `null` | Adres DNS wyciągnięty z profilu tunelu |
| `custom_dns` | `str \| null` | IPv4 lub `null` | Własny adres DNS użytkownika (dla `dns_mode == "custom"`) |
| `fallback_dns` | `str \| null` | IPv4 lub `null` | Opcjonalny zapasowy adres DNS IPv4 |
| `mtu` | `int \| null` | `1280..1500` lub `null` | Nadpisanie `MTU` w sekcji `[Interface]` |
| `persistent_keepalive` | `int \| null` | `0..65535` lub `null` | Nadpisanie `PersistentKeepalive` w sekcji `[Peer]` |
| `updated_at` | `str` | ISO-8601 UTC z sufiksem `Z` | Czas ostatniego zapisu |

Przykład:
```json
{
  "schema_version": 1,
  "profile": "proton-pl",
  "original_filename": "pl-free-01.protonvpn.udp.conf",
  "profile_kind": "full_tunnel",
  "kill_switch": true,
  "block_ipv6": true,
  "block_ipv6_global": false,
  "block_lan": false,
  "block_forward": false,
  "split_mode": "off",
  "dns_mode": "tunnel",
  "tunnel_dns": "10.2.0.1",
  "custom_dns": null,
  "fallback_dns": null,
  "mtu": null,
  "persistent_keepalive": 25,
  "updated_at": "2026-11-26T16:30:00Z"
}
```

---

## 4. Schemat `/var/lib/toxicvpn/manifest.json`

Dziennik operacji na profilach i historii kopii krokowych (`root:<user_primary_group>`, `0640`).

| Pole | Typ JSON | Opis |
|---|---|---|
| `schema_version` | `int` | Stała `1` |
| `next_step_id` | `int` | Monotonicznie rosnący licznik ID kroku, start od `1` |
| `entries` | `list[object]` | Chronologiczna lista wpisów historii |

Struktura elementu w `entries`:
- `step_id`: `int` (unikalne ID >= 1)
- `timestamp`: `str` (ISO-8601 UTC z `Z`)
- `profile`: `str` (nazwa profilu)
- `action`: `"import" | "adopt" | "save" | "restore" | "delete"`
- `backup_file`: `str | null` (nazwa pliku kopii w `/etc/wireguard/`, np. `"proton-pl.conf.VPNbak1"`, albo `null`)
- `profile_json_snapshot`: `dict | null` (migawka nietajnego `profiles/<profil>.json` sprzed zmiany, bez kluczy prywatnych)
- `note`: `str` (krótki opis operacji)

Przykład:
```json
{
  "schema_version": 1,
  "next_step_id": 2,
  "entries": [
    {
      "step_id": 1,
      "timestamp": "2026-11-26T16:30:00Z",
      "profile": "proton-pl",
      "action": "import",
      "backup_file": "proton-pl.conf.VPNbak0",
      "profile_json_snapshot": null,
      "note": "Initial import from pl-free-01.protonvpn.udp.conf"
    }
  ]
}
```

---

## 5. Schemat `/run/toxicvpn/rp_filter_<dev>.json`

Ulubiony zapis oryginalnej wartości `net.ipv4.conf.<dev>.rp_filter` (`root:root`, `0600`). Tworzony wyłącznie, jeśli plik jeszcze nie istnieje.

```json
{
  "iface": "enp2s0",
  "original_value": 1,
  "saved_at": "2026-11-26T16:31:00Z"
}
```

| Pole | Typ JSON | Opis |
|---|---|---|
| `iface` | `str` | Nazwa interfejsu zgodna z `IFACE_NAME_REGEX` |
| `original_value` | `int` | Pierwotna wartość sysctl (`0`, `1` lub `2`) |
| `saved_at` | `str` | ISO-8601 UTC z `Z` |

---

## 6. Kontrakt CLI i JSON dla `toxicvpn-helper`

### 6.1. Wspólna obwiednia odpowiedzi na `stdout`
Każda podkomenda `toxicvpn-helper` wypisuje na `stdout` pojedynczy obiekt JSON (kodowanie UTF-8). Logi diagnostyczne (jeśli wystąpią) kierowane są wyłącznie na `stderr`.

**Sukces (exit code `0`):**
```json
{
  "ok": true,
  "command": "<cmd>",
  "data": {}
}
```

**Błąd (exit code `!= 0`, z wyjątkiem `hook-down`):**
```json
{
  "ok": false,
  "command": "<cmd>",
  "error_code": "<UPPER_SNAKE_CASE>",
  "message": "<czytelny opis błędu>"
}
```

**Wyjątek dla `hook-down`:**
`hook-down` jest procedurą sprzątającą wywoływaną przez `wg-quick PostDown`. Zawsze kończy się kodem wyjścia `0`, aby nie blokować zatrzymania usługi `systemd`. Ewentualne problemy cząstkowe są zwracane w polu `data.warnings` (lista stringów) oraz logowane na `stderr`.

### 6.2. Standardowe kody błędów (`error_code`)
| `error_code` | Znaczenie |
|---|---|
| `INVALID_ARGS` | Nieprawidłowa liczba lub format argumentów CLI / JSON na `stdin` |
| `INVALID_PROFILE_NAME` | Nazwa profilu nie spełnia `PROFILE_NAME_REGEX` lub jest na `FORBIDDEN_PROFILE_NAMES` |
| `FORBIDDEN_DIRECTIVE` | Plik `.conf` zawiera zabronioną dyrektywę z `FORBIDDEN_CONF_DIRECTIVES` |
| `UNMANAGED_WG_ACTIVE` | Wykryto aktywny interfejs WireGuard niezarządzany przez `toxicvpn` |
| `SPLIT_GROUP_MISSING` | Brak grupy systemowej `wg-split` przy próbie aktywacji trybu `exclude` / `only_in_tunnel` |
| `CONFLICT_IFACE` | Nazwa profilu koliduje z istniejącym w systemie interfejsem nie-WG |
| `LOCK_ERROR` | Nie udało się pozyskać blokady `ctl.lock` lub `hook.lock` |
| `NFT_ERROR` | Błąd wywołania `nft` lub weryfikacji reguł `table inet toxicvpn` |
| `SYSTEMCTL_ERROR` | Błąd operacji `systemctl` (`start`/`stop`/`enable`/`disable`) |
| `NOT_FOUND` | Nie znaleziono profilu, kopii zapasowej lub wpisu `step_id` |
| `PERMISSION_ERROR` | Błąd uprawnień, tożsamości `PKEXEC_UID`, symlinku lub `visudo -cf` |
| `INTERNAL_ERROR` | Nieoczekiwany błąd wewnętrzny helpera |

### 6.3. Specyfikacja wszystkich 15 podkomend

| # | Podkomenda i arność | `stdin` | Schemat `data` (sukces) |
|---|---|---|---|
| 1 | `version` (0 arg.) | brak | `{"api_version": 1, "helper_path": "/usr/libexec/toxicvpn-helper"}` |
| 2 | `status [profil]` (0 lub 1 arg.) | brak | `{"active_interfaces": [...], "managed_profiles": [...], "nft_table_present": bool, "nft_rule_loss_detected": bool, "nft_meta": dict \| null, "unmanaged_wg_active": bool, "autostart_profile": str \| null, "convenient_mode": bool, "profile_detail": dict \| null}` |
| 3 | `up <profil>` (1 arg.) | brak | `{"profile": str, "active": true}` |
| 4 | `down <profil>` (1 arg.) | brak | `{"profile": str, "active": false}` |
| 5 | `switch <nowy_profil>` (1 arg.) | brak | `{"previous_profile": str \| null, "active_profile": str}` |
| 6 | `reapply <profil>` (1 arg.) | brak | `{"profile": str, "reapplied": true}` |
| 7 | `hook-up <profil>` (1 arg.) | brak | `{"profile": str, "wan_dev": str, "split_mode": str, "nft_loaded": true}` |
| 8 | `hook-down <profil>` (1 arg.) | brak | `{"profile": str, "switching": bool, "nft_removed": bool, "warnings": [str]}` |
| 9 | `save <profil>` (1 arg.) | JSON z ustawieniami profilu (`settings` jak w `profiles/<profil>.json` bez `schema_version`/`updated_at`, opcjonalnie `"reapply_if_active": bool`); przy edycji ustawien bez przesylania kluczy `"is_import": false`, `"conf_text": null` (helper wczytuje istniejacy `.conf` z dysku); przy imporcie lub Edytorze Raw `"conf_text": str` (oraz `"is_import": true` i opcjonalnie `"original_filename": str \| null` dla nowego profilu) | `{"profile": str, "step_id": int, "backup_file": str \| null, "profile_json": dict, "reapplied": bool}` |
| 10 | `adopt scan` (1 arg.) lub `adopt import <profil>` (2 arg.) | `scan`: brak; `import`: JSON `{"source_filename": str, "settings": dict \| null}` (wyłącznie sama nazwa pliku w `/etc/wireguard/`, bez `/` ani `..`, walidowana przez `SOURCE_FILENAME_REGEX`, otwierana przez `O_RDONLY \| O_NOFOLLOW` + `fstat`) | `scan`: `{"unmanaged_files": [{"name": str, "valid_name": bool, "profile_kind": str, "has_forbidden": bool, "suggested_profile": str}]}`; `import`: `{"profile": str, "profile_kind": str, "step_id": int, "backup_file": str}` |
| 11 | `delete <profil> <archive\|purge>` (2 arg.) | brak | `{"profile": str, "mode": "archive" \| "purge", "archived_to": str \| null, "step_id": int}` |
| 12 | `restore <profil> original` (2 arg.) lub `restore <profil> back <N>` (3 arg.) lub `restore <profil> step <STEP_ID>` (3 arg.) | brak | `{"profile": str, "restored_from": str, "step_id": int}` |
| 13 | `autostart <profil> <on\|off>` (2 arg.) | brak | `{"enabled": bool, "profile": str \| null}` |
| 14 | `convenient on` (1 arg.) lub `convenient off` (1 arg.) | brak | `{"enabled": bool, "sudoers_file": "/etc/sudoers.d/toxicvpn"}` |
| 15 | `emergency-reset` (0 arg.) | brak | `{"stopped_interfaces": [str], "nft_removed": bool, "rules_cleaned": bool, "rp_filter_restored": [str]}` |

Uwagi do `status`:
- Wywołanie `status` bez argumentów lub z pustym argumentem `""` zwraca pełny stan systemu (`profile_detail: null`).
- Wywołanie `status <profil>` dołącza dodatkowo szczegółowe nietajne dane wybranego profilu w `profile_detail`.

### 6.4. Dokładny szablon `/etc/sudoers.d/toxicvpn`
Plik tworzony z uprawnieniami `root:root`, tryb `0440`, wyłącznie po pozytywnym przejściu `visudo -cf`:

```sudoers
# Managed by toxicvpn-helper (convenient mode)
Defaults:<USERNAME> !requiretty
<USERNAME> ALL=(root) NOPASSWD: /usr/libexec/toxicvpn-helper status
<USERNAME> ALL=(root) NOPASSWD: /usr/libexec/toxicvpn-helper status *
<USERNAME> ALL=(root) NOPASSWD: /usr/libexec/toxicvpn-helper up *
<USERNAME> ALL=(root) NOPASSWD: /usr/libexec/toxicvpn-helper down *
<USERNAME> ALL=(root) NOPASSWD: /usr/libexec/toxicvpn-helper switch *
<USERNAME> ALL=(root) NOPASSWD: /usr/libexec/toxicvpn-helper reapply *
```

Zabezpieczenia:
- `<USERNAME>` pochodzi wyłącznie z `pwd.getpwuid(int(os.environ["PKEXEC_UID"])).pw_name` i jest walidowane pod kątem bezpiecznych znaków (`^[a-z_][a-z0-9_-]{0,31}$`).
- Tryb `convenient` celowo NIE obejmuje podkomend `save`, `adopt`, `delete`, `restore`, `autostart`, `convenient`, `hook-up`, `hook-down` ani `emergency-reset`.

---

## 7. Kontrakt CLI dla `bin/wg-split-run`

### 7.1. Składnia
```text
wg-split-run [--require-vpn | --allow-without-vpn | --expect-mode <exclude|only_in_tunnel>] -- <cmd> [args...]
```

- Flagi `--require-vpn`, `--allow-without-vpn` oraz `--expect-mode` wzajemnie się wykluczają (podanie więcej niż jednej naraz kończy się błędem składni i kodem wyjścia `2`).
- Separator `--` jest obowiązkowy przed poleceniem docelowym `<cmd>`.

### 7.2. Logika gatingu i uruchomienia
1. Wykrycie aktywnego interfejsu WireGuard odbywa się lokalnie bez uprawnień roota (odczyt `/sys/class/net/*/uevent` lub `ip -o link show type wireguard`).
2. Decyzja:
   - `--require-vpn`: jeśli brak aktywnego interfejsu WG, wypisz komunikat na `stderr` (oraz opcjonalnie powiadomienie desktopowe `notify-send`) i zakończ z kodem `77`.
   - `--allow-without-vpn`: uruchom `<cmd>` niezależnie od stanu VPN.
   - `--expect-mode <mode>`: sprawdza czy aktywny profil ma oczekiwany tryb. Dla `only_in_tunnel` wymaga aktywnego VPN. Dla `exclude` pozwala na brak VPN, chyba że aktywny jest inny tryb.
   - Brak flagi (fallback fail-closed): sprawdź nietajne pliki `/var/lib/toxicvpn/profiles/*.json`. Jeśli którykolwiek profil ma `"split_mode": "only_in_tunnel"` i brak aktywnego interfejsu WG, zablokuj start z kodem `77`. W przeciwnym razie uruchom `<cmd>`.
3. Uruchomienie docelowego procesu odbywa się w grupie `wg-split` (`sg wg-split` lub odpowiednik zachowujący bezpieczne przekazanie tablicy argumentów `argv` bez interpolacji powłoki).

### 7.3. Kody wyjścia `bin/wg-split-run`
| Kod wyjścia | Znaczenie |
|---|---|
| `0` | Proces `<cmd>` zakończył się sukcesem |
| `2` | Błąd składni wywołania `wg-split-run` (brak `--`, brak `<cmd>`, sprzeczne flagi) |
| `77` | Uruchomienie zablokowane przez gating VPN (`--require-vpn` lub fallback fail-closed przy braku aktywnego WG) |
| `126` / `127` | Nie można uruchomić lub nie znaleziono `<cmd>` |
| inny | Kod wyjścia zwrócony przez uruchomiony proces `<cmd>` |
