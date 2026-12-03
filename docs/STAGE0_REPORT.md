# wg-gui - Raport Empiryczny Etapu 0 (Debian 13 / trixie)

> **Uwaga historyczna:** Dokument ten rejestruje wynik testów z 2026-11-26 przed zmianą nazwy projektu z wg-gui na ToxicVPN (v0.3.0) i refaktoryzacją ścieżek oraz tabeli nftables.

**Data wykonania (UTC):** `2026-11-26T16:53:30Z`  
**Środowisko testowe:** rootless QEMU/KVM VM na Worker1 (`worker1-agent`), user-mode NAT (`127.0.0.1:2222-:22`, brak `bridge`/`macvlan`)  
**Obraz bazowy:** `debian-13-genericcloud-amd64.qcow2`  
**System w VM:** `Debian GNU/Linux 13 (trixie)`, kernel `6.12.118+deb13-cloud-amd64`  
**Wersje narzędzi w VM:** `Python 3.13.5`, `nftables v1.1.3 (Commodore Bullmoose #4)`, `wireguard-tools v1.0.20210914`, `openresolv` (`/usr/sbin/resolvconf`), `polkitd`

---

## 1. Podsumowanie `scripts/stage0_probe.sh`

**Wynik łączny:** `PASS=17`, `WARN=3`, `FAIL=0` (kod wyjścia `0`).

| Status | Test | Szczegóły |
|---|---|---|
| PASS | `system_info` | `OS=Debian GNU/Linux 13 (trixie); kernel=6.12.118+deb13-cloud-amd64` |
| PASS | `python3` | `Python 3.13.5` |
| PASS | `nftables` | `nftables v1.1.3 (Commodore Bullmoose #4)` |
| PASS | `wireguard_tools` | `wireguard-tools v1.0.20210914` |
| PASS | `wg_quick_bin` | `/usr/bin/wg-quick` |
| PASS | `resolvconf_bin` | `/usr/sbin/resolvconf` |
| PASS | `network_services` | `systemd-resolved=inactive; NetworkManager=inactive` (minimalny obraz cloud) |
| WARN | `pkg_python3-gi` | niezainstalowany w minimalnym obrazie cloud (wymagany dla GUI GTK3 na docelowym XFCE) |
| WARN | `pkg_gir1.2-gtk-3.0` | niezainstalowany w minimalnym obrazie cloud (wymagany dla GUI GTK3 na docelowym XFCE) |
| PASS | `polkit_packages` | znaleziono: `polkitd` |
| PASS | `netns_setup` | utworzono izolowane `wg_gui_stage0_test` z interfejsem dummy `wg0` |
| PASS | `nft_destroy_idempotent` | `destroy table inet wg_gui_probe` działa idempotentnie dla nieistniejącej i istniejącej tabeli |
| PASS | `nft_table_comment_json` | `comment "wg-gui:v1:..."` bezpośrednio na `table inet wg_gui_probe` odczytany poprawnie z `nft -j` |
| PASS | `nft_v51_ruleset` | załadowano `route_out` (`mangle`), `nat_out` (`DNAT DNS`), `filter_out` (`MSS ECN + IPv6 NDP/MLD + reject admin-prohibited`), `nat_post` (`masquerade` z `oifname != "lo"`) |
| PASS | `ip_route_table_51825` | dodano `blackhole default table 51825 metric 1000` |
| PASS | `ip6_rule_fwmark` | dodano i usunięto `ip -6 rule fwmark 0x100 lookup main pref 100` |
| PASS | `host_rp_filter_read` | `all=0; default=2` |
| PASS | `netns_rp_filter_set` | ustawiono `net.ipv4.conf.wg0.rp_filter=2` bez modyfikacji `conf.all` |
| WARN | `conf_inspect` | pominięto (nie podano opcjonalnej ścieżki `.conf`) |
| PASS | `wg_quick_hooks` | wykryto obsługę `POST_UP`/`PRE_DOWN`/`POST_DOWN` oraz `trap 'del_if; exit' INT TERM EXIT` w `/usr/bin/wg-quick` |

---

## 2. Testy empiryczne `wg-quick` w izolowanym `netns`

Testy przeprowadzono w izolowanej przestrzeni nazw `wg_quick_emp_test` z jednorazowym profilem testowym `/tmp/dummy0.conf` (klucze wygenerowane lokalnie i usunięte w `trap` po teście).

### Test A: `AllowedIPs = 0.0.0.0/0, ::/0` przy `Address = 10.200.0.2/32` (samo IPv4)
- **Wynik:** `TEST_A_UP_EXIT=0`, `TEST_A_IFACE=PRESENT`.
- **Obserwacje:**
  - `wg-quick` bezbłędnie utworzył interfejs `dummy0` (`type wireguard`), ustawił `fwmark 51820` (`0xca6c`) oraz dodał reguły policy routingu dla obu stosów:
    - IPv4: `32764: from all lookup main suppress_prefixlength 0`, `32765: not from all fwmark 0xca6c lookup 51820`
    - IPv6: `32764: from all lookup main suppress_prefixlength 0`, `32765: not from all fwmark 0xca6c lookup 51820`
  - `wg-quick down` czysto usunął wszystkie reguły i interfejs.
- **Wniosek:** Potwierdza empirycznie **Poprawkę B** ze Specyfikacji v5.1 - parser `.conf` nie musi i nie powinien modyfikować `AllowedIPs` ani `Address`.

### Test B: Celowo nieudany `PostUp = /bin/false`
- **Wynik:** `TEST_B_UP_EXIT=1`, `TEST_B_IFACE_AFTER_FAIL=CLEANED_UP`.
- **Obserwacje:**
  - Po błędzie `PostUp` aktywował się `trap 'del_if; exit' INT TERM EXIT` (linia 329 `/usr/bin/wg-quick`), który automatycznie wycofał reguły `nft`, usunął reguły `ip -4 rule` i `ip -6 rule` oraz skasował interfejs `dummy0`.
- **Wniosek:** Gdy `wg-gui-helper hook-up` zwróci błąd (np. `SPLIT_GROUP_MISSING` lub `NFT_ERROR`), `wg-quick` gwarantuje automatyczny rollback interfejsu i nie zostawia osieroconego tunelu.

---

## 3. Decyzje zamrożone na podstawie Etapu 0

1. **Komentarz metadanych `wg-gui:v1:...`:** Zamrożony jednoznacznie **bezpośrednio na obiekcie `table inet wg_gui`** (odczyt pola `table.comment` z `nft -j list table inet wg_gui`). Fallback na regułę `lo` nie jest potrzebny.
2. **Kontrakt `adopt` vs `save`:** `adopt import <profil>` akceptuje wyłącznie `source_filename` (plik w `/etc/wireguard/`, regex `^[a-zA-Z0-9_.-]+\.conf$`, odczyt przez `O_NOFOLLOW + fstat`). Import zewnętrznych plików `.conf` z katalogu użytkownika odbywa się wyłącznie przez `save <profil>` z `"is_import": true` i `conf_text` na `stdin`.

---

## 4. Stan VM na Worker1 po Etapie 0

- **Stan:** zatrzymana czysto (`worker_vm_prep.sh stop`).
- **Zachowane artefakty na Worker1 (`/var/cache/worker/vm/wg-gui-deb13/`):**
  - `debian-13-genericcloud-amd64.qcow2` (obraz bazowy),
  - `overlay.qcow2` (z doinstalowanymi `wireguard-tools`, `nftables`, `openresolv`, `iproute2`),
  - `seed.iso` oraz dedykowany klucz SSH `vm_id_ed25519`.
- Powrót do testów w kolejnych iteracjach wymaga wyłącznie `worker_vm_prep.sh start` (lub `snapshot-reset` dla czystego overlay).
