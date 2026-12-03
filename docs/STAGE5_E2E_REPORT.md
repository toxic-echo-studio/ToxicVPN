# wg-gui - Raport E2E z Poligonu Sieciowego (Debian 13 / Worker1)

> **Uwaga historyczna:** Dokument ten rejestruje wynik testów z 2026-11-26 przed zmianą nazwy projektu z wg-gui na ToxicVPN (v0.3.0) i refaktoryzacją ścieżek oraz tabeli nftables.

**Data wykonania (UTC):** `2026-11-26T17:47:05Z`  
**Środowisko testowe:** rootless QEMU/KVM VM na Worker1 (`worker1-agent`), user-mode NAT (`127.0.0.1:2222-:22`, brak `bridge`/`macvlan`)  
**System w VM:** `Debian GNU/Linux 13 (trixie)`, kernel `6.12.118+deb13-cloud-amd64`  
**Skrypt testowy:** `scripts/e2e_vm_test.sh`  
**Wynik końcowy:** **`PASS=9`, `FAIL=0`** (`exit 0`), VM czysto zatrzymana po teście (`worker_vm_prep.sh stop`).

---

## 1. Wyniki 9 bloków E2E na żywej VM Debian 13

| Blok | Nazwa testu | Status | Zweryfikowane zachowanie |
|---|---|---|---|
| 1 | `E2E_1_bootstrap_version` | PASS | Instalacja `wg-gui-helper` (`0755 root:root`), `org.wggui.helper.policy` (`0644 root:root`), `/var/lib/wg-gui` (`0750 root:testuser`); wywołanie `version` jako nieuprzywilejowany `testuser` zwróciło `ok: true` i `api_version: 1`. |
| 2 | `E2E_2_convenient_sudoers` | PASS | `convenient on` utworzył `/etc/sudoers.d/wg-gui` (`0440`, walidacja `visudo -cf`); `sudo -n ... status` (bez `""`) przeszedł jako `testuser`, natomiast `sudo -n ... convenient off` został odrzucony przez `sudo`. |
| 3 | `E2E_3_import_proton_secrets` | PASS | Import profilu Proton-style (`::/0`, komentarze inline, długa nazwa `wg-PL-FREE-102.conf` -> `proton-pl-102`): pliki `.conf` i `.VPNbak0` z trybem `0600`, metadane `0640:testuser`, zero wystąpień `PrivateKey` w `/var/lib/wg-gui/`. |
| 4 | `E2E_4_up_rpf_loss_reapply` | PASS | Realny `up proton-pl-102`, obecność `DEVTYPE=wireguard`, `table.comment` w `nft -j`, `rp_filter=2` na interfejsie tunelu i WAN bez zmiany `net.ipv4.conf.all.rp_filter`; po `nft delete table inet wg_gui` `status` wykrył `nft_rule_loss_detected: true`, a `reapply` przywrócił tabelę. |
| 5 | `E2E_5_switch_profiles` | PASS | Przełączenie `proton-pl-102` -> `proton-ch-01`: stary interfejs zamknięty, nowy podniesiony, `table.comment` zaktualizowany na `proton-ch-01`, znacznik `/run/wg-gui/switching` posprzątany. |
| 6 | `E2E_6_split_and_wg_split_run` | PASS | Zapis z `conf_text: null` i `reapply_if_active: true`: tryb `exclude` (`ip -4/-6 rule` dla `0x100`, `skgid`, `dnat`, `masquerade` z `oifname != "lo"`) oraz `only_in_tunnel` (`Table = off`, `# WG-GUI-DISABLED-DNS:`, tablica `51825` z `blackhole default`, reguły `pref 85/90/100`); żywy `bin/wg-split-run --require-vpn -- id -gn` zwrócił `wg-split` (`0`) przy UP i kod `77` przy DOWN, a `--allow-without-vpn` zwrócił `wg-split` (`0`) przy DOWN; `down` posprzątał tabelę `nft`, reguły i przywrócił `rp_filter`. |
| 7 | `E2E_7_autostart_restore_emergency` | PASS | `autostart` wymusił maks. 1 włączoną usługę `wg-quick@*`; `restore back 1`, `back 2`, `original` odtworzyły spójnie `.conf` (bez `Table = off`, odprefiksowany `DNS =`) i JSON (`split_mode: "off"`); po nagłym `ip link del` `emergency-reset` wyczyścił `table inet wg_gui`, reguły `0x100` i tablicę `51825`. |
| 8 | `E2E_8_gtk3_xvfb_smoke` | PASS | Jako `testuser` pod `xvfb-run`: załadowano `assets/style.css` przez `Gtk.CssProvider`, `assets/wg-gui.svg`, otwarto `MainWindow`, wykonano `system_probe.run_diagnostics` i pętlę zdarzeń GTK3 bez błędów i wyjątków. |
| 9 | `E2E_9_full_uninstall_clean` | PASS | `convenient off`, `delete ... purge`, usunięcie helpera, `.policy`, `/var/lib/wg-gui`, `/run/wg-gui` i grupy `wg-split`; potwierdzono brak pozostałych plików i reguł w jądrze. |

---

## 2. Błędy złapane na żywej VM i naprawione regresyjnie

1. **`_default_cmd_runner` w `install/wg-gui-helper` (brakujące `nmcli` na minimalnym Debianie):**
   - *Objaw:* Na systemie bez NetworkManagera (`nmcli` nieobecne w `PATH`), `subprocess.run(["nmcli", ...])` rzucał nieobsłużony `FileNotFoundError` (`OSError`).
   - *Naprawa:* `_default_cmd_runner` przechwytuje `OSError` i zwraca `CmdResult(127, "", str(exc))`, dzięki czemu `_detect_router_dns` bezpiecznie przechodzi do kolejnego kandydata (bramy domyślnej lub `fallback_dns`).
2. **`_acquire_lock` w `install/wg-gui-helper` (maskowanie błędów jako `LOCK_ERROR`):**
   - *Objaw:* Blok `except OSError:` w `_acquire_lock` obejmował `yield`, przez co dowolny `OSError` rzucony wewnątrz podkomendy był raportowany jako `LOCK_ERROR`.
   - *Naprawa:* Zawężono `except OSError` wyłącznie do samego `fcntl.flock(fd, fcntl.LOCK_EX)` przed `yield`.
3. **Reguły `pref 85/90/100` w trybie `only_in_tunnel` i sprzątanie `pref 90`:**
   - *Naprawa:* Dodano jawnie regułę `pref 85` (`fwmark 0x100 to <tunnel_dns>/32 lookup 51825`) obok `pref 90` i `pref 100`, oraz czyszczenie `pref 90` w `_cleanup_split_routing`.
4. **Regresja w `tests/test_helper_unit.py`:**
   - Dodano testy weryfikujące `pref 85/90/100` + sprzątanie `pref 90` oraz zachowanie `_default_cmd_runner` i `_acquire_lock` przy brakującej binarce i `OSError`.
