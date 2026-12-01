---
name: Bug report / Zgłoszenie błędu
about: Report a bug in ToxicVPN (wg-gui) / Zgłoś błąd w ToxicVPN (wg-gui)
title: "[BUG] "
labels: bug
---

## Opis problemu / Description
Opisz krótko, co poszło nie tak i jak odtworzyć problem.
Briefly describe what happened and how to reproduce it.

## Środowisko / Environment
- Wersja ToxicVPN (`About` / `wg-gui-helper version`):
- System (np. `cat /etc/os-release`):
- Jądro (`uname -r`):
- Środowisko graficzne (np. XFCE):

## Logi i diagnostyka sieci / Logs & network state
Przy problemach z routingiem, Kill Switchem lub Split Tunnelingiem dołącz (usuń ewentualne prywatne adresy IP przed wysłaniem):

```bash
ip -4 rule show
ip -6 rule show
ip route show table 51825
sudo nft list table inet wg_gui
# Opcjonalnie przy podejrzeniu kolizji z innymi regułami zapory:
# sudo nft list ruleset
```

## Oczekiwane zachowanie / Expected behavior
Napisz, czego oczekiwałeś.
