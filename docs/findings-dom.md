# Wi-Fi artifacts in Windows 11 memory

I took three memory dumps of my Windows 11 VM with a USB wifi adapter attached.
One was a baseline memory dump with no networks, while the other two were as follows:
One connected to my S25 ultra hotspot with WPA3 and Wifi 6
One connected to my Z Flip 3 hotspot with WPA2.

These were taken during a single boot, and then I did a reboot and dumped the Z Flip 3 again except with WPA3.
I then searched for SSIDs, passphrases and derived keys of two phone hotspots.  
The networks are referred to as ZF3 and S25, but their information is on my laptop.

## Setup

| Item | Value |
| --- | --- |
| Guest OS | Windows 11 IoT Enterprise LTSC 2024, build 26100 (24H2) |
| Hypervisor | QEMU/KVM |
| Wi-Fi adapter | Realtek RTL8852CU (USB `0bda:c832`), passed through by host port |
| Acquisition | QEMU monitor `dump-guest-memory`|
| Analysis | Volatility 3 2.28.2 (`-s ~/.cache/volatility3/symbols`), grep, some python scripts |

For simplicity purposes, we will just refer to these three dumps that were done in the same boot.

| Dump | State |
| --- | --- | --- |
| `baseline.elf` | Wi-Fi driver installed but nothing connected |
| `baseline-connected.elf` | Connected to S25 (WPA3-SAE); ZF3 wifi saved |
| `baseline-connected-zflip3.elf` | Connected to ZF3, hotspot set to WPA2 |

These dumps have the same kernel base (`0xf80080600000`) and DTB (`0x1ae000`)

## Summary

| Information | baseline | S25 (WPA3) | ZF3 (WPA2) |
| --- | ---: | ---: | ---: |
| S25 SSID, ASCII / UTF-16 | 0 / 0 | 1220 / 979 | 15468 / 1113 |
| ZF3 SSID, ASCII / UTF-16 | 0 / 0 | 4786 / 1131 | 3063 / 1926 |
| S25 passphrase, ASCII / UTF-16 | 0 / 0 | 6 / 1 | 0 / 0 |
| ZF3 passphrase, ASCII / UTF-16 | 0 / 0 | 0 / 1 | 0 / 0 |
| S25 PMK (raw 32 bytes) | 0 | 0 | 0 |
| ZF3 PMK (raw 32 bytes) | 0 | 0 | 1 |
| PMKs as hex text | 0 | 0 | 0 |

PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)

1. WPA3-SAE leaves the plaintext passphrase in kernel memory while connected. 
2. WPA2 leaves the PMK in kernel memory instead.
3. In both cases, the key is in a `nwifi.sys` pool allocation tagged `wgmu`. `wgmu` and the nearby `wsiz` appear only in `nwifi.sys` (Microsoft Native WiFi filter).
4. The UI in which you enter the password has a UTF-16 copy. Both UTF-16 passphrase copies in the S25 dump are in `ShellHost.exe`. The password for the ZF3 hotspot was still there for 9 minutes after it was typed. 
5. Saved profiles, history and gateway MACs come from the registry and cached profile XML.

## Details

### Plaintext passphrase in kernel pool (S25 dump, WPA3-SAE)

| Phys. address | Kernel VA | Context |
| --- | --- | --- |
| `0x155ca4280` | `0xffffa602e0ca4280` | pool tag `IoSB` (IRP system buffer), NUL then `08` padding |
| `0x155cf5b04` | `0xffffa602e0cf5b04` | after pool tags `wgmu` / `wsiz` (`nwifi.sys`) |
| `0x2185e2888` | `0xffffa602ebb3f888` | RSN fields `00-0F-AC:08` (SAE AKM), `00-0F-AC:04` (CCMP), length `0x0f`, S25 gateway MAC twice |
| `0x2185e2d08` | `0xffffa602ebb3fd08` | length `0x0f` immediately before the passphrase |
| `0x2422d6c40` | `0xffffa602e56d6c40` | pool tag `IoSB` |
| `0x2422d7a40` | `0xffffa602e56d7a40` | pool tag `IoSB` |

The `IoSB` copies are the buffered I/O path between WlanSvc and the driver stack (IOCTL input buffers). The `0x2185e2…` block looks like a connection or BSS descriptor, and is a second parsing target: it ties the passphrase to the AKM, cipher and BSSID.

### PMK in kernel pool (ZF3 dump, WPA2)

| Phys. address | Kernel VA | Context |
| --- | --- | --- |
| `0x1c4d157b5` | `0xffffa602e3d157b5` | `nwifi.sys` pool block tagged `wgmu` (next to `wsiz`); 32 bytes, zero padded |

### UTF-16 copies in ShellHost.exe (S25 dump)

| Network | Phys. address | User VA (PID 7932) | Context |
| --- | --- | --- | --- |
| S25 | `0x21268d8b0` | `0x138065cd8b0` | follows the WLAN interface GUID `{C7AAC48D-18A1-453E-A994-5AEDAD7E3BAC}` (wlanapi request struct) |
| ZF3 | `0x25714a31c` | `0x13807d2931c` | inside a heap of fixed-size records |

### Registry (SOFTWARE hive, S25 dump)

`Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles`:

| Network | Profile GUID | DateCreated = DateLastConnected (local) | NameType |
| --- | --- | --- | --- |
| ZF3 | `{8D44F9F6-61DD-4F64-BA7F-1C90666AFD72}` | 2026-11-28 10:37:31 | 0x47 (wireless) |
| S25 | `{F7F241F7-4E76-44C4-B83A-3F0078D35894}` | 2026-11-28 10:45:46 | 0x47 (wireless) |
| "Network" (QEMU NIC) | `{A37E93C5-F565-485B-81BE-E8B8EDA359BB}` | 11-24 08:05:26 / 11-28 17:47:39 | 6 (wired) |

`NetworkList\Signatures\Unmanaged`, `DefaultGatewayMac`: ZF3 `92:0a:b7:95:26:db`, S25 `0a:f3:40:27:2b:fc`, QEMU gateway `52:55:0a:00:02:02`. `NetworkList\Nla\Wireless` has one value per SSID

### Cached profile XML

Both `WLANProfile` documents are in memory in the connected dumps: SSID (text and hex), `connectionMode auto`, `authentication WPA3SAE`, `encryption AES` (ZF3 also has `transitionMode true`), `keyType passPhrase`, and `keyMaterial` as a DPAPI blob (`01000000D08C9DDF0115D1118C7A00C04FC297EB…`, `protected true`). The profile files under `ProgramData\Microsoft\Wlansvc\Profiles` do not show up in `windows.filescan`.

### Processes and drivers

In the memory dumps that were taken, things were are as follows:

WlanSvc `svchost` PID 5072, netprofm 2724, Wcmsvc 3840, Dhcp 3568, Realtek `RTUWPSrvcMain.exe` 844 and `WifiAutoInstallSrv.exe` 10616. Drivers: `rtwlanu6.sys`,`nwifi.sys`, `wdiwifi.sys`, `vwififlt.sys`, `vwifibus.sys`, `vwifimp.sys`. 


## How to reproduce

```bash
# file offset to physical address
grep -a -o -b -P 'PATTERN' evidence/X.elf | cut -d: -f1 | sed 's/$/:x/' | python3 -I tools/elfoff.py evidence/X.elf
# Which process maps a physical address (kernel VAs print without the ffff prefix)
vol -q -r csv -s ~/.cache/volatility3/symbols -f evidence/X.elf windows.memmap --pid PID | python3 -I tools/pagefilter.py PID 0xPHYS
```
