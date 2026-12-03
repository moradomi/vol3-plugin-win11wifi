# vol3-plugin-win11wifi

This is our memory forensics project in which we investigate the Wi-Fi details that a Windows 11 machine retains in RAM. We can figure this out by taking memory dumps. 

The questions are whether a capture identifies the SSID, authentication keys, and other valuable forensics information.

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/windows/` | The actual plugin source |
| `src/windows/wifi/` | The `windows.wifi` plugin package (`Keys` plus the smaller per-source plugins) |
| `references/volatility3/` | Upstream device-tree plugin for reading offline and the license for the copied files. |
| `tests/unit/` | Unit tests, mirroring the plugin package |
| `tests/fixtures/` | Synthetic pool blocks, registry keys and profile XML for the tests |
| `docs/` | Research notes and findings |
| `evidence/` | Ignored spot that you can just put whatever stuff in (a workspace essentially) |

## Vol3 starting files

For now, we are using volatility 2.28.2.

## Usage

```bash
vol -p src -f evidence/capture.elf windows.wifi.Keys
```

`windows.wifi.Keys` is the main plugin. Its output should be one line per Wi-Fi network. 
The wifi network that was connected at the time of the memory dump will give the most information such as WPA2 PMK or potentially even a password in the case of WPA3.
Saved wifi networks will still have some information such as SSID, but not all information. It might still be enough for some forensic analysis.

All of the information that is output comes from the following:

| Source | Provides |
| --- | --- |
| `nwifi.sys` pool (`wgmu` blocks) | WPA3 passphrase / WPA2 PMK, PMKID, SSID, BSSID, auth, cipher |
| `NetworkList` registry | first and last connection (UTC), gateway MAC |
| `WlanSvc` registry | WLAN profile GUID, creator SID |
| Cached `WLANProfile` XML | SSID, auth, encryption |

### Smaller plugins

`Keys` runs the plugins below and merges their results by SSID. Each one can also be run by itself,
which is useful for checking where a value came from or debugging a dump where `Keys` comes up short.

| Plugin | Shows |
| --- | --- |
| `windows.wifi.Pool` | Every raw key and connection block in the `nwifi.sys` pool, with its address (no merging or de-duplication) |
| `windows.wifi.NetworkList` | Wireless profiles from the `NetworkList` registry key |
| `windows.wifi.WlanSvc` | Profiles from the `WlanSvc` registry key |
| `windows.wifi.Profiles` | Cached `WLANProfile` XML, one row per distinct profile with a count of copies |

```bash
vol -p src -f evidence/capture.elf windows.wifi.Pool
```

`Verified` is set for WPA2 when both the passphrase and PMK are recovered and PBKDF2 of the passphrase matches.

See `docs/findings-dom.md` for more details

## Tests

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

