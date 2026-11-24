# vol3-plugin-win11wifi

This is our memory forensics project in which we investigate the Wi-Fi details that a Windows 11 machine retains in RAM. We can figure this out by taking memory dumps. 

The questions are whether a capture identifies the SSID, authentication keys, and other valuable forensics information.

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/windows/` | The actual plugin source |
| `references/volatility3/` | Upstream device-tree plugin for reading offline and the license for the copied files. |
| `tests/fixtures/` | Small synthetic examples for future tests. |
| `evidence/` | Ignored spot that you can just put whatever stuff in (a workspace essentially) |

## Vol3 starting files

For now, we are using volatility 2.28.2.

