# WlanMon

WLAN debugging for Windows, made for enterprise networks with 802.1X. It runs without
administrator rights and shows what the connection is doing and why a login fails.

![WlanMon: access points](docs/wlanmon-access-points.png)

Download: [WlanMon.exe](https://github.com/Salzstangee/wlanmon/releases/latest/download/WlanMon.exe)
(single file, no install, no Python needed)

- **Connection:** SSID, BSSID and AP name, channel and width, signal, rates, security, IP, DHCP lease, gateway ping, signal graph with roams
- **Access Points:** every BSSID around with AP name (Cisco, Aruba), 802.11k/v/r, PMF, client count and load
- **Connections:** every connect, roam and disconnect of the last 7 days from the Windows event log, with phase times and the 802.1X/EAP error Windows logged
- **Profile:** EAP method, server names and trusted root CAs of the WLAN profile, checked against this PC's certificate stores
- **Expert Mode** (one UAC prompt, the window stays a normal user process): *Test Authentication* records the EAPOL exchange with pktmon while reconnecting and explains it: identity sent, EAP method, RADIUS server certificate and whether Windows and the profile accept it, TLS alerts, RADIUS round trips, 4-way handshake. *Save for Wireshark* keeps the frames; *Windows WLAN Report* runs `netsh wlan show wlanreport`.

![WlanMon: authentication test](docs/wlanmon-capture.png)

| | |
|---|---|
| Start | `WlanMon.exe`, or `python wlanmon.pyw` from source (tkinter; tray needs `pip install pystray pillow`) |
| Needs | Windows 10/11; since Windows 11 24H2 *Settings → Privacy & security → Location → Let desktop apps access your location* for SSIDs, BSSIDs and scans |
| Settings | `~/.wlanmon_settings.json` |
| Updates | *Help → Check for Updates* downloads the new exe and restarts in place |

## What WlanMon does on a PC

For IT departments and anyone whose security software asks. The exe is not signed yet; its SHA-256
is on the [release page](https://github.com/Salzstangee/wlanmon/releases/latest).

| | |
|---|---|
| On its own | reads WLAN status, scan results, event log, WLAN profiles (no Wi-Fi passwords) and certificates (no private keys); pings the gateway; asks github.com for a new version at startup, which can be switched off |
| Only when asked | reconnects the WLAN; *Expert Mode* starts `WlanMon.exe --helper` through UAC, which records login frames (EAPOL) with Windows' own `pktmon`; *Update Now* downloads from github.com and replaces `WlanMon.exe` |
| Files | `~/.wlanmon_settings.json`; recordings in a private folder under `C:\Windows\Temp`, deleted afterwards; being a single file, the exe unpacks to `%TEMP%\_MEI...` while it runs |
| Registry | `HKCU\...\Run\WlanMon`, only with autostart on |
| Listens on | `127.0.0.1:47310`, so that a second start brings up the first window; not reachable from outside |

The screenshots show made-up data (`python tests/screenshot.py docs`).

## License

MIT, see [LICENSE](LICENSE). `WlanMon.exe` additionally bundles Python (PSF License), Tcl/Tk
(BSD-style), Pillow (MIT-CMU) and pystray (LGPL-3.0); the exe can be rebuilt from this repo.
