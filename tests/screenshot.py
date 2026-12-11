"""README screenshots from made-up enterprise data (no real network shows up in them).

    python tests/screenshot.py docs        (Windows, needs Pillow)
"""
import hashlib
import importlib.machinery
import importlib.util
import os
import queue
import random
import sys
import threading
import time
import tkinter as tk
from collections import deque
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), HERE]
import capture  # noqa: E402
import test_parsers as tp  # noqa: E402
import wlan  # noqa: E402

loader = importlib.machinery.SourceFileLoader("gui", os.path.join(HERE, "..", "wlanmon.pyw"))
gui = importlib.util.module_from_spec(importlib.util.spec_from_loader("gui", loader))
loader.exec_module(gui)
gui.pystray = None
# never touch the real HKCU Run entry: the app would point it at this script
gui.autostart_get = lambda: None
gui.autostart_set = lambda on: None


def ap(ssid, bssid, name, ch, rssi, sec, std, clients, util, width=80, k=True, v=True, r=True, pmf="capable"):
    mhz = 2407 + 5 * ch if ch <= 14 else 5000 + 5 * ch
    return {"ssid": ssid, "bssid": bssid, "ap_name": name, "channel": ch, "band": wlan.band_of(mhz), "mhz": mhz,
            "width": width if ch > 14 else 20, "rssi": rssi, "security": sec, "std": std, "k": k, "v": v, "r": r,
            "pmf": pmf, "clients": clients, "util": util, "akm": [], "quality": 0, "phy": 10, "country": "DE"}


class DemoMonitor:
    def __init__(self):
        now = time.time()
        self.lock = threading.Lock()
        self.notes = queue.Queue()
        self.stop = threading.Event()
        self.auto_scan = True
        self.location, self.error = True, ""
        self.iface = {"id": "demo", "desc": "Intel(R) Wi-Fi 6E AX211 160MHz", "state": 1, "guid": None}
        self.conn = {"profile": "CorpWiFi", "mode": 0, "ssid": "CorpWiFi", "bssid": "00:3a:7d:21:9c:4f", "phy": 10,
                     "quality": 76, "rx": 864, "tx": 720, "onex": True, "auth": 6, "cipher": 4, "security": True}
        self.rssi, self.channel = -58, 44
        self.ip = {"addrs": [("10.20.30.57", "255.255.254.0")], "gateways": ["10.20.30.1"], "dhcp": True,
                   "dhcp_server": "10.0.0.15", "lease_obtained": 0, "lease_expires": now + 6 * 3600,
                   "dns": ["10.0.0.10", "10.0.0.11"], "index": 1, "mac": ""}
        self.bss = [
            ap("CorpWiFi", "00:3a:7d:21:9c:4f", "AP-2OG-NORD", 44, -58, "WPA2-Ent", "Wi-Fi 6", 14, 31),
            ap("CorpWiFi", "00:3a:7d:21:9c:40", "AP-2OG-NORD", 6, -55, "WPA2-Ent", "Wi-Fi 6", 9, 64),
            ap("CorpWiFi", "00:3a:7d:22:10:8f", "AP-2OG-SUED", 100, -66, "WPA2-Ent", "Wi-Fi 6", 22, 47),
            ap("CorpWiFi", "00:3a:7d:22:10:80", "AP-2OG-SUED", 11, -69, "WPA2-Ent", "Wi-Fi 6", 6, 58),
            ap("CorpWiFi", "00:3a:7d:1f:44:2f", "AP-1OG-KANTINE", 36, -74, "WPA2-Ent", "Wi-Fi 6", 31, 72),
            ap("CorpWiFi", "00:3a:7d:1f:52:af", "AP-3OG-WEST", 149, -81, "WPA2-Ent", "Wi-Fi 6", 3, 12),
            ap("CorpWiFi-WPA3", "00:3a:7d:21:9c:4e", "AP-2OG-NORD", 44, -58, "WPA3-Ent", "Wi-Fi 6", 2, 31,
               pmf="required"),
            ap("CorpGuest", "00:3a:7d:21:9c:4d", "AP-2OG-NORD", 44, -59, "OWE", "Wi-Fi 6", 5, 31, r=False),
            ap("CorpIoT", "00:3a:7d:21:9c:41", "AP-2OG-NORD", 6, -56, "WPA2-PSK", "Wi-Fi 6", 18, 64, r=False,
               pmf="off"),
            ap("Lager-Scanner", "24:a4:3c:9e:01:7a", "", 1, -77, "WPA", "Wi-Fi 4", None, None, k=False, v=False,
               r=False, pmf="-"),
            ap("FRITZ!Box 7590 KR", "3c:a6:2f:5e:11:20", "", 36, -84, "WPA2/3-PSK", "Wi-Fi 5", 4, 9, k=True,
               v=True, r=False),
            ap("DIRECT-4B-HP M428 LaserJet", "fa:da:0c:4b:22:10", "", 6, -71, "WPA2-PSK", "Wi-Fi 4", None, None,
               k=False, v=False, r=False, pmf="off"),
        ]
        self.bss_time = datetime.now()
        rnd = random.Random(4)
        self.samples, self.pings = deque(maxlen=600), deque(maxlen=600)
        for i in range(300):
            t = now - 300 + i
            base = -71 if i < 180 else -58
            mark = "00:3a:7d:21:9c:4f" if i == 180 else None
            self.samples.append((t, base + rnd.randint(-3, 3), mark))
            lost = 179 <= i <= 181
            self.pings.append((t, None if lost else rnd.choice([2, 2, 3, 3, 4, 6, 11])))
        self.roams = deque([(datetime.now() - timedelta(seconds=120), "00:3a:7d:22:10:8f", "00:3a:7d:21:9c:4f")])
        self.attempts = self.make_attempts()
        self.version = 1
        for text, level in (("802.1X succeeded: identity anonymous@corp.example, user CORP\\jdoe", "ok"),
                            ("roamed 00:3a:7d:22:10:8f -> 00:3a:7d:21:9c:4f, channel 44 (5 GHz), -58 dBm", "info"),
                            ("security started: WPA2-Enterprise AES", "dim"),
                            ("last 7 days: 23 connections, roams and disconnects, 2 failed (Connections tab)", "bad")):
            self.notes.put((datetime.now(), text, level))

    def make_attempts(self):
        g = {"InterfaceGuid": "{11111111-2222-3333-4444-555555555555}"}
        d = {"DeviceGuid": g["InterfaceGuid"], "SSID": "CorpWiFi"}
        start = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=3)
        rows, rec = [], 0

        def add(ms, eid, data):
            nonlocal rec
            rec += 1
            stamp = (start + timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
            rows.append(wlan.parse_event_xml(tp.event_xml(rec, stamp, eid, data)))

        def connect(ms, cid, fail=None, onex=820):
            c = {"ConnectionId": hex(cid)}
            add(ms, 8000, {**g, "SSID": "CorpWiFi", "ConnectionMode": "auto", **c})
            add(ms + 15, 11000, {**d, "Auth": "WPA2-Enterprise", "Cipher": "AES", "OnexEnabled": "1", **c})
            add(ms + 52, 11001, {**d, "ConnectionId": hex(cid << 32 | 1)})
            add(ms + 53, 11010, {**d, **c})
            add(ms + 60, 12011, {**d, "EapType": "25", **c})
            if fail:
                add(ms + 60 + onex, 12013, {**d, "Identity": "anonymous@corp.example", "ReasonText": "Explicit "
                                            "EAP failure received", "ReasonCode": "327685",
                                            "EAPRootCauseString": fail, "EAPReasonCode": "0x80420014",
                                            "EAPErrorCode": "0x80420014", **c})
                add(ms + 90 + onex, 8002, {**g, "SSID": "CorpWiFi", "FailureReason": "Explicit EAP failure "
                                           "received", "ReasonCode": "327685", "RSSI": "-63", **c})
                return
            add(ms + 60 + onex, 12012, {**d, "Identity": "anonymous@corp.example", "User": "jdoe",
                                        "Domain": "CORP", **c})
            add(ms + 75 + onex, 11005, {**d, **c})
            add(ms + 90 + onex, 8001, {**g, "SSID": "CorpWiFi", "PHYType": "802.11ax", **c})

        def reauth(ms, cid, took):
            add(ms, 11010, {**d, "ConnectionId": hex(cid)})
            add(ms + took, 11005, {**d, "ConnectionId": hex(cid)})

        connect(0, 7, fail="The authentication failed because the server certificate is not trusted (the root CA "
                           "is not trusted on this computer).", onex=1240)
        connect(30000, 8, fail="The authentication failed because the server certificate is not trusted (the root "
                               "CA is not trusted on this computer).", onex=1180)
        connect(600000, 9, onex=2840)
        for i, took in enumerate((41, 38, 1260, 44, 52)):
            reauth(1800000 + i * 1500000, 9, took)
        add(8900000, 8003, {**g, "SSID": "CorpWiFi", "Reason": "The network is disconnected by the driver.",
                            "ConnectionId": "0x9"})
        connect(8905000, 10, onex=760)
        reauth(int((datetime.now(timezone.utc).replace(tzinfo=None) - start).total_seconds() * 1000) - 120000, 10, 46)
        return wlan.group_attempts(rows)

    def scan(self):
        pass

    def reconnect(self):
        return "CorpWiFi"

    def profile_names(self):
        return ["CorpWiFi", "CorpGuest"]

    def profile(self, name=None):
        xml = tp.PROFILE.replace("NAMES", "radius.example.test").replace(
            "CAHASH", " ".join(f"{b:02x}" for b in hashlib.sha1(tp.CA).digest())).replace(
            "<name>Corp</name>", "<name>CorpWiFi</name>")
        return wlan.parse_profile(xml), xml, 1


def main(out):
    from PIL import ImageGrab
    gui.SETTINGS_FILE = os.path.join(out, "settings.json")      # leave the real settings alone
    import ctypes
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
    os.makedirs(out, exist_ok=True)
    root = tk.Tk()
    app = gui.App(root, monitor=DemoMonitor())
    app.roots = {hashlib.sha1(tp.CA).hexdigest(): wlan.parse_cert(tp.CA)}
    root.attributes("-topmost", True)

    def run(secs):
        end = time.time() + secs
        while time.time() < end:
            root.update()
            time.sleep(0.02)

    def shot(name):
        run(1.0)
        rect = (ctypes.c_long * 4)()        # the visible frame, without Windows' invisible resize border
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        ctypes.windll.dwmapi.DwmGetWindowAttribute(hwnd, 9, ctypes.byref(rect), ctypes.sizeof(rect))
        ImageGrab.grab(bbox=tuple(rect), all_screens=True).save(os.path.join(out, name))
        print("saved", name, flush=True)

    run(2)
    app.tabs.show("Access Points")
    shot("wlanmon-access-points.png")
    app.tabs.show("Connections")
    run(0.5)
    failed = next(r for r in app.att_table.rows if r[1][3] == "FAILED")
    app.att_table.select(failed[0])
    shot("wlanmon-connections.png")
    tail = [(tp.PC, tp.AP, tp.eapol(0, tp.peap(2, 4, tp.record(21, b"\x02\x30")))),
            (tp.AP, tp.PC, tp.eapol(0, tp.eap(4, 4)))]
    analysis = capture.analyze(tp.exchange(tail, wrap=tp.dot11), profile=DemoMonitor().profile()[0],
                               now=datetime(2027, 1, 1))
    analysis.findings.insert(5, ("bad", "Windows would not trust this chain: root CA not trusted on this PC"))
    app.tabs.show("Capture")
    gui.put(app.cap_text, [("Test Authentication\n", "head")], clear=True)
    for text in ("starting pktmon ...", "reconnecting to CorpWiFi (profile CorpWiFi) ...",
                 "no connection after 45 s - analyzing what was recorded"):
        gui.put(app.cap_text, [(f"{datetime.now():%H:%M:%S}  {text}\n", gui.AMBER)])
    app.show_analysis(analysis)
    app.set_status("mode", "Expert", fg="#800000", font=app.ui_bold)
    shot("wlanmon-capture.png")
    app.quit()
    os.remove(gui.SETTINGS_FILE)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "docs")
    os._exit(0)
