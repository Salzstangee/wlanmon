# Copyright (c) 2026 Salzstangee - MIT License, see LICENSE
"""Windows WLAN access for WlanMon, all of it without administrator rights.

Native WiFi API (wlanapi.dll) for the connection, scan results and live notifications, the
WLAN-AutoConfig event log for connection attempts and 802.1X results, the profile XML for the
EAP settings, crypt32 for certificates, iphlpapi for IP, gateway and pings. The parsers in the
first half are plain Python, so the tests run anywhere.
"""

import ctypes
import hashlib
import queue
import socket
import struct
import sys
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from collections import deque
from datetime import datetime, timezone

IS_WINDOWS = sys.platform == "win32"

# ---- names ---------------------------------------------------------------------

PHY = {1: "FHSS", 2: "DSSS", 4: "802.11a", 5: "802.11b", 6: "802.11g", 7: "802.11n",
       8: "802.11ac", 9: "802.11ad", 10: "802.11ax", 11: "802.11be"}
GENERATION = {7: "Wi-Fi 4", 8: "Wi-Fi 5", 10: "Wi-Fi 6", 11: "Wi-Fi 7"}
AUTH = {1: "Open", 2: "Shared Key", 3: "WPA-Enterprise", 4: "WPA-Personal", 6: "WPA2-Enterprise",
        7: "WPA2-Personal", 8: "WPA3-Enterprise 192", 9: "WPA3-Personal", 10: "OWE",
        11: "WPA3-Enterprise"}
CIPHER = {0: "none", 1: "WEP-40", 2: "TKIP", 4: "CCMP", 5: "WEP-104", 6: "BIP", 8: "GCMP",
          9: "GCMP-256", 10: "CCMP-256", 0x100: "group", 0x101: "WEP"}
STATE = {0: "not ready", 1: "connected", 2: "ad hoc", 3: "disconnecting", 4: "disconnected",
         5: "associating", 6: "discovering", 7: "authenticating"}
EAP_TYPES = {1: "Identity", 3: "NAK", 4: "MD5", 6: "GTC", 13: "EAP-TLS", 17: "LEAP", 18: "EAP-SIM",
             21: "EAP-TTLS", 23: "EAP-AKA", 25: "PEAP", 26: "MSCHAPv2", 43: "EAP-FAST",
             50: "EAP-AKA'", 55: "TEAP", 254: "Expanded"}
AKM = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256",
       8: "SAE", 9: "FT-SAE", 11: "802.1X-B", 12: "802.1X-192", 13: "FT-802.1X-384", 18: "OWE",
       24: "SAE-EXT", 25: "FT-SAE-EXT"}
ENTERPRISE_AKM = {1, 3, 5, 11, 12, 13}
ONEX_REASON = {
    327681: "unable to identify the user", 327682: "no identity found",
    327683: "the logon UI is disabled", 327684: "the logon UI failed",
    327685: "the RADIUS server sent EAP-Failure", 327686: "the access point went away",
    327687: "no answer to the EAP identity", 327688: "profile version not supported",
    327689: "invalid profile length", 327690: "EAP type not allowed by the profile",
    327691: "invalid EAP type or flags in the profile", 327692: "invalid 802.1X flags in the profile",
    327693: "invalid timer in the profile", 327694: "invalid supplicant mode in the profile",
    327695: "invalid auth mode in the profile", 327696: "invalid EAP settings in the profile",
    327697: "the user cancelled the logon prompt", 327698: "invalid saved credentials",
    327699: "the saved credentials have expired", 327700: "a logon prompt is not allowed now"}
ONEX_STATUS = {0: "not started", 1: "in progress", 2: "no authenticator", 3: "success",
               4: "failure"}
EKU = {"1.3.6.1.5.5.7.3.1": "Server Auth", "1.3.6.1.5.5.7.3.2": "Client Auth",
       "1.3.6.1.5.5.7.3.4": "E-Mail", "1.3.6.1.5.5.7.3.3": "Code Signing",
       "1.3.6.1.4.1.311.20.2.2": "Smartcard Logon", "2.5.29.37.0": "Any"}
NAME_OIDS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.7": "L",
             "2.5.4.8": "ST", "0.9.2342.19200300.100.1.25": "DC", "1.2.840.113549.1.9.1": "E"}


def mac(raw):
    return ":".join(f"{b:02x}" for b in raw)


def eap_name(t):
    try:
        t = int(t)
    except (TypeError, ValueError):
        return str(t)
    return EAP_TYPES.get(t, f"EAP type {t}")


# ---- radio -----------------------------------------------------------------------

def channel_of(mhz):
    if mhz == 2484:
        return 14
    if 2412 <= mhz <= 2472:
        return (mhz - 2407) // 5
    if mhz == 5935:
        return 2            # the odd one out in 6 GHz
    if 5950 < mhz <= 7125:
        return (mhz - 5950) // 5
    if 5000 <= mhz < 5950:
        return (mhz - 5000) // 5
    return 0


def band_of(mhz):
    return "2.4" if mhz < 3000 else "6" if mhz >= 5935 else "5"


def _suite(b):
    return b[3] if b[:3] == b"\x00\x0f\xac" else -1


def parse_rsn(body):
    """RSN element -> group/pairwise ciphers, AKMs and the PMF bits."""
    r = {"group": "", "pairwise": [], "akm": [], "mfpr": False, "mfpc": False}
    try:
        r["group"] = CIPHER.get(_suite(body[2:6]), "?")
        pos = 6
        n = struct.unpack_from("<H", body, pos)[0]
        r["pairwise"] = [CIPHER.get(_suite(body[pos + 2 + 4 * i:pos + 6 + 4 * i]), "?") for i in range(n)]
        pos += 2 + 4 * n
        n = struct.unpack_from("<H", body, pos)[0]
        r["akm"] = [_suite(body[pos + 2 + 4 * i:pos + 6 + 4 * i]) for i in range(n)]
        pos += 2 + 4 * n
        caps = struct.unpack_from("<H", body, pos)[0]
        r["mfpr"], r["mfpc"] = bool(caps & 0x40), bool(caps & 0x80)
    except (struct.error, IndexError):
        pass
    return r


def security_label(rsn, wpa1=False, privacy=False):
    akm = set(rsn["akm"]) if rsn else set()
    if akm & ENTERPRISE_AKM:
        if 12 in akm:
            return "WPA3-Ent-192"
        if rsn["mfpr"]:
            return "WPA3-Ent"
        return "WPA2/3-Ent" if 5 in akm and rsn["mfpc"] else "WPA2-Ent"
    sae, psk = akm & {8, 9, 24, 25}, akm & {2, 4, 6}
    if sae and psk:
        return "WPA2/3-PSK"
    if sae:
        return "WPA3-SAE"
    if psk:
        return "WPA2-PSK"
    if 18 in akm:
        return "OWE"
    if wpa1:
        return "WPA"
    return "WEP" if privacy else "Open"


def parse_ies(data, freq_mhz=0, capability=0):
    """Information elements of a beacon or probe response -> what matters for debugging."""
    info = {"ssid": "", "security": "", "akm": [], "pmf": "", "k": False, "v": False, "r": False,
            "clients": None, "util": None, "width": 20, "std": "", "ap_name": "", "country": ""}
    rsn, wpa1 = None, False
    ht = vht = he = eht = False
    pos = 0
    while pos + 2 <= len(data):
        eid, ln = data[pos], data[pos + 1]
        body = data[pos + 2:pos + 2 + ln]
        if len(body) < ln:
            break
        pos += 2 + ln
        if eid == 0:
            info["ssid"] = body.decode("utf-8", "replace")
        elif eid == 7 and ln >= 2:
            info["country"] = body[:2].decode("ascii", "replace")
        elif eid == 11 and ln >= 5:         # BSS Load
            info["clients"] = body[0] | body[1] << 8
            info["util"] = round(body[2] * 100 / 255)
        elif eid == 45:
            ht = True
        elif eid == 61 and ln >= 2:         # HT operation: secondary channel above/below
            if body[1] & 0x03 in (1, 3) and body[1] & 0x04:
                info["width"] = max(info["width"], 40)
        elif eid == 48:
            rsn = parse_rsn(body)
        elif eid == 54:
            info["r"] = True                # mobility domain = fast transition (802.11r)
        elif eid == 70:
            info["k"] = True                # radio measurement (802.11k)
        elif eid == 127 and ln >= 3:
            info["v"] = bool(body[2] & 0x08)    # BSS transition (802.11v)
        elif eid == 133 and ln >= 26:       # Cisco: AP name
            info["ap_name"] = body[10:26].split(b"\x00")[0].decode("ascii", "replace").strip()
        elif eid == 191:
            vht = True
        elif eid == 192 and ln >= 3:        # VHT operation
            w, s0, s1 = body[0], body[1], body[2]
            if w == 1:
                info["width"] = 160 if s1 and abs(s1 - s0) == 8 else 80
            elif w in (2, 3):
                info["width"] = 160
        elif eid == 221 and ln >= 4:
            oui, kind = body[:3], body[3]
            if oui == b"\x00\x50\xf2" and kind == 1:
                wpa1 = True
            elif oui == b"\x00\x0b\x86" and kind == 1 and ln > 6 and body[4] == 3:    # Aruba: AP name
                info["ap_name"] = body[6:].split(b"\x00")[0].decode("ascii", "replace").strip()
        elif eid == 255 and ln >= 1:
            ext = body[0]
            if ext == 35:
                he = True
            elif ext == 36 and ln >= 7:     # HE operation, 6 GHz part carries the width
                params = body[1] | body[2] << 8 | body[3] << 16
                off = 7 + (3 if params & (1 << 14) else 0) + (1 if params & (1 << 15) else 0)
                if params & (1 << 17) and ln >= off + 5:
                    info["width"] = max(info["width"], {0: 20, 1: 40, 2: 80, 3: 160}[body[off + 1] & 3])
            elif ext in (106, 108):
                eht = True
    info["std"] = ("Wi-Fi 7" if eht else "Wi-Fi 6E" if he and freq_mhz >= 5935 else "Wi-Fi 6" if he
                   else "Wi-Fi 5" if vht else "Wi-Fi 4" if ht else "legacy")
    info["security"] = security_label(rsn, wpa1, bool(capability & 0x10))
    if rsn:
        info["akm"] = [AKM.get(a, str(a)) for a in rsn["akm"]]
        info["pmf"] = "required" if rsn["mfpr"] else "capable" if rsn["mfpc"] else "off"
    return info


def quality_from_rssi(rssi):
    return max(0, min(100, 2 * (rssi + 100)))


# ---- event log -----------------------------------------------------------------------

EVT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
CHANNEL = "Microsoft-Windows-WLAN-AutoConfig/Operational"


class Event:
    __slots__ = ("record", "time", "id", "data")

    def __init__(self, record, when, eid, data):
        self.record, self.time, self.id, self.data = record, when, eid, data

    def get(self, key, default=""):
        return self.data.get(key) or default

    @property
    def guid(self):
        return (self.get("InterfaceGuid") or self.get("DeviceGuid")).strip("{}").lower()

    @property
    def conn(self):
        """ConnectionId; association events carry it in the upper half (0x300000001 = 3)."""
        v = self.get("ConnectionId")
        try:
            n = int(v, 16) if v.lower().startswith("0x") else int(v)
        except ValueError:
            return None
        return n >> 32 if n > 0xFFFFFFFF else n


def parse_time(stamp):
    """'2026-12-04T09:07:24.2428899Z' -> naive local datetime."""
    stamp = stamp.rstrip("Z")
    if "." in stamp:
        head, frac = stamp.split(".", 1)
        stamp = f"{head}.{frac[:6].ljust(6, '0')}"
    utc = datetime.fromisoformat(stamp).replace(tzinfo=timezone.utc)
    return utc.astimezone().replace(tzinfo=None)


def parse_event_xml(xml):
    root = ET.fromstring(xml)
    system = root.find(EVT_NS + "System")
    data = {d.get("Name"): (d.text or "").strip() for d in root.iter(EVT_NS + "Data") if d.get("Name")}
    return Event(int(system.find(EVT_NS + "EventRecordID").text),
                 parse_time(system.find(EVT_NS + "TimeCreated").get("SystemTime")),
                 int(system.find(EVT_NS + "EventID").text), data)


def describe(ev):
    """One event-log entry as (text, level); level is ok, info, warn, bad or dim."""
    g, ssid = ev.get, ev.get("SSID")
    i = ev.id
    if i == 8000:
        return f"connecting to {ssid} ({g('ConnectionMode')})", "info"
    if i == 8001:
        onex = ", 802.1X" if g("OnexEnabled") in ("1", "true") else ""
        return (f"connected to {ssid}: {g('PHYType')}, {g('AuthenticationAlgorithm')} "
                f"{g('CipherAlgorithm')}{onex}"), "ok"
    if i == 8002:
        rssi = f", RSSI {g('RSSI')}" if g("RSSI") else ""
        return f"connection to {ssid} FAILED: {g('FailureReason')} (code {g('ReasonCode')}{rssi})", "bad"
    if i == 8003:
        return f"disconnected from {ssid}: {g('Reason')}", "warn"
    if i == 8004:
        return f"{g('SSID(s)') or ssid} blocked for {g('BlockTime')}: {g('FailureReason')}", "bad"
    if i == 11000:
        onex = ", 802.1X" if g("OnexEnabled") in ("1", "true") else ""
        return f"association started: {g('Auth')} {g('Cipher')}{onex}", "dim"
    if i == 11001:
        return f"associated (PMF {g('MgmtFrameProtection')})", "dim"
    if i == 11002:
        return (f"association FAILED: {g('FailureReason')} (code {g('ReasonCode')}, "
                f"802.11 status {g('Dot11StatusCode')}, RSSI {g('RSSI')})"), "bad"
    if i in (11003, 11010):
        return f"security started: {g('Auth')} {g('Cipher')}", "dim"
    if i == 11004:
        hint = g("SecurityHint")
        return f"security stopped: {hint}", "dim" if g("SecurityHintCode") in ("", "0") else "warn"
    if i == 11005:
        return "security succeeded", "dim"
    if i == 11006:
        return (f"security FAILED: {g('ReasonText')} (code {g('ReasonCode')}, "
                f"error {g('ErrorCode')})"), "bad"
    if i == 12011:
        return f"802.1X started: {eap_name(g('EapType'))}", "info"
    if i == 12012:
        who = g("Identity") or "-"
        user = "\\".join(x for x in (g("Domain"), g("User")) if x)
        return f"802.1X succeeded: identity {who}" + (f", user {user}" if user else ""), "ok"
    if i == 12013:
        root = g("EAPRootCauseString")
        text = f"802.1X FAILED: {g('ReasonText')}"
        if root:
            text += f" - {root}"
        codes = ", ".join(x for x in (g("ReasonCode") and f"reason {g('ReasonCode')}",
                                     g("EAPReasonCode") and f"EAP {g('EAPReasonCode')}/{g('EAPErrorCode')}") if x)
        return text + (f" ({codes})" if codes else ""), "bad"
    if i == 12014:
        return f"802.1X restarted: {g('RestartReason')}", "warn"
    return f"event {i}", "dim"


LIVE_IDS = {8002, 8004, 11002, 11006, 12011, 12012, 12013, 12014}    # what notifications don't tell
ATTEMPT_START = {8000: "Connect", 11000: "Roam", 11003: "Reauth", 11010: "Reauth", 12011: "Reauth"}


class Attempt:
    """One connection attempt, roam or re-authentication, built from event-log entries."""

    def __init__(self, kind, ev):
        self.kind = kind
        self.events = []
        self.result = None      # "OK", "FAILED" or None while it runs
        self.reason = ""
        self.done = False
        self.add(ev)

    def add(self, ev):
        self.events.append(ev)

    @property
    def start(self):
        return self.events[0].time

    @property
    def ssid(self):
        return next((e.get("SSID") for e in self.events if e.get("SSID")), "")

    def first(self, ids, after=None):
        return next((e for e in self.events if e.id in ids and (after is None or e.time >= after)), None)

    def span(self, starts, ends):
        """Duration of the last try of a phase (after a retry that is the one that counts)."""
        a = next((e for e in reversed(self.events) if e.id in starts), None)
        b = a and self.first(ends, a.time)
        return (b.time - a.time).total_seconds() if b else None

    @property
    def total(self):
        return (self.events[-1].time - self.events[0].time).total_seconds()

    @property
    def assoc(self):
        return self.span({11000}, {11001, 11002})

    @property
    def security(self):
        return self.span({11003, 11010}, {11005, 11006})

    @property
    def onex(self):
        return self.span({12011}, {12012, 12013})

    @property
    def eap(self):
        e = self.first({12011})
        return eap_name(e.get("EapType")) if e else ""

    @property
    def identity(self):
        e = self.first({12012, 12013})
        return e.get("Identity") if e else ""

    def finish(self, result, reason=""):
        if result == "OK" and self.result == "FAILED":
            self.reason = f"worked on retry, first try: {self.reason}"
        self.result, self.done = result, True
        if reason and not self.reason:
            self.reason = reason

    def fail(self, reason):
        self.result = "FAILED"
        if not self.reason:
            self.reason = reason


def restarts(cur, ev):
    """Does this event begin the next roam/re-authentication rather than continue the current one?"""
    if ev.id == 11000:
        return True
    if ev.id in (11003, 11010):
        return any(e.id in (11003, 11010) for e in cur.events)
    return ev.id == 12011 and any(e.id == 12011 for e in cur.events)


def group_attempts(events):
    """Event-log entries (oldest first) -> attempts and disconnects, oldest first."""
    out, open_ = [], {}
    for ev in events:
        if ev.id in (8003, 8004):
            a = Attempt("Disconnect" if ev.id == 8003 else "Blocked", ev)
            a.finish("-" if ev.id == 8003 else "FAILED",
                     ev.get("Reason") if ev.id == 8003 else ev.get("FailureReason") or describe(ev)[0])
            out.append(a)
            continue
        key = (ev.guid, ev.conn)
        cur = open_.get(key)
        if cur and not cur.done and cur.kind != "Connect" and restarts(cur, ev):
            secure = any(e.id in (11003, 11010, 12011) for e in cur.events)
            ok = any(e.id in (11005, 12012) for e in cur.events) or (     # a roam on an open network has
                not secure and any(e.id == 11001 for e in cur.events))   # nothing after the association
            cur.finish(cur.result or ("OK" if ok else "-"))
        if ev.id == 8000 or cur is None or cur.done:
            if ev.id not in ATTEMPT_START:
                continue
            cur = open_[key] = Attempt(ATTEMPT_START[ev.id], ev)
            out.append(cur)
        else:
            cur.add(ev)
        text = describe(ev)[0]
        if ev.id == 8001:
            cur.finish("OK")
        elif ev.id == 8002:
            cur.finish("FAILED", ev.get("FailureReason"))
        elif ev.id in (11002, 11006, 12013):
            cur.fail(text.split(": ", 1)[-1])
            if cur.kind != "Connect":
                cur.done = True
        elif ev.id == 11005 and cur.kind != "Connect":
            cur.finish(cur.result or "OK")
    return out


# ---- profile -------------------------------------------------------------------------

def _local(tag):
    return tag.rsplit("}", 1)[-1]


def parse_profile(xml):
    """WLAN profile XML -> the settings that decide whether 802.1X works."""
    root = ET.fromstring(xml)
    els = list(root.iter())

    def first(name, under=None):
        scope = els if under is None else list(under.iter())
        return next(((e.text or "").strip() for e in scope if _local(e.tag) == name), "")

    def every(name):
        return [(e.text or "").strip() for e in els if _local(e.tag) == name and (e.text or "").strip()]

    ssid_el = next((e for e in els if _local(e.tag) == "SSID"), None)
    sso_el = next((e for e in els if _local(e.tag) == "singleSignOn"), None)
    eap_types = []
    for t in every("Type"):
        if t.isdigit() and int(t) not in eap_types:
            eap_types.append(int(t))
    names = ";".join(every("ServerNames"))
    cas = [c.replace(" ", "").lower() for c in every("TrustedRootCA") + every("TrustedRootCAHash")]
    return {
        "name": first("name"),
        "ssid": first("name", ssid_el) if ssid_el is not None else "",
        "mode": first("connectionMode"),
        "auth": first("authentication"),
        "encryption": first("encryption"),
        "onex": first("useOneX") == "true",
        "auth_mode": first("authMode"),
        "sso": first("type", sso_el) if sso_el is not None else "",
        "eap": eap_types,
        "server_names": [n.strip() for n in names.split(";") if n.strip()],
        "trusted_cas": list(dict.fromkeys(c for c in cas if c)),
        "prompt": first("DisableUserPromptForServerValidation") != "true",
        "validation": first("PerformServerValidation") or ("true" if names or cas else ""),
        "fast_reconnect": first("FastReconnect"),
        "pmk_cache": first("PMKCacheMode"),
        "preauth": first("PreAuthMode"),
        "simple_cert": first("SimpleCertSelection"),
        "transition": first("transitionMode"),
    }


# ---- certificates (DER, no crypto needed) ------------------------------------------

def _der(data, pos):
    """Tag at pos -> (tag, content start, content end)."""
    tag, ln = data[pos], data[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, pos, pos + ln


def _kids(data, start, end):
    out = []
    while start < end:
        tag, s, e = _der(data, start)
        out.append((tag, s, e))
        start = e
    return out


def _oid(b):
    first = b[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    val = 0
    for x in b[1:]:
        val = val << 7 | (x & 0x7F)
        if not x & 0x80:
            parts.append(val)
            val = 0
    return ".".join(map(str, parts))


def _text(tag, b):
    if tag == 0x1E:
        return b.decode("utf-16-be", "replace")
    return b.decode("utf-8" if tag == 0x0C else "latin-1", "replace")


def _name(data, s, e):
    parts = []
    for _, ss, se in _kids(data, s, e):            # SET
        for _, as_, ae in _kids(data, ss, se):     # SEQUENCE {oid, value}
            kids = _kids(data, as_, ae)
            if len(kids) == 2:
                oid = _oid(data[kids[0][1]:kids[0][2]])
                parts.append((NAME_OIDS.get(oid, oid), _text(kids[1][0], data[kids[1][1]:kids[1][2]])))
    return parts


def _time(tag, b):
    s = b.decode("ascii").rstrip("Z")
    if tag == 0x17:     # UTCTime, two-digit year
        s = ("19" if int(s[:2]) >= 50 else "20") + s
    return datetime.strptime(s[:14], "%Y%m%d%H%M%S")


def parse_cert(der):
    """X.509 certificate -> names, validity, SANs, EKUs, thumbprint."""
    _, s, e = _der(der, 0)
    tbs_tag, ts, te = _kids(der, s, e)[0]
    kids = _kids(der, ts, te)
    if kids[0][0] == 0xA0:
        kids = kids[1:]
    issuer = _name(der, kids[2][1], kids[2][2])
    validity = _kids(der, kids[3][1], kids[3][2])
    subject = _name(der, kids[4][1], kids[4][2])
    info = {"subject": subject, "issuer": issuer,
            "not_before": _time(validity[0][0], der[validity[0][1]:validity[0][2]]),
            "not_after": _time(validity[1][0], der[validity[1][1]:validity[1][2]]),
            "san": [], "eku": [], "ca": False,
            "self_signed": der[kids[2][1]:kids[2][2]] == der[kids[4][1]:kids[4][2]],
            "sha1": hashlib.sha1(der).hexdigest(), "der": der}
    ext = next((k for k in kids[5:] if k[0] == 0xA3), None)
    if ext:
        _, ls, le = _der(der, ext[1])
        for _, xs, xe in _kids(der, ls, le):
            parts = _kids(der, xs, xe)
            oid = _oid(der[parts[0][1]:parts[0][2]])
            _, vs, ve = parts[-1]           # OCTET STRING with the value
            try:
                if oid == "2.5.29.17":
                    _, gs, ge = _der(der, vs)
                    for tag, ns, ne in _kids(der, gs, ge):
                        if tag == 0x82:
                            info["san"].append(der[ns:ne].decode("ascii", "replace"))
                        elif tag == 0x87 and ne - ns == 4:
                            info["san"].append(socket.inet_ntoa(der[ns:ne]))
                        elif tag == 0x81:
                            info["san"].append("email:" + der[ns:ne].decode("ascii", "replace"))
                elif oid == "2.5.29.37":
                    _, ks, ke = _der(der, vs)
                    info["eku"] = [EKU.get(_oid(der[a:b]), _oid(der[a:b])) for _, a, b in _kids(der, ks, ke)]
                elif oid == "2.5.29.19":
                    _, bs, be = _der(der, vs)
                    bc = _kids(der, bs, be)
                    info["ca"] = bool(bc and bc[0][0] == 0x01 and der[bc[0][1]] != 0)
            except (IndexError, ValueError):
                pass
    return info


def name_str(parts, keys=("CN", "O")):
    picked = [f"{k}={v}" for k, v in parts if k in keys]
    return ", ".join(picked or [f"{k}={v}" for k, v in parts[:2]]) or "-"


def common_name(parts):
    return next((v for k, v in parts if k == "CN"), name_str(parts))


def name_matches(names, cert):
    """Does a profile's ServerNames list cover this server certificate? Like Windows: suffix or regex."""
    import re
    cands = [n.lower() for n in cert["san"]] + [common_name(cert["subject"]).lower()]
    for pattern in names:
        p = pattern.strip().lower()
        if not p:
            continue
        for c in cands:
            if c == p or c.endswith("." + p.lstrip(".")) and p.startswith("."):
                return True
            try:
                if re.fullmatch(p, c):
                    return True
            except re.error:
                pass
    return False


# ---- notifications (decoded from raw bytes, Windows layout) ----------------------

NOTE_ACM, NOTE_MSM, NOTE_ONEX = 0x08, 0x10, 0x04


def _ssid_at(raw, off):
    n = struct.unpack_from("<I", raw, off)[0]
    return raw[off + 4:off + 4 + min(n, 32)].decode("utf-8", "replace")


def decode_note(source, code, raw, reason_text=str):
    """A WlanRegisterNotification callback -> dict(kind, text, level, bssid, ssid, ...) or None."""
    try:
        if source == NOTE_ACM:
            if code == 7:
                return {"kind": "scan"}
            if code == 8:
                return {"kind": "scan_fail", "text": f"scan failed: {reason_text(struct.unpack_from('<I', raw)[0])}",
                        "level": "warn"}
            if code in (9, 10, 11, 20, 21) and len(raw) >= 568:
                profile = raw[4:516].decode("utf-16-le", "replace").split("\x00")[0]
                ssid = _ssid_at(raw, 516)
                reason = struct.unpack_from("<I", raw, 560)[0]
                if code == 9:
                    return {"kind": "connecting", "ssid": ssid, "text": f"connecting to {ssid}", "level": "info"}
                if code == 10:
                    if reason:
                        return {"kind": "failed", "ssid": ssid, "level": "bad",
                                "text": f"connection to {ssid} failed: {reason_text(reason)}"}
                    return {"kind": "connected", "ssid": ssid, "text": f"connected to {ssid}", "level": "ok"}
                if code == 11:
                    return {"kind": "attempt_fail", "ssid": ssid, "level": "bad",
                            "text": f"attempt on {ssid} failed: {reason_text(reason)}"}
                if code == 21:
                    text = f"disconnected from {ssid or profile}"
                    if reason:
                        text += f": {reason_text(reason)}"
                    return {"kind": "disconnected", "ssid": ssid, "text": text, "level": "warn"}
                return None
            if code == 13:
                return {"kind": "iface", "text": "WLAN adapter appeared", "level": "info"}
            if code == 14:
                return {"kind": "iface", "text": "WLAN adapter removed", "level": "warn"}
            return None
        if source == NOTE_MSM:
            if code == 8 and len(raw) >= 4:
                return {"kind": "quality", "quality": struct.unpack_from("<I", raw)[0]}
            if code in (1, 2, 4, 5, 6, 9, 10, 15, 16) and len(raw) >= 580:
                ssid = _ssid_at(raw, 516)
                bssid = mac(raw[556:562])
                reason = struct.unpack_from("<I", raw, 576)[0]
                words = {1: ("associating with", "dim"), 2: ("associated with", "dim"),
                         4: ("link up to", "ok"), 5: ("roaming away from", "warn"),
                         6: ("roamed to", "info"), 9: ("disassociating from", "dim"),
                         10: ("link down from", "warn"), 15: ("link degraded on", "warn"),
                         16: ("link improved on", "dim")}
                word, level = words[code]
                text = f"{word} {bssid} ({ssid})"
                if reason and code in (9, 10):
                    text += f": {reason_text(reason)}"
                return {"kind": {5: "roam_start", 6: "roam_end", 4: "link_up", 10: "link_down"}.get(code, "msm"),
                        "ssid": ssid, "bssid": bssid, "text": text, "level": level}
            return None
        if source == NOTE_ONEX and code == 1 and len(raw) >= 12:
            status, reason, error = struct.unpack_from("<III", raw)
            note = {"kind": "onex", "status": ONEX_STATUS.get(status, str(status)), "reason": reason,
                    "error": error}
            if status == 4:
                why = ONEX_REASON.get(reason) or (reason_text(reason) if reason else "")
                note.update(level="bad", text=f"802.1X failure: {why or 'unknown reason'}"
                                              + (f" (error 0x{error:08x})" if error else ""))
            return note
        if source == NOTE_ONEX and code == 2:
            return {"kind": "onex_restart", "text": "802.1X authentication restarted", "level": "warn"}
    except (struct.error, IndexError, UnicodeError):
        return None
    return None


# ---- Windows APIs ------------------------------------------------------------------

DWORD, ULONG, LONG, BOOL = ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32, ctypes.c_int32
USHORT, UCHAR, ULONGLONG = ctypes.c_uint16, ctypes.c_ubyte, ctypes.c_uint64
HANDLE = ctypes.c_void_p


class GUID(ctypes.Structure):
    _fields_ = [("raw", ctypes.c_ubyte * 16)]

    def __str__(self):
        return str(uuid.UUID(bytes_le=bytes(self.raw)))


class DOT11_SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", ULONG), ("ucSSID", UCHAR * 32)]

    def text(self):
        return bytes(self.ucSSID[:min(self.uSSIDLength, 32)]).decode("utf-8", "replace")


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [("InterfaceGuid", GUID), ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", DWORD)]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", DWORD), ("dwIndex", DWORD), ("InterfaceInfo", WLAN_INTERFACE_INFO * 1)]


class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("dot11Ssid", DOT11_SSID), ("dot11BssType", DWORD), ("dot11Bssid", UCHAR * 6),
                ("dot11PhyType", DWORD), ("uDot11PhyIndex", ULONG), ("wlanSignalQuality", ULONG),
                ("ulRxRate", ULONG), ("ulTxRate", ULONG)]


class WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("bSecurityEnabled", BOOL), ("bOneXEnabled", BOOL), ("dot11AuthAlgorithm", DWORD),
                ("dot11CipherAlgorithm", DWORD)]


class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("isState", DWORD), ("wlanConnectionMode", DWORD), ("strProfileName", ctypes.c_wchar * 256),
                ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
                ("wlanSecurityAttributes", WLAN_SECURITY_ATTRIBUTES)]


class WLAN_RATE_SET(ctypes.Structure):
    _fields_ = [("uRateSetLength", ULONG), ("usRateSet", USHORT * 126)]


class WLAN_BSS_ENTRY(ctypes.Structure):
    _fields_ = [("dot11Ssid", DOT11_SSID), ("uPhyId", ULONG), ("dot11Bssid", UCHAR * 6),
                ("dot11BssType", DWORD), ("dot11BssPhyType", DWORD), ("lRssi", LONG),
                ("uLinkQuality", ULONG), ("bInRegDomain", UCHAR), ("usBeaconPeriod", USHORT),
                ("ullTimestamp", ULONGLONG), ("ullHostTimestamp", ULONGLONG),
                ("usCapabilityInformation", USHORT), ("ulChCenterFrequency", ULONG),
                ("wlanRateSet", WLAN_RATE_SET), ("ulIeOffset", ULONG), ("ulIeSize", ULONG)]


class WLAN_BSS_LIST(ctypes.Structure):
    _fields_ = [("dwTotalSize", DWORD), ("dwNumberOfItems", DWORD), ("wlanBssEntries", WLAN_BSS_ENTRY * 1)]


class WLAN_PROFILE_INFO(ctypes.Structure):
    _fields_ = [("strProfileName", ctypes.c_wchar * 256), ("dwFlags", DWORD)]


class WLAN_PROFILE_INFO_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", DWORD), ("dwIndex", DWORD), ("ProfileInfo", WLAN_PROFILE_INFO * 1)]


class WLAN_NOTIFICATION_DATA(ctypes.Structure):
    _fields_ = [("NotificationSource", DWORD), ("NotificationCode", DWORD), ("InterfaceGuid", GUID),
                ("dwDataSize", DWORD), ("pData", ctypes.c_void_p)]


class WLAN_CONNECTION_PARAMETERS(ctypes.Structure):
    _fields_ = [("wlanConnectionMode", DWORD), ("strProfile", ctypes.c_wchar_p), ("pDot11Ssid", ctypes.c_void_p),
                ("pDesiredBssidList", ctypes.c_void_p), ("dot11BssType", DWORD), ("dwFlags", DWORD)]


if IS_WINDOWS:
    NOTE_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(WLAN_NOTIFICATION_DATA), ctypes.c_void_p)


class WlanError(OSError):
    pass


class LocationDenied(WlanError):
    """Windows 11 24H2+ hides SSID, BSSID and scan results without the location permission."""


ERROR_ACCESS_DENIED, ERROR_INVALID_STATE, ERROR_SERVICE_NOT_ACTIVE = 5, 5023, 1062


class Wlan:
    """Thin wrapper around wlanapi.dll; one handle per instance, usable from any thread."""

    def __init__(self):
        try:
            api = self.api = ctypes.WinDLL("wlanapi.dll")
        except OSError as e:
            raise WlanError(f"no WLAN API on this PC ({e})") from None
        P = ctypes.POINTER
        api.WlanOpenHandle.argtypes = [DWORD, ctypes.c_void_p, P(DWORD), P(HANDLE)]
        api.WlanCloseHandle.argtypes = [HANDLE, ctypes.c_void_p]
        api.WlanEnumInterfaces.argtypes = [HANDLE, ctypes.c_void_p, P(P(WLAN_INTERFACE_INFO_LIST))]
        api.WlanQueryInterface.argtypes = [HANDLE, P(GUID), DWORD, ctypes.c_void_p, P(DWORD),
                                           P(ctypes.c_void_p), P(DWORD)]
        api.WlanGetNetworkBssList.argtypes = [HANDLE, P(GUID), ctypes.c_void_p, DWORD, BOOL, ctypes.c_void_p,
                                              P(P(WLAN_BSS_LIST))]
        api.WlanScan.argtypes = [HANDLE, P(GUID), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        api.WlanGetProfileList.argtypes = [HANDLE, P(GUID), ctypes.c_void_p, P(P(WLAN_PROFILE_INFO_LIST))]
        api.WlanGetProfile.argtypes = [HANDLE, P(GUID), ctypes.c_wchar_p, ctypes.c_void_p,
                                       P(ctypes.c_void_p), P(DWORD), P(DWORD)]
        api.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        api.WlanReasonCodeToString.argtypes = [DWORD, DWORD, ctypes.c_wchar_p, ctypes.c_void_p]
        api.WlanRegisterNotification.argtypes = [HANDLE, DWORD, BOOL, NOTE_CALLBACK, ctypes.c_void_p,
                                                 ctypes.c_void_p, P(DWORD)]
        api.WlanDisconnect.argtypes = [HANDLE, P(GUID), ctypes.c_void_p]
        api.WlanConnect.argtypes = [HANDLE, P(GUID), P(WLAN_CONNECTION_PARAMETERS), ctypes.c_void_p]
        for fn in ("WlanOpenHandle", "WlanCloseHandle", "WlanEnumInterfaces", "WlanQueryInterface",
                   "WlanGetNetworkBssList", "WlanScan", "WlanGetProfileList", "WlanGetProfile",
                   "WlanReasonCodeToString", "WlanRegisterNotification", "WlanDisconnect", "WlanConnect"):
            getattr(api, fn).restype = DWORD
        self.handle = HANDLE()
        ver = DWORD()
        rc = api.WlanOpenHandle(2, None, ctypes.byref(ver), ctypes.byref(self.handle))
        if rc:
            raise WlanError("the WLAN service (WlanSvc) is not running" if rc == ERROR_SERVICE_NOT_ACTIVE
                            else f"WlanOpenHandle failed ({rc})")
        self._callback = None

    def close(self):
        if self.handle:
            self.api.WlanCloseHandle(self.handle, None)
            self.handle = HANDLE()

    def _check(self, rc, what):
        if rc == ERROR_ACCESS_DENIED:
            raise LocationDenied(f"{what}: access denied (location permission)")
        if rc:
            raise WlanError(rc, f"{what} failed ({rc})")

    def interfaces(self):
        lst = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
        self._check(self.api.WlanEnumInterfaces(self.handle, None, ctypes.byref(lst)), "WlanEnumInterfaces")
        try:
            n = lst.contents.dwNumberOfItems
            arr = ctypes.cast(ctypes.addressof(lst.contents.InterfaceInfo), ctypes.POINTER(WLAN_INTERFACE_INFO))
            out = []
            for i in range(n):
                g = GUID()
                ctypes.memmove(ctypes.byref(g), ctypes.byref(arr[i].InterfaceGuid), 16)
                out.append({"guid": g, "id": str(g), "desc": arr[i].strInterfaceDescription,
                            "state": arr[i].isState})
            return out
        finally:
            self.api.WlanFreeMemory(lst)

    def _query(self, guid, opcode, ctype):
        size, data, kind = DWORD(), ctypes.c_void_p(), DWORD()
        rc = self.api.WlanQueryInterface(self.handle, ctypes.byref(guid), opcode, None, ctypes.byref(size),
                                         ctypes.byref(data), ctypes.byref(kind))
        if rc == ERROR_INVALID_STATE:
            return None
        self._check(rc, f"WlanQueryInterface({opcode:#x})")
        try:
            return ctype.from_buffer_copy(ctypes.string_at(data, ctypes.sizeof(ctype)))
        finally:
            self.api.WlanFreeMemory(data)

    def connection(self, guid):
        """Current connection as a dict, or None when not connected."""
        c = self._query(guid, 7, WLAN_CONNECTION_ATTRIBUTES)
        if c is None or c.isState != 1:
            return None
        a, s = c.wlanAssociationAttributes, c.wlanSecurityAttributes
        return {"profile": c.strProfileName, "mode": c.wlanConnectionMode, "ssid": a.dot11Ssid.text(),
                "bssid": mac(bytes(a.dot11Bssid)), "phy": a.dot11PhyType, "quality": a.wlanSignalQuality,
                "rx": a.ulRxRate // 1000, "tx": a.ulTxRate // 1000, "onex": bool(s.bOneXEnabled),
                "auth": s.dot11AuthAlgorithm, "cipher": s.dot11CipherAlgorithm,
                "security": bool(s.bSecurityEnabled)}

    def rssi(self, guid):
        v = self._query(guid, 0x10000102, LONG)
        return v.value if v is not None else None

    def channel(self, guid):
        v = self._query(guid, 8, ULONG)
        return v.value if v is not None else None

    def scan(self, guid):
        self._check(self.api.WlanScan(self.handle, ctypes.byref(guid), None, None, None), "WlanScan")

    def bss_list(self, guid):
        lst = ctypes.POINTER(WLAN_BSS_LIST)()
        self._check(self.api.WlanGetNetworkBssList(self.handle, ctypes.byref(guid), None, 1, False, None,
                                                   ctypes.byref(lst)), "WlanGetNetworkBssList")
        try:
            base = ctypes.addressof(lst.contents.wlanBssEntries)
            out = []
            for i in range(lst.contents.dwNumberOfItems):
                addr = base + i * ctypes.sizeof(WLAN_BSS_ENTRY)
                e = WLAN_BSS_ENTRY.from_address(addr)
                ies = ctypes.string_at(addr + e.ulIeOffset, e.ulIeSize) if e.ulIeSize else b""
                mhz = e.ulChCenterFrequency // 1000
                info = parse_ies(ies, mhz, e.usCapabilityInformation)
                info.update(ssid=e.dot11Ssid.text() or info["ssid"], bssid=mac(bytes(e.dot11Bssid)),
                            rssi=e.lRssi, quality=e.uLinkQuality, mhz=mhz, channel=channel_of(mhz),
                            band=band_of(mhz), phy=e.dot11BssPhyType)
                out.append(info)
            return out
        finally:
            self.api.WlanFreeMemory(lst)

    def profiles(self, guid):
        lst = ctypes.POINTER(WLAN_PROFILE_INFO_LIST)()
        self._check(self.api.WlanGetProfileList(self.handle, ctypes.byref(guid), None, ctypes.byref(lst)),
                    "WlanGetProfileList")
        try:
            arr = ctypes.cast(ctypes.addressof(lst.contents.ProfileInfo), ctypes.POINTER(WLAN_PROFILE_INFO))
            return [(arr[i].strProfileName, arr[i].dwFlags) for i in range(lst.contents.dwNumberOfItems)]
        finally:
            self.api.WlanFreeMemory(lst)

    def profile_xml(self, guid, name):
        xml, flags, access = ctypes.c_void_p(), DWORD(0), DWORD()
        self._check(self.api.WlanGetProfile(self.handle, ctypes.byref(guid), name, None, ctypes.byref(xml),
                                            ctypes.byref(flags), ctypes.byref(access)), "WlanGetProfile")
        try:
            return ctypes.wstring_at(xml), flags.value
        finally:
            self.api.WlanFreeMemory(xml)

    def reason_text(self, code):
        buf = ctypes.create_unicode_buffer(512)
        if self.api.WlanReasonCodeToString(code, 512, buf, None) == 0 and buf.value:
            return buf.value.strip()
        return f"reason {code}"

    def register(self, handler):
        """handler(source, code, guid_str, raw bytes) from a wlansvc thread; keep it short."""
        def cb(pdata, _ctx):
            try:
                n = pdata.contents
                raw = ctypes.string_at(n.pData, n.dwDataSize) if n.pData and n.dwDataSize else b""
                handler(n.NotificationSource, n.NotificationCode, str(n.InterfaceGuid), raw)
            except Exception:
                pass
        self._callback = NOTE_CALLBACK(cb)      # must outlive the registration
        prev = DWORD()
        self._check(self.api.WlanRegisterNotification(self.handle, NOTE_ACM | NOTE_MSM | NOTE_ONEX, True,
                                                      self._callback, None, None, ctypes.byref(prev)),
                    "WlanRegisterNotification")

    def disconnect(self, guid):
        self._check(self.api.WlanDisconnect(self.handle, ctypes.byref(guid), None), "WlanDisconnect")

    def connect(self, guid, profile):
        p = WLAN_CONNECTION_PARAMETERS(0, profile, None, None, 1, 0)
        self._check(self.api.WlanConnect(self.handle, ctypes.byref(guid), ctypes.byref(p), None), "WlanConnect")


class EventLog:
    """Reads the WLAN-AutoConfig channel through wevtapi.dll (readable by every user)."""

    def __init__(self, channel=CHANNEL):
        self.channel = channel
        api = self.api = ctypes.WinDLL("wevtapi.dll", use_last_error=True)
        api.EvtQuery.argtypes = [HANDLE, ctypes.c_wchar_p, ctypes.c_wchar_p, DWORD]
        api.EvtQuery.restype = HANDLE
        api.EvtNext.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE), DWORD, DWORD, ctypes.POINTER(DWORD)]
        api.EvtNext.restype = BOOL
        api.EvtRender.argtypes = [HANDLE, HANDLE, DWORD, DWORD, ctypes.c_void_p, ctypes.POINTER(DWORD),
                                  ctypes.POINTER(DWORD)]
        api.EvtRender.restype = BOOL
        api.EvtClose.argtypes = [HANDLE]
        api.EvtClose.restype = BOOL

    def _render(self, h):
        used, count = DWORD(), DWORD()
        self.api.EvtRender(None, h, 1, 0, None, ctypes.byref(used), ctypes.byref(count))
        buf = ctypes.create_string_buffer(used.value + 2)
        if not self.api.EvtRender(None, h, 1, len(buf), buf, ctypes.byref(used), ctypes.byref(count)):
            return None
        return buf.raw[:used.value].decode("utf-16-le", "replace").rstrip("\x00")

    def query(self, xpath="*", newest_first=False, limit=5000):
        flags = 1 | (0x200 if newest_first else 0x100)      # channel path, reverse/forward
        rs = self.api.EvtQuery(None, self.channel, xpath, flags)
        if not rs:
            raise WlanError(ctypes.get_last_error(), f"cannot read {self.channel} ({ctypes.get_last_error()})")
        out = []
        try:
            handles = (HANDLE * 64)()
            while len(out) < limit:
                got = DWORD()
                if not self.api.EvtNext(rs, 64, handles, 1000, 0, ctypes.byref(got)):
                    break
                for i in range(got.value):
                    try:
                        xml = self._render(handles[i])
                        if xml:
                            out.append(parse_event_xml(xml))
                    except (ET.ParseError, ValueError, AttributeError):
                        pass
                    finally:
                        self.api.EvtClose(handles[i])
        finally:
            self.api.EvtClose(rs)
        return out

    def since(self, record):
        return self.query(f"*[System[EventRecordID > {int(record)}]]")

    def history(self, days=7, limit=4000):
        ms = int(days * 86400000)
        return list(reversed(self.query(f"*[System[TimeCreated[timediff(@SystemTime) <= {ms}]]]",
                                        newest_first=True, limit=limit)))


# ---- certificates from the Windows stores ----------------------------------------

class CERT_CONTEXT(ctypes.Structure):
    _fields_ = [("dwCertEncodingType", DWORD), ("pbCertEncoded", ctypes.c_void_p), ("cbCertEncoded", DWORD),
                ("pCertInfo", ctypes.c_void_p), ("hCertStore", HANDLE)]


class CERT_TRUST_STATUS(ctypes.Structure):
    _fields_ = [("dwErrorStatus", DWORD), ("dwInfoStatus", DWORD)]


class CERT_CHAIN_ELEMENT(ctypes.Structure):
    _fields_ = [("cbSize", DWORD), ("pCertContext", ctypes.POINTER(CERT_CONTEXT)),
                ("TrustStatus", CERT_TRUST_STATUS)]


class CERT_SIMPLE_CHAIN(ctypes.Structure):
    _fields_ = [("cbSize", DWORD), ("TrustStatus", CERT_TRUST_STATUS), ("cElement", DWORD),
                ("rgpElement", ctypes.POINTER(ctypes.POINTER(CERT_CHAIN_ELEMENT)))]


class CERT_CHAIN_CONTEXT(ctypes.Structure):
    _fields_ = [("cbSize", DWORD), ("TrustStatus", CERT_TRUST_STATUS), ("cChain", DWORD),
                ("rgpChain", ctypes.POINTER(ctypes.POINTER(CERT_SIMPLE_CHAIN)))]


class CERT_ENHKEY_USAGE(ctypes.Structure):
    _fields_ = [("cUsageIdentifier", DWORD), ("rgpszUsageIdentifier", ctypes.POINTER(ctypes.c_char_p))]


class CERT_USAGE_MATCH(ctypes.Structure):
    _fields_ = [("dwType", DWORD), ("Usage", CERT_ENHKEY_USAGE)]


class CERT_CHAIN_PARA(ctypes.Structure):
    _fields_ = [("cbSize", DWORD), ("RequestedUsage", CERT_USAGE_MATCH)]


CHAIN_ERRORS = {0x1: "expired or not yet valid", 0x2: "validity periods do not nest", 0x4: "revoked",
                0x8: "bad signature", 0x10: "not valid for server authentication",
                0x20: "root CA not trusted on this PC", 0x80: "cyclic chain", 0x100: "invalid extension",
                0x200: "invalid policy constraints", 0x400: "invalid basic constraints",
                0x800: "invalid name constraints", 0x10000: "chain incomplete (intermediate CA missing)",
                0x100000: "weak signature (MD5/SHA-1 or short key)", 0x4000000: "explicitly distrusted",
                0x8000000: "unsupported critical extension"}
_crypt = None


def _crypt32():
    global _crypt
    if _crypt is None:
        c = ctypes.WinDLL("crypt32.dll", use_last_error=True)
        c.CertOpenStore.argtypes = [ctypes.c_void_p, DWORD, ctypes.c_void_p, DWORD, ctypes.c_void_p]
        c.CertOpenStore.restype = HANDLE
        c.CertEnumCertificatesInStore.argtypes = [HANDLE, ctypes.POINTER(CERT_CONTEXT)]
        c.CertEnumCertificatesInStore.restype = ctypes.POINTER(CERT_CONTEXT)
        c.CertGetCertificateContextProperty.argtypes = [ctypes.POINTER(CERT_CONTEXT), DWORD, ctypes.c_void_p,
                                                        ctypes.POINTER(DWORD)]
        c.CertGetCertificateContextProperty.restype = BOOL
        c.CertCloseStore.argtypes = [HANDLE, DWORD]
        c.CertAddEncodedCertificateToStore.argtypes = [HANDLE, DWORD, ctypes.c_char_p, DWORD, DWORD,
                                                       ctypes.POINTER(ctypes.POINTER(CERT_CONTEXT))]
        c.CertAddEncodedCertificateToStore.restype = BOOL
        c.CertGetCertificateChain.argtypes = [HANDLE, ctypes.POINTER(CERT_CONTEXT), ctypes.c_void_p, HANDLE,
                                              ctypes.POINTER(CERT_CHAIN_PARA), DWORD, ctypes.c_void_p,
                                              ctypes.POINTER(ctypes.POINTER(CERT_CHAIN_CONTEXT))]
        c.CertGetCertificateChain.restype = BOOL
        c.CertFreeCertificateChain.argtypes = [ctypes.POINTER(CERT_CHAIN_CONTEXT)]
        c.CertFreeCertificateContext.argtypes = [ctypes.POINTER(CERT_CONTEXT)]
        _crypt = c
    return _crypt


def store_certs(store="MY", machine=False):
    """[(der, has_private_key)] of a system store, opened read-only (no admin needed)."""
    c = _crypt32()
    flags = (0x20000 if machine else 0x10000) | 0x8000 | 0x4000     # location | read-only | existing
    h = c.CertOpenStore(ctypes.c_void_p(10), 0, None, flags, ctypes.c_wchar_p(store))
    if not h:
        return []
    out = []
    try:
        ctx = c.CertEnumCertificatesInStore(h, None)
        while ctx:
            der = ctypes.string_at(ctx.contents.pbCertEncoded, ctx.contents.cbCertEncoded)
            size = DWORD()
            has_key = bool(c.CertGetCertificateContextProperty(ctx, 2, None, ctypes.byref(size)))
            out.append((der, has_key))
            ctx = c.CertEnumCertificatesInStore(h, ctx)
    finally:
        c.CertCloseStore(h, 0)
    return out


def trusted_roots():
    """sha1 -> parsed cert for every root CA this PC trusts (machine and user stores)."""
    roots = {}
    for machine in (True, False):
        for der, _ in store_certs("ROOT", machine):
            try:
                cert = parse_cert(der)
            except (IndexError, ValueError):
                continue
            roots.setdefault(cert["sha1"], cert)
    return roots


def client_certs():
    """Certificates that could sign in to 802.1X with EAP-TLS: [(store, cert, has_key)]."""
    out = []
    for label, machine in (("User", False), ("Computer", True)):
        for der, has_key in store_certs("MY", machine):
            try:
                cert = parse_cert(der)
            except (IndexError, ValueError):
                continue
            if not cert["eku"] or "Client Auth" in cert["eku"] or "Any" in cert["eku"]:
                out.append((label, cert, has_key))
    return out


def verify_chain(ders):
    """Let Windows judge a server chain (leaf first) as for TLS servers -> (problems, root cert or None)."""
    c = _crypt32()
    mem = c.CertOpenStore(ctypes.c_void_p(2), 0, None, 0, None)    # in-memory store with the sent certs
    leaf, chain = ctypes.POINTER(CERT_CONTEXT)(), ctypes.POINTER(CERT_CHAIN_CONTEXT)()
    try:
        for i, der in enumerate(ders):
            out = ctypes.POINTER(CERT_CONTEXT)()
            if not c.CertAddEncodedCertificateToStore(mem, 0x10001, der, len(der), 4, ctypes.byref(out)):
                continue
            if i == 0:
                leaf = out
            else:
                c.CertFreeCertificateContext(out)
        if not leaf:
            return ["certificate could not be read"], None
        oid = ctypes.c_char_p(b"1.3.6.1.5.5.7.3.1")
        usage = CERT_ENHKEY_USAGE(1, ctypes.pointer(oid))
        para = CERT_CHAIN_PARA(ctypes.sizeof(CERT_CHAIN_PARA), CERT_USAGE_MATCH(0, usage))
        if not c.CertGetCertificateChain(None, leaf, None, mem, ctypes.byref(para), 0, None, ctypes.byref(chain)):
            return [f"chain check failed ({ctypes.get_last_error()})"], None
        status = chain.contents.TrustStatus.dwErrorStatus & ~0x40 & ~0x1000000     # no revocation check
        problems = [text for bit, text in CHAIN_ERRORS.items() if status & bit]
        left = status & ~sum(CHAIN_ERRORS)
        if left:
            problems.append(f"chain error 0x{left:x}")
        root = None
        if chain.contents.cChain:
            simple = chain.contents.rgpChain[0].contents
            if simple.cElement:
                top = simple.rgpElement[simple.cElement - 1].contents.pCertContext.contents
                try:
                    root = parse_cert(ctypes.string_at(top.pbCertEncoded, top.cbCertEncoded))
                except (IndexError, ValueError):
                    pass
        return problems, root
    finally:
        if chain:
            c.CertFreeCertificateChain(chain)
        if leaf:
            c.CertFreeCertificateContext(leaf)
        c.CertCloseStore(mem, 0)


# ---- IP --------------------------------------------------------------------------

class IP_ADDR_STRING(ctypes.Structure):
    pass


IP_ADDR_STRING._fields_ = [("Next", ctypes.POINTER(IP_ADDR_STRING)), ("IpAddress", ctypes.c_char * 16),
                           ("IpMask", ctypes.c_char * 16), ("Context", DWORD)]


class IP_ADAPTER_INFO(ctypes.Structure):
    pass


IP_ADAPTER_INFO._fields_ = [
    ("Next", ctypes.POINTER(IP_ADAPTER_INFO)), ("ComboIndex", DWORD), ("AdapterName", ctypes.c_char * 260),
    ("Description", ctypes.c_char * 132), ("AddressLength", ctypes.c_uint), ("Address", ctypes.c_ubyte * 8),
    ("Index", DWORD), ("Type", ctypes.c_uint), ("DhcpEnabled", ctypes.c_uint),
    ("CurrentIpAddress", ctypes.POINTER(IP_ADDR_STRING)), ("IpAddressList", IP_ADDR_STRING),
    ("GatewayList", IP_ADDR_STRING), ("DhcpServer", IP_ADDR_STRING), ("HaveWins", BOOL),
    ("PrimaryWinsServer", IP_ADDR_STRING), ("SecondaryWinsServer", IP_ADDR_STRING),
    ("LeaseObtained", ctypes.c_int64), ("LeaseExpires", ctypes.c_int64)]


class IP_PER_ADAPTER_INFO(ctypes.Structure):
    _fields_ = [("AutoconfigEnabled", ctypes.c_uint), ("AutoconfigActive", ctypes.c_uint),
                ("CurrentDnsServer", ctypes.POINTER(IP_ADDR_STRING)), ("DnsServerList", IP_ADDR_STRING)]


def _addr_list(first):
    out, node = [], first
    while True:
        ip = node.IpAddress.decode(errors="replace")
        if ip and ip != "0.0.0.0":
            out.append((ip, node.IpMask.decode(errors="replace")))
        if not node.Next:
            return out
        node = node.Next.contents


def ip_info(guid):
    """IPv4 of the adapter with this interface GUID: addresses, gateway, DHCP, lease, DNS."""
    iph = ctypes.WinDLL("iphlpapi.dll")
    size = ctypes.c_ulong(0)
    iph.GetAdaptersInfo(None, ctypes.byref(size))
    buf = ctypes.create_string_buffer(size.value + 1024)
    if iph.GetAdaptersInfo(buf, ctypes.byref(size)) != 0:
        return None
    node = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_INFO))
    want = "{" + str(guid).strip("{}").lower() + "}"
    while node:
        a = node.contents
        if a.AdapterName.decode(errors="replace").lower() == want:
            info = {"addrs": _addr_list(a.IpAddressList), "gateways": [g for g, _ in _addr_list(a.GatewayList)],
                    "dhcp": bool(a.DhcpEnabled), "dhcp_server": a.DhcpServer.IpAddress.decode(errors="replace"),
                    "lease_obtained": a.LeaseObtained, "lease_expires": a.LeaseExpires, "dns": [],
                    "index": a.Index, "mac": mac(bytes(a.Address[:a.AddressLength]))}
            psize = ctypes.c_ulong(0)
            iph.GetPerAdapterInfo(a.Index, None, ctypes.byref(psize))
            pbuf = ctypes.create_string_buffer(psize.value + 256)
            if iph.GetPerAdapterInfo(a.Index, pbuf, ctypes.byref(psize)) == 0:
                per = ctypes.cast(pbuf, ctypes.POINTER(IP_PER_ADAPTER_INFO)).contents
                info["dns"] = [d for d, _ in _addr_list(per.DnsServerList)]
            return info
        node = a.Next
    return None


class _IpOptions(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]


class _EchoReply(ctypes.Structure):
    _fields_ = [("Address", ctypes.c_uint32), ("Status", ctypes.c_uint32), ("RoundTripTime", ctypes.c_uint32),
                ("DataSize", ctypes.c_uint16), ("Reserved", ctypes.c_uint16), ("Data", ctypes.c_void_p),
                ("Options", _IpOptions)]


_icmp = None


def echo(addr, timeout=1.0):
    """One ICMP echo through IcmpSendEcho -> round trip in ms, or None when lost."""
    global _icmp
    if _icmp is None:
        _icmp = ctypes.WinDLL("iphlpapi.dll")
        _icmp.IcmpCreateFile.restype = HANDLE
        _icmp.IcmpSendEcho.argtypes = [HANDLE, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint16,
                                       ctypes.c_void_p, ctypes.c_void_p, DWORD, DWORD]
        _icmp.IcmpSendEcho.restype = DWORD
        _icmp.IcmpCloseHandle.argtypes = [HANDLE]
    data = b"WlanMon-gateway-check-0123456789"
    buf = ctypes.create_string_buffer(ctypes.sizeof(_EchoReply) + len(data) + 64)
    h = _icmp.IcmpCreateFile()
    if not h or h == ctypes.c_void_p(-1).value:
        return None
    try:
        t = time.perf_counter()
        n = _icmp.IcmpSendEcho(h, struct.unpack("<L", socket.inet_aton(addr))[0], data, len(data), None,
                               buf, len(buf), int(timeout * 1000))
        took = (time.perf_counter() - t) * 1000
    finally:
        _icmp.IcmpCloseHandle(h)
    reply = _EchoReply.from_buffer_copy(buf)
    if not n or reply.Status != 0:
        return None
    return reply.RoundTripTime if reply.RoundTripTime else round(took, 1)


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


# ---- the monitor: polls everything in background threads --------------------------

class Monitor:
    """Collects connection, radio, IP, scan results, events and gateway pings for the window.

    The window reads under `lock`; `notes` carries lines for its event log.
    """
    HISTORY = 600       # seconds of signal and ping history

    def __init__(self):
        self.lock = threading.Lock()
        self.notes = queue.Queue()
        self.stop = threading.Event()
        self.wlan = None
        self.error = ""             # why there is no data (no WLAN, service off)
        self.location = True        # False: Windows hides SSID/BSSID/scan (location permission)
        self.guid = None
        self.iface = None
        self.conn = None
        self.rssi = None
        self.channel = None
        self.ip = None
        self.bss = []
        self.bss_time = None
        self.events = []
        self.attempts = []
        self.eventlog_error = ""
        self.samples = deque(maxlen=self.HISTORY)       # (time, rssi or None, bssid or None)
        self.roams = deque(maxlen=500)                  # (datetime, from bssid, to bssid)
        self.pings = deque(maxlen=self.HISTORY)         # (time, rtt or None)
        self.gateway = None
        self.version = 0                                # bumps when the attempts list changes
        self.last_bssid = None
        self.scan_due = 0
        self.auto_scan = True       # the window turns it off while the access points are not shown
        self.next_scan = 0
        self.reason_text = lambda code: f"reason {code}"

    def note(self, text, level="info"):
        self.notes.put((datetime.now(), text, level))

    def start(self):
        for target in (self.poll_loop, self.ping_loop, self.event_loop):
            threading.Thread(target=target, daemon=True).start()

    # -- WLAN ----------------------------------------------------------------
    def open_wlan(self):
        try:
            self.wlan = Wlan()
            self.reason_text = self.wlan.reason_text
            self.wlan.register(self.on_note)
            self.error = ""
        except WlanError as e:
            self.wlan = None
            if self.error != str(e):
                self.note(str(e), "bad")
            self.error = str(e)

    def on_note(self, source, code, guid, raw):
        n = decode_note(source, code, raw, self.reason_text)
        if not n:
            return
        if n["kind"] == "scan":
            self.scan_due = 0       # fresh results: read the list on the next poll
            return
        if n["kind"] == "roam_end":
            return      # poll_once reports the roam with channel and signal
        if n.get("text"):
            self.note(n["text"], n.get("level", "info"))

    def pick_interface(self, ifaces):
        if not ifaces:
            return None
        for i in ifaces:
            if i["id"] == (self.iface or {}).get("id"):
                return i
        return next((i for i in ifaces if i["state"] == 1), ifaces[0])

    def poll_once(self):
        if self.wlan is None:
            self.open_wlan()
            if self.wlan is None:
                return
        try:
            ifaces = self.wlan.interfaces()
        except WlanError as e:
            with self.lock:
                self.iface, self.conn, self.rssi, self.channel, self.bss = None, None, None, None, []
            self.error, self.last_bssid = str(e), None
            self.wlan.close()
            self.wlan = None        # reopened (with notifications) on the next round
            return
        iface = self.pick_interface(ifaces)
        if iface is None:
            with self.lock:
                self.iface, self.conn, self.rssi, self.channel = None, None, None, None
            self.error = "no WLAN adapter found"
            return
        self.error = ""
        guid = iface["guid"]
        conn = rssi = channel = None
        location = True
        try:
            conn = self.wlan.connection(guid)
        except LocationDenied:
            location = False
        except WlanError:
            pass
        try:
            rssi = self.wlan.rssi(guid) if iface["state"] == 1 else None
            channel = self.wlan.channel(guid) if iface["state"] == 1 else None
        except WlanError:
            pass
        now = time.time()
        if location and self.auto_scan and now >= self.next_scan:
            try:        # Windows forgets access points it has not heard for a while
                self.wlan.scan(guid)
            except WlanError:
                pass
            self.next_scan, self.scan_due = now + 60, now + 4
        if location and now >= self.scan_due:
            try:
                bss = self.wlan.bss_list(guid)
                with self.lock:
                    self.bss, self.bss_time = bss, datetime.now()
            except LocationDenied:
                location = False
            except WlanError:
                pass
            self.scan_due = now + 5
        if location != self.location:
            self.note("Windows hides network names and access points from WlanMon: turn on "
                      "Settings > Privacy & security > Location > Let desktop apps access your location"
                      if not location else "location permission granted: network names and access points visible",
                      "warn" if not location else "ok")
        bssid = conn["bssid"] if conn else None
        if conn is None and location:
            self.last_bssid = None      # a later connection elsewhere is not a roam
        if bssid and self.last_bssid and bssid != self.last_bssid and conn:
            b = next((x for x in self.bss if x["bssid"] == bssid), {})
            where = f", channel {channel}" + (f" ({b['band']} GHz)" if b else "") if channel else ""
            self.note(f"roamed {self.last_bssid} -> {bssid}{where}" + (f", {rssi} dBm" if rssi is not None else ""),
                      "info")
            self.roams.append((datetime.now(), self.last_bssid, bssid))
        with self.lock:
            self.location = location
            self.iface, self.guid = iface, guid
            self.conn, self.rssi, self.channel = conn, rssi, channel
            if rssi is None and conn:
                rssi = conn["quality"] // 2 - 100
            changed = bssid and self.last_bssid and bssid != self.last_bssid
            self.samples.append((now, rssi, bssid if changed else None))
            if bssid:
                self.last_bssid = bssid

    def poll_ip(self):
        if not self.guid:
            return
        try:
            ip = ip_info(self.guid)
        except OSError:
            ip = None
        with self.lock:
            self.ip = ip
            self.gateway = ip["gateways"][0] if ip and ip["gateways"] else None

    def poll_loop(self):
        tick = 0
        while not self.stop.is_set():
            try:
                self.poll_once()
                if tick % 5 == 0:
                    self.poll_ip()
            except Exception as e:      # keep polling whatever one round does
                self.note(f"poll error: {e.__class__.__name__}: {e}", "bad")
            tick += 1
            self.stop.wait(1.0)

    def ping_loop(self):
        while not self.stop.is_set():
            t = time.time()
            gw = self.gateway
            rtt = None
            if gw:
                try:
                    rtt = echo(gw, 1.0)
                except OSError:
                    rtt = None
            with self.lock:
                self.pings.append((t, rtt if gw else False))     # False: nothing to ping
            self.stop.wait(max(0.05, 1.0 - (time.time() - t)))

    # -- event log -------------------------------------------------------------
    def event_loop(self):
        try:
            log = EventLog()
            events = log.history()
        except (OSError, WlanError) as e:
            self.eventlog_error = f"event log not readable: {e}"
            self.note(self.eventlog_error, "warn")
            return
        last = events[-1].record if events else 0
        self.set_events(events)
        failed = sum(1 for a in self.attempts if a.result == "FAILED")
        if self.attempts:
            self.note(f"last 7 days: {len(self.attempts)} connections, roams and disconnects, {failed} failed "
                      f"(Connections tab)", "bad" if failed else "info")
        while not self.stop.wait(2.0):
            try:
                new = log.since(last)
            except (OSError, WlanError):
                continue
            if not new:
                continue
            last = new[-1].record
            for ev in new:
                if ev.id in LIVE_IDS:
                    text, level = describe(ev)
                    self.note(text, level)
            self.set_events(self.events + new)

    def set_events(self, events):
        events = events[-6000:]
        attempts = group_attempts(events)
        with self.lock:
            self.events, self.attempts = events, attempts
            self.version += 1

    # -- actions ------------------------------------------------------------------
    def scan(self):
        if self.wlan and self.guid:
            self.wlan.scan(self.guid)
            self.scan_due = time.time() + 4     # results arrive with the scan-complete note

    def reconnect(self):
        """Disconnect and connect again with the same profile -> profile name."""
        if not (self.wlan and self.guid):
            raise WlanError("no WLAN adapter")
        profile = (self.conn or {}).get("profile")
        if not profile:
            raise WlanError("not connected, nothing to reconnect")
        self.wlan.disconnect(self.guid)
        time.sleep(1.0)
        self.wlan.connect(self.guid, profile)
        return profile

    def profile(self, name=None):
        """(parsed profile, raw xml, flags) of the current or a named profile."""
        if not (self.wlan and self.guid):
            return None
        name = name or (self.conn or {}).get("profile")
        if not name:
            return None
        xml, flags = self.wlan.profile_xml(self.guid, name)
        return parse_profile(xml), xml, flags

    def profile_names(self):
        if not (self.wlan and self.guid):
            return []
        try:
            return [n for n, _ in self.wlan.profiles(self.guid)]
        except WlanError:
            return []
