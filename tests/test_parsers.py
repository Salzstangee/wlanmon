"""Parser tests that run anywhere: python tests/test_parsers.py (CI runs them on Windows too)."""
import base64
import hashlib
import os
import struct
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import capture  # noqa: E402
import wlan  # noqa: E402
from certs import CA_B64, SERVER_B64  # noqa: E402

CA = base64.b64decode(CA_B64)
SERVER = base64.b64decode(SERVER_B64)
PC = bytes.fromhex("020000000001")
AP = bytes.fromhex("0c0000000002")


# ---- builders ---------------------------------------------------------------------------

def ie(eid, body):
    return bytes([eid, len(body)]) + body


def eap(code, ident, etype=None, data=b""):
    body = bytes([etype]) + data if etype is not None else b""
    return bytes([code, ident]) + struct.pack(">H", 4 + len(body)) + body


def eapol(ptype, body):
    return bytes([2, ptype]) + struct.pack(">H", len(body)) + body


def ether(src, dst, payload):
    return dst + src + b"\x88\x8e" + payload


def dot11(src, dst, payload):
    """QoS data frame as pktmon records it below the Native WiFi filter."""
    if src == AP:
        hdr = b"\x88\x02\x00\x00" + dst + AP + AP
    else:
        hdr = b"\x88\x01\x00\x00" + AP + src + AP
    return hdr + b"\x10\x00" + b"\x00\x00" + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + payload


def record(ctype, data):
    return bytes([ctype]) + b"\x03\x03" + struct.pack(">H", len(data)) + data


def hs(htype, body):
    return bytes([htype]) + len(body).to_bytes(3, "big") + body


def client_hello():
    ext = struct.pack(">HHB", 43, 5, 4) + b"\x03\x04\x03\x03"
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack(">H", 4) + b"\xc0\x2f\xc0\x30" + b"\x01\x00"
    return hs(1, body + struct.pack(">H", len(ext)) + ext)


def server_flight(certs):
    hello = hs(2, b"\x03\x03" + b"\x22" * 32 + b"\x20" + b"\x33" * 32 + b"\xc0\x30" + b"\x00")
    chain = b"".join(len(c).to_bytes(3, "big") + c for c in certs)
    return record(22, hello + hs(11, len(chain).to_bytes(3, "big") + chain) + hs(14, b""))


def peap(code, ident, tls=b"", flags=0, total=None):
    head = bytes([flags | (0x80 if total is not None else 0)])
    if total is not None:
        head += struct.pack(">I", total)
    return eap(code, ident, 25, head + tls)


def key(info, kd=b""):
    body = b"\x02" + struct.pack(">HH", info, 16) + b"\x00" * 7 + b"\x01" + b"\x00" * (32 + 16 + 8 + 8 + 16)
    return eapol(3, body + struct.pack(">H", len(kd)) + kd)


def exchange(ending, wrap=ether, slow=0.0):
    """A PEAP login: identity, TLS with the test chain, then the given ending frames."""
    t = 1000.0
    flight = server_flight([SERVER, CA])
    first, rest = flight[:300], flight[300:]
    frames = [
        (AP, PC, eapol(0, eap(1, 1, 1))),
        (PC, AP, eapol(0, eap(2, 1, 1, b"anonymous@example.test"))),
        (AP, PC, eapol(0, peap(1, 2, flags=0x20))),
        (PC, AP, eapol(0, peap(2, 2, record(22, client_hello())))),
        (AP, PC, eapol(0, peap(1, 3, first, flags=0x40, total=len(flight)))),
        (PC, AP, eapol(0, peap(2, 3))),
        (AP, PC, eapol(0, peap(1, 4, rest))),
    ] + ending
    out = []
    for i, (src, dst, payload) in enumerate(frames):
        t += 0.01 + (slow if src == AP and i > 2 else 0)
        out.append((t, wlan_link(wrap), wrap(src, dst, payload)))
        out.append((t + 0.0001, wlan_link(wrap), wrap(src, dst, payload)))     # pktmon sees it twice
    return out


def wlan_link(wrap):
    return capture.LINK_ETHERNET      # pktmon labels even raw 802.11 frames as Ethernet


def event_xml(rec, when, eid, data):
    items = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            f'<EventID>{eid}</EventID><TimeCreated SystemTime="{when}"/><EventRecordID>{rec}</EventRecordID>'
            f'</System><EventData>{items}</EventData></Event>')


PROFILE = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
 <name>Corp</name>
 <SSIDConfig><SSID><hex>436F7270</hex><name>CorpWiFi</name></SSID></SSIDConfig>
 <connectionType>ESS</connectionType><connectionMode>auto</connectionMode>
 <MSM><security>
  <authEncryption><authentication>WPA2</authentication><encryption>AES</encryption><useOneX>true</useOneX></authEncryption>
  <PMKCacheMode>enabled</PMKCacheMode><PreAuthMode>disabled</PreAuthMode>
  <OneX xmlns="http://www.microsoft.com/networking/OneX/v1"><authMode>machineOrUser</authMode>
   <EAPConfig><EapHostConfig xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
    <EapMethod><Type xmlns="http://www.microsoft.com/provisioning/EapCommon">25</Type></EapMethod>
    <Config xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
     <Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1"><Type>25</Type>
      <EapType xmlns="http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1">
       <ServerValidation><DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation>
        <ServerNames>NAMES</ServerNames><TrustedRootCA>CAHASH</TrustedRootCA></ServerValidation>
       <FastReconnect>true</FastReconnect>
       <Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1"><Type>26</Type></Eap>
      </EapType></Eap></Config></EapHostConfig></EAPConfig></OneX>
 </security></MSM></WLANProfile>"""


def profile(names="radius.example.test", cahash=None):
    cahash = cahash or " ".join(f"{b:02x}" for b in hashlib.sha1(CA).digest())
    return wlan.parse_profile(PROFILE.replace("NAMES", names).replace("CAHASH", cahash))


def has(findings, level, text):
    return any(lv == level and text.lower() in t.lower() for lv, t in findings)


# ---- tests ---------------------------------------------------------------------------

def test_channels():
    assert [wlan.channel_of(f) for f in (2412, 2472, 2484, 5180, 5825, 5955, 6415, 5935)] == \
        [1, 13, 14, 36, 165, 1, 93, 2]
    assert [wlan.band_of(f) for f in (2437, 5500, 6115)] == ["2.4", "5", "6"]


def test_information_elements():
    rsn = struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" \
        + struct.pack("<H", 2) + b"\x00\x0f\xac\x05\x00\x0f\xac\x03" + struct.pack("<H", 0xC0)
    cisco = b"\x00" * 10 + b"AP-3OG-WEST\x00\x00\x00\x00\x00" + b"\x00" * 4
    data = (ie(0, b"CorpWiFi") + ie(11, b"\x07\x00\x80\x00\x00") + ie(48, rsn) + ie(54, b"\x12\x34\x01")
            + ie(70, b"\x73\x00\x00\x00\x00") + ie(127, b"\x00\x00\x08\x00") + ie(45, b"\x00" * 26)
            + ie(191, b"\x00" * 12) + ie(192, bytes([1, 42, 0, 0, 0])) + ie(133, cisco)
            + ie(255, bytes([35]) + b"\x00" * 20))
    i = wlan.parse_ies(data, 5200)
    assert i["ssid"] == "CorpWiFi" and i["clients"] == 7 and i["util"] == 50, i
    assert i["security"] == "WPA3-Ent" and i["pmf"] == "required", i
    assert i["k"] and i["v"] and i["r"] and i["width"] == 80 and i["std"] == "Wi-Fi 6", i
    assert i["ap_name"] == "AP-3OG-WEST" and "FT-802.1X" in i["akm"], i
    aruba = ie(221, b"\x00\x0b\x86\x01\x03\x00ap-lager-2\x00")
    psk = struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" \
        + struct.pack("<H", 2) + b"\x00\x0f\xac\x02\x00\x0f\xac\x08" + struct.pack("<H", 0x80)
    j = wlan.parse_ies(ie(0, b"x") + ie(48, psk) + aruba, 2437)
    assert j["ap_name"] == "ap-lager-2" and j["security"] == "WPA2/3-PSK" and j["pmf"] == "capable", j
    assert wlan.parse_ies(ie(0, b"open"), 2437, capability=0)["security"] == "Open"
    assert wlan.parse_ies(ie(0, b"old"), 2437, capability=0x10)["security"] == "WEP"


def test_events_and_attempts():
    base = datetime(2026, 12, 4, 9, 0, 0)

    def stamp(ms):
        return (base + timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"

    g = {"InterfaceGuid": "{7655a76b-a969-49b0-8c1a-5f01a3a78557}"}
    d = {"DeviceGuid": g["InterfaceGuid"], "SSID": "CorpWiFi"}
    raw = [
        (1, 0, 8000, {**g, "SSID": "CorpWiFi", "ConnectionMode": "auto", "ConnectionId": "0x5"}),
        (2, 20, 11000, {**d, "Auth": "WPA2-Enterprise", "Cipher": "AES", "OnexEnabled": "1", "ConnectionId": "0x5"}),
        (3, 60, 11001, {**d, "ConnectionId": "0x500000001"}),
        (4, 61, 11010, {**d, "ConnectionId": "0x5"}),
        (5, 70, 12011, {**d, "EapType": "25", "ConnectionId": "0x5"}),
        (6, 2570, 12013, {**d, "Identity": "anonymous", "ReasonText": "Explicit Eap failure received",
                          "ReasonCode": "327685", "EAPRootCauseString": "The server certificate is not trusted",
                          "EAPReasonCode": "0x80420014", "EAPErrorCode": "0x80420014", "ConnectionId": "0x5"}),
        (7, 2600, 8002, {**g, "SSID": "CorpWiFi", "FailureReason": "Explicit EAP failure", "ReasonCode": "327685",
                         "RSSI": "-61", "ConnectionId": "0x5"}),
        (8, 9000, 8000, {**g, "SSID": "CorpWiFi", "ConnectionId": "0x6"}),
        (9, 9020, 11000, {**d, "ConnectionId": "0x6"}),
        (10, 9050, 11001, {**d, "ConnectionId": "0x600000001"}),
        (11, 9051, 11010, {**d, "ConnectionId": "0x6"}),
        (12, 9060, 12011, {**d, "EapType": "25", "ConnectionId": "0x6"}),
        (13, 9400, 12012, {**d, "Identity": "anonymous", "User": "jdoe", "Domain": "CORP", "ConnectionId": "0x6"}),
        (14, 9420, 11005, {**d, "ConnectionId": "0x6"}),
        (15, 9430, 8001, {**g, "SSID": "CorpWiFi", "PHYType": "802.11ax", "ConnectionId": "0x6"}),
        (16, 60000, 11004, {**d, "SecurityHintCode": "0", "ConnectionId": "0x6"}),
        (17, 60100, 11010, {**d, "ConnectionId": "0x6"}),
        (18, 60150, 11005, {**d, "ConnectionId": "0x6"}),
        (19, 99000, 8003, {**g, "SSID": "CorpWiFi", "Reason": "The network is disconnected by the user.",
                           "ConnectionId": "0x6"}),
    ]
    events = [wlan.parse_event_xml(event_xml(r, stamp(ms), eid, data)) for r, ms, eid, data in raw]
    assert events[2].conn == 5 and events[0].guid == "7655a76b-a969-49b0-8c1a-5f01a3a78557"
    att = wlan.group_attempts(events)
    assert [a.kind for a in att] == ["Connect", "Connect", "Reauth", "Disconnect"], [a.kind for a in att]
    fail, ok, reauth, disc = att
    assert fail.result == "FAILED" and "not trusted" in fail.reason, fail.reason
    assert abs(fail.onex - 2.5) < 0.01 and abs(fail.assoc - 0.04) < 0.01, (fail.onex, fail.assoc)
    assert ok.result == "OK" and ok.eap == "PEAP" and ok.identity == "anonymous" and abs(ok.total - 0.43) < 0.01
    assert reauth.result == "OK" and abs(reauth.security - 0.05) < 0.01
    assert disc.result == "-" and "by the user" in disc.reason
    text, level = wlan.describe(events[5])
    assert level == "bad" and "not trusted" in text and "0x80420014" in text, text


def test_profile():
    p = profile()
    assert p["name"] == "Corp" and p["ssid"] == "CorpWiFi" and p["onex"] and p["auth"] == "WPA2", p
    assert p["eap"] == [25, 26] and p["auth_mode"] == "machineOrUser", p
    assert p["server_names"] == ["radius.example.test"] and p["trusted_cas"] == [hashlib.sha1(CA).hexdigest()], p
    assert not p["prompt"] and p["fast_reconnect"] == "true" and p["pmk_cache"] == "enabled"


def test_certificates():
    c = wlan.parse_cert(SERVER)
    assert wlan.common_name(c["subject"]) == "radius.example.test", c["subject"]
    assert wlan.common_name(c["issuer"]) == "WlanMon Test Root CA"
    assert c["san"] == ["radius.example.test", "nps1.example.test"] and c["eku"] == ["Server Auth"], c
    assert not c["ca"] and not c["self_signed"] and c["not_after"].year == 2036
    r = wlan.parse_cert(CA)
    assert r["ca"] and r["self_signed"] and r["sha1"] == hashlib.sha1(CA).hexdigest()
    assert wlan.name_matches(["radius.example.test"], c)
    assert wlan.name_matches(["nps1.example.test;other"], c) or wlan.name_matches(["nps1.example.test"], c)
    assert wlan.name_matches([r".*\.example\.test"], c)
    assert not wlan.name_matches(["radius.other.test"], c)


def test_notifications():
    raw = bytearray(580)
    raw[4:4 + 10] = "Corp".encode("utf-16-le") + b"\x00\x00"
    struct.pack_into("<I", raw, 516, 8)
    raw[520:528] = b"CorpWiFi"
    raw[556:562] = AP
    n = wlan.decode_note(wlan.NOTE_MSM, 6, bytes(raw))
    assert n["kind"] == "roam_end" and n["bssid"] == "0c:00:00:00:00:02" and n["ssid"] == "CorpWiFi", n
    onex = struct.pack("<III", 4, 327685, 0x80420014) + b"\x00" * 28
    n = wlan.decode_note(wlan.NOTE_ONEX, 1, onex)
    assert n["level"] == "bad" and "EAP-Failure" in n["text"] and "80420014" in n["text"], n
    assert wlan.decode_note(wlan.NOTE_ACM, 7, b"") == {"kind": "scan"}


def test_pcapng_roundtrip():
    frames = [(1000.25, 1, b"\x01" * 60), (1000.5, 105, b"\x02" * 70)]
    back = capture.read_pcapng(capture.write_pcapng(frames))
    assert [(round(t, 6), lt, f) for t, lt, f in back] == frames, back


def test_untrusted_server_certificate():
    alert = record(21, b"\x02\x30")      # fatal unknown_ca from this PC
    frames = exchange([(PC, AP, eapol(0, peap(2, 4, alert))), (AP, PC, eapol(0, eap(4, 4)))], wrap=dot11)
    a = capture.analyze(frames, profile=profile(), now=datetime(2027, 1, 1))
    assert len(a.frames) == 9, len(a.frames)        # duplicates dropped
    assert a.identity == "anonymous@example.test" and a.method == "PEAP" and a.result == "Failure"
    assert a.tls_version == "TLS 1.2" and len(a.server_certs) == 2
    f = a.findings
    assert has(f, "bad", "unknown_ca: this PC does not trust"), f
    assert has(f, "ok", "matches the profile's server names"), f
    assert has(f, "ok", "one of the profile's trusted root CAs"), f
    assert has(f, "bad", "rejected the login"), f
    assert [s.tx for s in a.steps][:2] == [False, True]


def test_success_with_handshake_and_slow_radius():
    tail = [(PC, AP, eapol(0, peap(2, 4, record(22, hs(16, b"\x00" * 66)) + record(20, b"\x01")
                                       + record(22, b"\x99" * 40)))),
            (AP, PC, eapol(0, peap(1, 5, record(20, b"\x01") + record(22, b"\x98" * 40)))),
            (PC, AP, eapol(0, peap(2, 5))),
            (AP, PC, eapol(0, eap(3, 5))),
            (AP, PC, key(0x008A)), (PC, AP, key(0x010A, b"\x30" * 22)),
            (AP, PC, key(0x13CA, b"\x55" * 56)), (PC, AP, key(0x030A))]
    frames = exchange(tail, wrap=ether, slow=1.5)
    a = capture.analyze(frames, profile=profile(names="radius.other.test", cahash="00" * 20),
                        now=datetime(2027, 1, 1))
    f = a.findings
    assert a.result == "Success" and has(f, "ok", "802.1X succeeded"), f
    assert has(f, "ok", "4-way handshake complete"), f
    assert has(f, "warn", "slowest 15"), f
    assert has(f, "bad", "not in the profile's server names"), f
    assert has(f, "bad", "NOT among the profile's trusted root CAs"), f
    assert [s.text for s in a.steps if "EAPOL-Key" in s.text][0].startswith("EAPOL-Key 1/4")


def test_method_mismatch():
    frames = [(1.0, 1, ether(AP, PC, eapol(0, eap(1, 1, 1)))),
              (1.1, 1, ether(PC, AP, eapol(0, eap(2, 1, 1, b"host/pc01.corp")))),
              (1.2, 1, ether(AP, PC, eapol(0, eap(1, 2, 25, b"\x20")))),
              (1.3, 1, ether(PC, AP, eapol(0, eap(2, 2, 3, b"\x0d")))),
              (1.4, 1, ether(AP, PC, eapol(0, eap(4, 2))))]
    a = capture.analyze(frames)
    assert has(a.findings, "bad", "offered PEAP, this PC wants EAP-TLS"), a.findings


def test_retry_session_and_odd_frames():
    """A failed login and Windows' retry in one capture: the second session is parsed on its own."""
    tail = [(PC, AP, eapol(0, peap(2, 4, record(21, b"\x02\x30")))), (AP, PC, eapol(0, eap(4, 4)))]
    first = exchange(tail, wrap=dot11)
    second = [(t + 30, lt, f) for t, lt, f in exchange([(AP, PC, eapol(0, eap(3, 5)))], wrap=dot11)]
    odd = [(first[-1][0] + 1, 1, ether(AP, PC, eapol(0, bytes([9, 9, 0, 6, 25, 0]))))]   # EAP code 9
    a = capture.analyze(first + odd + second, now=datetime(2027, 1, 1))
    assert not any("repeated" in s.text for s in a.steps), [s.text for s in a.steps]
    assert len(a.server_certs) == 2 and a.result == "Success", (len(a.server_certs), a.result)


def test_teap_start_is_not_tls():
    aid = b"\x11" * 16
    tlv = struct.pack(">HH", 1, len(aid)) + aid
    start = bytes([0x20 | 0x10 | 1]) + struct.pack(">I", len(tlv)) + tlv
    flight = server_flight([SERVER, CA])
    frames = [(AP, PC, eapol(0, eap(1, 1, 1))), (PC, AP, eapol(0, eap(2, 1, 1, b"anon"))),
              (AP, PC, eapol(0, eap(1, 2, 55, start))),
              (PC, AP, eapol(0, eap(2, 2, 55, b"\x01" + record(22, client_hello())))),
              (AP, PC, eapol(0, eap(1, 3, 55, b"\x01" + flight)))]
    a = capture.analyze([(1 + i / 100, 1, ether(s, d, p)) for i, (s, d, p) in enumerate(frames)],
                        now=datetime(2027, 1, 1))
    assert a.method == "TEAP" and a.tls_version == "TLS 1.2" and len(a.server_certs) == 2, a.findings


def test_roams_and_retries_group_apart():
    base = datetime(2026, 12, 4, 9, 0, 0)

    def ev(rec, ms, eid, **data):
        stamp = (base + timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
        data = {"DeviceGuid": "{1}", "InterfaceGuid": "{1}", "SSID": "x", "ConnectionId": "0x3", **data}
        return wlan.parse_event_xml(event_xml(rec, stamp, eid, data))
    events = [ev(1, 0, 8000), ev(2, 10, 11000), ev(3, 20, 11001), ev(4, 30, 12011),
              ev(5, 1030, 12013, ReasonText="Explicit EAP failure"), ev(6, 1100, 12011), ev(7, 1500, 12012),
              ev(8, 1510, 11005), ev(9, 1520, 8001),
              ev(10, 600000, 11000), ev(11, 600050, 11001),             # roam on an open network: no 11005
              ev(12, 1200000, 11000), ev(13, 1200040, 11001)]
    att = wlan.group_attempts(events)
    assert [a.kind for a in att] == ["Connect", "Roam", "Roam"], [a.kind for a in att]
    assert att[0].result == "OK" and att[0].reason.startswith("worked on retry"), att[0].reason
    assert abs(att[0].onex - 0.4) < 0.01, att[0].onex      # the try that worked
    assert att[1].result == "OK" and att[1].total < 1, (att[1].result, att[1].total)


def test_failed_session_evidence_survives_a_cut_off_retry():
    tail = [(PC, AP, eapol(0, peap(2, 4, record(21, b"\x02\x30")))), (AP, PC, eapol(0, eap(4, 4)))]
    frames = exchange(tail, wrap=dot11)
    frames.append((frames[-1][0] + 1, 1, ether(AP, PC, eapol(0, eap(1, 9, 1)))))     # retry, capture ends
    a = capture.analyze(frames, now=datetime(2027, 1, 1))
    assert has(a.findings, "bad", "unknown_ca: this PC does not trust"), a.findings
    assert len(a.server_certs) == 2, len(a.server_certs)


def test_secure_roam_without_result_is_not_ok():
    base = datetime(2026, 12, 4, 9, 0, 0)

    def ev(rec, ms, eid):
        stamp = (base + timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
        return wlan.parse_event_xml(event_xml(rec, stamp, eid, {"DeviceGuid": "{1}", "ConnectionId": "0x3"}))
    att = wlan.group_attempts([ev(1, 0, 11000), ev(2, 30, 11001), ev(3, 31, 11010), ev(4, 40, 12011),
                               ev(5, 60000, 11000)])
    assert att[0].result != "OK", att[0].result


def test_leaving_expert_mode_does_not_wait():
    import threading
    import time

    class SlowCapture:
        running = False
        closed = False

        def stop(self):
            time.sleep(1.5)
            return b""

        def cleanup(self):
            self.running = False

        def close(self):
            self.closed = True
    ex = capture.Expert()
    cap = ex.local = SlowCapture()
    t = threading.Thread(target=lambda: ex.call("stop"))
    t.start()
    time.sleep(0.1)
    t0 = time.time()
    ex.close()
    assert time.time() - t0 < 1.0 and not ex.active, "close() waited for the request"
    t.join()
    assert cap.closed and ex.local is None


def test_nothing_captured():
    a = capture.analyze([(1.0, 1, b"\xff" * 6 + b"\x00" * 6 + b"\x08\x00" + b"\x45" * 40)])
    assert has(a.findings, "bad", "No EAPOL frames"), a.findings


if __name__ == "__main__":
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"ok    {name}")
            except Exception as e:
                failed += 1
                import traceback
                print(f"FAIL  {name}: {e!r}")
                traceback.print_exc()
    print(f"{failed} failed" if failed else "all passed")
    sys.exit(1 if failed else 0)
