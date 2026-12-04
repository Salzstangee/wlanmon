# Copyright (c) 2026 Salzstangee - MIT License, see LICENSE
"""Expert mode of WlanMon: record the EAPOL exchange with pktmon and explain it.

pktmon (built into Windows) needs administrator rights, so it runs in a helper: the same exe
started elevated with --helper, which talks to the window over a loopback socket. The window
itself stays an ordinary user process. Parsing and analysis below are plain Python.
"""

import base64
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import threading
from datetime import datetime, timezone

LINK_ETHERNET, LINK_80211 = 1, 105
TLS_TYPES = {13, 21, 25, 43, 55}         # EAP methods that carry TLS
EAP_CODES = {1: "Request", 2: "Response", 3: "Success", 4: "Failure", 5: "Initiate", 6: "Finish"}
TLS_VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
HANDSHAKE = {0: "HelloRequest", 1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket",
             8: "EncryptedExtensions", 11: "Certificate", 12: "ServerKeyExchange", 13: "CertificateRequest",
             14: "ServerHelloDone", 15: "CertificateVerify", 16: "ClientKeyExchange", 20: "Finished"}
ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
          42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked",
          45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
          49: "access_denied", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
          71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
          90: "user_canceled", 109: "missing_extension", 112: "unrecognized_name", 116: "certificate_required"}
CIPHERS = {0xC030: "ECDHE-RSA-AES256-GCM-SHA384", 0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
           0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384", 0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256",
           0xC028: "ECDHE-RSA-AES256-SHA384", 0xC027: "ECDHE-RSA-AES128-SHA256",
           0x009D: "RSA-AES256-GCM-SHA384", 0x009C: "RSA-AES128-GCM-SHA256", 0x003D: "RSA-AES256-SHA256",
           0x003C: "RSA-AES128-SHA256", 0x0035: "RSA-AES256-SHA", 0x002F: "RSA-AES128-SHA",
           0x1301: "AES128-GCM-SHA256", 0x1302: "AES256-GCM-SHA384", 0x1303: "CHACHA20-POLY1305-SHA256"}


def eap_name(t):
    from wlan import eap_name as name
    return name(t)


# ---- pcapng ---------------------------------------------------------------------------

def read_pcapng(data):
    """pcapng bytes -> [(seconds, linktype, frame)]."""
    out, ifaces, pos, end = [], [], 0, "<"
    while pos + 12 <= len(data):
        btype = struct.unpack_from(end + "I", data, pos)[0]
        if btype == 0x0A0D0D0A:
            end = "<" if data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
        blen = struct.unpack_from(end + "I", data, pos + 4)[0]
        if blen < 12 or pos + blen > len(data):
            break
        body = data[pos + 8:pos + blen - 4]
        if btype == 1:
            linktype = struct.unpack_from(end + "H", body, 0)[0]
            res, o = 1e-6, 8
            while o + 4 <= len(body):
                code, ln = struct.unpack_from(end + "HH", body, o)
                if code == 0:
                    break
                if code == 9 and ln >= 1:       # if_tsresol
                    v = body[o + 4]
                    res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                o += 4 + ((ln + 3) & ~3)
            ifaces.append((linktype, res))
        elif btype == 6 and len(body) >= 20:
            iid, hi, lo, cap = struct.unpack_from(end + "IIII", body, 0)
            linktype, res = ifaces[iid] if iid < len(ifaces) else (LINK_ETHERNET, 1e-6)
            out.append(((hi << 32 | lo) * res, linktype, bytes(body[20:20 + cap])))
        elif btype == 3 and len(body) >= 4:
            linktype = ifaces[0][0] if ifaces else LINK_ETHERNET
            out.append((0.0, linktype, bytes(body[4:])))
        pos += blen
    return out


def _block(btype, body):
    body += b"\x00" * (-len(body) % 4)
    n = len(body) + 12
    return struct.pack("<II", btype, n) + body + struct.pack("<I", n)


def write_pcapng(frames):
    """[(seconds, linktype, frame)] -> pcapng bytes Wireshark reads (one interface per link type)."""
    out = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    links = []
    for _, lt, _ in frames:
        if lt not in links:
            links.append(lt)
            out += _block(1, struct.pack("<HHI", lt, 0, 0))
    for ts, lt, frame in frames:
        t = int(ts * 1e6)
        out += _block(6, struct.pack("<IIIII", links.index(lt), t >> 32, t & 0xFFFFFFFF, len(frame), len(frame))
                      + frame)
    return out


# ---- frames ---------------------------------------------------------------------------

def mac(b):
    return ":".join(f"{x:02x}" for x in b)


def _from_ethernet(f):
    if len(f) < 18:
        return None
    et, off = f[12:14], 14
    if et == b"\x81\x00":       # VLAN tag
        et, off = f[16:18], 18
    if et != b"\x88\x8e":
        return None
    return mac(f[6:12]), mac(f[0:6]), f[off:]


def _from_80211(f):
    if len(f) < 32:
        return None
    fc, flags = f[0], f[1]
    if (fc >> 2) & 3 != 2 or flags & 0x40:      # data frames only, nothing encrypted
        return None
    hdr = 24
    to_ds, from_ds = flags & 1, flags & 2
    if to_ds and from_ds:
        hdr += 6
    if fc & 0x80:           # QoS data
        hdr += 2
        if flags & 0x80:    # +HTC
            hdr += 4
    a1, a2, a3 = f[4:10], f[10:16], f[16:22]
    if f[hdr:hdr + 8] != b"\xaa\xaa\x03\x00\x00\x00\x88\x8e":
        return None
    if to_ds and not from_ds:
        src, dst = a2, a3
    elif from_ds and not to_ds:
        src, dst = a3, a1
    else:
        src, dst = a2, a1
    return mac(src), mac(dst), f[hdr + 8:]


def eapol_frames(packets):
    """Captured packets -> EAPOL frames, deduplicated: [(seconds, src, dst, eapol bytes, linktype, raw)].

    pktmon sees a frame at several layers and labels raw 802.11 frames as Ethernet, so both
    decoders are tried for every packet.
    """
    out, seen = [], {}
    for ts, lt, f in sorted(packets, key=lambda p: p[0]):
        got = _from_ethernet(f) if lt == LINK_ETHERNET else None
        kind = LINK_ETHERNET
        if got is None:
            got, kind = _from_80211(f), LINK_80211
        if got is None:
            continue
        src, dst, payload = got
        if len(payload) < 4:
            continue
        payload = payload[:4 + int.from_bytes(payload[2:4], "big")]
        key = (src, payload)
        if key in seen and ts - seen[key] < 0.5:
            continue
        seen[key] = ts
        out.append((ts, src, dst, payload, kind, f))
    return out


# ---- EAPOL / EAP / TLS ------------------------------------------------------------------

def key_message(body):
    """EAPOL-Key body -> ('1/4' .. '4/4', 'group 1/2', ...), replay counter."""
    info = int.from_bytes(body[1:3], "big")
    replay = int.from_bytes(body[5:13], "big")
    pairwise, ack, mic, secure = info & 0x08, info & 0x80, info & 0x100, info & 0x200
    kd_len = 0
    for mic_len in (16, 24, 32):
        off = 77 + mic_len
        if off + 2 <= len(body) and off + 2 + int.from_bytes(body[off:off + 2], "big") == len(body):
            kd_len = int.from_bytes(body[off:off + 2], "big")
            break
    if info & 0x800:
        return "request", replay
    if pairwise:
        if ack and not mic:
            return "1/4", replay
        if ack and mic:
            return "3/4", replay
        return ("4/4" if secure or not kd_len else "2/4"), replay
    return ("group 1/2" if ack else "group 2/2"), replay


def _u24(b, o):
    return int.from_bytes(b[o:o + 3], "big")


def parse_hello(msg, server):
    """ClientHello/ServerHello body -> dict(version, versions, cipher(s), session id)."""
    d = {}
    try:
        legacy = int.from_bytes(msg[0:2], "big")
        sid_len = msg[34]
        d["session"] = bytes(msg[35:35 + sid_len])
        pos = 35 + sid_len
        if server:
            d["cipher"] = int.from_bytes(msg[pos:pos + 2], "big")
            pos += 3
        else:
            n = int.from_bytes(msg[pos:pos + 2], "big")
            d["ciphers"] = n // 2
            pos += 2 + n
            pos += 1 + msg[pos]
        versions = [legacy]
        if pos + 2 <= len(msg):
            ext_end = pos + 2 + int.from_bytes(msg[pos:pos + 2], "big")
            pos += 2
            while pos + 4 <= ext_end:
                et, ln = int.from_bytes(msg[pos:pos + 2], "big"), int.from_bytes(msg[pos + 2:pos + 4], "big")
                ed = msg[pos + 4:pos + 4 + ln]
                if et == 43:        # supported_versions
                    if server:
                        versions = [int.from_bytes(ed[0:2], "big")]
                    else:
                        versions = [int.from_bytes(ed[1 + i:3 + i], "big") for i in range(0, ed[0], 2)]
                pos += 4 + ln
        d["versions"] = [v for v in versions if v in TLS_VERSIONS] or [legacy]
    except (IndexError, ValueError):
        pass
    return d


class TlsSide:
    """Reassembles one direction of the TLS stream carried in EAP fragments."""

    def __init__(self, server):
        self.server = server
        self.buf = b""
        self.hs = b""
        self.encrypted = False
        self.hello = {}
        self.certs = []
        self.alerts = []
        self.messages = []

    def feed(self, data):
        """Add TLS bytes; return the names of the messages completed by them."""
        self.buf += data
        names = []
        while len(self.buf) >= 5:
            ctype, ln = self.buf[0], int.from_bytes(self.buf[3:5], "big")
            if len(self.buf) < 5 + ln:
                break
            frag, self.buf = self.buf[5:5 + ln], self.buf[5 + ln:]
            if ctype == 20:
                self.encrypted = True
                names.append("ChangeCipherSpec")
            elif ctype == 21:
                if self.encrypted or len(frag) < 2:
                    names.append("encrypted alert")
                else:
                    level = "fatal" if frag[0] == 2 else "warning"
                    self.alerts.append((level, frag[1]))
                    names.append(f"ALERT {ALERTS.get(frag[1], frag[1])} ({level})")
            elif ctype == 22:
                if self.encrypted:
                    names.append("Finished (encrypted)")
                    continue
                self.hs += frag
                while len(self.hs) >= 4 and len(self.hs) >= 4 + _u24(self.hs, 1):
                    htype, hlen = self.hs[0], _u24(self.hs, 1)
                    msg, self.hs = self.hs[4:4 + hlen], self.hs[4 + hlen:]
                    names.append(self.handshake(htype, msg))
            elif ctype == 23:
                names.append("application data (inner method, encrypted)")
        return names

    def handshake(self, htype, msg):
        name = HANDSHAKE.get(htype, f"handshake {htype}")
        self.messages.append(htype)
        if htype in (1, 2):
            self.hello = parse_hello(msg, self.server)
            vers = self.hello.get("versions", [])
            if htype == 1:
                lo, hi = min(vers, default=0), max(vers, default=0)
                span = TLS_VERSIONS.get(hi, "?") if lo == hi else f"{TLS_VERSIONS.get(lo, '?')} - {TLS_VERSIONS.get(hi, '?')}"
                return f"ClientHello ({span}, {self.hello.get('ciphers', '?')} ciphers)"
            c = self.hello.get("cipher", 0)
            return f"ServerHello ({TLS_VERSIONS.get(vers[0] if vers else 0, '?')}, {CIPHERS.get(c, hex(c))})"
        if htype == 11 and len(msg) >= 3:
            pos, end = 3, 3 + _u24(msg, 0)
            while pos + 3 <= min(end, len(msg)):
                n = _u24(msg, pos)
                self.certs.append(bytes(msg[pos + 3:pos + 3 + n]))
                pos += 3 + n
            return f"Certificate ({len(self.certs)} cert{'s' if len(self.certs) != 1 else ''})"
        return name


class Step:
    __slots__ = ("time", "rel", "tx", "text", "level")

    def __init__(self, t, rel, tx, text, level="info"):
        self.time, self.rel, self.tx, self.text, self.level = t, rel, tx, text, level


class Analysis:
    def __init__(self):
        self.steps = []         # what happened, in order
        self.findings = []      # (level, text): the verdict
        self.server_certs = []  # parsed, leaf first
        self.frames = []
        self.identity = None
        self.method = None
        self.result = None
        self.tls_version = None


def _explain_alert(desc, from_pc):
    if from_pc:
        return {48: "this PC does not trust the CA that issued the RADIUS server certificate",
                42: "this PC rejected the RADIUS server certificate",
                46: "this PC rejected the RADIUS server certificate (name or usage check)",
                45: "the RADIUS server certificate has expired",
                44: "the RADIUS server certificate is revoked",
                70: "no TLS version both sides accept",
                40: "no cipher both sides accept",
                90: "the user cancelled (certificate prompt?)"}.get(desc, "")
    return {48: "the RADIUS server does not trust the CA of this PC's client certificate",
            42: "the RADIUS server rejected this PC's client certificate",
            46: "the RADIUS server rejected this PC's client certificate",
            45: "this PC's client certificate has expired",
            44: "this PC's client certificate is revoked",
            116: "the RADIUS server wants a client certificate and got none",
            40: "the RADIUS server found no TLS version or cipher it accepts",
            70: "the RADIUS server does not accept this PC's TLS version"}.get(desc, "")


def analyze(packets, profile=None, verify=None, now=None):
    """Captured packets -> Analysis. profile: wlan.parse_profile() of the network;
    verify(ders) -> (problems, root cert) lets Windows judge the server chain."""
    from wlan import parse_cert, name_str, common_name, name_matches
    a = Analysis()
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)     # certificate times are UTC
    frames = eapol_frames(packets)
    a.frames = frames
    if not frames:
        a.findings.append(("bad", "No EAPOL frames recorded. Did the PC (re)connect during the capture? "
                                  "Use Test Authentication, which reconnects for you."))
        return a
    # the PC is whoever answers: EAP responses, EAPOL-Start, key messages 2 and 4
    pc = None
    for _, src, _, p, _, _ in frames:
        if (p[1] == 0 and len(p) > 4 and p[4] == 2) or p[1] in (1, 2):
            pc = src
            break
    if pc is None:
        for _, src, _, p, _, _ in frames:
            if p[1] == 3 and len(p) > 7 and not int.from_bytes(p[5:7], "big") & 0x80:
                pc = src
                break
    t0 = frames[0][0]
    tls = {True: TlsSide(server=True), False: TlsSide(server=False)}
    keys, eap_ids, last_tx = [], {}, None
    server_waits = []
    proposed = None
    naks = []
    ended = False       # EAP-Success/Failure seen: the next Request/Identity is a new session
    reached = None      # TLS state of the last earlier session that got that far
    for ts, src, dst, p, _, _ in frames:
        tx = src == pc
        ptype, body = p[1], p[4:]
        rel = (ts - t0) * 1000

        def step(text, level="info"):
            a.steps.append(Step(ts, rel, tx, text, level))

        if ptype == 1:
            if tls[True].messages or tls[False].messages:
                reached = tls
            tls, eap_ids, last_tx = {True: TlsSide(server=True), False: TlsSide(server=False)}, {}, None
            step("EAPOL-Start")
            continue
        if ptype == 2:
            step("EAPOL-Logoff", "warn")
            continue
        if ptype == 3 and len(body) >= 95:
            msg, replay = key_message(body)
            keys.append((ts, msg, replay, tx))
            step(f"EAPOL-Key {msg}" + ("" if msg.startswith("group") else " (4-way handshake)"))
            continue
        if ptype != 0 or len(body) < 4:
            step(f"EAPOL type {ptype}", "dim")
            continue
        code, ident = body[0], body[1]
        ln = int.from_bytes(body[2:4], "big")
        data = body[4:ln]
        if code in (3, 4):
            ended = True
            a.result = "Success" if code == 3 else "Failure"
            if last_tx is not None:
                server_waits.append(((ts - last_tx) * 1000, f"EAP-{a.result}"))
            step(f"EAP-{a.result}", "ok" if code == 3 else "bad")
            continue
        if not data:
            continue
        etype, tdata = data[0], data[1:]
        if code == 1 and etype == 1 and (ended or (ident, etype) not in eap_ids):    # a new EAP session
            if tls[True].messages or tls[False].messages:
                reached = tls       # a retry cut off before TLS must not hide what the last one showed
            tls, eap_ids, ended = {True: TlsSide(server=True), False: TlsSide(server=False)}, {}, False
        if code == 1:
            if (ident, etype) in eap_ids and not tx:
                step(f"EAP Request {eap_name(etype)} id {ident} repeated (retransmission)", "warn")
                continue
            eap_ids[(ident, etype)] = ts
            if last_tx is not None and etype != 1:
                server_waits.append(((ts - last_tx) * 1000, f"Request {eap_name(etype)} id {ident}"))
            last_tx = None
        else:
            last_tx = ts
        if etype == 1:
            if code == 2:
                a.identity = tdata.decode("utf-8", "replace")
                step(f"EAP Response Identity: '{a.identity}'")
            else:
                step("EAP Request Identity")
            continue
        if etype == 3 and code == 2:
            wanted = [eap_name(t) for t in tdata]
            naks.append(wanted)
            step(f"EAP NAK: this PC refuses {eap_name(proposed) if proposed else 'the method'}, "
                 f"wants {', '.join(wanted) or 'nothing'}", "bad")
            continue
        if code == 1 and etype not in (1, 2, 3):
            if proposed is None or etype != proposed:
                proposed = etype
        if etype in TLS_TYPES:
            a.method = eap_name(etype)
            flags = tdata[0] if tdata else 0
            pos = 1 + (4 if flags & 0x80 else 0)
            outer = 0
            if etype == 55 and flags & 0x10 and len(tdata) >= pos + 4:     # TEAP outer TLVs follow the TLS data
                outer = int.from_bytes(tdata[pos:pos + 4], "big")
                pos += 4
            frag = tdata[pos:len(tdata) - outer] if outer else tdata[pos:]
            if etype in (43, 55) and flags & 0x20 and code == 1:
                frag = b""      # EAP-FAST / TEAP start carries the Authority-ID, not TLS
            names = tls[not tx].feed(frag) if frag else []
            label = f"EAP {EAP_CODES.get(code, code)} {eap_name(etype)}"
            if flags & 0x20 and code == 1:
                label += " start"
            if names:
                level = "bad" if any(n.startswith("ALERT") for n in names) else "info"
                step(f"{label}: {', '.join(names)}", level)
            elif flags & 0x40:
                step(f"{label}: fragment", "dim")
            elif not frag:
                step(f"{label} (ack)" if code == 2 else label, "dim")
            else:
                step(label, "dim")
            continue
        step(f"EAP {EAP_CODES.get(code, code)} {eap_name(etype)}", "dim")

    # ---- verdict -----------------------------------------------------------------
    f = a.findings
    if reached and not (tls[True].messages or tls[False].messages):
        tls = reached
    srv, cli = tls[True], tls[False]
    if a.identity is not None:
        f.append(("info", f"Identity sent in the clear: '{a.identity}'"
                          + (" (anonymous outer identity)" if a.identity.lower().startswith("anonymous") else "")))
    if naks:
        f.append(("bad", f"EAP method mismatch: the RADIUS server offered {eap_name(proposed) if proposed else '?'}, "
                         f"this PC wants {', '.join(naks[-1]) or 'none'}. Profile and RADIUS policy disagree."))
    elif a.method:
        f.append(("info", f"EAP method: {a.method}"))
    if srv.hello.get("versions"):
        a.tls_version = TLS_VERSIONS.get(srv.hello["versions"][0], "?")
        if cli.hello.get("session") and srv.hello.get("session") == cli.hello.get("session"):
            f.append(("ok", f"{a.tls_version}, session resumed (fast reconnect)"))
        else:
            f.append(("info", f"{a.tls_version}, cipher {CIPHERS.get(srv.hello.get('cipher', 0), hex(srv.hello.get('cipher', 0)))}"))
        if a.tls_version == "TLS 1.3" and not srv.certs:
            f.append(("info", "TLS 1.3 encrypts the server certificate, so it cannot be shown here"))
    if 13 in srv.messages:
        f.append(("info", "The RADIUS server asked for a client certificate"
                          + (" and this PC sent one" if cli.certs else " but this PC sent none")))
    parsed = []
    for der in srv.certs:
        try:
            parsed.append(parse_cert(der))
        except (IndexError, ValueError):
            pass
    a.server_certs = parsed
    if parsed:
        leaf = parsed[0]
        f.append(("info", f"Server certificate: {name_str(leaf['subject'])}, issued by "
                          f"{common_name(leaf['issuer'])}, valid until {leaf['not_after']:%Y-%m-%d}"))
        if leaf["not_after"] < now:
            f.append(("bad", "The server certificate has EXPIRED"))
        elif (leaf["not_after"] - now).days < 30:
            f.append(("warn", f"The server certificate expires in {(leaf['not_after'] - now).days} days"))
        if leaf["not_before"] > now:
            f.append(("bad", "The server certificate is not valid yet (check the clocks)"))
        if leaf["eku"] and "Server Auth" not in leaf["eku"] and "Any" not in leaf["eku"]:
            f.append(("bad", "The server certificate lacks the Server Authentication usage Windows requires"))
        root = None
        if verify:
            try:
                problems, root = verify([c["der"] for c in parsed])
            except OSError as e:
                problems = [f"could not check: {e}"]
            if problems:
                f.append(("bad", "Windows would not trust this chain: " + "; ".join(problems)))
            else:
                f.append(("ok", f"Windows trusts the chain (root: {common_name(root['subject']) if root else '?'})"))
        if profile:
            if profile.get("server_names"):
                if name_matches(profile["server_names"], leaf):
                    f.append(("ok", "The certificate name matches the profile's server names"))
                else:
                    f.append(("bad", f"Certificate names {', '.join(leaf['san'] or [common_name(leaf['subject'])])} "
                                     f"are not in the profile's server names ({'; '.join(profile['server_names'])})"))
            elif profile.get("onex"):
                f.append(("warn", "The profile does not pin server names: any server with a trusted certificate "
                                  "would be accepted"))
            cas = profile.get("trusted_cas") or []
            if cas:
                chain = {c["sha1"] for c in parsed} | ({root["sha1"]} if root else set())
                if chain & set(cas):
                    f.append(("ok", "The chain's root CA is one of the profile's trusted root CAs"))
                else:
                    f.append(("bad", "The root CA of this chain is NOT among the profile's trusted root CAs"))
    for side, from_pc in ((cli, True), (srv, False)):
        for level, desc in side.alerts:
            why = _explain_alert(desc, from_pc)
            who = "This PC" if from_pc else "The RADIUS server"
            f.append(("bad", f"{who} aborted TLS with {ALERTS.get(desc, desc)}" + (f": {why}" if why else "")))
    if server_waits:
        slow = max(server_waits)
        total = sum(w for w, _ in server_waits)
        level = "bad" if slow[0] > 3000 else "warn" if slow[0] > 1000 else "ok"
        f.append((level, f"RADIUS round trips: {len(server_waits)}, slowest {slow[0]:.0f} ms ({slow[1]}), "
                         f"{total:.0f} ms waiting in total"))
    if a.result == "Success":
        f.append(("ok", "802.1X succeeded (EAP-Success)"))
    elif a.result == "Failure":
        tls_done = 20 in srv.messages or srv.encrypted
        f.append(("bad", "The RADIUS server rejected the login (EAP-Failure)"
                         + (": TLS worked, so the inner credentials, the machine/user account or the network "
                            "policy were refused. The RADIUS/NPS log has the exact reason." if tls_done else "")))
    elif a.identity is not None:
        f.append(("bad", "802.1X did not finish: neither EAP-Success nor EAP-Failure was seen"))
    pair = [k for k in keys if not k[1].startswith("group")]
    if pair:
        got = [m for _, m, _, _ in pair]
        span = (pair[-1][0] - pair[0][0]) * 1000
        if all(m in got for m in ("1/4", "2/4", "3/4", "4/4")):
            f.append(("ok", f"4-way handshake complete in {span:.0f} ms"))
        elif "2/4" in got and "3/4" not in got:
            f.append(("bad", "4-way handshake stopped after message 2: the access point rejected this PC's key "
                             "(wrong pre-shared key, or a PMK mismatch after 802.1X)"))
        elif got.count("1/4") > 1 and "2/4" not in got:
            f.append(("bad", "The access point repeated message 1/4 and this PC never answered"))
        else:
            f.append(("warn", f"4-way handshake incomplete: {', '.join(got)}"))
    elif a.result == "Success":
        f.append(("warn", "No 4-way handshake after EAP-Success was recorded"))
    return a


# ---- pktmon (needs administrator rights) ----------------------------------------------

class CaptureError(Exception):
    pass


def windows_dir():
    """C:\\Windows from the API: %SystemRoot% comes from the user's environment, even when elevated."""
    import ctypes
    buf = ctypes.create_unicode_buffer(260)
    if ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, 260):
        return buf.value
    return r"C:\Windows"


def _run(args, timeout=90):
    exe = os.path.join(windows_dir(), "System32", args[0])
    try:
        p = subprocess.run([exe] + args[1:], capture_output=True, encoding="oem", errors="replace",
                           stdin=subprocess.DEVNULL, timeout=timeout, creationflags=0x08000000)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def private_folder():
    """A new folder under Windows\\Temp that only SYSTEM and Administrators can open, created in one step.

    The user's own %TEMP% would not do: a non-elevated process of the same user could swap files
    there for links and make the elevated helper delete or write elsewhere.
    """
    import ctypes
    from ctypes import wintypes

    class SA(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL)]
    adv = ctypes.WinDLL("advapi32.dll", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    k32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(SA)]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    sd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", 1,
                                                                   ctypes.byref(sd), None):
        raise CaptureError(f"security descriptor failed ({ctypes.get_last_error()})")
    try:
        base = os.path.join(windows_dir(), "Temp")
        sweep(base)
        for _ in range(10):
            path = os.path.join(base, f"WlanMon-{secrets.token_hex(8)}")
            if k32.CreateDirectoryW(path, ctypes.byref(SA(ctypes.sizeof(SA), sd, False))):
                return path
        raise CaptureError(f"cannot create a capture folder in {base} ({ctypes.get_last_error()})")
    finally:
        k32.LocalFree(sd)


NAMES = ("wlanmon-capture.etl", "wlanmon-capture.pcapng")


def sweep(base):
    """Remove capture folders an earlier helper left behind (crash, reboot): our files only, no links."""
    try:
        entries = list(os.scandir(base))
    except OSError:
        return
    for d in entries:
        if not d.name.startswith("WlanMon-") or not d.is_dir(follow_symlinks=False) or os.path.isjunction(d.path):
            continue
        try:
            for f in os.scandir(d.path):
                if f.name in NAMES and f.is_file(follow_symlinks=False):
                    os.remove(f.path)
            os.rmdir(d.path)
        except OSError:
            pass


class Capture:
    """One pktmon capture at a time, in a private folder that is removed again afterwards."""

    def __init__(self):
        self.folder = None      # made on the first start, removed by close()
        self.running = False
        rc, out = _run(["pktmon.exe", "status"])
        if "wlanmon-" in out.lower():       # a helper died while capturing: its session still runs
            self.cleanup()

    @property
    def etl(self):
        return os.path.join(self.folder, NAMES[0])

    @property
    def pcap(self):
        return os.path.join(self.folder, NAMES[1])

    def start(self, filters=(("-d", "0x888E"),)):
        if self.running:
            self.cleanup()
        if self.folder is None:
            self.folder = private_folder()
        _run(["pktmon.exe", "filter", "remove"])
        for i, f in enumerate(filters):
            rc, out = _run(["pktmon.exe", "filter", "add", f"WlanMon{i}", *f])
            if rc:
                raise CaptureError(f"pktmon filter: {out.strip()[-300:]}")
        for path in (self.etl, self.pcap):
            try:
                os.remove(path)
            except OSError:
                pass
        rc, out = _run(["pktmon.exe", "start", "--capture", "--comp", "nics", "--pkt-size", "0",
                        "--file-name", self.etl])
        if rc:
            _run(["pktmon.exe", "filter", "remove"])
            raise CaptureError(f"pktmon start failed (is another capture running?): {out.strip()[-300:]}")
        self.running = True

    def stop(self):
        """Stop and return the capture as pcapng bytes."""
        if not self.running:
            raise CaptureError("no capture running")
        _run(["pktmon.exe", "stop"])
        self.running = False
        try:
            rc, out = _run(["pktmon.exe", "etl2pcap", self.etl, "--out", self.pcap])
            if rc or not os.path.exists(self.pcap):
                rc, out = _run(["pktmon.exe", "pcapng", self.etl, "-o", self.pcap])
            if not os.path.exists(self.pcap):
                raise CaptureError(f"pktmon could not convert the capture: {out.strip()[-300:]}")
            with open(self.pcap, "rb") as fh:
                return fh.read()
        finally:
            self.cleanup(stop=False)

    def cleanup(self, stop=True):
        if stop:
            _run(["pktmon.exe", "stop"])
        _run(["pktmon.exe", "filter", "remove"])
        self.running = False
        for path in ((self.etl, self.pcap) if self.folder else ()):
            try:
                os.remove(path)
            except OSError:
                pass

    def close(self):
        if self.running:
            self.cleanup()
        if self.folder:
            try:
                os.rmdir(self.folder)
            except OSError:
                pass
            self.folder = None


def wlan_report():
    """netsh wlan show wlanreport -> path of the HTML report (readable without admin)."""
    rc, out = _run(["netsh.exe", "wlan", "show", "wlanreport"], timeout=180)
    path = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows", "WlanReport",
                        "wlan-report-latest.html")
    if not os.path.exists(path):
        raise CaptureError(f"netsh did not write the report: {out.strip()[-300:]}")
    return path


# ---- helper process and its client -------------------------------------------------------

def _send(sock, obj):
    sock.sendall(json.dumps(obj).encode() + b"\n")


def _lines(sock):
    buf = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            yield json.loads(line)


def handle(cap, cmd):
    """One request in the elevated process -> result dict."""
    op = cmd.get("op")
    if op == "start":
        cap.start()         # EAPOL only: never hand other traffic to the unprivileged window
        return {}
    if op == "stop":
        return {"pcapng": base64.b64encode(cap.stop()).decode()}
    if op == "abort":
        cap.cleanup()
        return {}
    if op == "report":
        return {"path": wlan_report()}
    if op == "ping":
        return {}
    raise CaptureError(f"unknown request {op!r}")


def helper_main(port, token):
    """Entry of `WlanMon.exe --helper <port> <token>`, started elevated by the window."""
    cap = Capture()
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=15) as sock:
            sock.settimeout(None)
            _send(sock, {"hello": token, "pid": os.getpid()})
            for cmd in _lines(sock):
                if cmd.get("op") == "quit":
                    break
                try:
                    _send(sock, {"id": cmd.get("id"), "ok": True, **handle(cap, cmd)})
                except Exception as e:
                    _send(sock, {"id": cmd.get("id"), "ok": False, "error": str(e)})
    except OSError:
        pass
    finally:
        cap.close()


class Expert:
    """The window's side: starts the elevated helper (one UAC prompt) and sends it requests.

    When WlanMon already runs as administrator, requests are handled in-process instead.
    """

    def __init__(self):
        self.sock = None
        self.local = None
        self.closing = False    # in-process mode: close once the running request returns
        self.lock = threading.Lock()
        self.reader = None
        self.next_id = 0

    @property
    def active(self):
        return (self.local is not None and not self.closing) or self.sock is not None

    def launch(self, wait=120):
        """Blocking; raises CaptureError when the user said no or the helper did not call back."""
        import ctypes
        from wlan import is_admin
        if is_admin():
            self.local = Capture()
            return
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)   # nobody else may bind this port
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(wait)
        token = secrets.token_hex(16)
        port = srv.getsockname()[1]
        if getattr(sys, "frozen", False):
            exe, params = sys.executable, f"--helper {port} {token}"
        else:
            pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            exe = pyw if os.path.exists(pyw) else sys.executable
            params = f'"{os.path.abspath(sys.argv[0])}" --helper {port} {token}'
        shell = ctypes.windll.shell32
        shell.ShellExecuteW.restype = ctypes.c_void_p
        shell.ShellExecuteW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                                        ctypes.c_wchar_p, ctypes.c_int]
        rc = shell.ShellExecuteW(None, "runas", exe, params, os.path.dirname(exe), 0) or 0
        if rc <= 32:
            srv.close()
            raise CaptureError("Windows did not start the helper (administrator rights refused)"
                               if rc == 5 else f"could not start the helper ({rc})")
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            raise CaptureError("the helper did not start in time (was the prompt answered?)") from None
        finally:
            srv.close()
        conn.settimeout(15)
        first = conn.recv(4096)
        try:
            hello = json.loads(first.split(b"\n", 1)[0])
        except ValueError:
            hello = {}
        if hello.get("hello") != token:
            conn.close()
            raise CaptureError("unexpected answer from the helper")
        conn.settimeout(None)
        self.sock = conn
        self.reader = _lines(conn)

    def call(self, op, timeout=180, **args):
        """Send one request and wait for its answer (blocking; run it in a thread)."""
        with self.lock:
            if self.local is not None:
                if self.closing:
                    raise CaptureError("expert mode is off")
                try:
                    return {"ok": True, **handle(self.local, {"op": op, **args})}
                finally:
                    if self.closing:
                        self.local.close()
                        self.local, self.closing = None, False
            if self.sock is None:
                raise CaptureError("expert mode is off")
            self.next_id += 1
            self.sock.settimeout(timeout)
            try:
                _send(self.sock, {"op": op, "id": self.next_id, **args})
                answer = next(self.reader)
            except (OSError, StopIteration, ValueError):
                self.drop()
                raise CaptureError("the helper went away (expert mode ended)") from None
            finally:
                if self.sock:
                    self.sock.settimeout(None)
            if not answer.get("ok"):
                raise CaptureError(answer.get("error", "failed"))
            return answer

    def drop(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None

    def close(self):
        """Leave expert mode: stop a running capture and let the helper exit, without waiting for a request."""
        if not self.lock.acquire(timeout=0.5):
            sock = self.sock
            if sock:            # a request is running: closing the socket ends it, the helper cleans up
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            elif self.local is not None:
                self.closing = True             # the running request closes it when it returns
                if self.local.running:          # but no capture keeps running behind our back
                    self.local.cleanup()
                return
            self.lock.acquire()
        try:
            if self.local is not None:
                self.local.close()
                self.local = None
            if self.sock:
                try:
                    _send(self.sock, {"op": "quit"})
                except OSError:
                    pass
                self.drop()
        finally:
            self.lock.release()
