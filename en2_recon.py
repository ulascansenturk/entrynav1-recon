#!/usr/bin/env python3
# en2_recon.py — BMW F-series head-unit reconnaissance over ENET (READ-ONLY)
#
# v2: proper gateway discovery. Over the OBD-ENET cable you first reach the
# vehicle GATEWAY (its IP is announced by the car, not fixed), then route UDS
# to the head unit (diag address 0x63) THROUGH it. v2 discovers the gateway by
#   (a) a DoIP vehicle-identification broadcast on UDP 13400, and
#   (b) listening for the BMW HSFZ announcement on UDP 6811,
# then talks UDS to the head unit over HSFZ (TCP 6801) or DoIP (TCP 13400).
#
# Strictly read-only: no writes, no routines, no flashing, no coding.
# SecurityAccess is only *probed* (requestSeed) to see if the service responds.
# No key is ever computed or sent. Nothing here is an exploit. Run on your car.
#
# Requires: Python 3.9+, stdlib only.  Usage:  python3 en2_recon.py --help

import argparse
import json
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict

# ---- logical addresses ----------------------------------------------------
TESTER = 0xF4
GW = 0x10
HU = 0x63

HSFZ_PORT = 6801
HSFZ_ANNOUNCE_PORT = 6811
DOIP_PORT = 13400
SSH_PORT = 22

# Fixed IPs the EntryNav2 app probes (head-unit internal addresses).
KNOWN_HOSTS = ["169.254.1.0", "169.254.199.99", "169.254.199.98"]

# HSFZ control words
CW_DATA = 0x0001
CW_ACK = 0x0002
CW_IDENT_REQ = 0x0011
CW_IDENT_RES = 0x0012

# DoIP payload types
DOIP_VID_REQ = 0x0001
DOIP_VID_RES = 0x0004           # vehicle announcement / id response
DOIP_ROUTING_REQ = 0x0005
DOIP_ROUTING_RES = 0x0006
DOIP_DIAG = 0x8001
DOIP_DIAG_ACK = 0x8002
DOIP_DIAG_NACK = 0x8003

SID_SESSION = 0x10
SID_READ_DID = 0x22
SID_READ_ECU_ID = 0x1A
SID_SEC_ACCESS = 0x27

DIDS = {
    0xF190: "VIN",
    0xF197: "ECU / system name (text)",
    0xF187: "BMW spare-part number",
    0xF191: "BMW HW part number",
    0xF192: "supplier HW number",
    0xF193: "supplier HW version",
    0xF194: "supplier SW number",
    0xF195: "supplier SW version",
    0xF18A: "supplier identifier",
    0xF18C: "ECU serial number",
    0xF1A0: "BMW data-set number",
    0xF100: "BMW identification",
    0xF15B: "SW name / variant",
    0xF1A2: "application data id / I-step",
    0xF150: "coding fingerprint",
    0xF101: "BMW diag identifier (SVK)",
}
ECU_ID_RECORDS = {0x80: "ident 0x80", 0x86: "0x86", 0x87: "status 0x87", 0x8C: "0x8C"}

NRC = {
    0x10: "generalReject", 0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported", 0x13: "wrongLength",
    0x22: "conditionsNotCorrect", 0x31: "requestOutOfRange",
    0x33: "securityAccessDenied", 0x35: "invalidKey",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession", 0x78: "responsePending",
}


@dataclass
class Report:
    local_ipv4: list = field(default_factory=list)
    discovery: list = field(default_factory=list)   # [{ip, via, logical, vin}]
    gateway_ip: str = ""
    transport: str = ""                             # hsfz | doip
    open_ports: dict = field(default_factory=dict)
    ident: dict = field(default_factory=dict)
    hu: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)

    def note(self, s):
        print("  · " + s)
        self.notes.append(s)


# ---- local IPv4 enumeration (cross-platform, no deps) ---------------------

def local_ipv4s():
    out = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            out.add(info[4][0])
    except OSError:
        pass
    # parse ipconfig/ip as a fallback — catches link-local that getaddrinfo skips
    try:
        if sys.platform.startswith("win"):
            txt = subprocess.run(["ipconfig"], capture_output=True, text=True,
                                 encoding="utf-8", errors="replace", timeout=5).stdout
            for line in txt.splitlines():
                line = line.strip()
                if "IPv4" in line or "IPv4 Address" in line:
                    ip = line.split(":")[-1].strip().rstrip("(Preferred)").strip()
                    if ip.count(".") == 3:
                        out.add(ip)
        else:
            txt = subprocess.run(["ip", "-o", "-4", "addr"], capture_output=True, text=True,
                                 encoding="utf-8", errors="replace", timeout=5).stdout
            for line in txt.splitlines():
                for tok in line.split():
                    if "/" in tok and tok.split("/")[0].count(".") == 3:
                        out.add(tok.split("/")[0])
    except Exception:
        pass
    return sorted(out)


def link_local_of(ips):
    return [ip for ip in ips if ip.startswith("169.254.")]


def arp_neighbours():
    """169.254.x hosts in the ARP table (live L2 neighbours)."""
    import re
    out = []
    try:
        txt = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=6).stdout
        for m in re.findall(r"169\.254\.\d{1,3}\.\d{1,3}", txt):
            if m not in out and not m.endswith(".255"):
                out.append(m)
    except Exception:
        pass
    return out


def port_state(ip, port, timeout=0.8):
    """open | refused | filtered(=dropped/timeout)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        s.close()
        return "open"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "filtered"
    finally:
        try:
            s.close()
        except OSError:
            pass


# ---- DoIP vehicle-identification broadcast --------------------------------

def doip_frame(ptype, payload=b""):
    return struct.pack(">BBHI", 0x02, 0xFD, ptype, len(payload)) + payload


def doip_discover(rep, src_ips, timeout=4.0):
    found = {}
    targets = []
    for ip in src_ips:
        net = ip.rsplit(".", 1)[0]
        targets.append((ip, "169.254.255.255"))
        targets.append((ip, "255.255.255.255"))
    if not src_ips:
        targets.append(("0.0.0.0", "255.255.255.255"))
    for src, dst in targets:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((src, 0))
            except OSError:
                pass
            s.settimeout(timeout)
            s.sendto(doip_frame(DOIP_VID_REQ), (dst, DOIP_PORT))
            end = time.time() + timeout
            while time.time() < end:
                try:
                    data, addr = s.recvfrom(256)
                except socket.timeout:
                    break
                if len(data) >= 8:
                    _, _, ptype, _ = struct.unpack(">BBHI", data[:8])
                    if ptype == DOIP_VID_RES:
                        body = data[8:]
                        vin = "".join(chr(b) if 32 <= b < 127 else "." for b in body[:17])
                        logical = struct.unpack(">H", body[17:19])[0] if len(body) >= 19 else None
                        found[addr[0]] = {"ip": addr[0], "via": "doip13400",
                                          "logical": logical, "vin": vin}
            s.close()
        except OSError:
            continue
    for d in found.values():
        rep.discovery.append(d)
        print(f"    DoIP: gateway {d['ip']} logical 0x{(d['logical'] or 0):04X} VIN {d['vin']}")
    return list(found.keys())


def hsfz_discover(rep, src_ips, timeout=8.0):
    """Active BMW ENET discovery: broadcast an HSFZ identification request on
    UDP 6811 (what E-Sys/EdiabasLib do) AND catch any announcement. The gateway
    replies from its own IP, which is how we learn the gateway address."""
    src = set(src_ips)
    found = {}
    # a few request encodings, to be safe across firmware
    requests = [
        struct.pack(">IH", 0, CW_IDENT_REQ),            # len 0, cw 0x0011
        struct.pack(">IH", 0, 0x0010),                  # alt control word
        b"\x00\x00\x00\x00\x00\x11",                    # explicit bytes
    ]
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind(("", HSFZ_ANNOUNCE_PORT))
        s.settimeout(0.4)
        end = time.time() + timeout
        next_send = 0.0
        while time.time() < end:
            if time.time() >= next_send:
                for dst in ("169.254.255.255", "255.255.255.255"):
                    for req in requests:
                        try:
                            s.sendto(req, (dst, HSFZ_ANNOUNCE_PORT))
                        except OSError:
                            pass
                next_send = time.time() + 1.2
            try:
                data, addr = s.recvfrom(512)
            except socket.timeout:
                continue
            ip = addr[0]
            if ip in src or ip.endswith(".255"):
                continue
            if ip not in found:
                found[ip] = data
                print(f"    HSFZ reply from {ip}: {data[:40].hex()}")
        s.close()
    except OSError as e:
        rep.note(f"HSFZ discover failed: {e}")
    for ip, data in found.items():
        vin = ascii_of(data[6:23]) if len(data) >= 23 else ""
        rep.discovery.append({"ip": ip, "via": "hsfz6811", "logical": None, "vin": vin})
    return list(found.keys())


# ---- HSFZ transport (TCP 6801) --------------------------------------------

class Hsfz:
    def __init__(self, ip, timeout=3.0):
        self.ip, self.timeout, self.sock = ip, timeout, None

    def open(self):
        self.sock = socket.create_connection((self.ip, HSFZ_PORT), timeout=self.timeout)
        self.sock.settimeout(self.timeout)

    def close(self):
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            try:
                c = self.sock.recv(n - len(buf))
            except OSError:
                return None
            if not c:
                return None
            buf += c
        return buf

    def _frame(self):
        hdr = self._recv_exact(6)
        if not hdr:
            return None, None
        length, cw = struct.unpack(">IH", hdr)
        return cw, (self._recv_exact(length) if length else b"")

    def identify(self):
        self.sock.sendall(struct.pack(">IH", 0, CW_IDENT_REQ))
        end = time.time() + self.timeout
        while time.time() < end:
            cw, body = self._frame()
            if cw is None:
                return None
            if cw in (CW_IDENT_RES, 0x0010):
                return body
        return None

    def uds(self, target, req, read_timeout=None):
        payload = bytes([TESTER, target]) + req
        try:
            self.sock.sendall(struct.pack(">IH", len(payload), CW_DATA) + payload)
        except OSError:
            return None
        end = time.time() + (read_timeout or self.timeout)
        while time.time() < end:
            cw, body = self._frame()
            if cw is None:
                return None
            if cw == CW_ACK:
                continue
            if cw != CW_DATA or len(body) < 3:
                continue
            data = body[2:]
            if len(data) >= 3 and data[0] == 0x7F and data[2] == 0x78:
                end = time.time() + (read_timeout or self.timeout)
                continue
            return data
        return None


# ---- DoIP transport (TCP 13400) -------------------------------------------

class Doip:
    def __init__(self, ip, timeout=3.0):
        self.ip, self.timeout, self.sock = ip, timeout, None

    def open(self):
        self.sock = socket.create_connection((self.ip, DOIP_PORT), timeout=self.timeout)
        self.sock.settimeout(self.timeout)
        # routing activation
        payload = struct.pack(">H", TESTER) + bytes([0x00]) + b"\x00\x00\x00\x00"
        self.sock.sendall(doip_frame(DOIP_ROUTING_REQ, payload))
        hdr = self._recv_exact(8)
        if not hdr:
            raise OSError("no routing-activation response")
        _, _, ptype, length = struct.unpack(">BBHI", hdr)
        self._recv_exact(length)
        if ptype != DOIP_ROUTING_RES:
            raise OSError(f"routing activation refused (type 0x{ptype:04X})")

    def close(self):
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            try:
                c = self.sock.recv(n - len(buf))
            except socket.timeout:
                return None
            if not c:
                return None
            buf += c
        return buf

    def uds(self, target, req, read_timeout=None):
        payload = struct.pack(">HH", TESTER, target) + req
        self.sock.sendall(doip_frame(DOIP_DIAG, payload))
        end = time.time() + (read_timeout or self.timeout)
        while time.time() < end:
            hdr = self._recv_exact(8)
            if not hdr:
                return None
            _, _, ptype, length = struct.unpack(">BBHI", hdr)
            body = self._recv_exact(length) or b""
            if ptype == DOIP_DIAG_ACK:
                continue
            if ptype == DOIP_DIAG and len(body) >= 4:
                data = body[4:]
                if len(data) >= 3 and data[0] == 0x7F and data[2] == 0x78:
                    end = time.time() + (read_timeout or self.timeout)
                    continue
                return data
        return None


# ---- helpers --------------------------------------------------------------

def decode(data):
    if data is None:
        return False, "no response"
    if len(data) >= 3 and data[0] == 0x7F:
        return False, f"negative (service 0x{data[1]:02X}, NRC 0x{data[2]:02X} {NRC.get(data[2],'?')})"
    return True, data.hex()


def ascii_of(b):
    return "".join(chr(x) if 32 <= x < 127 else "." for x in b)


def decode_svk(hexstr):
    """Decode a BMW SVK blob (DID 0xF101) into software components.
    Record layout: SGBMID(4 bytes) + version(3 bytes major.minor.patch, each a
    decimal byte) + process-class(1 byte) = 8 bytes. A leading header of variable
    length precedes the records; every record starts with 00 00, so we find the
    offset that yields the longest run of such records."""
    try:
        b = bytes.fromhex(hexstr)
    except ValueError:
        return []
    best_start, best_n = 0, 0
    for start in range(0, min(len(b), 40)):
        n, j = 0, start
        while j + 7 <= len(b) and b[j] == 0 and b[j + 1] == 0:
            n += 1
            j += 8
        if n > best_n:
            best_n, best_start = n, start
    out = []
    j = best_start
    while j + 7 <= len(b) and b[j] == 0 and b[j + 1] == 0:
        sgbmid = b[j:j + 4].hex().upper()
        v = b[j + 4:j + 7]
        out.append({
            "sgbmid": sgbmid,
            "version": f"{v[0]:03d}.{v[1]:03d}.{v[2]:03d}",
            "class": f"{b[j + 7]:02X}" if j + 8 <= len(b) else "",
        })
        j += 8
    return out


def tcp_open(ip, port, timeout=0.6):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def make_client(ip):
    """Pick HSFZ if 6801 is open, else DoIP if 13400 is open."""
    if tcp_open(ip, HSFZ_PORT):
        return Hsfz(ip), "hsfz"
    if tcp_open(ip, DOIP_PORT):
        return Doip(ip), "doip"
    return None, ""


def probe_headunit(rep, client):
    hu = {"sessions": {}, "dids": {}, "ecu_id_records": {}, "security_access": ""}
    # Enter EXTENDED session first and hold it with TesterPresent, so the
    # protected identifiers (system name, part numbers) become readable.
    for sub, label in ((0x01, "default"), (0x03, "extended")):
        ok, human = decode(client.uds(HU, bytes([SID_SESSION, sub])))
        hu["sessions"][label] = "open" if ok else human
        print(f"    session {label:9s}: {'OPEN' if ok else human}")
    client.uds(HU, bytes([0x3E, 0x00]))  # TesterPresent — stay in extended
    for did, name in DIDS.items():
        ok, human = decode(client.uds(HU, bytes([SID_READ_DID, did >> 8, did & 0xFF]), read_timeout=1.5))
        if ok:
            raw = bytes.fromhex(human)[3:]
            hu["dids"][f"0x{did:04X}"] = {"name": name, "hex": raw.hex(), "ascii": ascii_of(raw)}
            print(f"    [{did:04X}] {name:26s} {ascii_of(raw)!r}")
        else:
            print(f"    [{did:04X}] {name:26s} {human}")
    # decode the SVK software-component manifest from F101 if present
    if "0xF101" in hu["dids"]:
        hu["svk"] = decode_svk(hu["dids"]["0xF101"]["hex"])
        if hu["svk"]:
            print("    SVK components (SGBMID  version  class):")
            for c in hu["svk"]:
                print(f"      {c['sgbmid']}  {c['version']}  {c['class']}")
    for rec, name in ECU_ID_RECORDS.items():
        ok, human = decode(client.uds(HU, bytes([SID_READ_ECU_ID, rec]), read_timeout=1.5))
        if ok:
            raw = bytes.fromhex(human)[2:]
            hu["ecu_id_records"][f"0x{rec:02X}"] = {"hex": raw.hex(), "ascii": ascii_of(raw)}
            print(f"    [1A {rec:02X}] {name:20s} {ascii_of(raw)!r}")
    ok, human = decode(client.uds(HU, bytes([SID_SEC_ACCESS, 0x01])))
    if ok:
        seed = bytes.fromhex(human)[2:]
        hu["security_access"] = f"offered (seed {len(seed)}B) — not pursued"
        print(f"    SecurityAccess: OFFERED, seed {len(seed)}B (stopping by design)")
    else:
        hu["security_access"] = f"not usable: {human}"
        print(f"    SecurityAccess: {human}")
    rep.hu = hu


# ---- main -----------------------------------------------------------------

def main():
    global HU
    ap = argparse.ArgumentParser(description="BMW F-series head-unit read-only recon over ENET")
    ap.add_argument("--ip", help="gateway IP (skip discovery)")
    ap.add_argument("--hu", type=lambda x: int(x, 0), default=HU, help="head-unit diag address (default 0x63)")
    ap.add_argument("--out", default="en2_recon.json")
    args = ap.parse_args()
    HU = args.hu

    print("=" * 64)
    print(" EntryNav recon v2 — READ ONLY. Run on a car you own.")
    print("=" * 64)

    rep = Report()
    rep.local_ipv4 = local_ipv4s()
    ll = link_local_of(rep.local_ipv4)
    print("[*] Local IPv4:", rep.local_ipv4)
    print("    link-local :", ll or "NONE")
    if not ll:
        rep.note("No 169.254.x address on any adapter — the static IP did not bind. "
                 "Re-run after it is set, or the Ethernet has no link.")

    candidates = []
    if args.ip:
        candidates = [args.ip]
    else:
        print("[*] DoIP vehicle-identification broadcast (UDP 13400)")
        candidates += doip_discover(rep, ll or rep.local_ipv4)
        print("[*] Active BMW HSFZ discovery (UDP 6811 identification request)")
        candidates += hsfz_discover(rep, ll or rep.local_ipv4)
        print("[*] Probing fixed head-unit IPs + ARP neighbours (like the app)")
        arp = arp_neighbours()
        if arp:
            print("    ARP 169.254 neighbours:", arp)
        candidates += KNOWN_HOSTS + arp
        seen, uniq = set(), []
        for c in candidates:
            if c not in seen:
                seen.add(c); uniq.append(c)
        candidates = uniq

    # Port-map every candidate first — this alone shows a live unit even with
    # all diag ports shut (a 'refused' means the host is alive and reachable).
    live = []
    for ip in candidates:
        states = {p: port_state(ip, p) for p in (SSH_PORT, HSFZ_PORT, DOIP_PORT)}
        rep.open_ports[ip] = states
        alive = any(v in ("open", "refused") for v in states.values())
        tag = "LIVE" if alive else "no answer"
        print(f"    {ip:16s} 22={states[SSH_PORT]:8s} 6801={states[HSFZ_PORT]:8s} "
              f"13400={states[DOIP_PORT]:8s}  [{tag}]")
        if alive:
            live.append(ip)

    if not live:
        rep.note("No live host on 169.254.x (no open or refused port anywhere). The car is not "
                 "exposing its diagnostic/HU network on this cable — likely ignition not fully on "
                 "or the cable has no activation line.")
        _save(rep, args.out)
        _summary(rep)
        return 1

    rep.note(f"Live host(s) found: {live}. The ENET link works; a unit is reachable.")

    got_id = False
    for ip in live:
        client, transport = make_client(ip)
        if not client:
            rep.note(f"{ip}: alive but no diagnostic port (6801/13400) open — "
                     f"SSH(22)={rep.open_ports[ip][SSH_PORT]}. Read-only identity not available here.")
            continue
        try:
            client.open()
        except OSError as e:
            rep.note(f"{ip}: {transport} connect/activation failed: {e}")
            continue
        rep.gateway_ip, rep.transport = ip, transport
        print(f"[*] {ip}: diagnostics over {transport.upper()}")
        for d in rep.discovery:
            if d.get("ip") == ip and d.get("vin"):
                rep.ident = {"gateway_vin_blob": d["vin"], "via": d["via"]}
                print(f"    gateway announce VIN blob: {d['vin']}")
                break
        # NOTE: no TCP 'identification' frame here — on the 6801 diag channel the
        # gateway resets it. We go straight to UDS (control word 0x0001) to the HU.
        print(f"[*] Head unit 0x{HU:02X} over {transport.upper()} via {ip} (read-only UDS)")
        probe_headunit(rep, client)
        client.close()
        got_id = True
        break
    if not got_id:
        rep.note("Units are alive but no read-only diagnostic port is open on them. "
                 "We confirmed connectivity; identity read needs 6801/13400 or we go by the app's find.")

    _save(rep, args.out)
    _summary(rep)
    return 0


def _summary(rep):
    print("\n[=] Summary")
    print(f"    local link-local : {link_local_of(rep.local_ipv4) or 'NONE'}")
    print(f"    gateway          : {rep.gateway_ip or 'not found'} ({rep.transport or '-'})")
    nm = rep.hu.get("dids", {}).get("0xF197", {}).get("ascii", "?")
    print(f"    HU system name   : {nm}")
    print(f"    SecurityAccess   : {rep.hu.get('security_access','?')}")
    print("\nSend me en2_recon.json (and recon_diag.txt).")


def _save(rep, path):
    with open(path, "w") as f:
        json.dump(asdict(rep), f, indent=2)
    print(f"[*] Report written to {path}")


if __name__ == "__main__":
    sys.exit(main())
