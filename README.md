# entrynav1-recon

Read-only ENET reconnaissance for the **first-generation BMW HU_ENTRYNAV
(EntryNav1, Magneti Marelli / NVIDIA Tegra, ARMv7 Linux)**.

It talks to the car over the OBD-ENET cable, discovers the gateway the way
E-Sys/ISTA do (active BMW HSFZ identification on UDP 6811), and then reads the
head unit's identity over read-only UDS. The goal is a **diagnostic fingerprint
of a real EntryNav1 on real hardware** — something the community research so far
has been missing, since most work is firmware emulation and no one has probed a
physical unit's diagnostic layer.

It was written to support the open EntryNav1 CarPlay / Android Auto effort
(SimonRenggli1/entrynav1-carplay, Tsherkin/lucasdessy, XanderSDK33, the
oguzkarcan and Jiraiya43 EntryNav2 projects).

## What it is NOT

Strictly **read-only**. It does **not** write, code, flash, run routines, open
SSH, or attempt a SecurityAccess key. It is not an exploit and gives no path to
root. It only *reads* what the car will tell a diagnostic tester, on a car you
own.

## What it does

1. Enumerates local link-local (169.254.x) interfaces.
2. **Active gateway discovery**: broadcasts an HSFZ identification request on
   UDP 6811 (the gateway does not announce unsolicited over a plain cable) and a
   DoIP vehicle-identification request on UDP 13400. The gateway replies from its
   own IP — that is how its address is learned (it is derived from the gateway
   MAC, so it is **not** a fixed address).
3. Also probes the fixed IPs the EntryNav2 tools use (169.254.1.0 / .199.99 /
   .199.98) and any ARP neighbours, and port-maps 22 / 6801 / 13400 per host.
4. Over HSFZ (TCP 6801) it enters default then extended session and reads a set
   of read-only identifiers from the head unit (diag address 0x63), then probes
   whether SecurityAccess (0x27) is even offered.

Output: a console log and `en2_recon.json`.

## Requirements

- A genuine **BMW F-series ENET cable with the activation line** (E-Sys/ICOM
  type). A passive OBD-to-Ethernet cable gives link but the gateway stays silent.
- Python 3.9+ (standard library only).
- Ignition on / engine running.
- A link-local IPv4 on the Ethernet adapter. If Windows does not self-assign one,
  set a static `169.254.1.100 / 255.255.0.0` (no gateway).

## Usage

```
python3 en2_recon.py            # auto-discover the gateway
python3 en2_recon.py --ip 169.254.68.79   # skip discovery, use a known gateway
```

On Windows, `recon_go.bat` (run as Administrator) sets the static IP, opens the
firewall for the discovery ports, dumps ARP + ipconfig, and runs the tool —
everything into `recon_diag.txt`.

## Findings on a real unit

See [`findings/2017-f30-318i.json`](findings/2017-f30-318i.json) for a full
sanitized capture from a **2017 F30 318i (HU_ENTRYNAV)**. Headlines:

- Full read-only diagnostic access works: gateway reachable, HU (0x63) answers
  UDS, VIN/serial confirmed.
- **SecurityAccess (0x27) → `serviceNotSupportedInActiveSession` in BOTH default
  and extended sessions.** No diagnostic lever toward debug/root.
- **TCP 22 (SSH) filtered (DROP)** on the gateway and on every fixed IP the
  EntryNav2 tools probe. No network shell.
- No DoIP (13400 filtered); the unit speaks HSFZ only.
- **Branch 130.x**: `BTLD 00001ABA 130.011.001`, `CAFD 00000DED 003.015.037`,
  `HWEL 000019F7 004.003.003` — a new sub-revision between the known 130.008 and
  130.026 reports.
- **Sparse DID support**: only `0xF190` (VIN), `0xF18A` (supplier id `0x0052`),
  `0xF18C` (serial), `0xF150` (coding), `0xF101` (SVK — 21 records, decoded by the
  tool) respond. `0xF197` (system name), the part/version numbers, and `0x1A`
  records are all negative — itself an EntryNav1 fingerprint.

This independently reproduces, on real F30 hardware, the "DROP firewall /
SecurityAccess not offered" dead-ends reported by prior EntryNav1 research: the
diagnostic layer gives complete read-only visibility but no lever toward code
execution.

## License

MIT. See [LICENSE](LICENSE).
