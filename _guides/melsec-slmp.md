---
title: "A Researcher's Guide to Mitsubishi MELSEC SLMP / MC Protocol (3E Binary)"
protocols: ["SLMP", "MELSEC MC"]
vendor: ["mitsubishi"]
vendor_group: "Mitsubishi Electric"
sector: ["manufacturing"]
transport: ["slmp-tcp"]
project: icsfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series -- written for fuzzing and
vulnerability researchers. Defensive posture: this documents the wire format,
the fuzz surface, and published bug classes so researchers can build their own
test harnesses. It contains no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

SLMP (SeamLess Message Protocol) is Mitsubishi Electric's open application
protocol for talking to MELSEC controllers and the wider CC-Link IE family. It
is the successor name for what Mitsubishi long called the **MELSEC Communication
protocol**, or **MC protocol**, and the two are used interchangeably in the
field. It covers the Q, L, iQ-R, and iQ-F (FX5) CPU lines, which together make
up one of the most widely deployed PLC installed bases in the world.

SLMP is the lingua franca an HMI, SCADA front end, or engineering tool uses to
batch-read and batch-write PLC device memory (D registers, M relays, and the
rest), read and write CPU state, and run file and parameter operations. It is
carried over Ethernet, most commonly on **TCP 5000**, though the port and the
TCP-vs-UDP choice are set per CPU in the module's "Open Settings" and are not
fixed by the protocol.

The security-relevant fact: SLMP has **no authentication of its own**. The only
access control MELSEC offers on the Ethernet port is an **optional "remote
password"**, and it is **off by default** (CWE-306). When it is unset -- the
common field configuration -- any client that can reach the port can read and
write device memory and change CPU state with no credential. Even when the
remote password is enabled, its protections have their own documented weaknesses
(section 5).

## 2. Session & transport model

The module's Open Settings define, per connection, the local port, the transport
(TCP or UDP), and whether the remote password applies. SLMP itself is a simple
request/response exchange with no login step.

Three frame families coexist, and telling them apart is part of the fuzz surface:

- **3E frame** -- the common binary frame for Q/L/iQ-R/iQ-F over Ethernet. No
  serial number. This guide documents 3E.
- **4E frame** -- 3E plus a client-chosen serial number that the CPU echoes, so
  a client can match replies to requests.
- **1E frame** -- the legacy A-series frame, still accepted by some CPUs.

Each family also has an ASCII mode alongside the binary mode. A **monitoring
timer** field sets how long the CPU will wait on the operation before returning.
A healthy CPU answers a valid request with a response frame carrying an **end
code** (`0x0000` = success); an unsupported or malformed request draws a
non-zero MELSEC end code or is dropped.

## 3. Wire format

The 3E binary frame has one endianness quirk worth stating up front: the
2-byte **subheader is big-endian**, and **every other multi-byte field is
little-endian**. This is confirmed against the Mitsubishi reference manuals and
the `pymcprotocol` implementation (section 7).

**3E binary batch-read request:**

| Offset | Len | Field | Notes |
|---|---|---|---|
| 0 | 2 | Subheader | `0x5000`, big-endian on the wire (`50 00`) |
| 2 | 1 | Network number | `0x00` |
| 3 | 1 | PC number | `0xFF` (local station) |
| 4 | 2 | Request dest module I/O | LE `0x03FF` |
| 6 | 1 | Request dest station | `0x00` |
| 7 | 2 | Request data length | LE; covers monitoring timer through end of frame |
| 9 | 2 | Monitoring timer | LE; `0x0004` = 1 second |
| 11 | 2 | Command | LE `0x0401` = batch read |
| 13 | 2 | Subcommand | LE `0x0000` = word units |
| 15 | 3 | Head device number | LE, 3 bytes (e.g. `0` for D0) |
| 18 | 1 | Device code | `0xA8` = D register |
| 19 | 2 | Number of points | LE; word count to read |

**3E binary response:**

| Offset | Len | Field | Notes |
|---|---|---|---|
| 0 | 2 | Subheader | `0xD000` (`D0 00`); 4E response is `0xD400` |
| ... | | (network / PC / dest echoes) | |
| 9 | 2 | End code | LE; `0x0000` = success, non-zero = MELSEC error |
| 11 | n | Read data | present on success |

**Worked example -- batch-read one word at D0:**

```
500000ffff03000c00040001040000000000a80100
```

That decodes as: subheader `0x5000`, network `0x00`, PC `0xFF`, dest module I/O
`0x03FF`, dest station `0x00`, request data length `0x000c` (12 bytes =
2-byte timer + 10-byte command block), monitoring timer `0x0004`, command
`0x0401` (batch read), subcommand `0x0000` (word units), head device `0x000000`
(D0), device code `0xA8` (D), and point count `0x0001`. A healthy CPU answers
with subheader `0xD000` and end code `0x0000`.

The device-code byte is an enum of its own (D, M, X, Y, W, R, ZR, and many
more), and the command/subcommand pair selects the operation -- batch read
`0x0401`, batch write `0x1401`, random read `0x0403`, run/stop `0x1001`/`0x1002`,
and so on. That matrix is the dispatch surface.

## 4. The fuzz surface

SLMP packs several independent decision points into a short binary frame, which
makes it a dense target for a structured generator:

- **Request-data-length vs body.** The length at offset 7 declares how much
  follows. Lie about it in both directions -- the standard over-read and
  trailing-byte split. This is the primary length-field-walker point.
- **Command / subcommand matrix.** Sweep the `0x04xx` read dispatch and the
  wider command space, pairing each command with valid and invalid subcommands
  (word vs bit units, and undefined values).
- **Device-code enum.** The single byte at offset 18 selects the memory area.
  Walk the defined codes and the undefined ones.
- **Point count and head device extremes.** Overlong point counts (ask for far
  more words than exist), head-device numbers past the CPU's range, and the
  3-byte head-device boundary.
- **Monitoring timer and module I/O extremes.** Edge values on the timer and the
  dest-module-I/O field.
- **Frame-family confusion.** Feed a 4E serial-number frame where 3E is
  expected, a 1E-style frame, the wrong subheader, and ASCII-mode bytes into a
  binary-mode port. The branch that classifies the frame is a good place to look
  for mishandling.
- **Truncation.** Cut the frame at each field boundary.

The icsFuzzer `slmp` module organises this into 497 cases across five
categories: `slmp_command_sweep` (the `0x04xx` dispatch, 268 cases),
`boundary` (length lies, point-count / head-device / device-code / subcommand /
timer / module-I/O extremes, truncation), `slmp_frame_confusion` (4E serial,
wrong subheader, 1E-style, ASCII-mode), `binary_corruption`, and `sequence`.

## 5. Known vulnerabilities & bug classes

The headline is the design-level missing-authentication posture, and then a set
of concrete weaknesses in the remote-password mechanism that is supposed to be
the mitigation.

- **CWE-306, missing authentication (the default state).** With no remote
  password set -- the default -- SLMP read, write, and run/stop operations are
  all reachable by any client on the network. This is the attacker model behind
  most MELSEC field exposure.
- **Cleartext credential transmission (CVE-2025-7731).** On iQ-F series CPU
  modules, SLMP transmits credential information in cleartext, so an attacker who
  can intercept traffic can obtain it (CWE-319). See Mitsubishi advisory
  2025-012 and CISA ICSA-25-240-02 (CVSS v4 8.7). Mitsubishi's mitigation is to
  tunnel SLMP over a VPN, which is itself a statement that the protocol offers no
  transport protection.
- **Capture-replay authentication bypass (CVE-2023-2846).** On iQ-F main
  modules, a remote attacker can replay captured traffic to remove the password
  or keyword setting -- defeating the remote password without knowing it.
- **Plaintext password storage (CISA ICSA-23-061-01).** Across iQ-F, iQ-R, Q,
  and L series, passwords are stored in plaintext, so a foothold on the engineering
  path yields the credential.
- **Crafted-packet credential extraction (CISA ICSA-24-044-01).** On iQ-R
  Safety and Process CPUs, a remote attacker can extract another user's
  credentials with a crafted packet (CVSS v3 6.5).

Taken together: the protocol assumes a trusted network, the optional credential
control is off by default, and when it is on it has been bypassed by replay,
read in the clear, and stored in plaintext. For a researcher, the memory-safety
surface in section 4 is separate from and additional to these access-control
issues.

## 6. Building a test harness

SLMP suits a structured generator well: the frame is short, and the one dynamic
field (request data length) is cheap to recompute per mutated message so that
body mutations reach the command parser rather than being rejected at the
length check.

As implemented in the icsFuzzer `slmp` module:

- **Seed** from the byte-exact batch-read-D0 vector in section 3, which draws a
  clean success response from a healthy CPU.
- **Recompute** the request-data-length field after each body mutation, except
  in the boundary category whose purpose is to lie about it.
- **Calibrate against a software responder** first -- valid request -> success,
  unsupported command -> MELSEC error code, malformed or short -> close -- and
  assert zero crash indicators across the full corpus before touching real
  hardware. The module's calibration run holds at zero false positives.
- **Use a liveness heuristic** for crash detection: a lone timeout or reset is
  the normal refusal, not a crash. Treat it as a crash only when a reconnect and
  a canonical read also fail.

Live-hardware validation is a documented gap: calibration to date is against a
software responder, not a physical MELSEC CPU, because no hardware or free
emulator was available. Anyone with a real Q/L/iQ-R/iQ-F CPU should re-run the
corpus and liveness check against it, ideally on a lab unit with no remote
password set so the full command surface is reachable.

## 7. Open-source implementations & tooling

- **senrust/pymcprotocol** (`type3e.py`, `mcprotocolconst.py`) -- a clean Python
  implementation of the 3E binary frame and the device-code and command
  constants; the ground-truth cross-check used for the field layout above.
- **Mainline Wireshark** dissects MELSEC / SLMP, useful for independent
  confirmation of offsets and the subheader endianness quirk.
- Various community clients (pymelsec and similar) that reimplement the 3E/4E
  frames and are handy for building seed vectors.

## 8. Spec references & sources

- Mitsubishi Electric, *SLMP Reference Manual* and *MELSEC Communication
  Protocol Reference Manual* (SH-080008) -- the 3E/4E/1E frame definitions and
  the command, subcommand, and device-code tables.
- Mitsubishi Electric, MELSEC iQ-F (FX5) *SLMP* manual (JY997D60801).
- Mitsubishi Electric PSIRT, advisory
  [2025-012](https://www.mitsubishielectric.com/psirt/vulnerability/pdf/2025-012_en.pdf)
  (SLMP cleartext credentials, iQ-F).
- CISA ICS advisories:
  [ICSA-25-240-02](https://www.cisa.gov/news-events/ics-advisories/icsa-25-240-02)
  (CVE-2025-7731, SLMP cleartext credentials),
  [ICSA-24-044-01](https://www.cisa.gov/news-events/ics-advisories/icsa-24-044-01)
  (iQ-R credential extraction),
  [ICSA-23-061-01](https://www.cisa.gov/news-events/ics-advisories/icsa-23-061-01)
  (plaintext password storage).
- senrust/pymcprotocol and the mainline Wireshark MELSEC dissector.

## 9. Open questions / under-explored surface

- **The 4E frame and ASCII mode.** This guide maps 3E binary; the 4E
  serial-number frame and the ASCII modes are separate framings worth their own
  byte tables, and the classifier between them is a fuzz target in its own right.
- **The write and run/stop grammar.** The read path is well mapped; the batch /
  random write, run/stop, and parameter/file operations deserve explicit field
  tables, since those are what make the missing-auth posture consequential.
- **Device-code and random-read edge handling.** How the CPU handles undefined
  device codes and oversized random-read point lists is largely unpublished.
- **Live-hardware behaviour.** All harness calibration to date is against a
  software responder; real-CPU crash behaviour under the boundary and
  frame-confusion categories is unverified.
