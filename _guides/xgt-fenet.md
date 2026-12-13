---
title: "A Researcher's Guide to the LS Electric XGT FEnet Dedicated Protocol"
protocols: ["XGT FEnet"]
vendor: ["ls-electric"]
vendor_group: "LS Electric (LSIS)"
sector: ["manufacturing"]
transport: ["xgt-tcp"]
project: icsfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series -- written for fuzzing and
vulnerability researchers. Defensive posture: this documents the wire format,
the fuzz surface, and published bug classes so researchers can build their own
test harnesses. It contains no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

LS Electric (formerly LSIS) builds the XGT family of PLCs -- the XGK, XGI, and
XGR high-end lines and the compact XGB line -- widely deployed across Korean and
Southeast Asian manufacturing, building automation, and infrastructure. The FEnet
("Fast Ethernet") communication module is the TCP/IP front end for these PLCs.

FEnet speaks two protocols on the wire. One is plain Modbus-TCP on port 502. The
other, the subject of this guide, is LS Electric's own binary framing, which the
vendor documentation calls the **XGT dedicated protocol** (sometimes "FEnet
dedicated service"). It runs on **TCP 2004** by default (a UDP variant on 2005
exists on some firmware). The dedicated protocol is the richer of the two: it
carries named-variable reads and writes against the PLC's device memory using
LS Electric's `%`-prefixed address syntax, rather than Modbus register numbers.

The security-relevant fact is in the first packet: the dedicated protocol has
**no authentication** (CWE-306). A client opens a TCP socket and issues read or
write requests directly. CISA advisory ICSA-23-040-02 covers two consequences of
this -- CVE-2023-22803 (an unauthenticated client can change the PLC operating
mode) and CVE-2023-22804 (an unauthenticated client can create a user account).
Neither needs a prior login, because there is no login.

## 2. Session & transport model

The dedicated protocol is connection-oriented over TCP. A client connects to
2004, then exchanges request/response frames. There is no handshake, no
credential, and no session token. Requests and responses are correlated by a
2-byte **invoke ID** that the client picks and the PLC echoes.

Direction is carried in a single header byte, the **source** field:

```
Client -> PLC (TCP 2004):  source 0x33  (request from HMI/client/XG5000)
Client <- PLC:             source 0x11  (response from the PLC)
```

A healthy PLC answers a well-formed request with a matching response frame
(`0x11` source, response command, error-status word). A request it cannot parse
either draws an error-status response or is dropped, depending on where parsing
failed. That split matters for a fuzzer (see section 6): a frame rejected before
the application layer behaves differently from one rejected inside it.

## 3. Wire format

Every dedicated-protocol frame is a fixed 20-byte company header followed by a
variable application block. All multi-byte numeric fields are **little-endian**,
confirmed against both the LS Electric manual and two independent open-source
implementations (section 7).

**Header (20 bytes):**

| Offset | Len | Field | Notes |
|---|---|---|---|
| 0 | 10 | Company ID | ASCII `LSIS-XGT` + `0x00 0x00` padding |
| 10 | 2 | PLC info | `0x0000` on request |
| 12 | 1 | CPU info | `0x00` |
| 13 | 1 | Source | `0x33` request / `0x11` response |
| 14 | 2 | Invoke ID | LE; client-chosen, echoed by PLC |
| 16 | 2 | Application length | LE; byte count of the block that follows |
| 18 | 1 | FEnet position | `0x00` |
| 19 | 1 | BCC / reserved | `0x00` |

**Application block -- read single variable:**

| Offset | Len | Field | Notes |
|---|---|---|---|
| 0 | 2 | Command | LE `0x0054` read request / `0x0055` read response |
| 2 | 2 | Data type | LE `0x0002` = word (bit/byte/dword/continuous also defined) |
| 4 | 2 | Reserved | `0x0000` |
| 6 | 2 | Variable count | LE; number of named variables in this request |
| 8 | 2 | Name length | LE; byte length of the ASCII name that follows |
| 10 | n | Variable name | ASCII, e.g. `%MW0` (Word 0 in the M memory area) |

On a read **response** (command `0x0055`) the application block carries an
`error-status` word (LE) at application offset 6; `0x0000` means success, and the
read value follows.

**Worked example -- read one word at `%MW0`, invoke ID 1:**

```
4c5349532d58475400000000003301000e00000054000200000001000400254d5730
```

That decodes as: `LSIS-XGT`+padding, source `0x33`, invoke `0x0001`, application
length `0x000e` (14 bytes), then command `0x0054`, data type `0x0002` (word),
variable count `0x0001`, name length `0x0004`, and the four ASCII bytes `%MW0`.
The PLC replies with the same shape under source `0x11`, command `0x0055`.

The `%`-address syntax is its own small language: a device letter (`M`, `D`, `I`,
`Q`, `L`, `K`, `R`, `W`, `Z`, ...), a size letter (`X` bit, `B` byte, `W` word,
`D` double-word, `L` long-word), and an offset, for example `%MW0`, `%DW100`,
`%IX0.0.0`. The PLC parses that string on every request, which makes it the most
interesting part of the frame for a parser fuzzer.

## 4. The fuzz surface

The dedicated protocol gives an attacker two layered parsers to attack: the
fixed binary header/application framing, and the ASCII address-string parser
nested inside it. The productive mutation points:

- **Application-length vs actual body.** The 16-bit length at header offset 16
  declares how many application bytes follow. Lie about it in both directions --
  claim more than you send (truncation / over-read), claim less (trailing-byte
  handling). This is the classic length-field-walker split.
- **Variable count vs variables present.** Offset 6 of the application block
  says how many named variables to expect; send a count that disagrees with the
  blocks that actually follow, including the 16-block maximum and counts past it.
- **Name length vs name.** Offset 8 declares the ASCII name length. Set it to
  `0x0000`, to `0xFFFF`, or to a value that runs off the end of the datagram.
- **The address-string parser.** Feed malformed `%`-addresses: a bare `%`, an
  unknown device letter (`%ZZ0`), an out-of-range offset (`%MW999999`),
  path-traversal-looking strings, very long names, embedded NUL or high-bit
  bytes. This parser has to tokenise untrusted ASCII on every request.
- **Command and data-type enums.** Sweep the command word (read `0x0054`, write
  `0x0058`, and the undefined space between and around them) and the data-type
  enum (bit/byte/word/dword/continuous and invalid values).
- **Header invariants.** Mutate source, invoke ID, FEnet position, and the
  fixed company-header bytes to see which fields the PLC actually validates.

The icsFuzzer `xgt` module organises this into 525 cases across five categories:
`xgt_command_sweep` (command + data-type enum), `boundary` (length and count
lies, invoke/source variants, truncation, 16-block), `xgt_address_parser` (the
`%`-name parser), `binary_corruption` (bit-flips that skip the fixed company
header), and `sequence`.

## 5. Known vulnerabilities & bug classes

- **CVE-2023-22803 / CVE-2023-22804 (CISA ICSA-23-040-02).** The root cause is
  CWE-306, missing authentication on the dedicated protocol. Because any client
  can issue privileged operations, an unauthenticated attacker on the control
  network can change the PLC operating mode (22803) or create a user account
  (22804). These are design-level authentication gaps, not parser bugs, but they
  define the attacker model: everything the dedicated protocol can do is
  reachable without a credential.
- **Address-parser surface (under-explored).** The `%`-name tokeniser is the
  natural place to look for memory-safety bugs -- off-by-one on the name-length
  field, fixed-size name buffers, and device/offset range handling. Published
  work here is thin, which is exactly why it is worth a harness.
- **Length-field handling.** Application-length and variable-count fields that
  are trusted without cross-checking the actual body are the usual source of
  over-reads and truncation faults in binary ICS framings.

The honest ceiling on a read-only probe is confirmation of the missing-auth
class (the device answers an unauthenticated request); memory-safety claims
require a harness and a crashing input, not a single probe.

## 6. Building a test harness

The dedicated protocol is friendly to a structured generator because the frame
is small and the one dynamic length (application length) is easy to recompute
per mutated message, so message-mutating cases reach the parser instead of being
rejected at the framing layer.

A workable approach, as used in the icsFuzzer `xgt` module:

- **Seed** from the known-good read-`%MW0` vector in section 3. It is byte-exact
  and calibrated to draw a clean success response from a healthy device.
- **Recompute** the application-length field after each body mutation (except in
  the category whose whole point is to lie about it), so the mutated bytes are
  delivered to the application parser.
- **Calibrate against a software responder** first: model a healthy device
  (valid request -> success, unsupported command -> protocol error, malformed or
  short -> close) and assert zero crash indicators on the full corpus before you
  point it at anything real. This keeps the false-positive rate at zero.
- **Use a liveness heuristic** for crash detection: on a connection-oriented
  protocol, a single timeout or reset is not proof of a crash. Treat it as a
  crash only when a reconnect plus a canonical read also fails.

Live-hardware validation is a documented gap: the icsFuzzer module was
calibrated against a software responder, not a physical XGK/XGI CPU, because no
PLC or free emulator was available. Anyone with real hardware should re-run the
corpus and the liveness check against it.

## 7. Open-source implementations & tooling

- **song9063/golanglsplc** -- a Go frame builder for the XGT dedicated protocol;
  a clean reference for the `LSIS-XGT` header and the read/write application
  blocks.
- **ciaoly/PLC-XGT-protocol-for-Wireshark** (`xgb.lua`) -- a Lua dissector that
  shows the parser side of the frame, including the address-string handling.
- **Mainline Wireshark** dissects the XGT protocol, which is a useful
  independent cross-check for field offsets and endianness.

## 8. Spec references & sources

- LS Electric, *XGT FEnet I/F Module User's Manual* (dedicated protocol, TCP
  2004), V2.30.
- CISA, [ICSA-23-040-02](https://www.cisa.gov/news-events/ics-advisories/icsa-23-040-02)
  -- LS Electric / LS Industrial Systems XGT, CVE-2023-22803 and CVE-2023-22804.
- The two open-source implementations above (Go builder, Lua dissector) and the
  mainline Wireshark dissector.

## 9. Open questions / under-explored surface

- **The UDP dedicated path (2005).** This guide covers TCP 2004; the UDP variant
  on some firmware is less documented and worth separate framing work.
- **The write and privileged-operation grammar.** The read path is well mapped;
  the write (`0x0058`), mode-change, and user-management application blocks that
  back CVE-2023-22803/22804 deserve their own byte tables.
- **Depth of the `%`-address parser.** How the tokeniser handles malformed
  device letters, oversized offsets, and long names is the most promising
  memory-safety surface and is largely unpublished.
- **XGB vs XGK/XGI differences.** The compact XGB line may implement a subset or
  variant of the framing; per-line behaviour has not been mapped here.
- **Live-hardware behaviour.** All harness calibration to date is against a
  software responder; real-device crash behaviour under the boundary and
  address-parser categories is unverified.
