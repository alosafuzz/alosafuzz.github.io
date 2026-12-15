---
title: "A Researcher's Guide to BSAP (Bristol / Emerson)"
protocols: ["BSAP"]
vendor: ["emerson"]
vendor_group: "Emerson (Bristol Babcock)"
sector: ["oil-gas"]
transport: ["bsap-udp"]
project: icsfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series -- written for fuzzing and
vulnerability researchers. Defensive posture: this documents the wire format,
the fuzz surface, and the honest limits of what is reachable in open source. It
contains no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

BSAP (Bristol Standard Asynchronous Protocol) is the SCADA protocol of the
Bristol Babcock RTU line, now Emerson's Remote Automation Solutions "Bristol"
product family. It is spoken by ControlWave PAC, ControlWave Micro, the
ControlWave Next Generation RTUs, the GFC gas-flow computers, and the legacy
Network 3000 / 33xx controllers. The engineering and HMI side is Emerson OpenBSI;
several third-party driver stacks (Kepware, Red Lion, Software Toolbox, Weatherford
CygNet) also speak it.

The sector is upstream and midstream oil and gas -- wellhead and flow measurement,
gas-flow computation, pipeline telemetry -- plus water and wastewater RTU networks.
The model is master/slave polling: a master RTU or HMI polls slave RTUs.

BSAP started as a serial multidrop protocol in the Network 3000 era. BSAP-IP is the
later Ethernet encapsulation used by ControlWave-class devices. Both the IP framing
and the serial framing now ride on UDP (the serial variant is serial-framed PDUs
carried over a serial-to-Ethernet path), so a researcher meets BSAP as a UDP
protocol.

## 2. Session & transport model

BSAP-IP runs on **UDP ports 1234 and 1235** (the near-universal defaults, rarely
changed; the ICSNPP analyzer registers both). The serial-over-Ethernet variant
registers on the same ports; the difference is the frame layout, not the transport.
There is no authentication and no transport encryption.

One PDU travels in one UDP datagram. The open-source parsers model no cross-packet
reassembly, although the application layer does define multi-frame flows (firmware
download, for instance). All multi-byte fields are little-endian.

## 3. Wire format

Two distinct framings share the transport. Field offsets below are from the ICSNPP
binpac analyzers; the command-code meanings were in part reverse-engineered (a BYU
capstone, per the ICSNPP comments) rather than taken from the vendor reference, so
treat the enums as good heuristics and cross-check against the Bristol programmer's
reference before trusting them in a generator.

**BSAP-IP, outer header (6 bytes, little-endian):**

| Offset | Len | Field | Notes |
|---|---|---|---|
| 0 | 2 | id | message format id |
| 2 | 2 | Num_Messages | functions-per-message / poll-vs-standard |
| 4 | 2 | Message_Func | dispatch selector |

`Message_Func` selects the body: `0x0006` request, `0x0005` / `0x0001` response,
`0x0000` poll. The request header that follows (offsets 6..23) carries
`response_seq` (u32), `message_seq` (u32), `data_length` (u32), `header_size` (u8),
`sequence` (u32), and `app_func_code` (u8). Of the application function codes, the
one implemented over Ethernet is **RDB = 0xA0** (remote database access); the RDB
body then carries a `node_status` byte, a `func_code` byte, and the data. Responses
add a `resp_status` byte and `nme` (number of message elements) before the data.

**BSAP serial, header:** `DLE` (0x10), `STX` (0x02), `ADDR`. The top bit of `ADDR`
selects local (6-byte header: `SER`, `DFUN`, `SEQ`, `SFUN`, `NSB`) versus global
(11-byte header adding `DADD`, `SADD`, `CTL`). Dispatch is on `DFUN` then `SFUN`,
reaching the same RDB read/write functions.

The function space is where the protocol's reach lives: RDB read/write by address,
by name, and -- the fuzz-relevant pair -- **by list** (`READ/WRITE..._BY_LIST_START`
/ `_CONTINUE`, 0x0C-0x0F and 0x8C/0x8D), which are element-count-driven. There are
also diagnostic, flash-download, alarm, peer-to-peer, tunnel, and
change-node-address functions.

## 4. The fuzz surface

As a grammar, BSAP is a genuine binary target: a nested numeric dispatch tree
(`Message_Func` u16 -> `app_func_code` u8 -> RDB `func_code` u8 on IP; `ADDR`
local/global -> `DFUN` -> `SFUN` -> RDB `func_code` / `XFUN` on serial), explicit
length and count fields (`data_length` u32, `header_size` u8, `Num_Messages` u16,
`nme` u8), 16-bit node/source/destination addressing, and the element-list RDB
read/write functions that are the archetype of a count-versus-body walker. A
structured generator wants to emit a valid outer frame and then walk those nested
selector bytes and the RDB list counts and addresses.

There is one caveat that decides where a bug can actually be found, and it is the
important part of this guide:

> **The open-source parser does not enforce the length fields.** The ICSNPP binpac
> analyzer reads request and response bodies as `bytestring &restofdata`. It logs
> `data_length`, `header_size`, and `nme`, but none of them drives a bounded read,
> so there is no length-walker bug to find in the Zeek parser. The real length and
> count parsing -- and any out-of-bounds handling -- lives in the Emerson RTU
> firmware and the OpenBSI RDB handler, which are closed. The serial analyzer also
> does not model DLE byte-stuffing or validate the trailing block-check, and the
> ICSNPP source does not give the CRC polynomial.

So the attacker-reachable memory-safety surface is the device firmware or the
closed engineering stack, not any open-source code.

## 5. Known vulnerabilities & bug classes

- **CVE-2022-30262 (CISA ICSA-22-221-02), CVSS 9.1.** Emerson ControlWave Next
  Generation RTUs shipped firmware (CAB archives) that is unsigned and relies on
  insecure checksums, and firmware is delivered over BSAP-IP; CISA names the
  affected component the "BSAP-IP Protocol Handler." This is a firmware-integrity
  design flaw reached over BSAP, not a packet-parser memory-corruption bug -- an
  important distinction to keep straight.
- **Context, not BSAP-parser bugs:** CVE-2022-29959 (OpenBSI/TechView credential
  storage, ICSA-22-221-03) and CVE-2018-5452 (a ControlWave Micro stack overflow
  in the web/comms stack, ICSA-18-058-03). Neither is a BSAP wire-format parser bug.
- No public CVE exists for a BSAP wire-format parser memory-corruption issue.

## 6. Building a test harness, and is a fuzzer appropriate

**Verdict: yes as a structured-generator or traffic module; no as a cold
routable-C memory-corruption hunt.** BSAP is a real, uncovered binary protocol
(not one of the ICS protocols already fuzzed as C stacks), and its nested dispatch
plus the RDB list-count functions make it a good structured-generator target for
coverage, robustness, and device-in-the-loop testing where hardware is available. A
generator should build a valid outer frame, then mutate the selector bytes and the
RDB signal-list counts and addresses.

What it is not is a fresh memory-safety GO against open source, because there is no
open-source C parser to attack: the ICSNPP parser is a `&restofdata` logging
decoder that enforces none of the lengths, and the firmware that does the real
parsing is closed. A faithful serial generator also has to add the DLE byte-stuffing
and the block-check CRC that ICSNPP omits, and those come from the vendor reference,
not the open parser.

## 7. Open-source implementations & tooling

- **ICSNPP** -- `cisagov/icsnpp-bsap` (combined, current) plus the superseded
  `icsnpp-bsap-ip` and `icsnpp-bsap-serial`; binpac-based Zeek analyzers, 3-clause
  BSD, with example pcaps for both framings. The best open field-layout reference.
- Commercial reference stacks (closed): Emerson OpenBSI, Kepware/KEPServerEX
  Bristol/BSAP-IP driver, Red Lion, Software Toolbox TOP Server, Weatherford CygNet.

## 8. Spec references & sources

- The Bristol / Emerson BSAP programmer's reference (authoritative for field widths,
  the CRC, and the command semantics the open parsers only partly reconstruct).
- ICSNPP BSAP analyzers (`cisagov/icsnpp-bsap`, `-ip`, `-serial`).
- CVE-2022-30262 and CISA
  [ICSA-22-221-02](https://www.cisa.gov/news-events/ics-advisories/icsa-22-221-02).

## 9. Open questions / under-explored surface

- **The CRC polynomial and DLE byte-stuffing** of the serial frame are not in the
  open source; a faithful generator or a parser test needs them from the vendor.
- **The RDB by-list handlers** (`READ/WRITE..._BY_LIST`) in the RTU firmware are the
  natural count-versus-body site, and they are only reachable with a device or the
  closed stack.
- **Multi-frame flows** (firmware download, CAB transfer) are defined at the
  application layer but not modelled in open source.
- **The inferred IP command codes** should be confirmed against the vendor reference
  before a generator relies on them.
