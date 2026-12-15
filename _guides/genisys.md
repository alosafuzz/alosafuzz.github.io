---
title: "A Researcher's Guide to Genisys (railway signalling)"
protocols: ["Genisys"]
vendor: ["us&s"]
vendor_group: "US&S / Hitachi Rail (Ansaldo STS)"
sector: ["transportation"]
transport: ["genisys-tcp"]
project: icsfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series -- written for fuzzing and
vulnerability researchers. Defensive posture: this documents the wire format and,
honestly, why the interesting risk here is protocol-level control injection rather
than a parser bug. It contains no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

Genisys is a serial master/slave polling protocol from Union Switch & Signal (US&S,
whose modern lineage runs through Ansaldo STS to Hitachi Rail). It is used to talk to
**non-vital** SCADA and control field devices in rail signalling -- the monitoring,
indication, and non-safety-critical control channel, adjacent to but distinct from
the vital interlocking logic. US&S product names that carry it include GENISYS-2000
and GENISYS II.

Two cautions up front, because the protocol is obscure and the public wire format is
a community reconstruction (a sample capture plus a rejected 2009 Wireshark dissector
patch), not a vendor specification:

- The "non-vital" label is the operative one. This is not the vital interlocking bus.
- The polling model is one server device talking to one or more client devices, each
  addressed by a single byte, over one connection -- the ICSNPP documentation compares
  it to Modbus.

## 2. Session & transport model

Native transport is serial (RS-232/485); it predates IP. Over IP it is raw
serial-over-TCP: the ICSNPP analyzer registers on **TCP port 10001**, which is the
long-standing default listen port of Lantronix serial device servers. That is almost
certainly how Genisys reaches IP -- a terminal server bridges the RS-232/485 drop to
TCP -- so "Genisys over TCP" means a serial bus tunnelled through a device server, not
a native IP protocol. Port 10001 is not IANA-assigned for this. There is no UDP
binding in the open parser, and no authentication or integrity beyond a CRC anywhere
in the protocol.

## 3. Wire format

From the ICSNPP Spicy analyzer (`analyzer/analyzer.spicy`). Frame constants:
`ESCAPE_BYTE = 0xF0`, header range `0xF1..0xFE`, `TERMINATOR_BYTE = 0xF6`.

| Order | Field | Width | Notes |
|---|---|---|---|
| 1 | Header / message type | 1 byte | must be 0xF1-0xFE; selects direction and body |
| 2 | Station / address | 1 byte | single-byte device address (first body byte) |
| 3 | Payload | N x 2-byte pairs | even byte = point address, odd byte = data value |
| 4 | CRC-16 | 2 bytes, little-endian | may be escaped (2-4 bytes on the wire) |
| 5 | Terminator | 1 byte = 0xF6 | end of message |

**Byte-stuffing:** any body octet above `0xF0` (the control bytes) is escaped on the
wire as `0xF0` followed by the low nibble of the real byte, so header, terminator,
and escape values cannot appear literally inside the body. The CRC-16 uses polynomial
0xA001 (the reflected CRC-16/ARC, same family as Modbus RTU) computed over the header
plus the unescaped station byte and payload.

**Header codes** select direction and semantics: server-to-client messages include
ACKNOWLEDGE_CLIENT (0xF1), INDICATION_DATA (0xF2, monitoring), and
CONTROL_DATA_CHECKBACK (0xF3); client-to-server messages include POLL (0xFB,
keep-alive), CONTROL_DATA (0xFC), RECALL_HEADER (0xFD), EXECUTE_CONTROLS (0xFE), and
COMMON_CONTROL_DATA (0xF9). The actuation semantics live in the CONTROL_DATA /
COMMON_CONTROL_DATA / EXECUTE_CONTROLS messages.

## 4. The fuzz surface

Parse model: a single header-byte gate, consume the body until 0xF6, strip the
trailing (possibly escaped) little-endian CRC, unescape the remainder into the
station byte and payload while recomputing the CRC, then split the payload into
2-byte pairs.

The one place worth a fuzzer's attention in the open parser is the **CRC back-up
index**: the code sets a reverse index to the payload length minus one and decrements
it up to four times with no lower-bound check, so a deliberately short body that still
trips the "has CRC" condition can drive the index below zero. That is the strongest
bug candidate in the grammar -- but see the next section for why it does not amount to
a memory-safety finding here.

The grammar is otherwise tiny and fixed: one header byte, one address byte, repeating
2-byte pairs, a CRC, and a terminator. There is no multi-byte length field, no nested
dispatch, and no reassembly.

## 5. Known vulnerabilities & bug classes

None found, and none expected. No CVE and no CISA advisory ties to the Genisys serial
protocol as of this writing; the searches that returned hits were all unrelated
products. Treat this as absence of evidence from thin sources, not a vendor assurance.

## 6. Is a fuzzer appropriate

**Verdict: no, not as a memory-safety target.** The only public parser is the ICSNPP
Spicy analyzer, which is memory-safe by construction -- an out-of-range index or an
underflow becomes a caught parse exception and a protocol rejection, not controllable
corruption. So the one promising spot (the CRC back-up index) resolves to a Spicy
range exception, not a memory fault, and there is no open-source C or C++ endpoint to
point a structured generator at. The grammar is small enough and fixed enough that a
generator would buy little coverage even if there were.

The genuinely interesting security property is at the **protocol level, not the parser
level**. Genisys has no authentication and no integrity beyond a known CRC-16, and it
is reached over a serial-over-TCP bridge on an unauthenticated, often-exposed device-
server port. Anyone who can reach that bridge can forge a well-formed
EXECUTE_CONTROLS or CONTROL_DATA message -- a valid CRC is trivial to compute -- and
actuate non-vital field equipment. That is a control-injection and exposure story for
a defender (segment the device-server port, do not expose 10001, monitor for forged
control messages), which is what a Zeek analyzer like ICSNPP is actually for. It is a
reasonable traffic/detection module for a fuzzing suite, not a memory-corruption
target.

## 7. Open-source implementations & tooling

- **ICSNPP** `cisagov/icsnpp-genisys` -- the only substantive public implementation, a
  Zeek/Spicy passive parser (BSD-3). It ships a small scapy tool that replays a
  captured Genisys stream as a TCP client or server on 10001, usable as a cheap
  endpoint for testing.
- **Wireshark** has no Genisys dissector; a 2009 proposal was never merged.
- No other open endpoint, C/C++ stack, or fuzz harness is known.

## 8. Spec references & sources

- `cisagov/icsnpp-genisys` (README and the Spicy analyzer) -- the best public field
  reference, itself a reconstruction.
- US&S / GENISYS II product documentation for the non-vital control role.
- The 2009 Wireshark dissector proposal referenced by the ICSNPP README.

## 9. Open questions / under-explored surface

- **The wire format is a community reconstruction**, not a vendor spec; field
  semantics beyond the reconstructed frame are uncertain.
- **The control-message semantics** (which point addresses and values actuate what)
  are device- and installation-specific and not public.
- **A vendor or device endpoint** would be needed to test real parsing behaviour; the
  open parser is memory-safe and the protocol's risk is exposure and control
  injection, which is an architecture and monitoring question rather than a fuzzing one.
