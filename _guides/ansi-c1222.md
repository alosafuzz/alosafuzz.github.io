---
title: "A Researcher's Guide to ANSI C12.22 / IEEE 1703"
protocols: ["ANSI C12.22"]
vendor: ["ansi"]
vendor_group: "ANSI C12 / IEEE 1703 (smart metering)"
sector: ["energy"]
transport: ["c1222-tcp-udp"]
project: icsfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series -- written for fuzzing and
vulnerability researchers. Defensive posture: this documents the wire format, the
BER length surface that makes it a fuzz target, and where the real C parser lives.
It contains no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

ANSI C12.22, standardized as IEEE Std 1703-2012, is the networking and transport
protocol of the ANSI C12.x smart-metering family. The sector is utility advanced
metering infrastructure: electric, gas, and water smart meters, data concentrators,
C12.22 relays, and head-end systems.

The family is worth keeping straight, because the names overlap:

- **C12.19** is the data model -- the end-device tables (metering registers,
  configuration) that get read and written. C12.22 transports C12.19 table data.
- **C12.18** is the original optical point-to-point link; **C12.21** adapts it for
  dial-up.
- **C12.22** is the networked successor: the same read-table / write-table services,
  wrapped in an ASN.1/ACSE envelope with node addressing (ApTitle), relays and
  routing, and optional authentication and encryption. "C12.22 Relay" and "IEEE 1703
  Relay" are the same thing.

## 2. Session & transport model

C12.22 runs on **port 1153, both TCP and UDP** (IANA well-known; RFC 6142 defines
the transport-over-IP binding), with an IPv4 multicast group 224.0.2.4 for "all
C12.22 nodes". The ICSNPP analyzer parses both TCP and UDP with the same message
grammar, which matters for fuzzing: a UDP datagram carries a full self-describing
message, so a single spoofable datagram drives the whole parser with no handshake
state.

The envelope is layered. An ACSE (Association Control Service Element) PDU wraps a
`user-information` element, which carries the EPSEM (Extended Protocol Specification
for Electronic Metering), which in turn carries one or more service request/response
blocks. ACSE is BER-encoded (ASN.1 Basic Encoding Rules). Nodes are addressed by
ApTitle -- a registered ASN.1 object identifier -- and relays route by ApTitle.

## 3. Wire format

A message is a sequence of ACSE PDUs, each a tag-length-value container. Field and
line references below are from the ICSNPP Spicy grammar (`analyzer/c1222.spicy`).

**ACSE PDU:** a one-byte `tag`, a BER `length`, and an element list bounded by that
length. The elements are tag-dispatched TLVs:

| Tag | Element |
|---|---|
| 0xA1 | application-context |
| 0xA2 | called-AP-title |
| 0xA6 | calling-AP-title |
| 0xA7 | calling-AE-qualifier |
| 0xA4 / 0xA8 | called / calling AP-invocation-id |
| 0x8B | mechanism-name |
| 0xAC | calling-authentication-value |
| 0xBE | user-information (carries the EPSEM) |

**The BER length primitive is the crux.** Every container is tag + length + value,
and the length uses the ASN.1 definite-length form: the top bit of the first byte is
a short/long flag, and the low seven bits are either the length itself (short form,
0..127) or the count of length-octets that follow (long form). The long form can
therefore declare up to 127 length bytes, read big-endian into a 64-bit value, with
the attacker controlling both how many length bytes there are and the resulting
number. That value is then used as a `&size=` bound and in length arithmetic
throughout the grammar.

**ApTitle / OID** fields use tag 0x06 (universal OID) or 0x80 (relative OID) and the
standard base-128 continuation encoding (high bit = "more bytes").

**EPSEM and service blocks.** The user-information element carries the EPSEM, whose
control byte includes a two-bit security mode; in encrypted mode the EPSEM body is
ciphertext, in cleartext mode it is a list of service blocks. Each service block is a
BER length plus a one-byte service code dispatched to roughly sixty request/response
variants -- IDENT, the FULLREAD / PREAD / PWRITE table-access family, LOGON,
SECURITY, REGISTER / RESOLVE / TRACE, and the error responses -- many of which carry
their own embedded lengths (a 16-bit table-data count, device-identity and
registration address lengths, and so on).

## 4. The fuzz surface

C12.22 is a textbook nested BER/TLV grammar, and the length handling is the surface:

- **The multi-byte length walker.** The long-form length reads up to 127 octets into
  a 64-bit value with no inherent clamp against the remaining buffer. A C parser that
  trusts that value for a copy or an allocation is the prime target; an over-declared
  length used as a `&size=` forces an extraction past the buffer end.
- **Length-minus-constant underflows.** The grammar is full of `size = declaredLen -
  constant` computations with no floor: the encrypted-EPSEM body sized as `len - 5`,
  the device-identity string as `len - 1`, an OID sublist count as `len - 1` (which
  on a zero length wraps to an enormous element count), and every service block
  passing `len - 1` to its variant. Each is an integer-underflow candidate in a
  native implementation.
- **Explicit attacker-controlled lengths:** the 16-bit table-data count, the
  registration address and notification-pattern lengths, the invocation-id lengths --
  each directly sizes a byte copy.
- **Pre-auth reach.** Even on an authenticated or encrypted association, the ACSE
  header, the ApTitles, the authentication-value element, and all the length fields
  are parsed before any crypto or auth gate. In security mode 0/1 the entire service
  tree is cleartext and reachable. Over UDP on 1153 a single crafted, spoofable
  datagram drives all of it.

## 5. Known vulnerabilities & bug classes

The verified CVEs are in the **Wireshark C12.22 dissector** -- a real attacker-
reachable C parser -- and both are denial-of-service crashes, which is itself
evidence the grammar's length handling is bug-prone in C:

- **CVE-2021-39922** (Wireshark advisory wnpa-sec-2021-12) -- C12.22 dissector crash,
  fixed in 3.4.10 / 3.2.18.
- **CVE-2026-76886** (Wireshark advisory wnpa-sec-2026-75) -- C12.22 dissector crash,
  fixed in 4.6.8 / 4.4.18. (Some feeds also show a sibling id around this advisory;
  confirm the exact number on NVD before citing.)

No device-firmware C12.22 memory-corruption CVE surfaced in this research.

## 6. Building a test harness, and is a fuzzer appropriate

**Verdict: yes, the grammar is an excellent structured-generator target; but the one
open C parser is already saturated, so a fresh memory-safety GO needs a non-Wireshark
target.** The nested BER/TLV structure with multi-byte attacker-controlled lengths
and the pervasive `declaredLen - constant` subtractions is exactly what a
grammar-aware generator exploits: emit valid ACSE/EPSEM framing and mutate the length
fields and the service-block sizes to drive the length-lie and underflow paths. The
ICSNPP repository helps here -- it ships scapy message builders and sample pcaps that
work directly as a seed corpus and a structured builder.

The honest limits on target selection:

- The **ICSNPP parser is Spicy-generated and memory-safe** -- it rejects malformed
  input rather than corrupting memory, so it is a grammar reference, not a
  mem-corruption target.
- The concrete attacker-reachable C parser is **Wireshark `packet-c1222.c`**, which
  already runs under OSS-Fuzz (hence the two CVEs above), so the novelty gate is
  likely already closed there.
- A genuinely fresh C memory-safety hunt therefore needs a **non-Wireshark C
  implementation** -- a vendor meter SDK or a closed head-end stack -- in scope.

## 7. Open-source implementations & tooling

- **ICSNPP** `cisagov/icsnpp-c1222` -- the Spicy/Zeek grammar read for this guide;
  TCP and UDP; ships scapy generators and sample pcaps (a ready seed corpus).
- **Wireshark** `epan/dissectors/packet-c1222.c` -- the C dissector with the CVEs
  above, reachable through the `fuzzshark` / OSS-Fuzz harness.
- **RFC 6142** -- the normative transport-over-IP reference. (Note: libgurux / Gurux
  is DLMS/COSEM, a different metering stack; do not conflate it with C12.x.)

## 8. Spec references & sources

- ANSI C12.22 / IEEE Std 1703-2012 (and C12.19 for the table data model).
- IETF [RFC 6142](https://www.rfc-editor.org/rfc/rfc6142) (C12.22 over IP, port 1153).
- ICSNPP `cisagov/icsnpp-c1222`.
- Wireshark advisories
  [wnpa-sec-2021-12](https://www.wireshark.org/security/wnpa-sec-2021-12.html) and
  [wnpa-sec-2026-75](https://www.wireshark.org/security/wnpa-sec-2026-75.html).

## 9. Open questions / under-explored surface

- **A non-Wireshark open C implementation**, if one exists, would be the fresh
  memory-safety target; the Wireshark dissector is already fuzzed.
- **The relay/routing path** (REGISTER / RESOLVE / TRACE and ApTitle routing) is
  under-explored relative to the table-access services.
- **The authentication-value and key-id/IV parsing** that runs before the crypto gate
  deserves its own focus, since it is reachable even on secured associations.
- **Vendor meter SDKs** are the closed surface where the firmware-side length handling
  actually runs.
