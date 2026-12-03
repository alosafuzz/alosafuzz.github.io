---
title: "A researcher's guide to ACARS avionics datalink and the libacars decoder"
protocols: ["ACARS", "VDL2", "VDL Mode 2", "HFDL", "MIAM", "ARINC 841", "OHMA"]
vendor: ["cross"]
vendor_group: "Avionics datalink"
sector: ["aviation"]
transport: ["vhf", "hf", "satcom", "acars"]
project: fieldbusfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series, written for fuzzing and
vulnerability researchers. Defensive posture: wire format, fuzz surface, and the
known bug classes only; no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

**ACARS** (Aircraft Communications Addressing and Reporting System) is the datalink that carries short
operational messages between aircraft and the ground: position reports, weather, maintenance data,
free-text crew messaging, and the application protocols layered on top of it. It has run since the
late 1970s and it is still everywhere, because it is the common message envelope under several
different radio links:

- **VHF ACARS** (POA/AOA), the original plain-text VHF link.
- **VDL Mode 2** (VDL2), the faster VHF digital link that carries ACARS as well as ATN traffic.
- **HFDL**, the HF link used over oceans and poles.
- **SATCOM** (Inmarsat / Iridium), the satellite link.

For a researcher the trust model is the whole point. ACARS has **no authentication and no integrity**.
Any of the links above is receivable, and spoofable, with software-defined radio and published
formats. The realistic attacker is a transmitter in range, and the thing under attack is the
**receiver-side decoder** on the ground station or the monitoring host, which parses whatever arrives
before anything in the system makes a trust decision.

## 2. The message model

An ACARS message has a small framing layer (mode, address, label, a block/sequence field, and a text
body) and then an application payload keyed by the two-character **label**. The labels are where the
parsing gets interesting, because several of them carry their own structured sub-protocols:

- **MIAM** (Media Independent Aircraft Messaging, ARINC 841): a transport for larger messages that
  ACARS cannot carry in one block. MIAM fragments a message across several ACARS blocks and
  reassembles them, and the MIAM CORE layer base85-decodes a header and can **zlib-inflate** a
  compressed body. That makes it the richest variable-length structure: fragment offsets and lengths, a
  decoded header length, and a decompression step, all driven by the message.
- **OHMA**: a Boeing onboard-network messaging application carried over ACARS, which base64-decodes
  fields out of its payload.
- **ADS-C**, **CPDLC**, **FANS-1/A**: the ATC datalink applications, most of which are ASN.1
  (defined in ARINC 622 / DO-280) and decoded by generated code.
- **ARINC-622** media advisories and other free-text applications.

The researcher's hooks are the classic ones: does a length or a count declared in the message get
validated against the bytes actually received before the parser loops or indexes on it, and does a
decode step that can round, truncate, or inflate a length stay inside the buffer it was handed.

## 3. The fuzz surface, mapped to libacars

[libacars](https://github.com/szpajder/libacars) (MIT, C11) is the open reference decoder for the
ACARS application layer. It is the right target because it is **shared**: three widely used receivers,
[acarsdec](https://github.com/TLeconte/acarsdec), [dumpvdl2](https://github.com/szpajder/dumpvdl2),
and [dumphfdl](https://github.com/szpajder/dumphfdl), all hand their decoded ACARS text to the same
library. One decoder bug is a bug in three receivers at once, across VHF, VDL2, and HF.

The library splits into two layers, and only one of them is the novel target:

- **The hand-written layer** (`acars.c`, `miam.c`, `miam-core.c`, `reassembly.c`, `arinc.c`,
  `ohma.c`, `media-adv.c`, `bitstream.c`, `util.c`): the ACARS framing, the MIAM reassembly and CORE
  decode, the base64/base85 helpers, the free-text applications. This is the seam worth fuzzing.
- **The generated ASN.1 layer** (`libacars/asn1/`, the CPDLC/ADS-C/FANS decoders): produced by
  `asn1c`. Bugs there belong to the generator upstream, not to libacars, so they are out of scope for
  a libacars report; treat any crash under `asn1/` as a different project.

The primary receiver entry is **`la_acars_parse(uint8_t const *buf, int len, la_msg_dir dir)`** in
`acars.c`, a binary buffer-plus-length umbrella that dispatches into MIAM, OHMA, ARINC, and the
media-advisory parsers. It is the natural harness entry, because it is exactly what a receiver calls
on the decoded message. One harness note that will save a session: `la_acars_parse` and
`la_adsc_parse` are binary `buf, len` functions, but `la_miam_parse`, `la_arinc_parse`,
`la_media_adv_parse`, and `la_ohma_parse_and_reassemble` take a **NUL-terminated `char *`**, so a
harness that wants to drive those directly cannot embed NUL bytes and should feed them through
`la_acars_parse` instead.

## 4. Known bug classes

ACARS application parsing has one documented memory-safety precedent in libacars itself, which is the
right prior for the surface:

- In 2020 the media-advisory parser (`la_media_adv_parse`) had a `strcpy` into a fixed buffer that
  overflowed on a long field (libacars issues #9 / #10), fixed by moving to a dynamic buffer. That is
  the shape to expect across a hand-written avionics decoder: a field whose length the wire controls,
  copied or indexed without a bound.

Beyond that single fix the hand-written layer had seen little public fuzzing: no fuzzer in the tree,
not on OSS-Fuzz, and no CVE or advisory against the library. So the open question for any libacars
integration is the general one: in the MIAM reassembly and CORE decode, the base64/base85 helpers,
and the free-text applications, is every wire-controlled length and count checked against the
received buffer before it is trusted.

## 5. Research status and disclosure

I fuzzed the hand-written layer in-process under AddressSanitizer, UndefinedBehaviorSanitizer, and
MemorySanitizer, from `la_acars_parse` and the MIAM CORE entry, and found three memory-safety issues:
an out-of-bounds read in the base64 decoder reached through OHMA, a memory leak in the MIAM CORE
header path, and a signed-shift undefined behavior in the MIAM CORE CRC reconstruction. All three are
reachable from the receiver entry by a crafted message, so remote and unauthenticated over the radio
link, and all three were scored conservatively as read or denial-of-service only.

The maintainer, Tomasz Lemiech, accepted all three patches and shipped them in **libacars
[v2.2.2](https://github.com/szpajder/libacars/releases/tag/v2.2.2) (2026-11-22)**, with credit in the
changelog. The companion writeup has the harness, the sanitizer matrix, and the per-finding detail.
Nothing here or there is a proof of concept.

## 6. Defensive notes

- **Keep libacars current.** If you run acarsdec, dumpvdl2, or dumphfdl, the fixes for all three
  issues are in libacars 2.2.2 and later; a receiver pinned to 2.2.1 or earlier still carries them.
- **Treat the decode host as exposed.** The receiver parses whatever any transmitter in range sends,
  with no authentication in the protocol to lean on. Run the decoder with the usual process hygiene
  (least privilege, restart on crash) and keep the monitoring host off paths where a decoder crash or
  a memory leak matters.
- **Scope an audit to the hand-written layer.** The ASN.1 decoders under `asn1/` are generated code
  with their own upstream; the hand-written MIAM / ACARS / base64 / base85 paths are where a bound is
  the library's own responsibility.

## 7. Further reading

- libacars (the reference decoder):
  [github.com/szpajder/libacars](https://github.com/szpajder/libacars), and the receivers that use it:
  [acarsdec](https://github.com/TLeconte/acarsdec),
  [dumpvdl2](https://github.com/szpajder/dumpvdl2),
  [dumphfdl](https://github.com/szpajder/dumphfdl).
- MIAM: ARINC 841 (Media Independent Aircraft Messaging). ATC datalink applications: ARINC 622 and
  RTCA DO-280 (FANS-1/A CPDLC and ADS-C).
- libacars v2.2.2 release and changelog:
  [releases/tag/v2.2.2](https://github.com/szpajder/libacars/releases/tag/v2.2.2).
- Writeup: [*Fuzzing libacars: the base64 length that rounds to zero*](/writeups/fuzzing-libacars-the-base64-length-that-rounds-to-zero/) (alosafuzz).

*Caveat on reachability: the decoders run before any application logic, on bytes from the radio;
ACARS provides no authentication, so a spoofed transmitter on VHF, VDL2, HF, or SATCOM is the
realistic attacker against them.*
