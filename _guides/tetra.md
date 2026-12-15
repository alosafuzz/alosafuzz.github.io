---
title: "A Researcher's Guide to TETRA (osmo-tetra)"
protocols: ["TETRA"]
vendor: ["osmocom"]
vendor_group: "Osmocom"
sector: ["cross"]
transport: ["tetra-air"]
project: fieldbusfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series -- written for fuzzing and
vulnerability researchers. Defensive posture: this documents the wire format,
the fuzz surface, and the one published bug class so researchers can build their
own test harnesses. It contains no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

TETRA (Terrestrial Trunked Radio, ETSI EN 300 392) is the digital trunked-radio
standard behind a large share of European public-safety, transport, utility, and
military dispatch. It is a radio air interface, not an IP protocol: base stations
and mobiles exchange timeslotted bursts, and the voice-plus-data (V+D) service
layers a conventional protocol stack -- MAC, logical link control, mobility, call
control -- on top of those bursts.

Because TETRA is radio, the practical research target is not a network element but
a **receiver**. [osmo-tetra](https://gitea.osmocom.org/tetra/osmo-tetra) is
Osmocom's open-source TETRA receiver: it takes a software-defined-radio capture of
the downlink, channel-decodes the bursts into bits, and parses the logical-channel
traffic up through the stack. It is experimental monitoring software -- its own
maintainer describes it as a long-standing proof-of-concept and analysis tool, not
a production stack -- which is exactly why its hand-written upper-layer parsers are
worth a fuzzer: they are open C, they run on content recovered from the air, and
they had no fuzz harness.

The trust boundary is the point. Once the lower MAC has channel-decoded a burst,
the upper MAC and the layer-2/3 parsers run on that content with no authentication
in front of them. A rogue or compromised base station on the downlink, or a crafted
burst from anything that can transmit on the channel, reaches those parsers
directly. This is an adjacent-access, pre-authentication attacker against a decoder.

## 2. Session & transport model

There is no session in the IP sense. The receive chain is a pipeline, and the
useful mental model for a parser researcher starts after the radio:

```
SDR burst -> PHY/demod -> lower MAC (de-interleave, de-puncture, Viterbi, CRC)
          -> upper MAC (logical-channel handling, TMV-SAP)
          -> LLC  (tetra_llc.c)  -> MLE  -> CMCE (call control)
                                         -> MM   (mobility management)
                                         -> SNDCP (packet data)
```

The lower MAC turns a burst into a block of **unpacked bits** (one bit per byte),
and everything above it walks that block with a bit cursor. The upper MAC hands a
reassembled TM-SDU to `rx_tm_sdu()` in `tetra_llc.c`, which parses the LLC PDU and
dispatches upward. The LLC layer also runs the segmentation-and-reassembly path for
the advanced link, collecting fragments across slots before delivering a complete
SDU. None of this is gated by authentication; the signalling that would carry
authentication is parsed by the same code, after the fact.

## 3. Wire format

The parsers do not cast structs over the buffer; they consume unpacked bits through
a cursor helper (`bits_to_uint(cursor, N); cursor += N`). Field widths are taken
from the TETRA spec, and the cursor advances bit by bit. That means the fuzz-relevant
invariant is always the same question: does the parser check the remaining bit
length before it reads the next field?

**LLC PDU.** `tetra_llc_pdu_parse` reads a 4-bit PDU type and dispatches on it. The
basic link carries BL-ADATA / BL-DATA / BL-UDATA / BL-ACK; the advanced link carries
AL-SETUP / AL-DATA / AL-UDATA / AL-ACK / AL-RECONNECT and relatives. A table of
per-type minimum lengths (`tetra_llc_pdu_lengths[]`) backs an explicit guard that
rejects a PDU shorter than its type requires -- a bounds check that was added
specifically to prevent out-of-bounds reads at the dispatch. Several PDUs end with a
32-bit frame check sequence, and the code derives the TM-SDU length by subtracting
header and FCS widths from the declared length.

**Advanced-link fragments.** AL-DATA / AL-UDATA PDUs carry a fragment of a larger
SDU, tagged with sequence fields (an N(S)-style number and a segment indicator). The
reassembler keys on those fields to decide whether an incoming fragment continues
the current SDU, and appends the fragment payload into a per-reassembly buffer. Both
sequence fields come straight off the wire.

## 4. The fuzz surface

The entry point for a harness is `rx_tm_sdu()`; reaching it bypasses the crypto-bearing
broadcast and resource paths and lands the fuzzer on the layer-2/3 parsers. The
productive surface:

- **The advanced-link reassembler.** The strongest surface, and where the one real
  bug lived (section 5). A reassembler built around a single fixed-size buffer is
  only safe if something counts the bytes going into it; check that it does.
- **Upper-MAC hand-off lengths.** Parts of the upper MAC call the SDU parser with a
  hardcoded length (a literal `100 /* FIXME */`) rather than the real
  `msgb_l2len`. Wherever a downstream parser walks its cursor by PDU-internal length
  fields instead of the passed length, that mismatch is where a buffer-versus-declared
  over-read can start.
- **The LLC FCS subtraction.** The TM-SDU length is computed as the declared length
  minus header and minus 32 bits of FCS, in unsigned arithmetic. A short FCS-flagged
  PDU is the classic underflow candidate; it did not fault in testing, but it is the
  kind of site that rewards a focused seed.
- **Depth: MLE / CMCE / MM / SNDCP.** The deeper parsers decode call-control setups,
  mobility messages, and packet-data PDUs. These are the least-exercised and have not
  been shown to bound the cursor against the remaining length at every field.

A table of minimum lengths guards the LLC dispatch, so a pure bit-flipper spends a
lot of its budget bouncing off that check. Seeds that build structurally valid LLC
PDUs carrying MLE and CMCE content (for example a D-SETUP or D-STATUS) get the fuzzer
past the gate and into the depth where the unexercised code lives.

## 5. Known vulnerabilities & bug classes

- **Advanced-link reassembly overflow (fixed upstream).** `tllc_defrag_in` appended
  each AL-DATA / AL-UDATA fragment into a fixed 4096-byte buffer with no bound against
  the allocation -- the reassembly state machine was unfinished, marked with a bare
  `FIXME: append`. A run of fragments whose sequence fields keep the continuation test
  true is appended unconditionally, so a sustained same-numbered fragment stream walks
  the buffer tail past the allocation and the copy writes received bytes into the heap
  past the end. Found by fuzzing `rx_tm_sdu` under AddressSanitizer; reported
  hardening-framed; the maintainer merged a bound that drops the partial SDU rather
  than overflow (Osmocom Gerrit change 44384, commit `e0f1dc95`). No CVE -- the
  maintainer treats the receiver as a research tool, not a production element.
- **LLC PDU-parse bounds (prior hardening).** The length-table guard at the PDU-type
  dispatch (commit 6151462, "More robust bounds checking on llc pdu parsing") was an
  earlier fix for the out-of-bounds-read class at the LLC layer. It is localized to the
  dispatch and did not cover the reassembly append, which is how the overflow above
  survived it.
- **Scope note on TETRA:BURST.** The well-known TETRA security work (Midnight Blue's
  2023 TETRA:BURST) concerns the air-interface cryptography and authentication -- the
  TEA keystream and the authentication algorithms -- not the decoder's parser surface.
  Those are a different layer and a different class from the memory-safety bugs this
  guide is about; do not conflate them.

The honest ceiling for the parser class here is a decoder crash or a controlled heap
write in a receiver. There is no claim of impact on a TETRA network, a terminal, or
the standard; the attacker model is hostile radio into open-source monitoring code.

## 6. Building a test harness

osmo-tetra depends on libosmocore, and the parse path sits well above the radio, so
the pragmatic approach is to shim the small surface the parsers touch rather than
install the Osmocom stack:

- **Shim, do not install.** Stub `msgb` (alloc/put/l1len/l2len/l3len), `talloc`
  (map to malloc/calloc/free), the linked list the reassembler uses, the bit helpers,
  and a couple of utility functions. That compiles the real parser translation units
  (`tetra_llc.c`, `tetra_llc_pdu.c`, `tetra_mle.c`, `tetra_mle_pdu.c`,
  `tetra_cmce_pdu.c`, `tetra_mm_pdu.c`, `tetra_sndcp_pdu.c`) against a few hundred
  lines of shim.
- **Drive `rx_tm_sdu` directly.** Zero a `tetra_mac_state`, build a message buffer
  whose layer-2 content is the fuzz input expanded one bit per byte (the lower MAC's
  output form), set the tail so `msgb_l2len` equals the bit count, and call
  `rx_tm_sdu`. This bypasses the PHY, the lower MAC, and the broadcast/resource
  signalling that needs crypto, so no crypto translation unit is required.
- **Keep fidelity honest.** Do not add length guards the real parsers lack, and
  confirm reach with coverage rather than assuming it. The parsers trace with
  `printf`; silence that with a suppress header that touches output only, not logic.
- **Sanitize and reset.** Build with `-fsanitize=fuzzer,address` for the memory hunt
  and a separate UBSan build for the arithmetic. The reassembler keeps state in a
  persistent global, so reset it per input to get clean single-file reproducers
  instead of cross-iteration accumulation.

## 7. Open-source implementations & tooling

- **osmo-tetra** (Osmocom) -- the receiver and the parser code this guide describes;
  canonical at gitea.osmocom.org, developed through Osmocom Gerrit.
- **TETRA:BURST tooling** (Midnight Blue) -- research code and papers for the
  air-interface layers; relevant context, different layer.
- **Wireshark** has a TETRA dissector, useful as an independent cross-check for PDU
  field layouts.
- SDR front-ends (gr-tetra / telive-style receivers) feed captures into the decode
  chain.

## 8. Spec references & sources

- ETSI EN 300 392 (TETRA Voice plus Data) -- the MAC, LLC, MLE, CMCE, MM, and SNDCP
  PDU definitions and field widths.
- The osmo-tetra source tree (`src/tetra_llc.c`, `tetra_llc_pdu.c`, the MLE/CMCE/MM/
  SNDCP parsers) and its Osmocom Gerrit history.
- Osmocom Gerrit change 44384 (the reassembly bound) and commit 6151462 (the LLC
  PDU-parse bounds) for the published hardening.

## 9. Open questions / under-explored surface

- **The upper-MAC `FIXME` lengths.** The hardcoded hand-off length versus the real
  `msgb_l2len` is the most promising place for a buffer-versus-declared over-read and
  has not been fully chased.
- **The FCS unsigned subtraction.** The `len - header - 32` TM-SDU-length computation
  on short FCS-flagged PDUs is an underflow candidate that a targeted seed might still
  turn up.
- **MLE / CMCE / MM / SNDCP depth.** The deeper parsers are the least-fuzzed; whether
  they bound the cursor against the remaining length at every field is open.
- **The uplink and SNDCP packet-data paths.** This guide is downlink- and
  signalling-centric; the uplink parse and the packet-data (SNDCP) surface deserve
  their own harness.
- **The completed reassembly state machine.** The merged fix bounds the append; the
  `FIXME` it closes also points at the larger unfinished reassembly logic, which is
  worth modelling in full.
