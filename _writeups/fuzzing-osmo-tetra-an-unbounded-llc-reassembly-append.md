---
title: "Fuzzing osmo-tetra: an unbounded LLC reassembly append"
date: 2026-12-14
project: fieldbusfuzzer
published: true
summary: "osmo-tetra is the open-source SDR receiver for TETRA, the radio standard behind a lot of public-safety and industrial dispatch. Its upper-layer parsers run on frames recovered from the air, before any authentication. An in-process libFuzzer campaign under AddressSanitizer, driving the real LLC-to-MLE-to-CMCE parse chain through a minimal libosmocore shim, found one memory-safety issue that matters: the advanced-link reassembler appends each fragment into a fixed buffer with no bound, so a run of fragments overflows it with received bytes. The maintainer merged a bound. This writeup carries the method and the fix, not a proof of concept."
---

*Defensive security research. This writeup describes a fuzzing methodology and the
issue it found; it contains no exploit, no trigger bytes, and no DoS code. The
target is unmodified open-source software,
[osmo-tetra](https://gitea.osmocom.org/tetra/osmo-tetra) (Osmocom, AGPL/GPL). The
issue was reported to the maintainers and the fix is merged upstream, so nothing
here is embargoed.*

---

## Why osmo-tetra, and why the upper MAC

TETRA (ETSI EN 300 392) is the trunked-radio standard that carries a large share
of European public-safety, transport, and utility dispatch. It is a radio air
interface, not an IP protocol, so for a long time there was little an outside
researcher could point a fuzzer at. osmo-tetra changed that: it is Osmocom's
open-source receiver that takes a software-defined-radio capture of the TETRA
downlink, channel-decodes the bursts, and parses the logical-channel traffic up
through the protocol stack. Midnight Blue's TETRA:BURST work put the lower layers
on the map; the upper layers are open C that nobody had fuzzed.

The interesting property is the trust boundary. The receiver parses whatever the
air delivers. Once the lower MAC has channel-decoded a burst into bits, the upper
MAC and the layer-2/3 parsers run on that content with no authentication in front
of them. A rogue or compromised base station on the downlink, or a crafted burst
from anything that can transmit on the channel, reaches those parsers directly.
That is an adjacent-access, pre-authentication attacker against a decoder, the
same shape as a radiosonde or AIS receiver, not a remote network service.

## The harness

osmo-tetra depends on libosmocore, and the parse path I wanted sits several layers
above the radio. Rather than install the whole Osmocom stack, I shimmed the small
surface the parsers actually touch: `msgb` buffers, `talloc` (mapped to
malloc/calloc/free), the linked-list the defragmenter uses, the bit helpers, and a
couple of utility stubs. That let me compile the real translation units --
`tetra_llc.c`, `tetra_llc_pdu.c`, `tetra_mle.c`, `tetra_mle_pdu.c`,
`tetra_cmce_pdu.c`, `tetra_mm_pdu.c`, `tetra_sndcp_pdu.c` -- against a few hundred
lines of shim instead of a package tree.

The entry point is `rx_tm_sdu()` in `tetra_llc.c`, the function the upper MAC calls
with a reassembled TM-SDU. It parses the LLC PDU and fans out to the mobility-link
entity (MLE) and from there to call control (CMCE), mobility management (MM), and
packet data (SNDCP). The harness zeroes a `tetra_mac_state`, builds a message
buffer whose layer-2 content is the fuzz input expanded one bit per byte (the form
the lower MAC emits), sets the length so `msgb_l2len` matches, and calls
`rx_tm_sdu` directly. That deliberately bypasses the PHY, the lower MAC, and the
broadcast/resource signalling paths that need crypto, and spends the whole budget
on the layer-2/3 parsers. The parsers trace heavily with `printf`, so a suppress
header silences the output without touching parse logic. Everything ran under
AddressSanitizer, with a separate UBSan build.

A fidelity note, because it is the point of the exercise: I did not add any length
guard the real parsers lack. The harness drives the real `rx_tm_sdu` and the real
reassembler state, and reach was confirmed by coverage rather than assumed.

## What the fuzzer found

Two things surfaced; only one is a real issue.

The real one is in the advanced-link defragmenter. When the LLC layer receives an
AL-DATA or AL-UDATA fragment, `tllc_defrag_in` appends the fragment payload into a
per-reassembly message buffer that was allocated once at a fixed 4096 bytes. The
append is a `memcpy` into `msgb_put`, and `msgb_put` only advances the tail; there
is no check that the fragment still fits in the allocation. The author had marked
the spot with a bare `FIXME: append` -- the reassembly state machine was never
finished. The continuation test keys on the fragment's sequence fields, and a run
of fragments that keeps that test satisfied is appended unconditionally. Since the
sequence fields come straight off the wire, a sustained run of same-numbered
fragments walks the tail past the end of the 4096-byte buffer, and the copy writes
received bytes into the heap past the allocation. AddressSanitizer flags it as a
heap-buffer-overflow write.

I scored this conservatively and said what I was not claiming. It is a write of
received bytes past a heap allocation, so it is a corruption-class issue, not
merely a crash. I did not demonstrate code execution; turning a reassembly overflow
into control flow would need heap-grooming work I did not do. And the whole thing
lives in a receiver: there is no claim of impact on a TETRA network element, a
terminal, or the standard itself. osmo-tetra is experimental monitoring software,
and the finding is a robustness bug in how it handles hostile input off the air.

The second thing was a null-pointer-plus-zero computation on the short-PDU path
that only a UBSan build traps, with no effect on any real compiler. I reported it
as the benign companion it is, not a security issue.

Everything else held. At multi-million-execution depth under ASan, the MLE, CMCE,
MM, and SNDCP parsers showed no out-of-bounds access, and an unsigned-subtraction
candidate in the LLC FCS handling that looked promising on paper never materialised
into a fault. After patching the reassembler, a re-fuzz of roughly fifteen million
executions from the crashing corpus stayed clean, so the bound did not just move a
sibling overflow one fragment further along.

## The fix, and the maintainer's framing

There was no private security channel to use, and that turned out to match how the
maintainers see the project. I sent a hardening-framed note -- no CVE request, no
severity rating, anchored to the maintainers' own earlier bounds-checking commit on
the LLC PDU parser -- to the two people who work on it: Wouter Bokslag, who did the
recent LLC hardening, and Harald Welte, the Osmocom lead who reviews the tree.

Harald's reply was the honest version of what osmo-tetra is: a roughly fifteen-year
old proof-of-concept and security-analysis tool, not actively maintained to a
defensive-programming standard, so he would not treat a fuzzing find as a security
incident or pursue a CVE, but he was happy to review and merge a fix in Gerrit.
That is the right call for this target, and it is worth stating plainly rather than
inflating the find. I pushed the change to Osmocom Gerrit; it adds a single bound
before the append -- if the fragment does not fit the remaining tailroom, drop the
partial SDU and return rather than overflow -- extending the bounds checking that
commit 6151462 had added to the PDU parser into the reassembly path. Harald
reviewed and merged it (commit `e0f1dc95`, change 44384), one file, six lines.

## The transferable part

Two things carry to the next decoder.

A `FIXME` next to an append into a fixed buffer is a reliable smell. The sequence
test that decides whether to keep appending was doing length's job without doing
the length check, which is exactly how an unfinished reassembler overflows: the
state machine that was meant to bound the total never got written, and the buffer
is the only thing standing in for it. When you see a reassembler built around a
single fixed allocation, check whether anything actually counts the bytes going in.

And the disclosure is allowed to be small. Not every memory-safety find needs a CVE
and a coordinated window. A receiver that its own maintainer describes as a research
tool is well served by a quiet, hardening-framed patch to the right place, scored
for what it is. The find is real, the fix is upstream, and nobody had to pretend it
was more than a robustness improvement to a decoder that parses hostile radio.
