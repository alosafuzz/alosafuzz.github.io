---
title: "Fuzzing libacars: the base64 length that rounds to zero"
date: 2026-11-11
project: fieldbusfuzzer
published: true
summary: "libacars is the open reference decoder for the ACARS avionics datalink, and three receivers share it, so one decoder bug reaches acarsdec, dumpvdl2, and dumphfdl at once. An in-process libFuzzer campaign under ASan, UBSan, and MSan, driven from the receiver entry point, found three memory-safety issues in the hand-written layer: a base64 decoder that rounds a short field down to zero and then reads before the buffer, a memory leak on a too-short MIAM PDU, and a signed-shift undefined behavior in a CRC. All three are reachable over the radio, all scored conservatively, and all three fixes shipped in libacars 2.2.2 with changelog credit."
---

*Defensive security research. This writeup describes a fuzzing methodology and the
issues it found; it contains no exploit, no trigger bytes, and no DoS code. The
target is unmodified open-source software,
[libacars](https://github.com/szpajder/libacars) (MIT). The findings were reported
to the maintainer privately first; all three fixes are public in
[libacars 2.2.2](https://github.com/szpajder/libacars/releases/tag/v2.2.2).*

---

## Why this one

ACARS is the message envelope under most aircraft-to-ground datalink: position and weather reports,
maintenance data, crew messaging, and the application protocols above them, carried over VHF ACARS,
VDL Mode 2, HFDL, and satellite. It authenticates nothing, and every one of those links is receivable
and spoofable with a software-defined radio and published formats. So the receiver-side decoder on a
ground station parses attacker-reachable bytes by design.

The reason to fuzz libacars specifically is blast radius. It is the open reference decoder for the
ACARS application layer, and three widely used receivers hand it their decoded text: acarsdec,
dumpvdl2, and dumphfdl. A bug in the library is a bug in all three, across three different radio
links.

The novelty check was clean along the axis that mattered, once the target was scoped correctly.
libacars has two layers. The generated ASN.1 decoders under `asn1/` (CPDLC, ADS-C, FANS) are
`asn1c` output, and any bug there belongs to the generator upstream, so I excluded them. The
hand-written layer, which is the ACARS framing, the MIAM reassembly and CORE decode, the base64 and
base85 helpers, and the free-text applications, had seen almost no public fuzzing: no fuzzer in the
tree, not on OSS-Fuzz, no CVE. The one documented memory-safety fix was a 2020 `strcpy` overflow in
the media-advisory parser, which told me the surface was plausible rather than picked over.

## The harness

The receiver seam is `la_acars_parse(uint8_t const *buf, int len, la_msg_dir dir)`, the binary
buffer-plus-length umbrella that dispatches into MIAM, OHMA, ARINC, and the media-advisory parsers.
It is what a receiver calls on a decoded message, so the harness is close to nothing: hand the fuzz
bytes to `la_acars_parse`, and a second harness drives the MIAM CORE PDU entry directly to reach the
zlib surface. The library was built as an instrumented static library through its own CMake, with
zlib and libxml2 on, and the fuzzers linked against it.

One structural detail was worth getting right first. Only `la_acars_parse` and `la_adsc_parse` are
binary `buf, len` functions. The other application entries, including `la_miam_parse` and
`la_media_adv_parse`, take a NUL-terminated `char *`, so a harness that calls those directly can
never present a NUL byte and would miss half the input space. Driving everything through
`la_acars_parse` keeps the fuzzer on the real receiver path and lets NUL bytes through.

## What fell out

The first crash came in about twenty seconds, and it is the one worth the title.

The base64 decoder, `la_base64_decode`, is reached from the OHMA application: an OHMA message carries
base64 fields, and OHMA passes their length straight into the decoder. The decoder guards an input
length of zero up front, then rounds the length down to a whole four-character block. For an input of
one, two, or three characters, that rounding produces zero, and the zero case is never re-checked.
The code then reads the last and second-to-last characters of the "block" to test for `=` padding,
indexing one and two bytes before the start of the buffer. That is the out-of-bounds read. On the
same path, if one of those out-of-bounds bytes happens to be `=`, a decoded-length counter decrements
from zero and underflows to the maximum size, which is then handed to the allocator as an allocation
request, so the short field also reaches a denial of service by a second route. One spoofed OHMA
message with a one-to-three-character base64 field is all it takes, and the fix is a single
re-check for a short length after the rounding, which closes both the read and the underflow at every
call site.

Reading the rest of the hand-written layer under the sanitizers turned up two more, both in MIAM CORE:

- A **memory leak** in the MIAM CORE PDU parser. It base85-decodes the header into a fresh buffer,
  then rejects a header shorter than the declared padding by returning early, and that early return
  is the one error path in the function that does not free the buffer first. Every other exit frees
  it; this one path leaks. One malformed MIAM PDU leaks a small fixed allocation, and a stream of
  them is an unbounded leak, so a remote resource-exhaustion denial of service. I class-swept the rest
  of the function to confirm it was a single isolated site, and the fix is one free on that path.
- A **signed left-shift undefined behavior** in the MIAM CORE v1 CRC reconstruction. The CRC is
  rebuilt from four bytes with `byte << 24`, and because the byte promotes to a signed `int`, a high
  byte shifts into the sign bit, which is undefined. It is not memory-unsafe (the value wraps and the
  compare still works in practice), but it is undefined behavior that UBSan flags, and the fix is a
  cast to an unsigned type before the shift.

Scored conservatively, all three are read or denial-of-service. The base64 path is an out-of-bounds
read and a bad allocation request; the MIAM leak is resource exhaustion; the shift is undefined
behavior with no observed crash. I saw no out-of-bounds write, no corruption, and no control-flow
effect, so I claimed no information disclosure and no code execution.

## The sanitizer matrix, and MSan on pure C

AddressSanitizer with UndefinedBehaviorSanitizer gave the deterministic result: the base64 over-read,
the leak, and the shift. After fixing the first in source, suppressing the shift, and disabling leak
detection, I re-fuzzed the patched library from the crash corpus for about 4 million executions on the
ACARS entry and about 71 million on the MIAM CORE entry, and it stayed clean, with no out-of-bounds
write anywhere.

MemorySanitizer is often the one that gets skipped, and here it was worth running because libacars is
pure C with no STL. The usual obstacle to MSan is an uninstrumented standard library flooding it with
false positives, which is a C++ problem; for a C target the only uninstrumented code is the C
dependencies, so dropping zlib and libxml2 from the build (and leaving jansson out) gives a pure-C
build that MSan instruments cleanly end to end. That run covered every hand-written parse path except
the zlib inflate, which ASan already covered, and it came back clean, which is the result you want
MSan to give once the deterministic bugs are fixed: no uninitialized reads hiding behind them.

## Earning the zero

A clean result is only worth stating if the harness could have failed. Before trusting the clean
re-fuzz, I pointed the media-advisory harness at the pre-fix tree from 2020, fed it the input shape
behind the old overflow, and reproduced the known `strcpy` heap overflow as a hard AddressSanitizer
write error, while the same input on the fixed tree was clean. That is the anchor: the methodology
caught a real bug of this class on this code before I believed it when it found nothing more.

## The disclosure

libacars has no security policy file and private reporting was off, so the channel was a direct email
to the maintainer with the three patches attached as git-am-able commits against the current tree. The
reply was the good kind: all three patches accepted as written and shipped in libacars 2.2.2, released
eleven days later, with credit in the changelog for the out-of-bounds read in the BASE64 decoder, the
leak on short MIAM PDUs, and the signed overflow in the CORE CRC. A responsive solo maintainer and a
tagged release is the whole coordination story, and it is the one to hope for.

The transferable parts need none of the avionics. A decoder that rounds a length down to a block
boundary is worth a hard look at what happens when the rounding reaches zero. A library shared by
several front-ends is worth more than its own line count, because one fix propagates. And MemorySan
is not a C++-only tool you skip by reflex: on a pure-C target it is a build flag and an honest extra
layer of assurance over the clean result.
