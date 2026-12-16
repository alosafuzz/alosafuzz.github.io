---
title: "Fuzzing open-dis-cpp: a clean negative, and two bounds checks on the receive path"
date: 2026-12-15
project: fieldbusfuzzer
published: true
summary: "open-dis-cpp is the C++ implementation of DIS, the IEEE 1278.1 protocol that carries entity state between simulators on an exercise LAN, parsed from any unauthenticated sender. An in-process libFuzzer campaign under AddressSanitizer and UBSan over the 64 top-level DIS v7 PDU decoders -- about 1.06M executions -- found no memory error in the generated unmarshals: they lean on bounds-checked vector access, so an oversized wire count is a denial of service, not corruption. The two memory-safety issues were a layer up, in the hand-written dis6 entry helpers, as read-only over-reads; the maintainer merged a bound for both. This writeup carries the method and the fixes, not a proof of concept."
---

*Defensive security research. This writeup describes a fuzzing methodology and the
two read-only issues it found; it contains no exploit, no trigger bytes, and no DoS
code. The target is unmodified open-source software,
[open-dis/open-dis-cpp](https://github.com/open-dis/open-dis-cpp) (Open-DIS). Both
issues were reported to the maintainers and the fix is merged upstream (PR #120), so
nothing here is embargoed.*

---

## Why open-dis-cpp, and the honest stakes

DIS (Distributed Interactive Simulation, IEEE 1278.1) is how independent simulators
share one synthetic battlespace: each broadcasts the state of the entities it owns,
and fire and detonation events, as self-contained PDUs over UDP on the exercise LAN.
There is no handshake and no authentication, so a receiver parses whatever any host
on that network sends it. open-dis-cpp is the C++ library that turns those bytes into
typed objects.

The stakes are worth stating plainly, because they set how hard any finding here is
allowed to land. DIS is a simulation-range protocol -- trainers, war-gaming,
hardware-in-the-loop rigs -- not an operational control bus. A parser bug reachable
by an attacker already on a training LAN is a robustness problem, not a safety one.
That framing is the reason the two issues below are reported as hardening rather than
graded vulnerabilities, and it is the kind of judgement that belongs at the start of
a campaign, not bolted on when it is time to write the email.

The reason to point a fuzzer at it anyway: the library is generated from a shared PDU
description across four languages, the decoders are large (175 record classes in the
v7 tree), and the receive path is pre-auth. If a corruption bug existed in the
generated unmarshals, it would be reachable the same way across a lot of deployed
trainers. So the question the campaign set out to answer was narrow: do the generated
DIS v7 decoders have a memory-safety bug, or do they only have denial-of-service
behaviour?

## The harness

The dispatch logic in open-dis-cpp lives in the v6 tree (`PduFactory`,
`IncomingMessage`); the v7 decoders have no bundled factory. So to fuzz the v7
unmarshals the harness has to be the dispatcher an application would write: read the
PDU type from the type byte, `switch` to one of the 64 concrete top-level dis7 `*Pdu`
classes, wrap the rest of the input in a correctly sized big-endian `DataStream`, and
run the real `unmarshal()`. The switch is generated from the live headers so it does
not drift as the class set changes.

Two harness decisions did the real work. First, catch `std::exception`. open-dis-cpp
raises `std::out_of_range` from its bounds-checked reads and `std::bad_alloc` when a
wire count asks for too much; both are by design, so swallowing them means only a
genuine ASan or UBSan trip counts as a finding rather than drowning the run in the
library's own defensive throws. Second, zero-pad the body to a couple of kilobytes so
a decode reaches the count-driven loops before the bounds check stops it early -- a
real sender can send a long datagram, so this opens no unreachable state.

Measuring reach needed one correction partway through. Branch coverage reported a
large block of unmarshals at 0%, which looked like a gap -- but those functions are
branchless, so the branch-coverage column reads 0% even when they run to completion.
Region coverage is the honest metric for "did this code execute," and switching to it
dissolved the phantom gap.

## What the fuzzer found

For the generated v7 decoders: nothing. About 1.06M executions across three six-worker
sessions under AddressSanitizer and UBSan (`-fno-sanitize-recover=undefined`), zero
crashes, zero UB, zero artifacts. Region coverage showed 107 of the 175 `unmarshal()`
functions executed; the other 68 are generated classes with no caller in this tree
(the concrete leaf PDUs that would reach them -- transmitter, signal, several
aggregate and directed-energy records -- are not implemented here), so every decoder a
received v7 PDU can actually reach was exercised. That is the result for the generated
code, and a clean negative on a pre-auth parser is a result worth publishing as one:
the v7 unmarshals read scalars through `std::vector::at()`, fill fixed arrays with
constant-bounded loops, and build vectors of `at()`-guarded sub-records, so an
oversized wire count lands as a `bad_alloc` or `out_of_range` denial of service, not a
controllable write. No v7 unmarshal uses the unchecked `operator[]` or a raw buffer
write.

The memory-safety issues were a layer up, in the hand-written dis6 entry helpers that
sit above the generated unmarshals, and they were read-only:

- `PduFactory::createPdu(const char* data)` took no length. It read `data[2]`
  unconditionally and then decoded against a hardcoded `dataLength = 1500` -- the MTU
  -- copying 1500 bytes out of the caller's buffer no matter how large the real
  datagram was. On a datagram shorter than 1500 bytes that copy runs past the end of
  the buffer; AddressSanitizer flags a heap-buffer-overflow read on a 60-byte input.
  It is reachable only when an application calls `createPdu` directly -- the library's
  own example receive loop uses the length-carrying path instead -- so it is a footgun
  in the alternate API rather than the main path.
- `IncomingMessage::Process` guarded only `size < 1` before reading the type byte at
  index 2 through the unchecked `operator[]`. A one-or-two-byte datagram passed that
  guard and over-read a single byte. This is the recommended entry point, so any sender
  on the exercise LAN can reach it with a tiny UDP packet -- but it is a one-byte read
  of adjacent heap, and a two-byte allocation's neighbour is almost always mapped, so
  in practice it is ASan-visible with no observable production effect.

Neither has a write primitive, and I am not claiming code execution or information
disclosure for either -- the observed impact is an out-of-bounds read on a malformed
or truncated datagram.

## The fix

Both went upstream as a single bounds-only PR, +12/-2 across three files, and the
maintainer merged it without changes. The `createPdu` fix is the interesting one,
because the one-argument signature has no length to work with: rather than guess, the
PR adds a `createPdu(const char* data, unsigned int length)` overload that builds the
`DataStream` with the real length and returns `NULL` when `length < 3` (before the type
byte at index 2 is touched). The original one-argument form stays as a thin,
documented, deprecated wrapper that calls the new overload with 1500, so existing
callers compile and behave exactly as before while new code can pass the size it
already has at the socket. `IncomingMessage::Process` simply widens its guard to
require at least three bytes before reading the type byte.

With the length-carrying overload the over-read is gone: a truncated buffer now raises
the library's own by-design `std::out_of_range`, which a caller catches, instead of
reading past the allocation. The deprecated no-length form still assumes the MTU --
that is unavoidable without an API break, so it is documented rather than removed. A
small, API-compatible residual, stated rather than hidden.

## The transferable part

Three things from this one are worth carrying to the next generated-code parser.

A clean negative is a finding when the surface is pre-auth and you can show you
actually covered it. The claim here is not "I fuzzed it for a while and saw no crash";
it is "107 of 175 decoders executed, the other 68 have no caller in this tree, so
every reachable decoder ran, and none tripped ASan or UBSan." That is a bounded,
checkable statement, and it is the difference between a negative result and an absence
of effort.

Measure reach with region coverage, not branch coverage. A branchless function reads
0% branch coverage even when it runs to completion, and on a generated decoder -- full
of straight-line field reads -- that artifact can invent a coverage gap that sends you
chasing inputs for code that already ran. The phantom "133 of 139 uncovered" that
briefly appeared in this campaign was exactly that, and region coverage retired it.

When the decoders are generated from a safe pattern, look above them. open-dis-cpp's
generated unmarshals are uniformly bounds-checked, so the corruption prize was never in
the 175 generated classes -- it was in the two small, hand-written entry helpers that
every received PDU passes through first. Generated code tends to be consistent; the
hand-written glue around it tends not to be, and that is where the one-off bounds slip
lives.
