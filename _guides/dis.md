---
title: "A Researcher's Guide to DIS (open-dis-cpp)"
protocols: ["DIS"]
vendor: ["open-dis"]
vendor_group: "Open-DIS"
sector: ["defense", "cross"]
transport: ["dis-udp"]
project: fieldbusfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series -- written for fuzzing and
vulnerability researchers. Defensive posture: this documents the wire format, the
fuzz surface, and the two read-only bounds issues that were reported and merged
upstream. It contains no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

DIS (Distributed Interactive Simulation, IEEE 1278.1) is the interoperability
protocol that lets independent real-time simulators share a single synthetic
battlespace. Each simulator broadcasts the state of the entities it owns --
position, orientation, velocity, appearance -- and fire and detonation events, as
self-contained Protocol Data Units (PDUs). The sector is training and simulation
ranges: war-gaming, flight and vehicle trainers, hardware-in-the-loop test rigs. It
is explicitly a simulation-range protocol, not an operational control bus, which is
why a bug here is a low-stakes finding rather than a safety one -- worth keeping in
view when you rate anything you find.

open-dis-cpp is the C++ member of the Open-DIS family (there are Java, Python, and
C# siblings). It is a PDU marshal/unmarshal library: it turns received bytes into
typed PDU objects and back. Two trees ship in it -- `src/dis6/` (DIS v6, IEEE
1278.1-1995) and `src/dis7/` (DIS v7, IEEE 1278.1-2012, 175 generated classes) --
and, notably, the only bundled wire dispatchers (`PduFactory`, `IncomingMessage`,
`PDUBank`) live in the dis6 tree.

## 2. Session & transport model

DIS is connectionless. PDUs go out as UDP broadcast or multicast on the exercise
LAN, conventionally **port 3000**, with no handshake, no session state, and no
authentication. Any host on the exercise network can send any PDU, and a receiver
parses whatever arrives. The threat model is therefore AV:A: an attacker already on
the simulation LAN, parsing is pre-auth, and a single datagram drives the decode.

Each PDU is self-describing. The receiver reads the PDU type from the header, builds
a typed object of that class, and unmarshals the body. There is no reassembly across
datagrams at the DIS layer -- one PDU per datagram -- although multiple PDUs can be
bundled in one datagram behind a PDU Bundle.

## 3. Wire format

All DIS fields are big-endian. Every PDU opens with a common header: protocol
version, exercise ID, **PDU type (at byte offset 2)**, protocol family, timestamp,
and PDU length, then the type-specific body. open-dis dispatches on that type byte at
index 2 -- which is exactly why the entry helpers have to be careful about buffers
shorter than three bytes (see section 5).

The bodies are where the grammar gets large. dis7 defines 175 record classes built
from three shapes a fuzzer should recognise:

- **Scalars** -- read one field at a time through `DataStream::DoRead`, which indexes
  the backing `std::vector` with `at()`, so an over-read throws `std::out_of_range`
  rather than corrupting memory.
- **Fixed arrays** -- `EntityMarking[11]`, `FastEntityStatePdu._marking[12]` and
  `_otherParameters[15]`, `AggregateMarking[31]` -- filled with constant-bounded
  loops, so the loop count is not attacker-controlled.
- **Count-driven variable records** -- `_numberOfArticulationParameters`,
  `VariableDatum`, and the like -- where a wire count drives how many sub-records are
  read. `VariableDatum::unmarshal` resizes a buffer to an attacker-supplied count
  before reading it.

That last shape is the interesting one: a count-driven loop is where a length-lie
bug lives in most binary grammars. In open-dis-cpp the sub-record reads are again
`at()`-guarded, so an oversized count lands as a `std::bad_alloc` or
`std::out_of_range` denial of service, not a controllable write.

## 4. The fuzz surface

The attacker-reachable surface is the unmarshal path, reached from the receive
socket. Two things shape how you fuzz it:

- **The dispatch lives in dis6, the bulk of the grammar in dis7.** dis7 has no
  bundled factory of its own, so to exercise the v7 decoders you have to mirror what
  an application dispatcher does: read the type byte, pick the concrete `*Pdu` class,
  and call its real `unmarshal()` on a correctly sized stream.
- **The library leans on exceptions for safety.** Scalar reads go through
  `std::vector::at()`; fixed arrays use constant loops; count-driven loops build
  vectors of `at()`-guarded sub-records. The generated unmarshal design is therefore
  DoS-leaning -- an uncaught `out_of_range` or `bad_alloc` -- rather than
  corruption-leaning. No dis7 unmarshal uses the unchecked `operator[]` or a raw
  buffer write (grep-clean, and confirmed by a fuzz run below).

So the realistic prize in the generated decoders is a denial of service from an
oversized count, and the memory-safety questions concentrate in the hand-written
dis6 entry helpers that sit above the generated unmarshals -- which is where the two
issues in the next section were.

## 5. Known vulnerabilities & bug classes

A fuzzing campaign at commit `d1288ac` (v1.2.0) found two read-only out-of-bounds
reads (CWE-125), both in the dis6 entry helpers, both low severity. They were
reported as hardening and **merged upstream in PR #120 on 2026-12-15** (no CVE, no
severity rating requested):

- **`PduFactory::createPdu(const char* data)`** took no length and decoded against a
  hardcoded `dataLength = 1500` (the MTU), copying 1500 bytes out of the caller's
  buffer regardless of the real datagram size; it also read `data[2]` unconditionally.
  On a datagram shorter than 1500 bytes this over-reads the buffer (AddressSanitizer:
  heap-buffer-overflow read). It is reachable only when an application calls
  `createPdu` directly; the library's own example uses `IncomingMessage::Process`,
  which passes the real size. The fix adds a `createPdu(const char* data, unsigned int
  length)` overload that uses the real length and returns `NULL` for `length < 3`,
  keeping the one-argument form as a documented, deprecated wrapper.
- **`IncomingMessage::Process`** guarded only `size < 1` before reading the type byte
  at index 2 through the unchecked `operator[]`, so a 1-or-2-byte datagram over-read
  one byte. The fix widens the guard to `size < PDU_TYPE_POSITION + 1` (i.e. require
  at least three bytes).

Both are read-only, with no write primitive and no demonstrated code execution. The
broader bug class to keep in mind is the count-driven denial of service in the
generated unmarshals (an oversized `VariableDatum` or `_numberOf*` count), and a
related length-versus-buffer concern tracked upstream in issue #92, which touches
`Pdu::unmarshal` rather than these entry helpers and is not closed by PR #120.

## 6. Building a test harness

Because dis7 ships no factory, a faithful harness has to be the dispatcher. The
approach that worked:

- Read the PDU type from the first body byte and `switch` to one of the concrete
  top-level dis7 `*Pdu` classes (generating that switch from the live headers keeps it
  honest as the class set changes), wrap the remaining input in a correctly sized
  `DataStream(body, body_len, BIG)`, and run the real `unmarshal()`.
- Swallow `std::exception`. The library raises `std::out_of_range` and
  `std::bad_alloc` by design on short or oversized input, so catching them means only
  a genuine ASan or UBSan memory/UB trip registers as a finding.
- Zero-pad the body to a couple of kilobytes so a read reaches the count-driven loops
  before the `at()` guard stops it early -- a real sender can send a long datagram, so
  this adds no unreachable state.
- Use `llvm-cov` region coverage, not branch coverage, to measure reach: a branchless
  unmarshal shows 0% branch coverage even when fully executed, which is an easy way to
  fool yourself about what you have tested.

A libFuzzer-plus-ASan-plus-UBSan run of that harness over the 64 top-level dis7 PDUs
(roughly 1.06M executions) produced zero crashes. Region coverage showed 107 of the
175 dis7 `unmarshal()` functions executed; the other 68 are generated classes with no
dis7 caller in this tree (the concrete leaf PDUs that would use them are not
implemented here), so every decoder a received v7 PDU can actually reach was
exercised. The clean negative is itself the result for the generated decoders.

## 7. Open-source implementations & tooling

- **Open-DIS** -- `open-dis/open-dis-cpp` (the subject here) plus `open-dis-java`,
  `open-dis-python`, and `open-dis-csharp`. Generated from a shared PDU description, so
  the same count-driven shapes recur across languages.
- **KDIS** -- an independent C++ DIS/RPR library, a useful second implementation for
  differential work.
- **Wireshark** -- ships a DIS dissector, handy for building a seed corpus from captured
  exercise traffic.

## 8. Spec references & sources

- IEEE Std 1278.1-2012 (DIS application protocols; the PDU formats) and 1278.1-1995 for
  the v6 tree; IEEE 1278.2 for the communication services.
- SISO enumeration documents for the entity-type and other enumerated field values.
- `open-dis/open-dis-cpp` source, and its `examples/main_receive.cpp` for the intended
  receive path.

## 9. Open questions / under-explored surface

- **The count-driven denial of service** -- an oversized `VariableDatum` or `_numberOf*`
  count raising `std::bad_alloc` / `std::out_of_range` -- is real but unrated here; its
  impact depends entirely on whether the consuming application catches those exceptions.
- **Upstream issue #92** (length-versus-buffer in `Pdu::unmarshal`) is a separate,
  still-open robustness question from the two entry-helper reads.
- **The 68 unimplemented dis7 classes** are dead in this tree today, but an application
  that implements one of the missing leaf PDUs would newly reach them -- worth re-running
  coverage against a fuller tree.
- **The sibling language ports and KDIS** were not fuzzed; the shared generation pattern
  suggests the same count-driven DoS shape is worth checking there.
