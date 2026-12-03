---
title: "Fuzzing Rust ICS protocol stacks: reaching the unsafe island"
date: 2026-12-03
project: fieldbusfuzzer
published: true
summary: "Rust is taking over the industrial-protocol libraries that used to be C, and the fuzzing method has to change with it. A memory-safe language moves most of the yield to availability, the way Java does, but Rust keeps a deliberate escape hatch: the unsafe block, and the derive macros that generate pointer reads behind a safe trait. That is where corruption still lives. This is the method for a Rust ICS fuzzing lane under cargo-fuzz and the address sanitizer, the in-crate trick that lets you fuzz a library's private decoders without forking it, and a worked pass over a pure-Rust EtherCAT stack whose wire decoders held up across a hundred million executions."
---

*Defensive security research. This writeup describes a fuzzing methodology on
unmodified open-source software. It contains no exploit, no trigger bytes, and no
denial-of-service code. The worked example is
[ethercrab](https://github.com/ethercrab-rs/ethercrab) (MIT OR Apache-2.0), fuzzed
locally with only harness-side, build-gated additions that change nothing in a normal
build.*

A growing share of the industrial-protocol code I look at is no longer C. EtherCAT,
Modbus, OPC UA, EtherNet/IP, PROFINET: each now has at least one pure-Rust stack under
active development, and some of them are heading for production controllers. That is
good news for the devices. It also changes what a fuzzing campaign is for, in the same
way the Java lane did, with one difference that matters.

## Rust changes the target, but keeps a door open

In safe Rust the C bug classes do not reach the attacker. An index past the end of a
slice panics instead of reading out of bounds. An arithmetic overflow panics in a
debug build instead of wrapping into a bad length. There is no uninitialized read and
no use-after-free the borrow checker did not already reject. So, as in Java, the attack
class narrows toward availability:

- a panic on a malformed field, from an unchecked slice index, an `unwrap` on a parse
  that can fail, or an overflow in length arithmetic, which ends whatever task owns the
  parse
- a non-progress loop on a crafted field, which becomes a hang
- an unbounded allocation driven by a wire length or count field

The difference from Java is the escape hatch. Rust lets a library opt out of the safety
guarantees inside an `unsafe` block, and high-performance protocol code uses it: a
zero-copy decoder that reads an integer straight out of the received buffer with
`core::ptr::read_unaligned`, a frame that is handed around as a raw pointer and length
to avoid a copy, a `NonNull` built with `new_unchecked`. Inside those blocks the C
corruption class is back. A length field that the surrounding safe code failed to check
before an `unsafe` pointer read is an out-of-bounds read again, and the address
sanitizer will catch it exactly as it would in C.

So a Rust ICS fuzzing lane has two jobs at once. Find the availability bug anywhere in
the parse, and find the memory-safety bug in the `unsafe` islands. The second is the one
worth the trouble, because it is the one safe Rust was supposed to have removed, and the
one a casual audit assumes is gone.

## The method, briefly

Tooling is `cargo-fuzz`, which wraps libFuzzer, on a nightly toolchain with
`-Zsanitizer=address`. Debug assertions stay on, so an arithmetic overflow aborts
instead of wrapping. Hangs are caught with `-timeout`, allocation blow-ups with an RSS
limit. The address sanitizer is what makes the `unsafe`-island hunt real: a pointer read
one byte past a received frame is a clean ASan report, not a silent success that happens
to land on mapped memory.

A novelty gate comes before any harness, the same as every other lane. Does the crate
ship its own `fuzz/` targets, is it on OSS-Fuzz, does it have a RUSTSEC advisory on the
decode path, and does the commit history on the parser show an audit in flight I would
only be duplicating. A crate that fails the gate does not get a harness.

## The in-crate trick: fuzzing private decoders without a fork

The practical obstacle with a well-structured Rust library is that the interesting
decoders are not public. A protocol crate exposes a high-level client and keeps its wire
types `pub(crate)`: the PDU header, the frame header, the flags word, the mailbox and
sub-protocol headers. Those are exactly the types you want to drive directly, one
decoder per input, and from an external `fuzz/` crate you cannot name them.

The clean way through is a build-gated window into the crate, not a fork of it.
`cargo-fuzz` sets a `fuzzing` cfg flag on the whole build, so a small module guarded by
it is present only when fuzzing and absent from every normal build:

    #[cfg(fuzzing)]
    pub mod __fuzz {
        pub use crate::wire::PduHeader;
        pub use crate::wire::FrameHeader;
        // ... the other pub(crate) decoders
    }

Re-exporting a `pub(crate)` type needs the modules on the path to be reachable too, so a
few `mod foo;` become `pub mod foo;` under the same reasoning: visible to the fuzz build,
unchanged in a normal build. The whole diff is harness-only and gated, so it has zero
effect on what the library compiles to for its real users, and it stays a small patch you
can regenerate rather than a maintained fork. That property is what lets you fuzz the
real internal code instead of a copy that has already drifted.

With the window open, one fuzz target routes a selector byte to one decoder and calls
its `unpack_from_slice` on the rest of the input. libFuzzer's coverage feedback then
explores all of them in one campaign.

## Worked example: ethercrab, a pure-Rust EtherCAT MainDevice

[ethercrab](https://github.com/ethercrab-rs/ethercrab) is an async-first EtherCAT
MainDevice in pure Rust, `no_std`-capable, under active development in late 2026, with no
prior public fuzzing and no decode-path advisory. EtherCAT itself already has a
[protocol guide]({{ '/guides/ethercat/' | relative_url }}) and a
[SOEM writeup]({{ '/writeups/fuzzing-ethercat-four-cves-in-soem/' | relative_url }}) on
this site from the C side; this is the same protocol on a very different stack.

ethercrab decodes the wire with a derive macro. A `#[derive(EtherCrabWireRead)]` on a
wire struct generates an `unpack_from_slice` that reads each field out of the byte slice,
and for the fixed-width fields it does so with `unsafe { core::ptr::read_unaligned }`.
That is the island. If the generated code reads a field before it has checked that the
slice is long enough, a short frame is an out-of-bounds read.

The decode target routed a selector byte across fifteen of these decoders: the PDU header
and flags, the EtherCAT frame header, the mailbox header, the CoE headers, the SDO
request and response bodies, the object-dictionary list response, and the status and FMMU
registers. It ran for about 100.6 million executions under the address sanitizer,
coverage saturated, with no crash, no sanitizer report, no overflow abort, and no hang.

The reason it held up is worth stating, because it is the good-practice pattern the way
the SNMP4J length check was in the Java lane. The derive-generated code checks the slice
length before each `unsafe` read; the `read_unaligned` only runs once the bytes are known
to be there. The `unsafe` is a performance choice for the unaligned read, not a skipped
bounds check. A derive macro is the right place to get this right exactly once and have
every wire struct inherit it, and ethercrab does.

Verdict, scoped to what was tested: the ethercrab wire-decode layer bounds every field
against the input before its unsafe read, and held up across a hundred million executions
under ASan.

## Reaching the deeper path

The decode layer is the easy half. The harder target in any zero-copy stack is the
received-frame path: the point where bytes that arrived on the wire are parsed in place
through raw pointers rather than a freshly validated slice. In ethercrab that path is
reached only by driving a real receive cycle, allocating a frame in the pre-allocated
storage, marking it in flight, and feeding a crafted Ethernet frame back through the
receive entry so the parser walks the in-place buffer. The same `cfg(fuzzing)` window
makes that reachable in-process: a small harness-only helper stands up the storage and
runs one receive cycle per input.

Standing that path up, and confirming the harness actually reaches the in-place parse
rather than bouncing off an early framing check, is most of the work. The results on that
deeper path are a separate question and are not reported here. The point for this writeup
is the method that reaches it.

## The limits of this pass

The decode-layer result is a strong first pass, not a proof. Coverage-guided fuzzing is
blind to a bug that hides behind a specific value on an edge it has already covered, so a
per-type seed corpus with degenerate length and count fields, checked for degenerate-path
coverage, would move this from a strong negative to a near-exhaustive one. The address
sanitizer covers the out-of-bounds and use-after-free classes; the memory sanitizer,
which catches reads of uninitialized memory, is a separate nightly run worth doing on the
`unsafe` reads specifically.

The reusable part is the method. A Rust ICS stack is not safe just because it is Rust.
The parse is memory-safe exactly up to the first `unsafe` block, and the derive macros
that make zero-copy decoding ergonomic are generating those blocks for you, out of sight.
Point the address sanitizer at them, open an in-crate window so you are fuzzing the real
private decoders and not a drifted copy, and the campaign tells you whether the bounds
check in front of each unsafe read is actually there. When it is, that is a result worth
writing down. When it is not, the sanitizer will say so on the first short frame.
