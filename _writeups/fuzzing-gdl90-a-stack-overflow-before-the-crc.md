---
title: "Fuzzing a GDL-90 parser: a stack overflow the CRC never gets to check"
date: 2026-12-08
project: fieldbusfuzzer
published: true
summary: "A libFuzzer run over wry/gdl90, a small C parser for the GDL-90 ADS-B/EFB data link, found a stack buffer overflow in the byte de-stuffing step within a minute of a valid seed. The overflow happens before the message CRC is validated, so the protocol's own integrity check gives no protection against it. One bounded loop fixes it, and it is now merged."
---

*Defensive security research. This writeup describes a fuzzing methodology and a
memory-safety bug that is now fixed upstream; it contains no exploit. The target is
unmodified open-source software, [wry/gdl90](https://github.com/wry/gdl90), MIT.*

---

## The target, and why an EFB link is adjacent

GDL-90 is the format a portable ADS-B receiver speaks to the tablet in the cockpit. A
Stratux or SkyGuard or Garmin box decodes the 978 and 1090 MHz feeds, re-serializes the
traffic and weather as GDL-90 messages, and broadcasts them over UDP port 4000 on its own
Wi-Fi. The electronic flight bag app joins that network and parses the stream. Panel
installs use serial instead, but the shape is the same: an unauthenticated link, no
session, no handshake, and a sender that anyone on the receiver's Wi-Fi, or anyone running
a look-alike access point, can impersonate.

So the threat model is a rogue uplink source on an adjacent link, and the thing under
attack is the app's parser. [wry/gdl90](https://github.com/wry/gdl90) is a compact MIT-
licensed C implementation of that parser, one translation unit, the kind of library a small
EFB or a hobby ADS-B display would drop in. It had no shipped fuzzer and no prior advisories.

GDL-90 itself has been fuzzed before. Turtiainen and Costin's GDL90fuzz work (IEEE Access,
2022) put several EFB apps and devices through a GDL-90 fuzzer. That study did not include
this library, so the protocol was not virgin ground, but this implementation of it was.

## Method: libFuzzer over the real stream parser

The library's entry point is `GDL90Stream_process(stream, data, len)`, which takes a raw
received buffer and walks it for messages. I harnessed that directly, with no-op message
and error handlers, and built the single translation unit under
`clang -fsanitize=fuzzer,address`. The one setup detail worth stating is that both handlers
have to be non-NULL or the parser does nothing and a run looks deceptively clean, so the
harness wires up empty handlers rather than passing NULL.

Seeded with a single valid frame, libFuzzer tripped AddressSanitizer in under a minute. I
re-ran the same input against a UBSan build, which flagged the same site as an index past
the end of a 512-byte array. The two sanitizers agree on the write, and I kept the minimized
triggering input bound to the unpatched commit so the result is reproducible.

## The bug: an unbounded de-stuffing copy into a fixed stack buffer

A GDL-90 message is a span of bytes between two `0x7E` flag bytes, byte-stuffed so that the
reserved `0x7E` and `0x7D` values can appear in the payload. Decoding reverses the stuffing.
In `wry/gdl90` that happens in `GDL90Message_init`, which copies the de-stuffed bytes into
the 512-byte `data` field of a `GDL90Message`:

```c
for (uint16_t j = 1; j < dataLength-1; j++) {
    uint8_t b = data[j] == GDL90_ESCAPEBYTE ? data[++j] ^ 0x20 : data[j];
    self->data[self->dataLength++] = b;   // no check that dataLength < sizeof(self->data)
}
```

The loop writes one byte per step and increments `self->dataLength`, but nothing stops that
counter at 512. The buffer was sized for the largest legal message, an Uplink Data frame,
but GDL-90 has no length field on the wire. A message is as long as the gap between its two
flags, and that gap is set by whoever sent the bytes. Make the gap run past about 514 bytes
and the copy writes past the end of the array.

The `GDL90Message` is stack-allocated in `GDL90Stream_process`, one per span:

```c
GDL90Message gdl90Message = {0};
GDL90Message_init(&gdl90Message, &data[curMessageOffset], curMessageLength);
```

so the overrun is a write of attacker-controlled bytes onto the stack, past the message
object. The demonstrated effect is memory corruption caught as a stack-buffer-overflow and
a crash. Whether it reaches beyond a crash to control flow depends on the compiler, the
stack layout, and the mitigations in the consuming build, and I did not demonstrate that; I
am claiming the out-of-bounds write and the denial of service, not code execution. Scored
conservatively over a local GDL-90 link, that is
`AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`, a CVSS 3.1 of 6.5.

## The CRC cannot catch it

GDL-90 carries a CRC-16-CCITT in each message, and it would be natural to assume that a
parser checks it before trusting a frame. This one does check it, in `GDL90CRC_isValid`. The
problem is the order. `GDL90Stream_process` calls `GDL90Message_init` to de-stuff the span
first, and only validates the CRC afterward, on the bytes that de-stuffing produced:

```c
GDL90Message_init(&gdl90Message, &data[curMessageOffset], curMessageLength);  // overflow here
...
GDL90CRC_isValid(&self->crc, gdl90Message.data, gdl90Message.dataLength);      // too late
```

The overflow is in the first call. The CRC never gets a say, because the write has already
happened by the time the check runs. An attacker does not need a valid checksum to reach the
bug; the de-stuffer processes the span regardless. This is the part I would flag for anyone
auditing a similar frame parser. A checksum only protects the code that runs after it, and a
de-stuffing step that runs before the checksum is exactly as exposed as if no checksum
existed.

The per-message decoders, by contrast, were fine. Each one checks its `dataLength` against
the layout it expects before reading, so the single memory-safety bug lives in the shared
de-stuffing code that every message type passes through, not in any one message. After the
fix I re-ran the campaign against the patched tree from the crash corpus, about 71 million
executions across ASan, UBSan, and MSan, with no further findings. The bound closed the one
site, and there was no sibling hiding behind it.

## The fix: one bounded loop

The fix is to stop the copy at the buffer size:

```diff
-    for (uint16_t j = 1; j < dataLength-1; j++)
+    for (uint16_t j = 1; j < dataLength-1 && self->dataLength < (uint16_t)sizeof(self->data); j++)
```

With the bound, the de-stuffer stops at 512 bytes and the over-long span no longer overruns.
A legitimate GDL-90 message never approaches that size, and an over-long one now fails the
subsequent CRC check and is dropped, so nothing malformed reaches a decoder.

## Disclosure

The repository had no private reporting channel: no security policy, no GitHub private
vulnerability reporting enabled, a single maintainer, MIT. It does take pull requests, so I
reported the bug the way the project already works, as a pull request that carries both the
fix and the write-up in its body. [PR #5](https://github.com/wry/gdl90/pull/5) is the whole
disclosure, and it is merged.

I did not request a CVE for this. It is a small single-maintainer project, and the point was
to get it fixed and help secure the library, not to attach a number to it. A merged fix does
that. If the maintainer had gone quiet I would have escalated to a coordinator, but the PR
landed and that made the question moot.

## What I'd take away

A protocol with no length field pushes the whole burden of bounding onto the implementation,
and GDL-90 is one of those. The buffer here was sized for the largest legal message, which is
the easy mistake to make: sizing a buffer correctly is not the same as enforcing that size at
the point of the copy. The ordering is worth remembering too. The CRC in this parser was real
and correct, and it still caught nothing, because the vulnerable step ran ahead of it. When
you map a parser's reachable code, track where each check sits relative to the writes it is
meant to guard, not just whether the check is present.
</content>
