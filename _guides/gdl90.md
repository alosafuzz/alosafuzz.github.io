---
title: "A researcher's guide to GDL-90 (and wry/gdl90)"
protocols: ["GDL-90", "GDL90", "ADS-B", "EFB"]
vendor: ["cross"]
vendor_group: "GDL-90 (Garmin/FAA datalink)"
sector: ["aviation", "cross"]
transport: ["udp", "serial"]
project: fieldbusfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series, written for fuzzing and
vulnerability researchers. Defensive posture: wire format, fuzz surface, and the
known bug classes only; no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

GDL-90 is the data link that carries ADS-B traffic and weather from a receiver into the
glass. A portable or panel-mount ADS-B receiver (Stratux, SkyGuard, Garmin GDL, uAvionix
and similar) decodes the 978 MHz UAT and 1090 MHz feeds, then re-serializes them as GDL-90
messages and hands them to an electronic flight bag (ForeFlight, FltPlan Go, Avare and the
rest) or a panel display. The format is Garmin's GDL-90 Data Interface Specification
(560-1058-00 Rev A), published through the FAA, and it has become the common tongue between
receivers and apps regardless of brand.

The transport that matters for a researcher is the local link. Most portable receivers
broadcast GDL-90 over UDP port 4000 on their own Wi-Fi access point, and the tablet running
the EFB joins that network. Panel installs use RS-232 serial instead. Either way the link
is unauthenticated: there is no session, no handshake, no integrity beyond a CRC that the
sender computes. Anyone on the receiver's Wi-Fi, or anyone able to stand up a look-alike
access point, can send bytes that the EFB will parse as GDL-90. The realistic actor is a
rogue or spoofed uplink source on an adjacent link (`AV:A`), and the thing under attack is
the app's parser of the messages that source sends.

## 2. Framing & the message model

GDL-90 is a byte-stuffed frame format, close in shape to HDLC / PPP async framing.

| Field | Bytes | Notes |
|-------|-------|-------|
| Flag | 1 | `0x7E` opens and closes every message |
| Message ID | 1 | selects the message type (see section 3) |
| Message data | N | layout depends on the ID |
| FCS | 2 | CRC-16-CCITT over ID+data, stored low byte first |
| Flag | 1 | `0x7E` |

Two bytes are reserved and so must be escaped anywhere they appear inside a message:
`0x7E` (flag) and `0x7D` (control-escape). The sender replaces each with `0x7D` followed
by the original byte XOR `0x20`; the receiver reverses this while reading. There is no
explicit length field in a GDL-90 message. A message runs from one `0x7E` to the next, and
its length is whatever the gap between those two flags turns out to be after de-stuffing.
That property matters for the fuzz surface: the only thing bounding a message's decoded
size is the receiver's own buffer discipline, not a declared count on the wire.

The FCS is a CRC-16-CCITT (polynomial `0x1021`, table-driven) computed over the message ID
and data, not the flags and not the FCS itself. A receiver recomputes it and compares
against the two stored bytes. Note where that check sits in the pipeline, because it is
easy to assume it guards the parse: de-stuffing happens first, and the CRC is validated
only afterward on the already-decoded bytes.

## 3. The message types

`wry/gdl90` implements the standard set from the Rev A ICD:

| ID | Message | Direction |
|------|---------|-----------|
| `0x00` | Heartbeat | out |
| `0x02` | Initialization | in |
| `0x07` | Uplink Data | out |
| `0x09` | Height Above Terrain | in |
| `0x0A` | Ownship Report | out |
| `0x0B` | Ownship Geometric Altitude | out |
| `0x14` | Traffic Report | out |
| `0x1E` | Basic Report | out |
| `0x1F` | Long Report | out |

The large one is Uplink Data: a 3-byte time-of-reception plus a 432-byte payload that
carries the FIS-B weather and NOTAM product (RTCA DO-282). Traffic and Ownship reports are
27-byte position records (lat/lon as packed 24-bit values, altitude, velocity, an 8-byte
callsign, emitter category). An EFB typically sees a steady stream of Heartbeat, Ownship,
Traffic, and Uplink messages, several times a second, for the life of a flight.

## 4. The fuzz surface, mapped to wry/gdl90

The library is one translation unit (`src/gdl90-lib/src/gdl90.c`, C99, MIT) with a clean
layering, which makes the reachable code easy to enumerate:

- `GDL90Stream_process(stream, data, len)` is the entry point. It scans a received buffer
  for `0x7E` flags and, for each inter-flag span, decodes one message. This is where raw
  peer bytes arrive, so it is the root of the reachable code.
- `GDL90Message_init` de-stuffs one span into a fixed 512-byte buffer inside a
  stack-allocated `GDL90Message`. This is the de-stuffing step, and it ran unbounded until
  the fix in section 5.
- `GDL90CRC_isValid` runs next, on the decoded bytes.
- The per-message decoders (`GDL90Heartbeat_init`, `GDL90TrafficReport_init`,
  `GDL90UplinkData_init`, and the rest) each check `dataLength` against the minimum their
  layout needs before they read fixed offsets.

Because GDL-90 carries no length field, the "lying length" case that drives so many ICS
parser bugs shows up here in a stripped-down form: the attacker controls how far apart the
two flags are, and the decoder has to decide what to do when that distance runs past what any
real message could be. The ordering compounds it. The CRC is not a gate on the de-stuffing
step, so a span can overrun the decode buffer before the CRC is ever computed, and a valid
FCS is not required to reach the de-stuffer with a hostile length.

The per-message decoders are the opposite story. Each one is length-checked before it
reads, which is why the one memory-safety bug in this library lives in the shared
de-stuffing step and not in any single message type. That is a useful habit to carry to
the next frame-based parser: audit the shared framing and de-stuffing code first, because a
bug there is reachable from every message type at once.

## 5. The bug class, with CWE

GDL-90's own documented weakness is at the protocol level: it is unauthenticated, so a
spoofed uplink can inject false traffic or weather into an EFB. That is a property of the
link, independent of any implementation, and it was studied in prior work (see section 7).

At the implementation level, the one finding in `wry/gdl90` is a fixed-buffer overrun:

- **Stack buffer overflow in de-stuffing (CWE-787), fixed.** `GDL90Message_init` copied the
  de-stuffed bytes of a span into the 512-byte `GDL90Message.data` field one byte at a time,
  incrementing a counter, with no check that the counter stayed inside the buffer. A span
  whose de-stuffed length ran past about 514 bytes wrote past the end of the buffer. Because
  the `GDL90Message` is stack-allocated in `GDL90Stream_process`, this is an out-of-bounds
  write of attacker-controlled bytes on the stack. The demonstrated effect is memory
  corruption and a crash (loss of availability for the consuming app); I did not demonstrate
  control-flow impact, and the report claims the OOB write and the crash, not code
  execution. Conservative CVSS 3.1 over a local GDL-90 link:
  `AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = 6.5. Reported and fixed in
  [wry/gdl90 PR #5](https://github.com/wry/gdl90/pull/5) with a one-line bound on the
  de-stuffing loop. Found while fuzzing the stream parser.

If you are looking at a different GDL-90 implementation, this is the first thing to check:
the de-stuffer, and whether its decoded-length counter is bounded against the destination
buffer. A GDL-90 message has no length field to lean on, so a decoder that sizes its buffer
for the largest legal message without also enforcing that size at copy time has this bug.

## 6. Test harness

The harness drives the real stream parser the way an EFB would:

```c
// handlers must be non-NULL; they do nothing here
static void onMessage(GDL90Message *m, void *ctx) { (void)m; (void)ctx; }
static void onError(GDL90Message *m, GDL90StreamProcessingError e) { (void)m; (void)e; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    GDL90StreamConfig cfg;
    GDL90StreamConfig_init(&cfg, onMessage, onError);
    GDL90Stream stream;
    GDL90Stream_init(&stream, &cfg);
    GDL90Stream_process(&stream, data, (uint16_t)size);
    return 0;
}
```

Build it over the single translation unit with
`clang -fsanitize=fuzzer,address -I<include> harness.c gdl90.c`. Seed the corpus with any
captured or hand-built valid frame (a Heartbeat is seven data bytes plus framing). With
AddressSanitizer this reaches the de-stuffing overflow from a valid seed in under a minute,
which tells you the bug is not a deep-state artifact but something the mutator stumbles into
almost immediately. UBSan reports the same site as an out-of-bounds index on the 512-byte
array; the two agree on the write.

A note that saved me time: the message and error handlers both have to be non-NULL for
`GDL90Stream_process` to do anything, so a harness with NULL handlers silently parses
nothing and looks clean. Wire up no-op handlers, not NULL.

## 7. Further reading

- GDL-90 Data Interface Specification, 560-1058-00 Rev A (Garmin, via the FAA):
  the authoritative wire format, message layouts, and the CRC definition.
- RTCA DO-282 for the UAT payload carried inside Uplink, Basic, and Long reports.
- Turtiainen and Costin, "GDL90fuzz: Fuzzing GDL-90 Data Interface Specification Within
  Aviation Software and Avionics Devices," IEEE Access, 2022. This fuzzed GDL-90 decoders
  across several EFB apps and devices. It did not cover `wry/gdl90`; the protocol has been
  looked at, this particular library had not been.
- [wry/gdl90](https://github.com/wry/gdl90) (MIT): the library this guide maps to, and
  [PR #5](https://github.com/wry/gdl90/pull/5) for the fixed overflow.
- The fieldbusfuzzer harness that found it drives `GDL90Stream_process` directly, as above.
</content>
</invoke>
