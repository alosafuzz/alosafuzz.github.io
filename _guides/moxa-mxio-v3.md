---
title: "A Researcher's Guide to the Moxa MXIO_V3 Agent Protocol (ioLogik 2500)"
protocols: ["MXIO_V3"]
vendor: ["moxa"]
vendor_group: "Moxa"
sector: ["cross"]
transport: ["mxio-tcp"]
project: icsfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series -- written for fuzzing and
vulnerability researchers. Defensive posture: this documents the wire format,
the fuzz surface, and published bug classes so researchers can build their own
test harnesses. It contains no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

The Moxa ioLogik 2500 series is a family of Ethernet / cellular (GPRS / HSPA /
Wi-Fi) remote I/O RTUs used in distributed monitoring -- utilities, remote
pumping and metering stations, and similar outstation roles. Alongside the
device's Modbus and web interfaces, it exposes a proprietary agent protocol that
Moxa's own SDK calls **MXIO_V3**, served on **TCP 10124**.

MXIO_V3 is what Moxa's `MXIO_V3_2500` client library speaks to the device:
connect, authenticate, and then read and write I/O and configuration. The
protocol is not publicly documented, but the vendor ships a native SDK
(`libmxio_2500_x64.so` plus the header `MXIO_V3_2500.h`), which is enough to
recover the framing by observation (section 6).

The access-control note: the ioLogik 2500 uses the documented default credential
`admin` / `moxa` on this agent. Moxa treats that as a user-changeable documented
default rather than a vulnerability (a 2026 report covering it was closed
won't-fix on those grounds). For a researcher the point is the attacker model:
on a device left at defaults, reaching TCP 10124 is reaching an authenticated
session.

## 2. Session & transport model

MXIO_V3 is connection-oriented over TCP 10124. The observed sequence:

```
Client -> Device (TCP 10124):  SendClientTypeToDevice handshake  (sent immediately, before login)
Client <- Device:              handshake ACK
Client -> Device:              VerifyUserNamePwd (credential frame)
...                            I/O and configuration operations
```

The client sends its handshake frame the instant the socket opens, before any
credential. It then waits for the device's ACK and validates it before sending
the credential frame -- so the device-side ACK is a gate the client enforces,
not just a formality (this matters in section 6).

Every frame, in both directions, is integrity-checked with a trailing CRC
(section 3). A frame whose CRC does not verify is rejected before its body is
acted on.

## 3. Wire format

The framing was recovered by driving the vendor SDK against a capturing listener
(section 6), which corrected an earlier static-analysis guess. The confirmed
structure:

**Frame = `[message] + CRC16-LE(message)`.** The trailer is a standard **Modbus
RTU CRC-16 computed over the entire message**, appended as the last two bytes in
little-endian order. It is not at a fixed offset and it does not cover only a
prefix of the message -- it covers the whole variable-length body and trails it.
This was confirmed in both directions: a listener that recomputed the client's
CRC matched it exactly.

**Captured handshake frame (`SendClientTypeToDevice`, 15 bytes):**

```
44 41 43 3f  00 01  07 00  00 00  8c 77  01  | f5 ce
"DAC?"       ....   ....   TID    ....  type | CRC16-LE(bytes 0..12)
```

| Offset | Len | Field | Notes |
|---|---|---|---|
| 0 | 4 | Magic | ASCII `DAC?` |
| 4 | 2 | (unpinned) | `00 01` |
| 6 | 2 | (unpinned) | `07 00` |
| 8 | 2 | TID | transaction id, `00 00` on first frame |
| 10 | 2 | (unpinned) | `8c 77` |
| 12 | 1 | Client type / opcode | `0x01`, consistent with `SendClientTypeToDevice(uchar)` |
| 13 | 2 | CRC | Modbus CRC-16 over bytes 0..12, little-endian (`f5 ce` = CRC `0xCEF5`) |

Field semantics beyond the magic, TID, and the opcode byte are not all pinned
from the client alone; they are stable in the capture but their meaning is not
confirmed. The credential frame that follows carries the username and password
XOR-obfuscated with `0xAA` (per the SDK decompile), fed into the
`MXRTU_VerifyUserNamePwd` path.

## 4. The fuzz surface

MXIO_V3 is a good structured-generator target because it is a compact binary
frame with a single integrity gate in front of an opcode dispatcher. The
productive mutation points:

- **The CRC validation path.** Send bad, edge, and absent CRCs -- `0x0000`,
  `0xFFFF`, byte-swapped, off-by-one, and truncated-trailer -- to exercise the
  validator itself and its handling of a frame that fails the check.
- **Opcode dispatch.** With a correct CRC, sweep the client-type / opcode byte
  across `0x00..0xFF` to map which values the device dispatches and which it
  rejects.
- **Message-length handling.** Overlong and short bodies with a recomputed valid
  CRC, so the length logic -- not the CRC gate -- is what the device must handle.
- **TID and the unpinned fields.** Extremes on the transaction id and the
  not-yet-understood 2-byte fields, to see which the device validates.

The CRC gate is the key harness consideration. A naive bit-flipping fuzzer
mostly produces CRC-failures and never reaches the parser. The effective
approach is two-pronged: for message-mutating categories, **recompute a valid
trailing CRC after each mutation** so the body reaches the dispatcher; and run a
**separate category that deliberately sends bad / edge CRCs** to test the
validation path on purpose.

The icsFuzzer `mxio` module implements exactly this: 299 cases across five
categories -- `mxio_opcode_sweep` (`0x00..0xFF`, all valid-CRC), `boundary`
(TID / field extremes and overlong body, all valid-CRC, plus truncation),
`mxio_crc` (the deliberate bad-CRC category), `binary_corruption` (raw bit-flips
that land as CRC rejects and framing tests), and `sequence`.

## 5. Known vulnerabilities & bug classes

- **Documented default credential (`admin` / `moxa`).** On a device left at the
  factory default, the agent on 10124 is an authenticated interface to anyone
  who can reach it. Moxa classifies this as a user-changeable documented default
  rather than a defect, so the mitigation is operational: change the credential
  and restrict reachability.
- **No transport protection on 10124.** The agent protocol carries the
  credential frame (username/password XOR-`0xAA`, a reversible obfuscation, not
  encryption) over plain TCP. Anyone who can observe the segment can recover it;
  this is a cleartext-transmission exposure (CWE-319 class) absent a VPN or
  network isolation.
- **Parser surface behind the CRC gate (under-explored).** The opcode dispatcher
  and the length handling are the natural place to look for memory-safety issues.
  Published work here is essentially absent, which is the reason for a harness.

The honest ceiling without live hardware is the framing and the access-control
observations above; memory-safety claims need a crashing input against a real
device.

## 6. Building a test harness

The reusable technique that recovered this protocol, with no device and no
emulation, is worth stating because it generalises to any vendor that ships a
native client library:

- **Drive the vendor SDK against a listener you control.** Compile a small
  harness that calls the SDK's own API (`CreateMXIO_2500()` -> `MXIO_Init()` ->
  fill `MX_ACCOUNT_DATA{admin, moxa}` -> `MXIO_Connect("127.0.0.1", 10124, ...)`)
  and point it at a local Python TCP listener on 10124 that logs every frame and
  replies with crafted bytes. The client emits real, correctly-framed traffic,
  giving ground truth that static analysis alone could not (it is how the CRC
  layout above was corrected).

For the structured generator itself, as in the icsFuzzer `mxio` module:

- **Seed** from the captured 15-byte handshake frame in section 3.
- **Recompute the trailing CRC-16** after each body mutation (except in the
  dedicated bad-CRC category), so mutated bodies reach the dispatcher.
- **Calibrate against a software responder** first -- valid frame -> ACK,
  unsupported opcode -> error, bad CRC / short -> close -- and assert zero crash
  indicators on the full corpus before touching a device. The module holds at
  zero false positives.
- **Use a liveness heuristic:** a single timeout or reset is the normal refusal,
  not a crash; treat it as a crash only when a reconnect and a canonical frame
  also fail.

**Documented gap:** the device-side handshake ACK was not recoverable from the
client cleanly -- the client validates the ACK and refused every crafted reply
(its return code cycled as the ACK content changed, proving it parses the ACK),
and the send/recv implementations sit behind PLT thunks in the `.so`. A fully
standalone login replay therefore needs one packet capture against a live
ioLogik 2500, or resolving the device-side recv path. The alternative is to
link the vendor SDK (which performs the handshake itself) and call
`MXIO_Connect` directly, which is viable for a connectivity / default-credential
check. All current harness calibration is against a software responder.

## 7. Open-source implementations & tooling

- **Moxa `MXIO_V3_2500` SDK** -- `libmxio_2500_x64.so` and the header
  `MXIO_V3_2500.h`. The SDK is the authoritative reference for the API surface
  (`MXIO_Connect`, `MXRTU_VerifyUserNamePwd`, and the I/O calls) and the source
  of the native-client-capture technique above.
- A standard Modbus RTU CRC-16 routine is all that is needed to validate and
  regenerate the frame trailer.

## 8. Spec references & sources

- Moxa ioLogik 2500 series documentation and the `MXIO_V3_2500` client SDK
  (`libmxio_2500_x64.so`, `MXIO_V3_2500.h`).
- The Modbus-over-serial-line specification, for the CRC-16 definition used as
  the frame trailer.

## 9. Open questions / under-explored surface

- **The device-side handshake ACK.** The exact ACK the device returns is not
  recovered; it is the one piece needed for a fully standalone (non-SDK) client.
- **The credential (VerifyUserNamePwd) frame.** The login frame's full field
  layout, beyond the XOR-`0xAA` obfuscation of the username and password, is not
  mapped.
- **Field semantics beyond magic / TID / opcode.** Several 2-byte header fields
  are stable in captures but their meaning is unconfirmed.
- **The wider opcode set.** Only the client-type handshake is characterised; the
  I/O read/write and configuration opcodes the SDK can issue are not yet mapped
  on the wire.
- **Live-hardware behaviour.** Harness calibration is against a software
  responder; real-device behaviour under the CRC and opcode categories is
  unverified.
