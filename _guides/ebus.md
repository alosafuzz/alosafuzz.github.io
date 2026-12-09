---
title: "A researcher's guide to eBUS (and ebusd)"
protocols: ["eBUS", "EBUS"]
vendor: ["cross"]
vendor_group: "eBUS (heating/HVAC)"
sector: ["building-automation", "cross"]
transport: ["ebus-serial", "tcp"]
project: fieldbusfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series, written for fuzzing and
vulnerability researchers. Defensive posture: wire format, fuzz surface, and the
known bug classes only; no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

eBUS is the serial bus that heating and HVAC equipment speaks internally. A gas boiler, heat
pump, solar controller or room thermostat from Vaillant, Wolf, Kromschroeder, Bosch and many
other brands carries an eBUS link between its components, and that same link is where a
monitoring host attaches to read sensors and write setpoints. It is a two-wire, half-duplex,
master-slave bus running at roughly 2400 baud, with master-master arbitration so several
controllers can share one pair of wires.

The piece a researcher usually meets is [ebusd](https://github.com/john30/ebusd) (john30,
GPL-3.0, C++), the daemon that attaches to the bus through a USB or network adapter, decodes
the raw telegrams against a library of CSV message definitions, and re-exposes everything as
a line-based TCP command interface (`ebusctl`, 8888 by default), an HTTP/JSON endpoint, and
MQTT. So there are two different things to parse in front of you. One is the eBUS wire itself:
binary telegrams that any device on the two-wire bus can send, which ebusd parses. The other
is the daemon's network side: the command strings and JSON that a host on the LAN sends to
port 8888 or over MQTT. This guide is about the first one, the eBUS telegram parse, because
that is the binary length-and-offset parse the fuzzer cares about.

The realistic actor on the wire is a device on the eBUS itself, a compromised or spoofed
master, so the eBUS-side reach is physical/adjacent rather than routable (`AV:A` at most, often
narrower). The daemon's TCP and MQTT interfaces are a separate, more network-exposed path
with their own authentication story, worth a look but not the subject here.

## 2. Framing & the message model

An eBUS telegram is a short byte sequence with a one-byte CRC. The master part looks like
this:

| Field | Bytes | Notes |
|-------|-------|-------|
| QQ | 1 | source address (a master) |
| ZZ | 1 | destination address (master, slave, or broadcast `0xFE`) |
| PB | 1 | primary command byte (service class) |
| SB | 1 | secondary command byte (service within the class) |
| NN | 1 | number of data bytes that follow |
| data | NN | the command payload |
| CRC | 1 | CRC-8 over the telegram |

So the data-length byte `NN` sits at offset 4 and the data begins at offset 5. A slave
response omits the four header bytes: it is `NN`, then `NN` data bytes, then its own CRC,
with data starting at offset 1.

Three symbols are reserved and never appear as ordinary data. `0xAA` is SYN, the idle and
arbitration symbol; seeing it mid-telegram means the sender timed out. `0xA9` is the escape:
`0xA9 0x00` stands for a literal `0xA9`, and `0xA9 0x01` stands for a literal `0xAA`, so the
two reserved values can still be carried as data. The CRC is a CRC-8 with polynomial `0x9b`
(x^8 + x^7 + x^4 + x^3 + x + 1), table-driven, and it is computed over the escaped byte
stream (the escape sequence is folded into the CRC as the `0xA9`/`0x00`-or-`0x01` pair, not
the unescaped value).

The message class depends on the destination. A telegram to the broadcast address `0xFE`
carries data one way with no acknowledgement. A telegram to a master address expects a single
`ACK` (`0x00`) or `NAK` (`0xFF`) back. A telegram to a slave address expects an `ACK` and
then the slave's response telegram, which the master in turn acknowledges. ebusd models this
as a receive state machine (`bs_recvCmd` to `bs_recvCmdCrc` to `bs_recvCmdAck`, then for a
slave exchange `bs_recvRes` to `bs_recvResCrc` and so on), assembling a `MasterSymbolString`
and, where relevant, a `SlaveSymbolString` as the bytes arrive.

## 3. The command space

`PB`/`SB` select a service, and the `NN` data bytes carry its arguments; the meaning is
vendor- and device-specific, which is exactly why ebusd ships a large library of CSV
definitions rather than hard-coding layouts. A few command classes recur across
installations:

| PB SB | Service | Notes |
|-------|---------|-------|
| `07 04` | identification | device type, SW/HW version, often used for scanning |
| `07 00` | date/time | broadcast time sync on many systems |
| `B5 ..` | vendor data (e.g. Vaillant `b5xx`) | the rich, device-specific payloads |
| `05 03` | error/status | varies by device |

For a researcher the important point is not the catalogue but the shape: every service is a
`PB SB` selector followed by a variable count of data bytes whose interpretation is driven by
a definition the daemon loaded. The decoding of those data bytes against a definition, number
and string and datetime fields packed at declared offsets and lengths, is the second layer of
parse after the framing, and it is where a length or offset handled carelessly would bite.

## 4. The fuzz surface, mapped to ebusd

ebusd's eBUS-side decode lives in `src/lib/ebus/`, and it is worth mapping before you point a
fuzzer at it, because the design turns out to close most of the obvious class:

- The byte accessor is bounds-safe. `SymbolString::dataAt(i)` range-checks the index and
  returns `SYN` (effectively zero) past the end rather than reading out of bounds, and the
  write-side `operator[]` resizes. The datatype decoders (`StringDataType`,
  `NumberDataType::readSymbols`, `DateTimeDataType` in `datatype.cpp`/`data.cpp`) read their
  bytes through `dataAt`, so a short or truncated telegram cannot run them off the end of the
  buffer; they read a default-zero instead. A third-party fork once shipped a "bounds check
  for variable length datatypes" patch, which reads like a memory-safety fix but is really a
  correctness one: it stops a decoder from treating trailing zero-padding as real data. The
  accessor is why ebusd resists the out-of-bounds read class that this kind of TLV decoder
  usually carries.
- The escape and CRC handling (`SymbolString::push`, `calcCrc`) rejects a malformed escape
  sequence with `RESULT_ERR_ESC` rather than mis-decoding it, and the state machine only
  advances a telegram once it is complete and its CRC matches.
- The receive state machine in `protocol_direct.cpp` is the root of the reachable eBUS-side
  code: it is what consumes bytes from the adapter and builds the symbol strings the decoders
  read.

Given the accessor safety, the productive fuzz target is not "will a short telegram over-read"
(it will not) but the logic around declared lengths and counts: the answer/responder path, the
message-definition matching, and any place a count drives an index or a shift rather than a
bounds-checked read.

## 5. The bug class, with CWE

At the protocol level, eBUS has no authentication or integrity beyond the CRC, so any device
on the two-wire bus can send a telegram that ebusd will parse and act on. That is a property
of the bus, not of any implementation, and it bounds the attacker to someone with physical or
adjacent access to the eBUS wiring.

At the implementation level, ebusd is corruption-resistant by design (section 4), and the one
documented defect in the telegram path is a shift, not an overflow:

- **Negative shift in the answer-key builder (CWE-758, functional).**
  `DirectProtocolHandler::createAnswerKey` packs a telegram's ID bytes into a 64-bit lookup
  key with `key |= (uint64_t)id[pos] << (8 * exp--)` starting at `exp = 3`. The
  responder-mode path `getAnswer()` calls it with the telegram's full `NN` data-length byte as
  the count, and unlike `setAnswer()` (which rejects an ID longer than four bytes) it does not
  cap that count. A telegram whose `NN` exceeds four drives `exp` negative, so the shift
  amount goes negative, which is undefined behaviour. In practice it is benign: on a
  mainstream architecture the shift count is masked, the data bytes stay in bounds (the frame
  is complete by the time this runs), and the visible effect is a wrong lookup key, meaning
  the answer never matches, so this shows up as a functional bug rather than a crash or a
  memory-safety issue. It only triggers in answer/responder mode, a non-default configuration
  used to emulate a device on the bus. It is public: ebusd issue
  [#1832](https://github.com/john30/ebusd/issues/1832) reports it as "answer never matches
  requests with more than 4 data bytes," and pull request
  [#1805](https://github.com/john30/ebusd/pull/1805) proposes the fix (clamp the lookup to
  four ID bytes while keeping the longest-prefix match). No CVE; treat it as the hardening
  note it is.

The transferable lesson is in section 4, not this bug. On a telegram parser of this shape,
read the byte accessor first. If it range-checks and returns a default past the end, the
length-lie over-read class that drives so many ICS parser findings is largely closed before
you start, and your time is better spent on the count-driven arithmetic (keys, shifts, loop
bounds) and the logic layers above the accessor.

## 6. Test harness

The decode worth driving is the datatype layer reading a telegram through the bounds-safe
accessor, plus the answer-key path for the known shift. A minimal in-process harness builds a
`MasterSymbolString` from the fuzzer's bytes and runs a decode over it:

```cpp
// pseudo-harness: feed raw bytes as an eBUS master telegram and decode it
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 5) return 0;                 // QQ ZZ PB SB NN minimum
    MasterSymbolString master;
    // push the bytes through the escape-aware accumulator, as the
    // receive state machine would from the adapter
    for (size_t i = 0; i < size; i++) master.push(data[i], true /*isCommand*/);
    if (!master.isComplete()) return 0;
    // decode against a loaded message definition, or exercise the
    // answer-key path with master[4] as the attacker-controlled NN
    // (do not add length guards the real handler lacks)
    return 0;
}
```

Build it over `src/lib/ebus/{symbol,datatype,data,message,protocol_direct}.cpp` with
`clang -fsanitize=fuzzer,address,undefined`. The important fidelity rule, the same one that
applies to every ebusd finding: do not add a length guard to the harness that the real
receive path does not have. `isComplete()` accepts any `NN` (it only requires that `NN` data
bytes are present, it does not cap `NN` at four), so a faithful harness lets `NN` run past
four and reaches the `createAnswerKey` shift exactly as the daemon would. If you instead clamp
`NN` in the harness, you will hide the one known defect and report a clean run that is an
artifact of your guard, not of the code.

Because the accessor is bounds-safe, expect this to come back clean on the read class. That is
a result worth having: a clean fuzzing pass over a parser whose accessor you have read and
understood is evidence the design holds, and it points your next effort at the logic and
arithmetic rather than the byte reads.

## 7. Further reading

- [ebusd](https://github.com/john30/ebusd) (GPL-3.0): the reference daemon this guide maps to.
  The eBUS-side decode is in `src/lib/ebus/` (`symbol.cpp` for framing/escape/CRC,
  `datatype.cpp`/`data.cpp` for field decode, `protocol_direct.cpp` for the receive state
  machine and the answer path).
- ebusd issue [#1832](https://github.com/john30/ebusd/issues/1832) and pull request
  [#1805](https://github.com/john30/ebusd/pull/1805): the public report and fix for the
  answer-mode negative shift in section 5.
- The ebusd wiki and the eBUS message-definition repository (ebus.github.io) for the CSV
  format that drives the datatype decode, and for the `PB`/`SB` service catalogue per device.
- The eBUS specification (eBUS Interest Group) for the authoritative framing, address classes,
  escape rules, and the CRC-8 definition.
</content>
