---
title: "A researcher's guide to Emerson ROC Plus (pipeline flow computers)"
protocols: ["ROC Plus", "ROC protocol", "Emerson ROC", "ROC800", "FloBoss", "DL8000"]
vendor: ["Emerson", "cross"]
vendor_group: "Pipeline / flow computers"
sector: ["energy", "pipeline"]
transport: ["tcp", "udp"]
project: fieldbusfuzzer
status: published
---
*Part of the alosafuzz ICS protocol-guide series, written for fuzzing and
vulnerability researchers. Defensive posture: wire format, fuzz surface, and the
known bug classes only; no weaponized exploit or DoS code.*

---

## 1. What it is & where it runs

**ROC Plus** is Emerson's protocol for its **ROC** (Remote Operations Controller) and **FloBoss**
flow computers and RTUs: the ROC800 series, ROC800L, FloBoss 107, and DL8000 preset controllers.
These devices sit in oil and gas production and on pipelines, doing custody-transfer flow measurement,
tank and well monitoring, and local control, and they talk ROC Plus to the host software (ROCLINK and
SCADA front-ends) that configures and polls them.

For a researcher the trust model is the usual field-protocol story. ROC Plus runs over serial and over
TCP/UDP (commonly port 4000, also 5000). Access is gated by an operator id and password carried inside
the protocol (opcode 17), but that is an application-level login over a cleartext transport, not
transport authentication, so the frame parser on either end runs on bytes from the wire before the
login means anything. The realistic attacker is a peer on the same network segment or a spoofed host,
and the thing under study is whatever decodes ROC Plus frames: the device itself, the host software,
or a passive monitor watching the link.

## 2. The frame model

Every ROC Plus message shares a short fixed header, a variable body selected by the opcode, and a
trailing CRC:

- **Destination unit** and **destination group** (1 byte each): the addressed station.
- **Source unit** and **source group** (1 byte each): the sender.
- **Opcode** (1 byte): the command or response type.
- **Data length** (1 byte): the size of the body that follows.
- **Data** (0 to 255 bytes): the opcode-specific body.
- **CRC** (2 bytes, little-endian): a CRC-16 over the message.

The important structural fact is that the length and the per-item counts are narrow. The whole-body
length is a single byte (<= 255), and the counts inside the richer opcodes (number of points, number
of history entries, number of parameters) are 8-bit or occasionally 16-bit fields, not 32-bit. That
bounds how much work one frame can ask a parser to do, and it matters for the fuzzing result below.

The opcodes a decoder dispatches on are the attack surface. The ones worth knowing:

- **6 / 7 / 8**: system configuration, read and set the real-time clock.
- **10 / 11**: read and write "configurable opcode" point data, the generic point-access path.
- **17**: login (operator id and password) and logout. This is the application-level access gate.
- **105 / 108 / 118 / 119 / 135-139**: history, alarm, and event data, the variable-length,
  count-driven responses.
- **180 / 181**: parameter read and write.
- **203**: file transfer / flash filesystem access (see the known CVEs below).
- **255**: error response.

## 3. The fuzz surface, mapped to the ICSNPP ROC Plus parser

The open parser for this protocol is CISA's **[ICSNPP ROC Plus](https://github.com/cisagov/icsnpp-roc-plus)**
analyzer (BSD-3), part of the ICSNPP suite of Zeek parsers for ICS protocols. It is written in
**Spicy**, the parser-generator Zeek uses for new analyzers, and it decodes ROC Plus off spanned
network traffic so an operator can see pipeline-controller commands in Zeek logs.

The parse entry points are `ROC_PLUS::UDP_Messages` and `ROC_PLUS::TCP_Messages` (see the analyzer's
`roc_plus.evt`), which read a sequence of ROC messages and dispatch each body on its opcode through
about thirty per-opcode grammar modules. The role here is **defender-side**: the analyzer runs inside
the monitoring sensor, so the thing at risk from a malformed frame is the sensor itself. A crash or a
stall blinds the Zeek monitor, which is a denial of service of the monitoring, not of the pipeline
device. CISA has treated that impact as real before (see the EtherCAT advisory in the next section).

One property shapes what a fuzzer can find here. Spicy generates memory-safe, bounds-checked C++: a
read past a field becomes a clean parse error, not an out-of-bounds access. So the reachable failure
classes on a Spicy analyzer are resource exhaustion (an unbounded allocation driven by a length or
count field), a non-terminating or quadratic parse (a hang), and deep recursion (stack exhaustion),
plus any genuine bug in the Spicy runtime itself. Out-of-bounds reads and writes, and the code
execution they enable, are off the table by construction. A fuzzing harness for this analyzer is built
by compiling the grammar with `spicyc` and driving the generated parser under libFuzzer, watching for
those resource classes with a memory limit and a timeout rather than for a segfault.

## 4. Known bug classes

ROC Plus and the ROC protocol family have a public vulnerability history, and the Zeek analyzer class
has its own:

- **[CVE-2022-30264](https://nvd.nist.gov/vuln/detail/CVE-2022-30264)** (the "Easter egg", CISA
  [ICSA-22-223-04](https://us-cert.cisa.gov/ics/advisories/icsa-22-223-04)): opcode 203 on the ROC
  protocol exposes the device's flash filesystem (read, write, delete) with little restriction, across
  ROC800, ROC800L, DL8000 and FloBoss. It is a protocol-design and authorization problem, not a parser
  memory bug, which is why it is the right prior for the protocol rather than for any one decoder.
- **[CVE-2023-1935](https://nvd.nist.gov/vuln/detail/CVE-2023-1935)**: an authentication bypass in the
  ROC800-series protocol handling.
- **CVE-2013-2810**: an older issue allowing command execution via a TCP replay.
- **The analyzer class.** The ICSNPP **EtherCAT** plugin, a sibling parser written in the older BinPAC
  (hand-written C++) rather than Spicy, took three memory-safety CVEs in 2024
  ([CVE-2023-7242/7243/7244](https://nvd.nist.gov/vuln/detail/CVE-2023-7243), CISA
  [ICSA-24-051-02](https://www.cisa.gov/news-events/ics-advisories/icsa-24-051-02)): out-of-bounds read
  and write, with a single crafted packet enough to stop Zeek monitoring the network. That is the
  precedent for taking a monitoring-sensor crash seriously, and the contrast with Spicy is the point:
  the BinPAC analyzer could be corrupted, a Spicy analyzer is bounded to the denial-of-service classes.

So the questions for any ROC Plus decoder are whether a length or count field can drive an unbounded
allocation or loop, and, for the ROC protocol itself, whether the opcode-203 file access and the
login path are reachable and restricted in a given deployment.

## 5. Research status

I fuzzed the ICSNPP ROC Plus Spicy analyzer in-process under AddressSanitizer and
UndefinedBehaviorSanitizer, driving both the UDP and TCP entry points from a seed corpus of valid
frames for every opcode, with a memory limit and a timeout to catch the resource-exhaustion classes.
Across about 7.3 million executions with coverage saturated, the parser held up: no crash, no
out-of-bounds access, no out-of-memory, no hang, and no undefined behavior.

The clean result is structural rather than luck. Spicy's bounds checking removes the out-of-bounds
lane. The per-element counts are 8-bit or 16-bit, and no vector pairs a wide count with a zero-width
element, so the amount a single frame can allocate is bounded by the datagram size. The length
subtractions that compute body sizes lower to safe arithmetic, so they do not overflow. MemorySanitizer
was not run because the analyzer links a prebuilt, uninstrumented Spicy runtime, which would flood MSan
with false positives; AddressSanitizer's allocator interceptors still cover the runtime's heap use. The
result is a documented robustness finding, not a vulnerability. Nothing here is a proof of concept.

## 6. Defensive notes

- **Keep the opcode-203 file access and the login path in view.** The protocol's documented risk is
  the filesystem access of CVE-2022-30264 and the authentication handling, not a parser crash. Segment
  the controller network, restrict who can reach port 4000, and apply Emerson's secure-gateway
  guidance for the ROC800 series.
- **Treat ROC Plus as unauthenticated on the wire.** The operator login lives inside the protocol over
  a cleartext transport, so a peer on the segment reaches the frame parser before the login. Network
  segmentation is the control that matters.
- **The monitoring sensor is an asset too.** An ICS protocol analyzer runs on attacker-reachable bytes
  by definition; the EtherCAT CVEs show a malformed frame can crash the monitor. Keep the ICSNPP
  analyzers current, and run the Zeek sensor with the usual process hygiene so a parser fault does not
  take monitoring down with it.

## 7. Further reading

- ICSNPP ROC Plus analyzer (the open parser):
  [github.com/cisagov/icsnpp-roc-plus](https://github.com/cisagov/icsnpp-roc-plus), part of the
  [ICSNPP](https://github.com/cisagov/icsnpp) suite.
- ROC protocol filesystem access: [CVE-2022-30264](https://nvd.nist.gov/vuln/detail/CVE-2022-30264),
  CISA [ICSA-22-223-04](https://us-cert.cisa.gov/ics/advisories/icsa-22-223-04).
- ICSNPP EtherCAT analyzer CVEs (the sensor-crash precedent):
  [CISA ICSA-24-051-02](https://www.cisa.gov/news-events/ics-advisories/icsa-24-051-02).
- [Spicy](https://docs.zeek.org/projects/spicy/), the parser generator the analyzer is written in.

*Caveat on reachability: the analyzer runs before any application logic, on bytes from the monitored
link; ROC Plus authenticates only at the application layer over a cleartext transport, so a peer on the
segment or a spoofed host is the realistic attacker against the decoders.*
