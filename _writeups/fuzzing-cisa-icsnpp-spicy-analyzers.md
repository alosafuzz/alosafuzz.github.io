---
title: "Fuzzing CISA's ICSNPP Spicy analyzers: two sanitizer traps and seven clean parsers"
date: 2026-12-03
project: fieldbusfuzzer
published: true
summary: "CISA's ICSNPP project ships Zeek protocol analyzers written in Spicy, the memory-safe parser language that compiles to C++. You can fuzz them standalone with spicyc and libFuzzer under the address sanitizer, without Zeek, and point them at eight industrial protocols. The catch is that two sanitizer behaviors manufacture false crashes before any real bug would: LeakSanitizer cannot run under WSL2's ptrace and dies at process exit, and the address sanitizer's use-after-scope check misfires across the fibers Spicy uses for incremental parsing. Once you account for both, seven ICSNPP analyzers come back clean, and the reason is the same each time: Spicy's generated field reads are bounds-checked, so an under-length frame is a parse error, not an overflow."
---

*Defensive security research on unmodified open-source software. No exploit, no trigger
bytes, no denial-of-service code. The targets are CISA's
[ICSNPP](https://github.com/cisagov/icsnpp) Zeek/Spicy analyzers (BSD 3-Clause). These are
passive network analyzers: they parse traffic a sensor already sees, so the result here is a
statement about parser robustness, not a remote exploit.*

Zeek's protocol analyzers are increasingly written in [Spicy](https://docs.zeek.org/projects/spicy/),
a parser-generator language that compiles a declarative grammar to memory-safe C++. CISA's ICSNPP
project uses it for a growing shelf of industrial-protocol analyzers: Omron FINS, GE SRTP, synchrophasor
(IEEE C37.118), ANSI C12.22, PROFINET IO, Genisys, HART-IP, and more. A Zeek sensor on a span or tap
runs these against live plant traffic, so a frame that makes one of them allocate without bound, loop
without progress, or crash takes the sensor down. That is the whole yield for a memory-safe generated
parser, and it is worth checking, because a blind spot in a passive monitor is a blind spot in the
detection that is supposed to catch everything else.

This is the writeup for the method, the two sanitizer traps that cost me a day before I trusted a single
result, and the seven analyzers that held up.

## The harness: Spicy without Zeek

Spicy ships `spicyc`, which emits the generated C++ for a grammar. That is all you need to fuzz a
grammar in isolation. The pipeline:

    spicyc -x out/gen analyzer/*.spicy      # emit C++ for the grammar modules
    clang++ -fsanitize=fuzzer,address -c out/gen_*.cc
    clang++ -fsanitize=fuzzer,address harness.o out/gen_*.o $(spicy-config --ldflags) -o fuzz

The harness is a dozen lines. It looks up the grammar's top-level parse unit by name and feeds each
fuzzer input to it:

    auto p = spicy::rt::lookupParser("OMRON_FINS::UDP_Messages");
    // per input:
    spicy::rt::Driver driver;
    std::istringstream in(std::string((const char*)data, size));
    try { driver.processInput(*parser, in); }
    catch ( const hilti::rt::Exception& ) { /* see below */ }

Two choices make the result mean something. First, the entry unit is not a guess: Zeek's `.evt` file
says exactly which unit each transport dispatches to (`parse with OMRON_FINS::UDP_Messages`), and that is
the unit an attacker's bytes actually reach. Parameterizing the harness on that name turns one binary
into a whole lane; I drove each analyzer by setting it from an environment variable.

Second, the `catch`. When a Spicy parser rejects a malformed frame it throws a `ParseError`, and Zeek's
runtime catches it and declines the input rather than crashing the sensor. So the harness has to catch
it too. If it treated every `ParseError` as a finding, every campaign would drown in dropped-frame noise
that the real sensor absorbs without blinking. What escapes the catch is what matters: an `Error`-class
abort, an out-of-memory, a hang the `-timeout` trips, or a genuine sanitizer report. That is the only
thing I called a candidate.

The precedent for this lane was an earlier pass over Emerson's ROC Plus analyzer (its
[protocol guide]({{ '/guides/roc-plus/' | relative_url }}) is on this site); the seven here reuse the
same harness shape.

## Trap one: LeakSanitizer cannot run under WSL2

The first campaign aborted at process exit, every time, with a saved `crash-` artifact whose contents
were the empty input. The artifact was a red herring. The real message was further up:

    Tracer caught signal 11 ... LeakSanitizer has encountered a fatal error
    LeakSanitizer does not work under ptrace (strace, gdb, etc)

The address sanitizer runs a leak check at process exit, and that check needs `ptrace`, which the WSL2
kernel restricts. LeakSanitizer segfaults during its own stack walk and libFuzzer saves whatever input
it was holding, which on a clean shutdown is the empty string. The fuzzing loop itself had run fine; the
`#N DONE cov:` line printed normally just before the crash. The fix is one option:

    ASAN_OPTIONS=...:detect_leaks=0

None of this is a bug in the analyzer, and the empty-input artifact is not a reproducer. On a different
host without the ptrace restriction the leak check would simply run. It is worth knowing because the
failure looks exactly like a crash-at-exit in the code under test, and the saved artifact invites you to
chase a ghost.

## Trap two: the address sanitizer misfires across Spicy's fibers

With leaks disabled, a rarer and more convincing report appeared during fuzzing, not at exit:

    AddressSanitizer: stack-use-after-scope in __asan_memcpy

A stack-use-after-scope sounds real, and use-after-scope is not suppressed by the leak fix. But the
symbolized backtrace told the story:

    #1 hilti::rt::stream::SafeConstIterator::SafeConstIterator(...)      stream.h
    #2 hilti::rt::stream::View::extract(unsigned char*, unsigned long)   stream.h
    #3 hilti::rt::integer::unpack<unsigned short>(View, ByteOrder)       integer.h
    #4 ...::ControllerDataRead_Response::_t_parse_...                    (generated)
    ...
    #18 ...::parse3(...)::$_0::operator()(hilti::rt::detail::Fiber*)
    #21 __fiber_run_trampoline
    #22 fiber_asm_invoke

The flagged `memcpy` is a two-byte copy inside `integer::unpack`, reading a `uint16` out of the stream.
That is a bounds-checked read: if the stream is short, `unpack` returns an error, which is the
`expecting 2 bytes` parse error, not an overflow. And the whole call runs on a fiber stack, because
Spicy parses incrementally by suspending and resuming the parse on manually switched coroutine stacks
(`__fiber_run_trampoline`, `fiber_asm_invoke`, a `fiber_alloc` in the second trace).

That is the tell. The address sanitizer's use-after-scope detection poisons the shadow memory of a
stack variable when its lexical scope ends. It has no way to track a `SafeConstIterator` temporary that
lives across a fiber context switch, so when the parse resumes on the fiber stack and touches that slot,
ASan reads it as out of scope. It is a false positive produced by manual stack switching, a known rough
edge where coroutine runtimes meet ASan. The confirmation is a rebuild with use-after-scope
instrumentation turned off, which keeps every other ASan class, heap and global and stack-buffer
overflow, use-after-free, intact:

    clang++ -fsanitize=fuzzer,address -fno-sanitize-address-use-after-scope ...

After that the same campaign ran clean through tens of millions of executions. One analyzer, Genisys,
produced a sibling of the same artifact: a `stack-buffer-overflow` deep in HILTI's bundled `tinyformat`,
reached while formatting a parse-error message on the fiber stack during a backtrack. It did not survive
scrutiny either: zero reproductions in five replays, and the string being formatted is Spicy's own
constant error text, not attacker data, so there was nothing a malformed frame could steer. Another
non-deterministic fiber-stack report, not a finding.

The rule I settled on for this lane: a crash on a Spicy analyzer is presumed an artifact until it
reproduces at least three times, its symbolized backtrace lands in generated parser code rather than a
fiber trampoline or a leak-checker, and the data it touches is attacker-controlled rather than a
constant. None of the reports here cleared all three.

## Two smaller mechanics

A couple of analyzers need more than the grammar. Omron FINS calls Zeek's file-analysis functions
(`zeek::file_begin`, `file_data_in`) from an `on %done` hook; standalone `spicyc` has no `zeek` module,
so a four-line stub module with no-op versions satisfies the import, and it changes nothing on the parse
path because the hooks run after a unit finishes. Several analyzers also declare a function with a
`&cxxname` and implement it in a hand-written `.cc` next to the grammar (a random session id, a hex
conversion); those are real implementations, not Zeek glue, so compiling and linking the analyzer's own
`.cc` is all it takes.

## The seven that held up

Omron FINS, ANSI C12.22, PROFINET IO context-manager, IEEE C37.118 synchrophasor, HART-IP, GE SRTP, and
Genisys, each driven at its `.evt` entry unit under ASan with the two traps accounted for. Coverage
saturated in every case and nothing escaped the catch: no out-of-memory, no hang, no abort, no surviving
sanitizer report. Omron FINS was the widest, around twenty-four thousand coverage edges across its full
command-code dispatch tree; the others ran smaller in proportion to their grammars.

The reason is consistent and worth stating plainly, because it is the same good-practice pattern every
clean parser in this series has shown. Spicy generates a length check in front of every field read. An
integer unpack that runs off the end of the input returns a `Result` error that becomes a `ParseError`;
it does not index past the buffer. A declared count that exceeds what the frame carries fails the same
way. The language makes the safe thing the default, and the ICSNPP grammars do not go out of their way to
defeat it.

## What this does and does not establish

Each result is a strong first pass, not a proof. Coverage-guided fuzzing is blind to a bug hiding behind
a specific value on an edge it has already covered, so a per-type seed corpus with degenerate length and
count fields would harden these from strong negatives toward near-exhaustive ones. And the whole lane is
scoped to availability: a memory-safe generated parser does not have the corruption class that
hand-written C analyzers do, so a clean Spicy result says nothing about, say, a BinPAC or hand-rolled C++
analyzer for the same protocol.

The reusable part is the two traps. If you fuzz a Spicy or any fiber-based parser under the address
sanitizer, you will meet the use-after-scope false positive, and on WSL2 you will meet the LeakSanitizer
exit crash first. Both look exactly like a find in the code under test. Turn off leak detection and
use-after-scope instrumentation, keep the overflow and use-after-free classes that actually catch the
bugs you came for, and read the backtrace before you believe the summary line. Once the tools stop
lying, these seven analyzers have nothing to hide.
