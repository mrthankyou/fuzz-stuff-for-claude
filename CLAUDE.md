# CLAUDE.md — Identifying Truly User-Controllable Inputs for Fuzzing

When working on fuzzing in this codebase — picking targets, writing harnesses, auditing existing harnesses, triaging fuzzer findings, or evaluating vulnerability reports — follow the principles below. Every fuzz harness must target only inputs that are **truly controllable by an external or untrusted actor**, not internal callers, not hardcoded values, not heavily constrained inputs the harness will trivially short-circuit, and not values that have already passed authentication or validation upstream.

## Why this matters

Fuzzers are expensive. CPU time, engineer attention, and triage budget are finite. The single largest source of wasted fuzzing effort is pointing the fuzzer at code that *looks* attacker-reachable but isn't — internal helpers, post-validation pathways, inputs that are immediately type-cast or length-clamped, or APIs only callable from privileged contexts. Every "crash" found in such code creates triage burden and produces no security value because no attacker can reach it.

The job is not "find a parser and throw bytes at it." The job is: **prove an attacker can place arbitrary bytes into a specific buffer, then write the harness so the fuzzer explores exactly the shape an attacker could actually send — no more, no less.**

## The core question

For every candidate fuzz target, answer this concretely before writing a single line of harness code:

> Starting from a remote or unprivileged actor with no special access, what is the exact sequence of bytes they can place into the input buffer of this function, and what constraints does the surrounding system impose on those bytes before they arrive?

If you can't answer this without hand-waving, you don't yet know what to fuzz.

## Trust boundaries and sources

A "source" is any point where untrusted bytes enter the program. Map sources before anything else, and write the source classification down — the threat model is not an afterthought, it determines whether a finding is a vulnerability or a curiosity.

**External sources** (almost always worth fuzzing if reachable):
- Network sockets accepting unauthenticated connections
- HTTP request bodies, headers, URLs, query strings, cookies, multipart parts
- File uploads from end users
- Files of formats the program is expected to open from arbitrary origins (PDFs, images, archives, fonts, media containers, office documents)
- Protocol parsers (TLS records, DNS messages, QUIC frames, USB descriptors, Bluetooth packets, HID reports)
- Deserialization endpoints reachable from network
- IPC messages from less-privileged peers (e.g., browser renderer → broker, sandboxed worker → host)

**Conditional sources** (controllable only under specific conditions — note the conditions):
- Authenticated API endpoints (controllable by any user who can create an account)
- Files from local users on a multi-user system (controllable by a local attacker)
- Command-line arguments and environment variables (controllable only by whoever launches the binary)
- IPC from same-privilege peers

**Non-sources** (do not fuzz as if attacker-controlled):
- Compile-time constants and build-time generated headers
- Hardcoded test fixtures
- Configuration files writable only by root/admin, unless the threat model explicitly includes a compromised admin
- Output of cryptographically authenticated channels *after* the signature has been verified
- Internal data the program wrote to itself (caches, owned databases) — an attacker who can modify these already has code execution

## Tracing from source to sink

Once sources are identified, follow the bytes. The function the fuzzer points at (the "sink") must be reachable from a source via a path that does not strip attacker control along the way.

Steps that strip control:

1. **Authentication and authorization.** If the path requires a valid signed token, an attacker without the signing key cannot reach the sink with arbitrary bytes. Either fuzz the auth code itself, or treat the auth boundary as the new source for downstream code.

2. **Cryptographic verification.** MAC checks, signature checks, AEAD decryption — if these succeed, the bytes downstream were chosen by someone holding the key. Fuzz the verifier, not the post-verification handler. *Exception:* parser-before-verifier bugs are a major real-world class — TLS, SSH, and PGP have history here. If parsing happens before verification, the parser is in scope.

3. **Strict schema validation.** A JSON-Schema validator that rejects anything not matching a tight schema collapses the input space. Either fuzz the validator, or teach the harness the schema and acknowledge it is now fuzzing post-validation logic — and update the sink choice to reflect that.

4. **Type narrowing.** `parseInt`, enum mapping, fixed-width casts. If a 32-bit field is parsed and immediately cast to `uint8_t`, the controllable space at the sink is 256 values, not 2³². Sometimes interesting; usually not.

5. **Length caps.** `if (len > 64) return -1;` means the fuzzer must not generate inputs longer than 64 bytes for that field, or it wastes cycles being rejected. Encode the cap in the harness.

6. **Canonicalization.** Path normalization, Unicode NFC, URL/percent decoding, header folding. The bytes the sink sees are not the bytes on the wire. Either fuzz the canonicalizer, or generate already-canonicalized inputs in the harness.

If a stripping step is itself the suspected bug location (e.g., the length check is suspected to be wrong), fuzz *upstream* of it and let the fuzzer find the bypass.

## Disqualifiers — when an input is NOT truly controllable

Reject candidate fuzz targets where any of the following hold:

- The function is `static` / private and every caller is internal code passing hardcoded or already-validated values. There is no path from a source.
- The "input" is read from a file the program itself writes (caches, temp files in a private directory, sqlite databases the program owns).
- The function is called only during initialization with values from a trusted config file.
- The function is dead code, gated behind a feature flag that is off in production, or compiled only in debug builds.
- The "user input" is a value the user picks from a closed enum on the client, but the server independently validates against the same enum on entry — the server-side validator is the source, and the inner function only ever sees valid enum values.
- Reaching the function requires the attacker to already control a higher-privilege component. Worth noting for defense in depth, but not the highest-priority fuzz target.

When in doubt: write down the call chain from the nearest external source to the candidate sink. If the chain cannot be written without hand-waving ("…and then somehow the attacker gets their bytes here…"), the input is not truly controllable and the harness will produce noise.

## Workflow for picking a fuzz target

1. **Identify the source.** Be specific: "unauthenticated HTTP POST to /api/v2/upload accepting up to 10 MiB", not "the web server".
2. **Enumerate sinks reachable from that source.** Parsers, decoders, deserializers, state machines, format converters. Combine static call graphs with runtime tracing where possible.
3. **For each sink, write the constraint list.** Length bounds, allowed character sets, required prefixes, schema requirements, ordering requirements, framing. These come from the code between source and sink.
4. **Pick the harness entry point.** The highest-level function such that (a) the fuzzer's input maps directly to attacker-controllable bytes and (b) the harness doesn't have to fake an unreasonable amount of state. Too high → most cycles spent on framing code that isn't the target. Too low → fuzzer explores inputs no attacker could construct.
5. **Encode constraints in the harness, not just in the corpus.** Custom mutators or structured-input libraries (`libprotobuf-mutator`, `fuzzcheck`, Atheris structured inputs, `jazzer`'s `FuzzedDataProvider`) almost always beat hoping a byte-level fuzzer rediscovers protocol framing.
6. **Build a seed corpus from real traffic.** Sanitized production captures, test fixtures, protocol conformance suites. Empty corpus equals months of wasted cycles.
7. **Turn on sanitizers.** ASan, UBSan, MSan, TSan as appropriate. A crash without a sanitizer is often a missed bug.

## Per-language entry-point patterns

These are the functions where attacker bytes typically first land. Search for callers of these to find sources, then trace forward.

**C / C++**
- `read`, `recv`, `recvfrom`, `recvmsg`, `accept`
- `fread`, `fgets`, `getline` when reading attacker-controlled files
- `mmap` of an attacker-controlled file
- Library callbacks: `SSL_read`, `BIO_read`, `nghttp2_session_mem_recv`, `avformat_open_input`

**Rust**
- `TcpStream::read`, `UdpSocket::recv_from`, `tokio::io::AsyncReadExt::read*`
- `serde_json::from_slice` / `from_reader`, `bincode::deserialize`, `rmp_serde::from_slice` on attacker bytes
- `std::fs::read` of attacker-controlled files
- `cargo-fuzz` harnesses already mark a source — audit `fuzz_target!` bodies for whether they faithfully model the wire format.

**Go**
- `net.Conn.Read`, `http.Request.Body`, `bufio.Scanner` over a network reader
- `encoding/json.Unmarshal`, `encoding/gob.Decoder.Decode`, `encoding/xml.Unmarshal`
- Native `func FuzzXxx(f *testing.F)` — audit whether `f.Add` is seeded with realistic inputs and whether the inner function actually receives attacker-shaped bytes.

**Python**
- `socket.recv`, `request.data` / `request.json` in Flask/FastAPI/Django
- `pickle.loads`, `yaml.load` (unsafe loader), `marshal.loads` on attacker data
- Atheris harnesses: `@atheris.instrument_func` and `atheris.Setup`

**JavaScript / Node**
- `req.body`, `req.query`, `req.params` in Express / Fastify / Hono / Koa
- `socket.on('data')` handlers
- `JSON.parse`, `Buffer.from(..., 'base64')`, `vm.runInNewContext` on network input

**JVM (Java / Kotlin)**
- `InputStream.read`, servlet `HttpServletRequest.getInputStream`, Netty `ByteBuf` handlers
- `ObjectInputStream.readObject` (deserialization), Jackson `ObjectMapper.readValue`
- Jazzer harnesses: `fuzzerTestOneInput(FuzzedDataProvider data)` — audit how the provider is consumed.

## The "truly controllable" checklist

Before committing the harness, answer all of:

- Can the external source be named? ("Unauthenticated WebSocket frame on port 8080.")
- Can the call chain from source to the fuzz entry point be written end-to-end with no gaps?
- For every byte the fuzzer mutates, is there a concrete description of how an attacker delivers that byte? If not, the harness has too much controllable surface — the fuzzer will find "bugs" in scenarios that cannot happen.
- Conversely: are there bytes the attacker controls that the harness has hardcoded? If so, the harness is too narrow — real bugs are being missed.
- Have all the constraints between source and entry point (length, charset, schema, framing, ordering) been encoded?
- If a crash happens, can the reproducer be expressed as "send these bytes to this socket" or "open this file with this binary"? If the reproducer requires calling internal functions directly with crafted state, the harness was probably too low-level.

The last bullet is the single best sanity check. **A fuzz finding is only a vulnerability if it reproduces from the actual external source.** If it doesn't, either the harness was wrong or the bug is unreachable.

## Common pitfalls

- **Fuzzing post-validation code.** The validator already rejects bad inputs; the fuzzer spins on rejections, or the harness bypasses the validator and findings become unreachable.
- **Fuzzing with too much pre-built state.** A harness that constructs an authenticated session, completes a handshake, and *then* fuzzes the next message conflates two scopes. Either fuzz the handshake (no auth assumed) or fuzz the post-handshake protocol (auth assumed; findings only matter if the threat model includes authenticated attackers).
- **Treating uninitialized memory as attacker-controlled.** MSan complains, and that is a real bug class — but it's a different bug class than input-driven memory corruption. Don't conflate them.
- **Ignoring the corpus.** A coverage-guided fuzzer with no seeds wastes weeks rediscovering the magic bytes of a file format. Seed it from conformance suites, sample files, or sanitized production traffic.
- **Trusting a language's "safe" reputation.** Memory-safe languages still have logic bugs, deserialization bugs, ReDoS, panics-as-DoS, integer-overflow-into-allocation, parser differentials, and TOCTOU. Fuzz them anyway.
- **One harness per project.** Real projects need many harnesses — one per parser, state machine, decoder, dispatcher. A single "main entry" harness almost always under-explores.
- **Forgetting differential fuzzing.** When two implementations are supposed to agree (two JSON parsers, two X.509 parsers, two HTTP parsers in the same proxy chain), fuzzing for *disagreement* often surfaces security bugs faster than fuzzing for crashes.

## Auditing an existing harness

Apply the same checklist in reverse. For each existing fuzz target, ask:

1. What source does this claim to model? Is that source written down anywhere, or only in the head of whoever wrote the harness?
2. Does the harness body match that source's actual constraints, or does it allow the fuzzer to explore inputs no attacker could send?
3. Conversely, is the harness over-constrained — does it pin bytes that an attacker actually controls?
4. If the harness has produced crashes, do the reproducers replay through the real external interface? If not, are those crashes being triaged anyway, and is that producing wasted engineering work?
5. Has the surrounding code changed since the harness was written? Old harnesses frequently target functions that have since been moved behind new validators, making the harness target unreachable code.

The audit goal matches the new-harness goal: **every byte the fuzzer mutates should map to a byte an attacker can send, and every byte an attacker can send should be one the fuzzer can mutate.** Anything else is noise on one side or blindness on the other.
