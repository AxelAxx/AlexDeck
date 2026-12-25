# D16 · Memory safety & concurrency

- **id:** `memory-concurrency` · **runs:** when the component contains C/C++/Objective-C, `unsafe` Rust, Go `unsafe`/cgo, JNI or P/Invoke, Node native addons, Python C extensions/ctypes/cffi, WASM with manual memory, or shared mutable state across threads, goroutines, async tasks or processes
- **standards:** ASVS 5.0 V15.4 · OWASP Top 10:2025 A06, A10 · CWE-787, CWE-416, CWE-125, CWE-120, CWE-121, CWE-122, CWE-476, CWE-190, CWE-191, CWE-134, CWE-415, CWE-401, CWE-843, CWE-362, CWE-367, CWE-667, CWE-833

## Scope
- Memory safety in native and unsafe code: bounds, lifetimes, size arithmetic, format strings, type confusion, FFI boundaries, compiler hardening, fuzzing.
- Concurrency in any language: data races, filesystem and resource TOCTOU, lock ordering and release, atomicity of compound operations on shared state, worker-pool bounds, async interleavings, multi-process access to shared files and databases.
- Not here: business-level check-then-act on balances, coupons or invites through the database (D05 owns the invariant; D16 owns the low-level primitive and filesystem TOCTOU); NULL dereference in managed languages (D12); ReDoS (D05); CVEs in vendored native libraries (D14).

## How to hunt
- Inventory native and unsafe code: `*.c`, `*.cc`, `*.cpp`, `*.h`, `*.m`, `*.mm`, `binding.gyp`, `node-addon-api`/N-API, `*.pyx`, `ext_modules`, `ctypes`, `cffi`, `import "C"`, `unsafe {`, `unsafe.Pointer`, `extern "C"`, `[DllImport]`, `JNIEXPORT`, WASM memory exports. Separate first-party code from vendored libraries.
- Prioritise code that handles attacker-controlled lengths or offsets: network protocols, file-format parsers, IPC messages, decompression, image and media decoding.
- For each copy or allocation, find where the length comes from and whether bounds and overflow are checked before use.
- For each pointer or reference, establish ownership and lifetime: free paths, callbacks and closures that outlive the object, iterator invalidation, references returned to stack data; for Rust, read the `// SAFETY:` justification.
- For concurrency, list shared mutable state (globals, singletons, static maps, caches, pools, files, DB rows), who writes it and which lock guards it. Language traps: Go maps across goroutines; Java `HashMap`/`SimpleDateFormat` shared; Python free-threaded builds and C extensions; Node shared objects across `await`; static fields in request handlers.
- Check the build and CI for hardening flags, sanitizers (ASan/UBSan/TSan), `-race`, and fuzz harnesses (libFuzzer, AFL++, cargo-fuzz, `go test -fuzz`, Jazzer, Atheris).
- Read build files; compile or run the target only if the user allowed execution.
- Secret hygiene: never open `.env*`, keys or data dumps; core dumps and crash files in the repo are reported by path and tracked status only. Any secret seen is reported by file:line only.

## Checks
1. **Verify that** unbounded copy and format functions are not used on untrusted data.
   *Look for:* `strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets(`, `scanf("%s"`, `wcscpy`, `lstrcpy`, `memcpy(`/`memmove(` with an unchecked length, `alloca(` with input sizes.
   *Ref:* CWE-120, CWE-787
2. **Verify that** format strings are constant.
   *Look for:* `printf(buf)`, `fprintf(f, user)`, `syslog(prio, msg)`, `NSLog(var)`, `String.format(user, …)` in native bridges.
   *Ref:* CWE-134
3. **Verify that** size and index arithmetic is checked for overflow and underflow before allocation or copy.
   *Look for:* `malloc(n * size)` without checks (prefer `calloc` or checked multiply), `len - header` without `len >= header`, `int`/`size_t` mixing, Rust `as usize` truncation, release builds with `overflow-checks = false` on security math.
   *Ref:* CWE-190, CWE-191, CWE-122
4. **Verify that** every read and write is within bounds.
   *Look for:* indices from input, `<=` loop bounds, `operator[]` vs `.at()`, Rust `get_unchecked`, `slice::from_raw_parts` with untrusted length, Go `unsafe.Slice`, C# `Span` from pointers.
   *Ref:* CWE-787, CWE-125
5. **Verify that** stack buffers and variable-length arrays are not sized by untrusted input.
   *Ref:* CWE-121
6. **Verify that** freed memory is never reused or freed twice and moved-from objects are not used.
   *Look for:* use after `free(`/`delete`, pointers stored past scope, containers mutated while iterated, callbacks retaining freed objects, `std::move` then use, `Drop` order assumptions.
   *Ref:* CWE-416, CWE-415
7. **Verify that** null returns from allocation and lookup are checked before use.
   *Ref:* CWE-476
8. **Verify that** no type confusion arises through unions, casts or untyped callbacks.
   *Look for:* C-style casts between unrelated structs, `reinterpret_cast`, `transmute`, `unsafe.Pointer` conversions, `void*` user-data cast back to the wrong type.
   *Ref:* CWE-843
9. **Verify that** attacker-triggered allocations are freed (no unbounded leak per request or message).
   *Ref:* CWE-401
10. **Verify that** `unsafe` regions are minimal, carry documented safety invariants, and are covered by tests or fuzzing; `unsafe impl Send/Sync` is justified.
    *Ref:* ASVS V15.4, CWE-758
11. **Verify that** FFI boundaries validate lengths, types and encodings on entry, handle NUL termination, document ownership transfer, and do not let exceptions or panics cross the boundary.
    *Look for:* N-API `napi_get_buffer_info` without length checks, Python buffer protocol without size checks, JNI `GetByteArrayElements` without length, P/Invoke `StringBuilder` sizes.
    *Ref:* CWE-787, CWE-20
12. **Verify that** compiler and runtime hardening is on for release builds and sanitizers/fuzzers run in CI for parsers.
    *Look for:* missing `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2|3`, `-fPIE -pie`, `-Wl,-z,relro,-z,now`, CFI; MSVC `/GS`, `/DYNAMICBASE`, `/NXCOMPAT`, `/guard:cf`.
    *Ref:* CWE-693 (hardening; usually low)
13. **Verify that** shared mutable state is synchronised, and request-scoped data never lives in static or global variables shared across users.
    *Look for:* Go maps written from goroutines without `sync.Mutex`/`sync.Map`; Java static non-thread-safe fields; Python module globals in threaded servers; Node module-level variables holding per-request user data; no `-race`/TSan in CI.
    *Ref:* CWE-362, CWE-488
14. **Verify that** check-then-use on files and resources is atomic.
    *Look for:* `access()`/`stat()`/`exists()` then `open()`, `mkdir` then `chmod`; prefer `O_CREAT|O_EXCL`, `openat`, fd-based `fchmod`/`fstat`, atomic rename.
    *Ref:* CWE-367, ASVS V15.4
15. **Verify that** locks are taken in a consistent order, released on every path (RAII, `defer`, `finally`), not held across blocking I/O or `await`, and have timeouts where deadlock is possible.
    *Ref:* CWE-667, CWE-833, ASVS V15.4
16. **Verify that** compound operations on shared state are atomic: get-or-create on caches, double-checked locking with proper atomics, counters used for limits or quotas, lazy singleton initialisation.
    *Look for:* `if (!cache.has(k)) cache.set(k, …)` across an `await`, non-atomic `count++` guarding a limit, double-checked locking without `volatile`/atomics.
    *Ref:* CWE-362, CWE-366
17. **Verify that** concurrency is bounded: worker and thread pools sized, no goroutine or thread per request without limits, bounded queues with back-pressure.
    *Ref:* CWE-770, ASVS V15.4
18. **Verify that** multi-process access to shared resources is coordinated: SQLite with WAL and `busy_timeout`, file locks that cannot go stale, scheduled jobs that cannot overlap (lock file or `flock`), PID files checked safely.
    *Ref:* CWE-362, CWE-667
19. **Verify that** signal handlers only call async-signal-safe functions and that `fork()` in multithreaded processes is followed only by safe calls before `exec`.
    *Ref:* CWE-479, CWE-364

## Not a finding here
- Memory-safety patterns in safe languages (Java, C#, Go without `unsafe`/cgo, Python, JavaScript, safe Rust): excluded by default.
- `strcpy`/`sprintf` with constant sources into buffers provably large enough; suggest bounded variants as Info.
- Theoretical races with no security-relevant shared resource or no realistic interleaving. Keep races that touch money, authorisation, quotas or one-time tokens.
- Single-threaded Node or Python asyncio code with no `await` between check and act.
- Unmodified vendored native libraries: report versions and CVEs through D14 instead of line-by-line review.
- Missing hardening flags on debug or test-only binaries.
- Data races inside test code.
- `unsafe` inside widely audited dependencies (standard library, major runtimes).
- Leaks in short-lived CLI processes that exit after one operation.

## Severity anchors
- Attacker-controlled length leads to an out-of-bounds write or use-after-free in a remotely reachable parser or protocol handler → **critical** (likely RCE).
- Remote out-of-bounds read that leaks process memory (keys, other users' data) → **high**; same in a local file the user opens → **medium**.
- Request data held in shared static state, leaking one user's data or session to another → **high**.
- TOCTOU in a privileged process exploitable by a local user → **medium**; **high** when it yields root/SYSTEM or key access.
- Race on quotas, rate limits or one-time tokens → **medium** (D05 sets business impact).
- Missing hardening flags, sanitizers or fuzzing; unbounded threads in a local tool → **low** or **info**.
