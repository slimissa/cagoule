# CAGOULE Changelog

---

## v3.2.0 — CI: ARM64 QEMU validation — 2026-12-30

The CI now cross-compiles for ARM64 and runs the C tests under `qemu-aarch64`.

**NEON validated under QEMU.** Tier 1 findings 1/2 — the `mulmod64x2_neon`
Barrett quotient and the `addmod64x2_neon` overflow check — are validated on
ARM64 under QEMU: `test_matrix` passes its 50 correctness assertions (the 2
perf failures were the x86_64-calibrated thresholds, now skipped under QEMU
via `CAGOULE_SKIP_PERF`); `test_cipher`, `test_sbox`, `test_math`,
`test_omega` pass. **Real ARM hardware is still pending** — the QEMU evidence
is emulation, not silicon.

**The ARM64 CI job is now blocking** (was `continue-on-error: true`). The
Python tests are removed from the ARM64 job — Python runs on the x86_64 host
and the ARM64 `libcagoule.so` cannot be loaded there; the Python-side logic
is tested in the `test-x86_64` job.

The CI also gained, along the way: `-mno-avx2` for `test_wasm_cross_validation`
on x86_64 (`__AVX2__` defined by default on the runner's gcc);
`qemu-user-binfmt` (Ubuntu 24.04 package rename); `HAS_ARGON2 := yes` and
`-march=native` commented for the cross-compile; `CC`/`LDLIBS` as make
command-line args (the Makefile's `CC = gcc` overrides env vars);
`cagoule_matrix_neon.c` in `SRCS`; and `-L/usr/lib/aarch64-linux-gnu` for the
ARM64 test-binary link.

---

## v3.2.0 — KAT Vector Version Verification — 2026-08-31

`cagoule/kat_vectors.json` and `tests/kat_omega_vectors.json` still carry
`"version": "3.1.0"`. Checked against a clean v3.2.0 rebuild via
`regenerate_kat.py --all --check`: both vector sets report **existing
vectors valid**, byte-for-byte, against the current library — `libcagoule.so`
rebuilt from a clean tree reproduces every stored ciphertext, SHA-256, and
round-key value exactly. Nothing in v3.2.0's scope (unified C API, streaming
API, CLI, `decrypt_into`/`mlock`, key-wrap API, the WASM include-guard fix,
the Python wrapper overhead fix, VERSION 0x03 retirement) touches the KDF,
matrix, S-box, or round-key derivation these vectors exercise.

**Decision: the `"version"` field is left at `3.1.0` intentionally, not
bumped to `3.2.0`.** Reading the allowlist in `tests/test_kat.py::test_version`
confirms this is the established convention — it lists one entry per
KAT *regeneration* (`2.0`, `2.1.0`, `2.2.0`, `2.3.0`, `2.4.0`, `2.5.0`,
`3.0.0`, `3.1.0`), not one entry per library release. Several past releases
between those tags never got a new KAT entry either, precisely because
nothing changed that would produce different vectors. Bumping the version
field on every release regardless of whether the underlying values changed
would make the field noise instead of signal. `test_kat.py`'s allowlist
correctly does not list `3.2.0` for the same reason: no new generation
happened at that version, so there is nothing to add.

If a future change ever touches the algebraic core and requires new
vectors: regenerate with `regenerate_kat.py --all` (not `--check`), update
both JSON files' `version` field to match, and add that version string to
`test_kat.py`'s allowlist in the same commit — the three must move together.

---

## v3.2.0 — WASM Real-emcc Compile Fix — 2026-08-22

The sandboxed environment this integration was originally built in
cannot reach the real Emscripten toolchain (confirmed by directly
attempting the install: `emsdk` clones fine over `github.com`, but the
actual toolchain binaries 403 from `storage.googleapis.com`, outside the
sandbox's allowed network domains). A real `emcc` run on different
hardware caught what native-only verification structurally could not.

**Found:** `cagoule_matrix.c` (compiled for both native and WASM targets)
had an *unconditional* `#include <openssl/crypto.h>` and one
`OPENSSL_cleanse()` call in `cagoule_matrix_free()` — no
`__EMSCRIPTEN__` guard at all, unlike every other WASM-facing file.
Emscripten ships no libcrypto port, so this fails immediately at the
real compile step. This is a real gap in the earlier "verify every
SRCS_WASM file" pass — that pass checked for the pattern (OpenSSL
includes) but this specific file's `#include` was missed.

**Also found, not previously flagged, while doing the requested
per-file audit:** `src/cagoule_kdf.c` (Argon2id + OpenSSL HMAC,
*unconditional*, no `__EMSCRIPTEN__` guard at all) and
`src/cagoule_params.c` (OpenSSL, same) were both listed in `SRCS_WASM`
despite nothing in the actual WASM product (`wasm/cagoule_wasm.c`,
`cagoule_omega_wasm.c`) ever calling into either — confirmed via grep,
zero references. These were carried over by mistake from
`test_wasm_cross_validation`'s build rule (which genuinely needs
`cagoule_params_derive()` for its native-reference comparison — that
rule is unaffected). Removed from `SRCS_WASM` entirely rather than made
portable, since portability work on unused files is pointless and the
files themselves (Argon2id specifically) have no business in a build
where k_master arrives pre-derived from JS in the first place.

**Fixed:** `cagoule_matrix.c`'s OpenSSL include and cleanse call are now
guarded by the same `#ifndef __EMSCRIPTEN__` pattern already established
in `cagoule_omega_wasm.c`, with a portable volatile-write fallback
(identical idiom to the one already used there — not a new pattern).
Native builds are unaffected (still real `OPENSSL_cleanse`, verified via
full `make tests` rebuild, 17/17 unchanged). One additional bug caught
by the fix's own compile check: the new portable-zero helper used
`uint8_t` before `<stdint.h>` was in scope at that point in the file —
fixed by adding the include explicitly rather than relying on transitive
inclusion order.

**Verification, and an explicit limit on what it proves:** real `emcc`
still isn't reachable from this sandbox — that hasn't changed. What was
verified here: (1) the exact new, leaner `SRCS_WASM` file set compiles
cleanly under `gcc -D__EMSCRIPTEN__`, forcing every `#ifndef
__EMSCRIPTEN__` branch to the WASM side; (2) `nm -u` on the resulting
object files shows zero undefined references to any OpenSSL or Argon2
symbol; (3) the set links as a shared object with zero `libcrypto`/
`libargon2` dependency (`ldd` shows only `libm`/`libc`); (4) loaded that
shared object at runtime via `dlopen()` and called
`cagoule_wasm_encrypt()` through it, producing output **byte-identical**
to the native reference path for the same inputs. This is a native
x86_64 build with the WASM preprocessor branches forced on, not real
wasm32 codegen — it cannot catch anything Emscripten-target-specific
(actual wasm32 ABI issues, linker script problems, `EXPORTED_FUNCTIONS`
name-mangling mismatches). Full suite otherwise unaffected: 17/17 C,
687/12 Python.



**Roadmap Item 1's kill criterion fired.** The IND-CPA proof attempt for
CAGOULE's algebraic layer standing alone (no ChaCha20-Poly1305) did not
converge. Full analysis: `docs/item1_indcpa_proof_attempt_v1.md`
(proof-attempt skeleton, week-0/1 deliverable) and
`docs/item1b_security_margin.md` (security-margin document, differential/
Gröbner-basis scoping). Summary of why:

- Single algebraic round per block — no iterated construction, and no
  block cipher achieves PRF security at one round regardless of S-box
  quality.
- The S-box round function `f(x,rk) = x·rk mod P32_PRIME` is, provably
  (not approximately), a group homomorphism under multiplicative
  difference — `f(c·x,rk) = c·f(x,rk)` with probability exactly 1 for
  any nonzero `c`. This is the precise version of the previously-known
  "degree ~1" finding: not a low-degree estimate, an exact algebraic
  identity, confirmed both analytically and empirically (20,000/20,000
  sampled pairs) in this session.
- Round-key reuse period is 64 blocks (`NUM_ROUND_KEYS`, unchanged), which
  is exploitable in CTR mode's known-input setting given how much of the
  construction is linear or near-linear.
- No existing hardness assumption (DDH, LWE, RSA, discrete log) models
  this specific composition of modular linear algebra and
  multiplicative-Feistel.

**VERSION 0x03 (CGL1, Poly1305-only, no ChaCha20) is retired, effective
this release. There is no opt-in path — `allow_experimental=True` and
`CAGOULE_EXPERIMENTAL_NO_AEAD=1` are both now ignored everywhere they
previously gated behavior:**

- `cagoule.cipher_ctr_raw.encrypt_ctr_raw()` / `decrypt_ctr_raw()` raise
  `Version0x03RetiredError` (subclass of `ExperimentalModeError`, so
  existing `except ExperimentalModeError` call sites keep working)
  unconditionally, before any type validation.
- `cagoule_encrypt_with_handle_raw()` / `cagoule_decrypt_with_handle_raw()`
  (C API) return the new `CAGOULE_API_ERR_RETIRED` unconditionally, before
  any pointer dereference — a NULL handle/pt/out is safe to pass and
  still returns cleanly.
- `cagoule_stream_init()` / `cagoule_stream_init_from_salt()` now always
  produce a VERSION 0x02 (AEAD) session; the pre-existing silent fallback
  behavior (v3.1.0 Findings 3/4 — `allow_experimental=True` without the
  env var already fell back to AEAD rather than erroring) is now
  permanent regardless of the env var too.
- Implementations are gated, not deleted, in the C layer
  (`cagoule_encrypt_with_handle_raw`/`_decrypt_...`): unreachable now, but
  left in place in case a future multi-round design (working name
  pending — previously "HADES," renamed per Item 12's related-work
  section due to a collision with the established HADES design strategy
  in the Poseidon/Starkad literature) needs the plumbing. The Python `cipher_ctr_raw.py` module is likewise
  left in place with its gate function replaced.

**Tests:** the ~30 existing v0x03 tests (C: `test_api_raw.c`, Python:
`test_ctr_raw_api.py`) were rewritten in place, not deleted, per explicit
decision to keep them as permanent regression tests — they now assert
retirement is *enforced*, not merely documented, including the
previously-succeeding case (`allow_experimental=True` + env var both set)
which is the single most important regression to keep. C: 210 assertions,
0 failed. Python: 11 tests, 0 failed (down from 46 collected — the removed
cases were exclusively ones that required 0x03 to actually run, e.g. a
21-way size-parametrized roundtrip and a ciphertext-parity check against
0x02, which have no equivalent once 0x03 never produces output).

Full test suite after retirement: 16/16 C binaries passing, 687 Python
tests passing / 12 skipped (down from 722/12 — same accounting as above,
concentrated in the rewritten file).

**Not in this release:** re-numbering `pyproject.toml`'s version (still
reads `3.0.1`, a pre-existing drift from `cagoule/__version__.py`'s
`3.1.0` — found during Item 0b, out of scope there, still out of scope
here, flagging again since it should get fixed alongside whatever release
process ships this).

---

## v3.2.0 — Python Wrapper Overhead Root Cause (Item 0) — 2026-08-17

**Root cause found and fixed within this release's scope — roadmap Item
0's week-2 decision point resolved as (a), not (b).** Profiled
`encrypt_ctr()` end-to-end with `cProfile` against pre-derived
`CagouleParams` (Argon2id cost excluded, per Item 0's own guidance not to
re-litigate the already-ruled-out ctypes-marshaling hypothesis). Finding:
`cagoule/_binding.py::c_uint8_to_bytes()` — `bytes(arr[:n])` on a ctypes
primitive array — accounted for **58% of total wall time** in a 1 MB
`encrypt_ctr()` call, more than the actual C cipher invocation. Root
cause: `arr[:n]` on a ctypes `c_uint8` array does not perform a bulk
memcpy — it builds a Python list of `n` individually-boxed `int` objects
first, which `bytes()` then consumes. Measured directly: 32.8 ms/call
(1 MB buffer) vs 0.08 ms/call for `ctypes.string_at(ctypes.addressof(arr),
n)`, a ~410x difference on this specific operation, output verified
byte-identical before the change was made.

Fixed at the single shared implementation (6 call sites across
`cipher_ctr.py`, `cipher.py`, `_binding.py` all benefit automatically).
Full test suite unaffected: 687 passed / 12 skipped, unchanged.

**Measured end-to-end impact, same sandbox before/after via
`scripts/bench_pinned.sh`:** Python e2e throughput 18.13 → 41.52 MB/s;
Python-vs-C overhead ~60% → ~21%. These are sandbox-VM figures (governor/
Turbo uncontrolled — see Item 0b's acceptance-bar warning) so the
*absolute* post-fix number should be re-measured on real pinned hardware
before citing it in the ePrint paper, but the *relative* improvement from
this specific fix is a same-environment, same-CPU-state comparison and
is not sensitive to that caveat the way absolute throughput is.

**Also fixed in this pass, found while re-running `scripts/bench_pinned.sh`
against a real-hardware submission:**
- `IS_VM` detection in `scripts/bench_pinned.sh` produced `nonenone` on
  bare metal (`systemd-detect-virt` prints `none` and exits nonzero by
  design on bare metal — a `cmd || echo none` pattern ran both branches
  and concatenated their output). A prior fix attempt (stripping
  newlines) could not have worked, since the bug was two writers, not a
  stray separator. Fixed by checking stdout emptiness directly instead of
  exit code.
- The C-leg statistics (mean/median/min/max) in `bench_pinned.sh`'s
  Markdown output rendered with comma decimals (`38,73`) instead of
  periods (`20.52`, from the Python leg) on at least one real-hardware
  run — a locale-dependent `awk printf "%.2f"` behavior (gawk respects
  `LC_NUMERIC`; this project's own sandbox uses `mawk`, which doesn't,
  which is why this was never caught here). Fixed by pinning
  `LC_NUMERIC=C LC_ALL=C` on both `awk` invocations.
- The Python e2e leg still called `encrypt_ctr()` without pre-derived
  `CagouleParams` in an earlier revision of this script, re-running
  Argon2id (t=3, m=64MB, ~100ms+) inside every timed call — this
  dominated the measurement and produced throughput figures an order of
  magnitude too low (~5 MB/s class). Fixed by deriving `CagouleParams`
  once outside the timed loop, matching how `encrypt_ctr()`'s own
  production callers use it across multiple messages.

---

## v3.2.0 — CLI Binary (Item 7) — 2026-08-17

Thin CLI wrapper over `cagoule_api.c`/`cagoule_stream.c` — no new
cryptographic logic, every encrypt/decrypt/derive call is a direct call
into the already-audited unified C API. Subcommands: `encrypt`,
`decrypt`, `inspect`, `stream-encrypt`. `decrypt` auto-detects
mono-message (`CGL1`) vs stream (`CGLS`, a CLI-invented file framing —
session salt + chunk size header + length-prefixed chunks, since the
streaming API itself has no file format of its own) by magic bytes;
there is no separate `stream-decrypt` subcommand — a design choice, not
something the roadmap specified.

Password input: `--password-stdin` (rejects a TTY), `--password-prompt`
(no-echo via termios, rejects a non-TTY), `--password VALUE` (marked
`[INSECURE]` in `--help`, not hidden). The insecure flag's exposure claim
was verified directly, not just asserted: captured `ps -p <pid> -o args`
mid-run and confirmed the password is plaintext-visible in the process
argument list for the command's lifetime.

Two Makefile targets: `cagoule` (dynamic, links `libcagoule.so`) and
`cagoule-static` (statically linked, zero runtime dependencies — `ldd`
reports "not a dynamic executable"). `cagoule` uses `$ORIGIN` for its
rpath rather than the bare `.` the existing `test_*` binaries use — see
Item 0b's `nonenone`/rpath entry above for what goes wrong with the
latter once a binary needs to run from somewhere other than
`cagoule/c/`; confirmed working from an arbitrary CWD with no
`LD_LIBRARY_PATH` set.

**Sizing (this build host: Ubuntu x86_64, glibc):** `cagoule-static`
stripped = **5.38 MB**, under the 10MB target Item 8 needs. Built against
**glibc**, not the musl this project's actual Alpine target (Item 8)
ships — static-linking OpenSSL against glibc produces expected NSS
linker warnings (`dlopen`/`getaddrinfo`/`gethostbyname`), harmless here
since this CLI never touches DNS/hostname resolution, but musl doesn't
have this complication at all and is a meaningfully different build
target. **Not yet built or measured on musl/Alpine** — do the real Item
8 verification there before trusting this glibc number as representative.

Full round-trip tested for all four subcommands: encrypt/decrypt/inspect
(mono-message), stream-encrypt/decrypt at both default (65536B) and small
(4096B, forcing many chunks) chunk sizes, empty-file edge case, wrong-
password rejection (exit 3, no output file written), tampered-ciphertext
rejection, missing-required-argument handling (exit 1),
`--password-prompt`-on-non-TTY and `--password-stdin`-on-TTY rejection
(both exit 1 with a clear message rather than hanging or misbehaving).
Full existing test suite unaffected: 16/16 C binaries, 687/12 Python —
the new `cagoule`/`cagoule-static` Makefile targets are additive and not
part of the `tests` target's dependency chain.

---

## v3.2.0 — Constant-Time Evidence (Items 6, 6b) — 2026-08-17

**Item 6 (primitive-level dudect):** ran the existing `test_constant_time.c`
harness (`make test-ct`) three times. Calibration clean each time
(t=1.00/0.03/1.73). 10/16 isolated arithmetic microbenchmarks
(`mulmod_mersenne64x4`, `mulmod64x4`) showed apparent leaks — but *which*
specific primes flagged changed on every single run, which a genuine
hardware-level leak would not do. Built and ran an interleaved-measurement
variant to rule out sequential-block thermal drift as the cause; it
didn't resolve the instability either. The one test that stayed clean
across all three runs and both harness variants: full CTR keystream
generation (the operation that actually executes during real encryption,
not an isolated single-operation microbenchmark) — 0/4 primes leaking,
every time. Per the roadmap's own decision rule, this is a confirmed
measurement artifact, not a confirmed leak — documented honestly in
SECURITY.md §7.1b rather than rounded up to either "safe" or "Blocker."
Two flat "the C layer is constant-time" assertions elsewhere in
SECURITY.md (§1, §5.2) were corrected to reflect that this was
design-intent-only until this pass, not previously-confirmed fact. Real
re-measurement on Item 0b's pinned hardware is the actual next step, not
done here.

**Item 6b (wrapper-level dudect):** new `scripts/wrapper_dudect.py`,
interleaved fixed-vs-random-payload measurement of `encrypt_ctr()`
end-to-end. Item 0's automatic Blocker-promotion trigger did not fire
(that profiling found fixed overhead, not data-dependent timing), so this
ran as a normal-priority item. Three runs: t = -1.23, 0.66, -1.05 — clean
and, unlike Item 6's primitive-level results, stable in both sign and
magnitude across runs. Documented in SECURITY.md §7.1c.

Also found and fixed in passing: a stale `cagoule/libcagoule.so` (build
artifact, wrong mtime) was triggering `_binding.py`'s existing
mismatch-detection warning on every import. Removed — not a recurrence of
the §6.1b bug that warning exists to catch, just leftover build output
that should have been gitignored.

---

## v3.2.0 — decrypt_into + mlock (Item 10) — 2026-08-17

**Correction to the roadmap's own framing, found before implementing:**
`cagoule_decrypt_with_handle()` already wrote final plaintext directly to
the caller's buffer — it never heap-allocated plaintext in the first
place. Item 10's stated goal ("caller-owned output buffer, no allocation
inside the library for the plaintext") was already half-true. The one
remaining internal allocation was for *intermediate* ciphertext
(post-ChaCha20, pre-algebraic-CTR), correctly cleansed before free, not
final plaintext.

Given that, implemented two genuinely new things:

- **`cagoule_key_handle_lock()`/`unlock()`** — `mlock()`/`munlock()`
  wrapping the handle's full `CagouleDerivedParams` (embedded by value,
  one allocation, so `sizeof(*handle)` covers everything). New error
  code `CAGOULE_API_ERR_MLOCK` (-10) for the documented Linux failure
  modes (RLIMIT_MEMLOCK, missing CAP_IPC_LOCK). **Verified working, not
  just non-erroring:** read `/proc/<pid>/status`'s `VmLck` field directly
  in-process before/after — 0kB → 4kB → 0kB, confirming real memory got
  pinned and released, not a silent no-op.
- **`cagoule_decrypt_into()`** — same contract as
  `cagoule_decrypt_with_handle()`, plus: for messages up to
  `CAGOULE_DECRYPT_INTO_STACK_THRESHOLD` (8192 bytes), the intermediate
  ciphertext buffer is stack-allocated instead of heap-allocated,
  eliminating the heap allocator from the picture entirely for typical
  small messages, not just for the final plaintext. Falls back to the
  existing heap-allocate-and-cleanse behavior above the threshold, for
  the same reason `cagoule_decrypt_with_handle()` does it that way —
  unbounded stack allocation for arbitrary input size is its own risk.

Tested: stack path, heap-fallback path (5000 bytes over threshold),
exact-threshold boundary, wrong-password rejection, buffer-too-small
rejection, and a direct byte-for-byte cross-check against
`cagoule_decrypt_with_handle()`'s output on the same input — 15/15
checks passed. Full existing suite unaffected: 16/16 C, 687/12 Python.

---

## v3.2.0 — Key-Wrap API (Item 11) — 2026-08-17

Spec reviewed and approved (`docs/item11_keywrap_spec.md`) before any
code was written, per explicit instruction — same scrutiny standard as
the v3.0.1 CTR IV fix and v3.1.0 Poly1305 key-reuse fix, both of which
were real production bugs in exactly this class of nonce/key handling.

**A real construction bug was found and fixed during implementation, not
during review — reported immediately rather than patched silently.** The
reviewed spec's wire format omitted the nonce field, reasoning the
receiver could recompute it. Wrong: the nonce is derived *from* the
plaintext, which is exactly what `unwrap` is trying to recover —
circular. Every real SIV construction transmits the synthetic IV for
exactly this reason. Fixed: wire format now includes the 12-byte nonce.
`unwrap` decrypts with the transmitted nonce, then re-derives the
expected nonce from the recovered plaintext and verifies a match via
`CRYPTO_memcmp` — a consistency check on the deterministic scheme, not
an independent security mechanism (ChaCha20-Poly1305's own tag already
provides authenticity regardless of nonce origin).

**Reviewed decisions, all implemented as specified:**
- `k_wrap = HKDF(k_master, "CAGOULE_WRAP_KEY", 32)`, not tied to
  `CagouleKeyHandle` — raw 64-byte `master_key` parameter.
- `nonce = HKDF(k_master, "CAGOULE_WRAP_NONCE" || key_id || plaintext, 12)`,
  with an added 1-byte length-prefix on `key_id` (found during spec
  writing, not part of the original decision) closing a concatenation-
  ambiguity gap — without it, `key_id="AB",plaintext="CD"` and
  `key_id="A",plaintext="BCD"` would derive the same nonce.
- No AAD parameter on the AEAD call; `key_id` (optional, ≤32 bytes,
  defaults to empty) affects nonce derivation only.
- Required security argument for substituting HKDF-Expand (HMAC-based)
  for RFC 5297's CMAC-based S2V — five-step argument in the spec,
  citations verified via search rather than memory: Rogaway & Shrimpton
  (EUROCRYPT 2006) define DAE/SIV security generically over "a PRF," not
  CMAC-specifically; HMAC has an independent PRF-security proof at least
  as strong as CMAC's (Bellare, CRYPTO 2006, removing even the
  collision-resistance dependency the original 1996 proof needed); for a
  12-byte output, `cagoule_kdf.c`'s `hkdf_expand()` reduces to exactly
  one truncated HMAC-SHA256 call, verified directly against source, not
  assumed.

`CAGOULE_WRAP_KEY_MAX_LEN` = 64 bytes, hard limit — this is not a
general-purpose `encrypt()`. New functions `cagoule_wrap_key()`/
`cagoule_unwrap_key()`, new error path reuses existing
`CAGOULE_API_ERR_AUTH`/`_SIZE`/`_FORMAT`/`_NULL`/`_KDF` codes, no new
error codes needed.

Tested: 24 checks — basic round-trip, determinism (re-wrapping the same
key produces byte-identical output, the intended SIV property),
different keys produce different output, `key_id` domain separation
(different `key_id` → different ciphertext; wrong or missing `key_id` at
unwrap → `CAGOULE_API_ERR_AUTH`), wrong `master_key` rejected, tampered
ciphertext rejected, **tampered nonce specifically rejected** (the new
field), boundary sizes (1-byte and 64-byte keys succeed, 0-byte and
65-byte keys rejected; 32-byte `key_id` succeeds, 33-byte rejected),
malformed wire format rejected, undersized output buffer rejected.
Re-ran under AddressSanitizer after a plain build crashed — root cause
was an undersized buffer in the *test harness* (64 bytes for a 65-byte
value), not the library; confirmed clean under ASan after fixing the
test. Full suite unaffected: 16/16 C, 687/12 Python.

---

## v3.1.0 — Feature Release + Post-Release Audit (2026-07-16)

v3.1.0 adds the unified C API (`cagoule_api.c`), the streaming API with
per-chunk MAC (`cagoule_stream.c`), the ARM NEON backend, and the
experimental Poly1305-only mode (v0x03). This entry also folds in an
audit pass performed against the tagged v3.1.0 codebase — the fixes,
performance work, and new tests below were verified against this
version, not released separately.

**16 C test binaries, 468,857+ assertions. 722 Python tests, 12 skipped, 0 fail.**

### Security fixes

Findings below are cited by the ID used in their own code comments
(`audit round 2, <ID>`), so anyone reading the corresponding fix in the
source can cross-reference this entry. This list reflects only findings
with verifiable fixes in the code — see the note at the end of this
section on scope.

**C2 (Critical) — Poly1305 key reuse across messages in RAW mode (v0x03)**

`poly_key` was derived once per `CagouleDerivedParams` (shared across
every message under a handle) instead of per-message. Any two RAW-mode
messages encrypted under the same handle shared a Poly1305 key, enabling
cross-message tag forgery. Fixed by binding `poly_key` to each message's
own salt, derived fresh per call. This is also the specific advisory
tracked as `CAGOULE-2026-003` in `SECURITY.md`. Regression test:
`test_api_raw.c` Suite 3 (added as part of finding N4, below), which
captures a tag from one message and confirms it cannot authenticate a
different message under the same handle.

**H1 / H2 — delta derivation formula diverged between C and Python**

`cagoule_params.c`'s delta-to-round-key formula used `delta %= p` (can
be 0), while `params.py::derive()` used `delta = (raw_delta % (p-1)) + 1`
(always in `[1, p-1]`). These produced different round keys for
identical `(password, salt)` inputs — a genuine C/Python interop break,
not just a style inconsistency. Fixed by aligning the C formula to match
Python's (Option B in both fix comments). **This is the breaking change
noted below:** ciphertexts produced by a pre-fix C build are not
guaranteed to decrypt correctly against a post-fix Python installation
using the same password, or vice versa, for the small fraction of
derivations where the two formulas previously disagreed.

**H3 — HKDF intermediate buffers not cleansed on any exit path**

`cagoule_kdf.c`'s `hkdf_sha256`: `t_prev`, `buf`, `t_cur` (HMAC
intermediate output, equivalent to keystream material) were never
zeroized before return on any path. Fixed via a single `done` label
covering success, HMAC-error, and normal-loop exits.

**H5 — companion HKDF stack-cleanse gap in `cagoule_omega.c`**

Same defect class as H3, found separately in
`cagoule_omega_generate_round_keys`: sensitive buffers were cleansed on
the success path but not on the HKDF-failure error path. Fixed by
cleansing `key_material`/`rk_bytes` on the error path too, using
`OPENSSL_cleanse` (this also closed a related consistency gap — this
file was the last one in the codebase still using a hand-rolled
`volatile` zeroize loop instead of `OPENSSL_cleanse`; unified to match
every other file).

**M2 — plaintext left in `out` buffer on a downstream error path**

`cipher_ctr.py`: an error after plaintext had already been written to
`out` left it there instead of zeroizing before returning the error.

**M4 — buffer-pool reentrancy guard had an unsafe check-then-set ordering**

`_buffer_pool.py`: the original ordering allowed a narrow window where
nested reentrant calls (e.g. a logging handler that itself encrypts)
could observe stale guard state. Fixed by correcting the ordering. (A
related, lower-severity refinement — using a depth counter instead of a
boolean flag to correctly handle 2+ levels of nesting — remains open;
noted in Known Issues below.)

**M5 — CBC Z-shift subtraction relied on an unmasked byte value**

`cagoule_cipher.c`: the unsigned-wraparound subtraction trick needed an
explicit `& 0xFF` mask that was missing in one code path.

**M6 — CBC/CTR/RAW pipelines' wire-format assembly consolidated into `format.py`**

Previously, `cipher.py`, `cipher_ctr.py`, and `cipher_ctr_raw.py` each
inlined their own byte concatenation for the CGL1 header. Consolidated
to call `format.py::serialize_from_aead`/`serialize_raw` instead,
tested against real ciphertexts produced by each pipeline. **Note:**
`format.py`'s own header comment was not updated when this consolidation
happened, and still incorrectly claims "no production caller" — see the
Inline Comments fix below; this changelog entry documents the
consolidation, the comment fix documents correcting the record of it.

**M8 — `secure_zeroize` used `ctypes.c_char * n` where a `bytearray`-backed buffer was needed**

`utils.py`: the original implementation could allocate a temporary
all-zero object rather than zeroing the caller's actual backing memory.

**M9 — RAW-mode (v0x03) IV derivation truncated the message salt, breaking C/Python interop**

`cagoule_api.c`'s RAW-mode call sites reused the AEAD-mode `derive_iv()`
helper (typed for a 12-byte nonce) with a 32-byte message salt as input.
Only the first 12 of 32 salt bytes were used; the remaining 20 were
silently dropped. Verified by direct cross-language test: for the same
`(k_master, salt)`, the C-derived IV and Python-derived IV differed —
every RAW-mode ciphertext produced by `cagoule_encrypt_with_handle_raw`
was undecryptable by `cipher_ctr_raw.py`, and vice versa, even with
identical keys (this was independent of, and in addition to, H1/H2).
Fixed by deriving the RAW-mode IV from the full 32-byte salt.

**N3 — `derive_k_master()`'s `fast_mode` parameter did not reach the Argon2id call on one path**

`params.py`: a code path bypassed the `fast_mode` cost-parameter
selection, always using production Argon2id cost even when a caller
explicitly requested the cheaper test-only parameters.

**N5 — `PROFILE_CTR`-only function called unconditionally outside its guard**

`cagoule_ctr_print_profile()` only exists when compiled with
`-DPROFILE_CTR`, but was called from a code path reachable in the
standard (non-profiling) build, which would fail to link. Fixed by
guarding both the declaration and the call site consistently. This
specific bug class (a function whose existence depends on a compile
flag, called from code that doesn't check for that flag) was
re-encountered and deliberately avoided during this pass's own AVX2
profiling instrumentation work — see the discipline described in §6.1a
of `SECURITY.md`.

**N4 — zero C-level test coverage of the `CagouleKeyHandle` API before this pass**

Before `test_api_raw.c` existed, `cagoule_api.c`'s handle-based path
(`cagoule_derive_key` / `*_with_handle` / `*_with_handle_raw`) had no C
test coverage and no Python test exercised the C handle via ctypes
either. This is exactly the blind spot that let C2 go undetected for a
full audit cycle — two prior review passes checked the Python RAW path
without ever testing the C equivalent. `test_api_raw.c` was written
specifically to close this, and has since been extended twice more in
this pass (all 8 Mersenne primes, zero-length plaintext, buffer
boundary edge cases — 337 → 364 assertions).

**Scope note on this list:** earlier internal tracking referenced
additional finding IDs (H4, M16, N1, N2) that do not correspond to any
fix present in this codebase — grepped exhaustively across all C and
Python source and every project doc before writing this entry, with
zero matches. They are not included above because there is nothing to
verify or cite; if they describe real, separate work, it was not merged
into what's being audited here.

### Performance

The AVX2 CTR matrix multiply was doing a full modular reduction after
every multiply-accumulate (256 reductions per 16×16 block) instead of
accumulating raw products and reducing once (16 reductions per block) —
the same deferred-reduction strategy the scalar path already used.
Fixed via a new, CTR-only function (`cagoule_matrix_mul_avx2_lazy`);
CBC is unaffected and continues using the original function, since the
byte-range-input precondition the fix depends on does not hold for
CBC's full-field-element chaining. Verified via the full regression
suite plus 1.6M+ adversarial fuzz trials (0 mismatches) targeting the
exact carry-overflow conditions the new accumulator logic has to
handle correctly.

| Path | Before | After |
|---|---|---|
| CTR (C, AVX2, production config — Z-shift active) | ~20–31 MB/s | **50.5 MB/s** |
| CTR (C, AVX2, best-case single run) | ~20–31 MB/s | **52.8 MB/s** |
| CTR (C, forced scalar) | — | 45.8 MB/s |
| CTR (Python e2e) | — | 26–32 MB/s |

The C benchmark itself (`bench_ctr()` in `test_ctr.c`) was also corrected
in this pass — it previously measured with Z-Domain Shifting disabled
(`NULL, 0`), which no real caller does. It now matches production usage.
Python e2e throughput required a separate, unrelated fix: `_binding.py`
was loading a stale, pre-fix copy of `libcagoule.so` from the package
directory rather than the current build (see `_find_lib()` hardening,
below, and `SECURITY.md` §6.1b for the full account). See `SECURITY.md`
§6.1 for methodology caveats — these numbers come from a single-vCPU,
unpinned virtualized environment with documented ~2× run-to-run variance.

### New tests

- `test_params_kat.c` (new, 17 assertions) — closes a real gap:
  `cagoule_params_derive` had zero test coverage anywhere, despite
  backing both the unified C API and the streaming API. Cross-checked
  byte-for-byte against the Python reference (`CagouleParams.derive`,
  `fast_mode=False` to match C's real Argon2id parameters) for a fixed
  `(password, salt)`: `k_master`, `p`, `k_mersenne`, `n`, `k_stream`, and
  the complete 64-element `round_keys[]` and 16-element `z_offset[]`
  arrays all matched exactly. That cross-checked result is now a
  permanent, self-contained C KAT — no Python needed to run it going forward.
- `test_stream.c` extended (33 → 76 assertions) — added an exact
  3-chunk session test, dedicated session-salt correctness properties
  (freshness across independent sessions, correct round-trip, and a
  negative control confirming the wrong salt fails to decrypt),
  `init_from_salt`'s positive path with a caller-supplied salt (only
  its error paths were tested before), and edge-case chunk sizes
  (1 byte, 16 bytes, 64 KB).
- `test_api_raw.c` extended (337 → 364 assertions) — round-trip
  coverage across all 8 production Mersenne primes (driven through the
  real, intentionally-opaque `cagoule_derive_key` API — `cagoule_params_derive`
  was used only as an offline salt-search tool to find one salt per
  prime, never to peek inside the opaque handle), zero-length plaintext
  for both AEAD and RAW modes, and buffer-boundary edge cases (exact-fit
  vs. off-by-one on both encrypt and decrypt).
- `test_error_paths.c` (new, 43 assertions) — `cagoule_encrypt_v3`/
  `cagoule_decrypt_v3` had zero coverage anywhere before this file:
  round-trip, wrong password, corrupted ciphertext, three distinct
  truncation cases, bad magic/version bytes, full NULL guards. Also
  closes two asymmetries found by reading the source directly:
  `cagoule_ctr_decrypt` had no NULL-guard tests of its own (only
  `cagoule_ctr_encrypt` did), and `cagoule_cbc_decrypt` only had 2 of 6
  possible NULL-checkable arguments tested.

### Breaking changes

- **Delta derivation unified (C and Python now agree) — see H1/H2
  above.** If you have ciphertexts encrypted with a build predating
  this fix, re-derive and verify decryption still works before relying
  on cross-version compatibility; the two formulas only disagreed for a
  subset of derivations, so most existing ciphertexts are unaffected,
  but this was not exhaustively characterized.
- **`_find_lib()` behavior change:** if two different copies of
  `libcagoule.so` exist on a system (e.g. a stale installed copy
  alongside a fresh build), Python will now load the newer one and emit
  a `RuntimeWarning`, instead of silently preferring the first path
  checked. If your deployment relies on a specific stale copy being
  loaded (unlikely, but possible with a pinned `LIBCAGOULE_PATH` this
  does not affect), verify behavior after upgrading.

### Known issues

- **Python e2e throughput (26–32 MB/s) is environment-dependent.**
  Verified this is genuine single-vCPU VM run-to-run variance (confirmed
  by re-measuring the identical build/data multiple times), not a
  regression or a data-dependent bug — see `SECURITY.md` §6.1/§6.1b.
- **IND-CPA for the algebraic layer remains unproven** — conjectured
  only, per the existing roadmap. Unchanged by this pass.
- **S-box algebraic degree is 1** (2-round Feistel, linear round
  function) — known weakness, v3.2.0 plans a high-round power-map
  redesign. Unchanged by this pass.
- **ARM NEON backend is implemented but not execution-tested** on real
  ARM hardware — cross-compiled and hand-traced for logical
  consistency against the AVX2 reference layout only.
- **`_buffer_pool.py`'s reentrancy guard uses a boolean, not a depth
  counter** — correctly handles single-level reentrancy (the realistic
  case) but not 2+ levels of nested reentrant calls. Not fixed in this
  pass; low real-world likelihood, flagged for follow-up.
- **`cagoule_params_derive` KAT covers one fixed `(password, salt)`
  pair.** `test_params_kat.c` closes the "zero coverage" gap but is not
  a property-based/fuzzed cross-check across many inputs.

---

## v3.0.1 — Security Patch (2026-07-13)

This release closes 10 bugs identified during an independent empirical audit
of v3.0.0 + the v3.1.0 feature branch. All fixes are verified by re-running
the original exploit or test scenario, not just by code inspection.

**713 Python tests pass. 7 C test binaries pass (468,857+ assertions). 0 failures.**

### Critical Fixes

**Bug 2 — CTR two-time-pad via shared `params=` (3 iterations to close)**

Root cause: IV was derived from `k_master` alone — shared `params` meant
shared IV across all messages, enabling keystream reuse. Three fix attempts
were required:
- Attempt 1: dual-path (`msg_salt` for bulk, none for single) — single-message
  path untouched; bulk decrypt side never updated.
- Attempt 2: unified `header_salt` formula — correct on the encrypt side but
  broke the CGL1 invariant: fresh `os.urandom()` written to header ≠ `params.salt`
  that produced `k_master`/`k_stream`, making cross-session decryption impossible.
- **Final fix (this release):** IV bound to the ChaCha20 **nonce** (12 bytes,
  already random per message, already in the CGL1 header):
  `IV = HKDF(k_master, b'CAGOULE_CTR_V30' + nonce, 8)`.
  Header salt = `params.salt` in shared mode, preserving the CGL1 invariant
  `(password, header_salt) → k_master/k_stream` fully reproducible cross-session.
  Added `test_cross_session_roundtrip_no_params_object` — the test that would
  have caught every previous broken fix immediately.

**Bug 6 — Python fallback S-box completely unkeyed for production primes**

`SBoxPython.from_delta` silently used `x³ mod p` (ignoring `delta` entirely)
for all primes ≥ `_LARGE_PRIME_THRESHOLD`. In a pure-Python deployment without
`libcagoule.so`, the nonlinear layer contributed zero key material.
Fix: full port of the 2-round Feistel with cycle-walking, bit-exact against C
across all 8 Mersenne-64 primes × 4 deltas × 500 values (16,000 comparisons,
0 mismatches). Two bugs found during porting: XOR (not addition) for half-block
combination, and correct uint32 masking per the C implementation.

### High Severity Fixes

**Bug 3 — `CagouleParams.__reduce__` leaked `k_master` in plaintext via pickle**

`ProcessPoolExecutor` (recommended in the docstring) pickles arguments through
OS IPC pipes. `k_master` appeared verbatim in the pickle blob. Fix: `__reduce__`
now raises `TypeError` with an explicit explanation and the safe alternative.
Companion fix: `cipher.py` docstring updated to stop recommending `ProcessPoolExecutor`.

**Bug 7 — `Fp2Element.sqrt()` wrong formula + deeper structural finding**

Two formula attempts failed (`(p²+1)//4`, `(p²+p)//4`) because `p ≡ 1 mod 4`
for all production primes. The real finding: `Z/pZ[t]/(t²+t+1)` is only a field
when `p ≡ 2 mod 3`. Two of the 8 production primes (k=189, k=279) are not fields
under this construction — `sqrt()` cannot apply. Fix: Tonelli-Shanks generalized
to `Fp²`, with explicit `ArithmeticError` for non-field primes. Confirmed inert
in production (`mu.py` already avoids those 2 primes via strategy A). Test rewritten
to verify against brute-force ground truth (120/120, 0 mismatches) rather than
silently accepting `ArithmeticError` as a pass.

### Medium Severity Fixes

**Bug 1 — `_buffer_pool.py::_get_rk_arr` missing memset on grow path**

The other 3 pool functions (`_get_padded_buf`, `_get_out_buf`, `_get_input_buf`)
zeroize the old buffer before replacing it on a grow request. `_get_rk_arr` did
not, leaving stale round-key material from a previous (possibly different-password)
operation in the unused tail. Currently inert (C layer only reads `nk` explicit
elements), but inconsistent with the file's own declared security model. Fixed.

**Bug 5 — `omega.py` mpmath gate structurally unreachable**

`mpmath` was imported only inside `if not _OMEGA_C_SYMBOLS_OK` — meaning on any
normal build with `libcagoule.so`, `_mpmath_available` stayed `False` permanently,
silently skipping all 8 `TestBitExactCompatibility` tests. These tests verify C↔Python
bit-exact agreement for ζ(2n) round-key derivation — the one place a real
cross-backend divergence would matter. Fix: unconditional import.

### Low Severity / Code Quality Fixes

**Bug 4 — `migrate_cbc_to_ctr()` zeroizes a copy, not the original**

Not fixable without `decrypt_into(buf)` API (deferred to v3.2.0). `bytes` is
immutable in CPython — any zeroize call on `bytearray(plaintext)` touches a copy.
The docstring now documents this limitation honestly rather than implying secure wipe.

**Bug 8 — `_parse_cgl1` rejected version 0x02 with a generic error**

The function should reject 0x02 (it is the CBC-only parser). The bug was the
quality of the rejection: no indication of what went wrong or where to look.
Fix: explicit message "version CTR received in CBC parser — use `decrypt()` or
`decrypt_ctr()`."

**Bug 9 — `mu.py` dead functions with missing collision avoidance**

`generate_vandermonde_nodes` and `generate_cauchy_beta`: both have zero callers,
both lack the deduplication that `params._derive_nodes` and `matrix.py` implement.
Fix: both now raise `NotImplementedError` with documentation of the bug and
redirection to the correct production functions.

**Bug 10 — `sbox_analysis_report` tested the wrong S-box**

The corrected report tested `x³+cx` on small primes (p < 100), not the production
Feistel construction. Fix: report regenerated against `SBoxC` (real C Feistel).
Added explicit statistical detection floor: 50,000 samples has zero power to detect
biases in the `~2⁻⁶⁴` probability regime that matters cryptographically. IND-CPA
status: NON PROVED — formal analysis required.

### Wire Format Compatibility

v3.0.1 CTR ciphertexts (CGL1 v0x02) are **not compatible** with v3.0.0 CTR
ciphertexts. The IV formula changed (now includes the ChaCha20 nonce). CBC
ciphertexts (CGL1 v0x01) are unaffected.

---

## v3.0.0 — CTR Mode Release (2026-05-28)

Initial public release with CTR mode pipeline, AVX2 4x keystream, CGL1 v0x02
format, auto-dispatch decrypt, and Python CTR layer with C backend + fallback.