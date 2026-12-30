# CAGOULE v3.2.0

*Cryptographie Algébrique Géométrique par Ondes et Logique Entrelacée*

A hybrid symmetric encryption **research project**: a standard ChaCha20-Poly1305
AEAD envelope around a novel algebraic diffusion layer, built so the algebraic
layer's own security status can be evaluated independently of the envelope.
**The outer layer is proven. The inner layer is the research.** This README
says precisely which is which, and what happened when we tried to prove the
inner layer.

Tag: `v3.2.0-recovery`. Tree: clean.

## Table of Contents

1. [At a glance](#1-at-a-glance)
2. [Why this exists](#2-why-this-exists)
3. [Where to start](#3-where-to-start)
4. [Quick start](#4-quick-start)
5. [The design: hybrid layers](#5-the-design-hybrid-layers)
6. [The algebraic layer](#6-the-algebraic-layer)
7. [What happened when we tried to prove it](#7-what-happened-when-we-tried-to-prove-it)
8. [The wire format (CGL1)](#8-the-wire-format-cgl1)
9. [The audit](#9-the-audit)
10. [Worked example: the KAT path](#10-worked-example-the-kat-path)
11. [Worked example: the CTR stream](#11-worked-example-the-ctr-stream)
12. [Command-line interface](#12-command-line-interface)
13. [Language wrappers](#13-language-wrappers)
14. [Validation](#14-validation)
15. [Continuous integration](#15-continuous-integration)
16. [Release pipeline](#16-release-pipeline)
17. [Versioning](#17-versioning)
18. [Project structure](#18-project-structure)
19. [Documentation index](#19-documentation-index)
20. [Contributing](#20-contributing)
21. [Known limitations](#21-known-limitations)
22. [FAQ](#22-faq)
23. [Consumed by](#23-consumed-by)
24. [License and author](#24-license-and-author)
25. [What's next](#25-whats-next)

---

## 1. At a glance

| | |
|---|---|
| Version | 3.2.0 (tag `v3.2.0-recovery`) |
| C test binaries | 17/17 passing |
| Python tests | 688 passed, 12 skipped |
| Audit findings | 124 total — 8 Tier 1, 35 Tier 2, 50 Tier 3, 31 Tier 4 (1 rejected on re-review) |
| Tier 1 (Critical) resolution | 8/8 resolved |
| Tier 2 (High) resolution | 35/35 resolved |
| Tier 3 (Medium) resolution | 0/50 — open, the docs-sweep workstream |
| Tier 4 (Low) resolution | 0/31 — open, cosmetic batch |
| Wire format versions | `0x01` CBC (legacy), `0x02` CTR (default), `0x03` (retired, no opt-in) |
| Algebraic modulus | one of 8 Mersenne-64 pool primes, HKDF-selected per key |
| Round keys | 64, cycling every 64 blocks |
| Default-mode security | rests entirely on ChaCha20-Poly1305 IND-CCA2; unaffected by the algebraic layer's open questions |
| Algebraic-layer security | **no IND-CPA proof** — the proof attempt concluded no reduction converges (§7) |
| Outer-layer overhead | 65 bytes (`0x01`/`0x02`); retired `0x03` was 53 bytes |
| Author | Slim Issa (LASS), Kairouan, Tunisia |

A note on the Python figure before you quote it elsewhere: this project's own
docs disagree with themselves about it — the badge says 687, the Project
Structure section says "722 tests, 12 skipped", and CHANGELOG.md says 687/12
(this is itself audit finding 71, still open). None of those three numbers is
what a clean run of this exact tree reports. **688 passed, 12 skipped** is
what `python3 -m pytest tests/ -q` actually printed against this tree, and
it's the number used throughout this document.

## 2. Why this exists

CAGOULE is **not** a production replacement for AES-GCM or ChaCha20-Poly1305.
It is a research platform for studying algebraic cipher design. Every message
is wrapped in a standard ChaCha20-Poly1305 AEAD envelope whose IND-CCA2
security does not depend on the algebraic layer's own strength — that
envelope is the thing protecting your data today. The algebraic layer
(Vandermonde/Cauchy diffusion over `Z/pZ`, a Feistel S-box, ζ(2n)-seeded round
keys) is the thing being studied, not the thing being relied on.

The project's honesty requirement, beyond what a typical production cipher
README owes you: a research cipher's README has to say what is **not** proven,
not just what is. Section 7 is the part of this document doing that work.

## 3. Where to start

| Role | Start here |
|---|---|
| Cryptographer evaluating the algebraic layer | §6 (the construction), §7 (the proof attempt and its conclusion), `docs/item1_indcpa_proof_attempt_v1.md`, `docs/item1b_security_margin.md` |
| Security reviewer | `SECURITY.md` (threat model), §9 (the audit), §21 (known limitations) |
| Implementer wiring CAGOULE into something | §4 (quick start), §12 (CLI), §13 (wrappers) |
| Auditor reviewing the audit file itself | `docs/audit_v3.2.0.md`, §9 below (which findings are actually closed, verified against source, not just claimed) |
| CI maintainer | §15, `.github/workflows/ci.yml`, `ci-examples/` (explicitly *not* live CI) |
| Paper author (ePrint Branch B) | `docs/item1b_security_margin.md`, `docs/paper/item12_paper_skeleton.md`, `docs/paper_branch_b_abstract.md` |
| Someone deciding whether to use this for real data | §2, §21, §22 — short answer: no, this isn't that kind of project yet |
| Contributor | §20 |
| Someone just trying the CLI | §4's CLI block, §12 |
| Someone chasing the WASM demo | §13's wrapper table, `cagoule/c/wasm/html/` |

## 4. Quick start

### Build the C backend

```bash
sudo apt install libargon2-dev libssl-dev   # Ubuntu/Debian
cd cagoule/c && make && make tests          # 17/17 should pass
```

### Python

```python
from cagoule import encrypt, decrypt

ct = encrypt(b"hello", b"my password")      # CGL1 v0x02 (CTR + ChaCha20-Poly1305)
pt = decrypt(ct, b"my password")             # auto-dispatches v0x01 CBC / v0x02 CTR

from cagoule.cipher_ctr import encrypt_ctr
ct2 = encrypt_ctr(b"hello", b"my password")  # same mode, explicit entry point
```

**Naming collision to know about before you grep the codebase:** `encrypt_ctr`
(production CTR path, above) and `cagoule_encrypt_v3`/`encrypt_v3` (the C API
and KAT/testing entry point, named after the *library's* v3.x line, not after
the retired wire-format byte `0x03`) are two different things that sound
related and aren't. See §22.

**KDF amortization** (encrypting many messages under one password):

```python
from cagoule.params import CagouleParams
params = CagouleParams.derive(b"my password", salt=None)  # runs Argon2id once
ct1 = encrypt_ctr(msg1, params=params)
ct2 = encrypt_ctr(msg2, params=params)
# params.zeroize() called automatically on exit
```

Skipping this and calling `encrypt()`/`encrypt_ctr()` directly per message
re-runs Argon2id every time — correct, but the dominant cost of every call.

### C

```c
#include "cagoule_api.h"
int rc = cagoule_encrypt_v3(password, pwd_len, plaintext, pt_len, salt, salt_len, out);
// or, for many messages under one derived key:
CagouleKeyHandle *h = cagoule_derive_key(password, pwd_len, salt, salt_len);
cagoule_encrypt_with_handle(h, plaintext, pt_len, out);
```

### CLI

```bash
echo -n "my password" | cagoule encrypt --password-stdin -i plaintext.bin -o out.cagoule
```

### WASM

```js
cagoule_wasm_encrypt(k_master, salt, p, plaintext, pt_len, out);  // raw algebraic CTR, isolated
```

## 5. The design: hybrid layers

Two layers, stacked, with different proof status:

| Layer | Primitives | Status |
|---|---|---|
| Standard (outer) | Argon2id (KDF), HKDF-SHA256, ChaCha20-Poly1305 (AEAD) | Proven. Standardized, widely deployed, independently analyzed primitives. |
| Algebraic (inner) | Mersenne-64 pool, Vandermonde/Cauchy MDS matrix, 2-round Feistel S-box, ζ(2n)-seeded round keys, CTR mode | The research contribution. **No IND-CPA proof** — see §7. |

The thesis this architecture is built to support: **even if the algebraic
layer turned out to be fully broken as a standalone primitive, the default
mode's ChaCha20-Poly1305 AEAD still provides the IND-CCA2 guarantee**, because
the algebraic layer's output never substitutes for the AEAD — it runs
alongside it, inside the envelope. This is why VERSION `0x03` (the mode that
exposed the algebraic layer *without* the outer AEAD, letting it stand on its
own) could be retired outright in v3.2.0 the moment its own proof attempt
concluded negatively (§7), without touching the default mode's security
claim at all.

## 6. The algebraic layer

Per block, once (not iterated):

```
Z-mask → MDS matrix multiply → Feistel S-box → round-key add
```

- **Z-Domain Shift** — a secret, per-lane additive offset mod 256, HKDF-derived
  from `k_master`, applied to the 16 input lanes before anything else.
- **Mersenne-64 pool** — the working modulus `p` is one of 8 fixed 64-bit
  Mersenne primes, HKDF-selected per derived key
  (`cagoule/params.py:232-233`, `prime_idx = HKDF(k_master, "CAGOULE_PRIME_SEL_V25", 1) % 8`).
  `p` itself is a secret (an index into a known pool, not a known value).
- **Vandermonde/Cauchy MDS matrix** — a 16×16 matrix over `Z/pZ`, built from
  16 secret HKDF-derived nodes. Vandermonde by default, falling back to a
  Cauchy construction on the rare collision path; both constructions are MDS
  by a classical coding-theory result (same property that makes Reed-Solomon
  codes MDS) — this is a mathematical fact, not a project-specific claim, and
  it holds regardless of whether any tooling in this repo has computed the
  resulting branch number (none currently does — see `docs/audit_v3.2.0.md`
  note on that gap).
- **2-round Feistel S-box** — round function `f(x, rk) = x · rk mod P32_PRIME`
  (`P32_PRIME = 4294967291`, the largest prime below 2³²), same `(rk0, rk1)`
  across all 16 lanes in a given call.
- **ζ(2n) round keys, with a collapse caveat worth knowing before you read too
  much into the "ζ(2n)" branding:** 64 round keys, each derived via
  `HKDF-SHA256(ak_seed ‖ salt ‖ n_bytes, info="CAGOULE_ROUND_KEY_"‖k)`, where
  `ak_seed` comes from a Fourier coefficient `c_k = (2/π)(−1)^k / k^(2n)`.
  `n` (internally `n_zeta`) is itself HKDF-derived and ranges over roughly
  `[4, 65536]`. At `double` precision, `k^(2n)` overflows to `inf` for every
  `k ≥ 2` once `n` is large enough, at which point `c_k` is forced to `0.0` —
  leaving only `k=1` (whose coefficient, `2/π`, doesn't depend on `n` at all)
  nonzero. We checked where this actually kicks in: `ζ(2n)` itself rounds to
  `1.0` at `double` precision for `n ≥ 27` — **about 99.96% of the selectable
  range**. Past that point, `ak_seed` is a fixed public constant for nearly
  every round key, and the derivation for those keys is effectively
  `HKDF(salt ‖ n_bytes, info)` — **salt-and-index, not ζ(2n)**, for the large
  majority of keys the schedule ever produces. The name describes the design
  intent and the formula; it doesn't describe what the formula does across
  most of its own input range.
- **The round-key cycle is short relative to realistic message sizes**: 64
  keys, cycling by `block_index % 64`. At 16 lanes/block (~128 bytes/block),
  the cycle repeats every ~8 KB of stream — a 1 MB benchmark message already
  exercises ~128 repetitions of the same round key under attacker-known CTR
  counters. See §7 for why this matters to the proof attempt.

## 7. What happened when we tried to prove it

**Short version: no IND-CPA reduction proof converges, for structural
reasons that more time would not fix.** VERSION `0x03` — the mode that
exposed this layer without the outer AEAD — is retired in v3.2.0 with no
opt-in path, as a direct consequence.

### The kill criterion that fired

`docs/item1_indcpa_proof_attempt_v1.md` is a week-0/1 scoping pass at a
textbook IND-CPA reduction for `CTR[F]`, where `F` is exactly the pipeline in
§6 composed once per block. The CTR-mode half of the argument (PRF security
of `F` ⟹ IND-CPA of `CTR[F]`, nonce reuse aside) is routine. The entire proof
burden lands on one question: **is `F` — Z-mask, secret MDS matrix,
degree-≈1 Feistel S-box, secret round-key add, composed exactly once — a
secure PRF?** The document's conclusion, `[Confirmed]`:

- One algebraic round, with no repetition the way AES repeats its round
  function 10–14 times, is close to disqualifying on its own — no studied
  SPN/Feistel design achieves PRF security at one round, independent of
  S-box quality.
- There's no standard hardness assumption (DDH, LWE, a studied block-cipher
  primitive) to reduce `F`'s PRF security to. `F` is a from-scratch
  composition with no natural target.
- The round-key reuse period (§6, ~8 KB) hands an attacker in CTR mode —
  who already controls the counter — many same-round-key samples against a
  function that is largely linear or near-linear.

Recommendation: fire the kill criterion for the reduction-proof goal as
specified, and move to a security-margin document instead (route (c): bound
what a cryptanalyst's best known approach costs, the way AES's own public
documentation does — AES has no reduction proof either).

### The Proposition

`docs/item1b_security_margin.md` §1 states the precise structural finding,
`[Confirmed, analytical]`: the S-box round function
`f(x, rk) = x · rk mod P32_PRIME` is a group homomorphism on
`(Z/P32_PRIME·Z)*` — for any `x` and any nonzero `c`,
`f(c·x, rk) = c · f(x, rk) mod P32_PRIME` **with probability exactly 1**.
Not high — exactly. This is a free algebraic identity (multiplication mod a
prime distributes over itself), not an approximately-low-degree weakness a
few more rounds would dilute away. It was confirmed empirically in-session
(20,000/20,000 sampled pairs) as a sanity check on reasoning already provable
from the formula, not as the source of the claim.

**The correct argument is the XOR/multiplication mixing, not a homomorphism
that survives to the ciphertext** (this was itself a correction — Tier 2
finding 36, below). An earlier draft of §3 claimed the homomorphism "is
present in the ciphertext directly." That's wrong: the full S-box is a
2-round Feistel combining `f` with **XOR** (`L1 XOR f(R0, rk0)`), and XOR is
linear over `GF(2)^32` — a different algebraic structure than `Z/P32_PRIME·Z`
that `f`'s homomorphism lives in. **The Feistel XOR destroys the
multiplicative homomorphism; it does not survive to the full S-box output,
let alone to the ciphertext.** The real problem is that composing
multiplication-mod-p with XOR is a known weak pattern precisely because it's
hard to control algebraically *in either direction* — degree is ill-defined
across the two structures once composed — not that a clean algebraic
relation leaks straight through to what an attacker sees.

### The retirement

`Version0x03RetiredError` (Python, `cagoule/cipher_ctr_raw.py`) and
`CAGOULE_API_ERR_RETIRED` (C) are raised **unconditionally** for any attempt
to use VERSION `0x03` — there is no opt-in flag, environment variable, or
flag combination that re-enables it. The retirement is the honest outcome of
the proof attempt above, not a temporary restriction pending more analysis.

In place of the unattainable reduction proof, `item1b_security_margin.md`
gives the project's actual security-margin analysis: the Proposition above,
an XOR-differential sample of the full S-box (5 input differences, 200,000
samples each — a negative result, explicitly *not* a security claim, since
5 of 2^64 possible differences is nowhere near exhaustive), and an unknowns
count for a would-be Gröbner-basis attack (99 secret unknowns per key: 16
matrix nodes, 2 S-box round keys, 64 CTR round keys, 16 Z-offsets, 1 prime
index — with ~2,000 equations accumulable against that fixed unknown set
from a single 1 MB ciphertext, given the 64-block round-key cycle). No
attack-cost number is computed from that count; the document is explicit
that it licenses *scoping* a cryptanalysis campaign, not a result.

## 8. The wire format (CGL1)

| Byte | Mode | Overhead | Status |
|---|---|---|---|
| `0x01` | CBC | — | Legacy |
| `0x02` | CTR + ChaCha20-Poly1305 | 65 bytes | **Default** |
| `0x03` | Poly1305-only, no ChaCha20 | 53 bytes | **Retired v3.2.0** — layout retained in the format module for regression tests only, no live encrypt/decrypt path |

`0x01`/`0x02` layout: `MAGIC(4) | VERSION(1) | SALT(32) | NONCE(12) | CT(n) | TAG(16)`.
`0x03`'s retained layout (no nonce field): `MAGIC(4) | VERSION(1) | SALT(32) | CT(n) | TAG(16)`.
AAD = `MAGIC ‖ VERSION ‖ SALT` for the live modes (the nonce is the AEAD nonce, not part of the AAD — see `SECURITY.md` §6.7).

Compatibility: v3.0.0 → v3.0.1 **broke** CTR ciphertexts (the IV-derivation
fix for CAGOULE-2026-001, §11). v3.0.1 → v3.1.0 is forward-compatible.
v3.1.0 → v3.2.0: no format change (§17's KAT-version note explains why).

## 9. The audit

`docs/audit_v3.2.0.md`: **124 findings across 4 tiers**, 1 further finding
rejected on re-review (a cleanup-path concern in `check_avx2.py` found, on
closer reading of the `try`/`finally`, to already execute correctly).

| Tier | Count | What it means | Resolved |
|---|---|---|---|
| 1 — Critical | 8 | Wrong output on a supported platform, a broken shipped build, or an invalidated security claim | 8/8 |
| 2 — High | 35 | Real correctness bugs on non-default paths, guarantees weaker than docs claim, test flaws that mask failures | 35/35 |
| 3 — Medium | 50 | Docs contradict code on security-relevant facts, stale metadata, weak benchmark methodology | 0/50 — open |
| 4 — Low | 31 | Code quality, dead code, cosmetic, stale labels | 0/31 — open |

Both Tier 1 and Tier 2 closures were verified against this tree's actual
source — not taken on the audit file's word — by reading the fix comment at
each finding's cited location (the convention used throughout this codebase:
every fix carries an inline `Tier N finding M` comment at the exact line).
Representative examples: finding 1 (ARM NEON `mulmod64x2_neon`'s Barrett
reduction used only `q_lo`, wrong for most inputs — now ported lane-for-lane
from the already-correct AVX2 formula); finding 6 (`_avx2_ok()` now checks
`CAGOULE_FORCE_SCALAR` *before* `__builtin_cpu_supports`, so every "forced
scalar" comparison in the repo is now measuring what it claims to); finding 9
(the key-handle `mlock`/`munlock` pair now locks and unlocks the
heap-allocated matrix, not just the handle struct that points to it); finding
36 (the §3 bridging-argument correction in `item1b_security_margin.md`,
detailed in §7 above). One finding closed with a caveat worth repeating here
rather than burying: finding 3 (`reduce128_mersenne`'s precondition) was
**not** fixed by tightening the assert as originally proposed — the proposed
precondition was tested and found wrong (callers legitimately exceed it and
still get correct results), so the assertion was removed rather than
re-tuned to an unknown bound. That's a real resolution (the code is correct;
the comment now says so accurately instead of asserting a false bound), but
it is a different kind of resolution than "bug fixed," and conflating the
two would overstate what happened.

**The five findings that would matter most in a paper submission:**
finding 1 and finding 2 (NEON arithmetic wrong on ARM64 — a supported
platform badge, until these fixes), finding 6 (the AVX2/scalar measurement
confound — every benchmark comparison in the repo predating this fix was
silently invalid), finding 7 (the Dockerfile would not build at all), and
finding 36 (the §3 bridging-argument error — load-bearing for the paper's
central negative-result claim, per §7 above).

One version-labeling wrinkle worth flagging rather than smoothing over:
several Tier 1/2 fix comments in this tree (findings 15 and 21, specifically)
describe their resolution as "resolved as Option A/B, **v3.2.1**" — a version
that has not shipped. The code changes are physically present and verified
working in this v3.2.0 tree; the comments simply anticipate the version
number under which they'll formally be attributed in the changelog. Treat
"8/8" and "35/35" above as *fixed in this tree*, independent of which
release-note version eventually gets credited for each fix.

## 10. Worked example: the KAT path

Two separate known-answer-test sets exist, and they are *not* a mismatch
(finding 34) even though they look like one at first glance:

- **Python**: `cagoule/kat_vectors.json`, generated and checked with
  `fast_mode=True` (a reduced Argon2id cost parameter for test speed).
- **C**: `cagoule/c/tests/test_params_kat.c`, generated with
  `fast_mode=False`, against a **different password**.

They test different code paths against different inputs by design, not the
same derivation with a different setting forgotten on one side. The
cross-language KAT, `tests/test_cross_language_kat.py`, is the test that
actually exercises both Python and C against the *same* inputs — that's
where a real cross-backend KAT mismatch would show up, and it passes.

## 11. Worked example: the CTR stream

Per-block keystream pipeline (no inter-block feedback):

```
counter_block = IV (8 bytes, big-endian) ‖ block_index (8 bytes, big-endian)
              → matrix multiply → S-box → round-key add → byte extract
```

A 4-block pipeline runs this in parallel under AVX2. IV derivation:

```
IV = HKDF(k_master, "CAGOULE_CTR_V31" ‖ nonce, 8)
```

The nonce's presence in that HKDF call **is** the v3.0.1 fix for
CAGOULE-2026-001: the pre-fix formula (`"CAGOULE_CTR_V30"`, no nonce) gave
every message under a shared `k_master` the same IV — a two-time pad. Binding
the nonce into the derivation is why v3.0.0 → v3.0.1 broke CTR ciphertext
compatibility (§8). Because the keystream pipeline has no feedback, CAGOULE's
CTR mode has the usual CTR property: encrypt and decrypt are the same
operation (XOR the keystream against the input either direction).

## 12. Command-line interface

Four subcommands: `encrypt`, `decrypt`, `inspect`, `stream-encrypt`.

Three password input modes:

| Flag | Behavior |
|---|---|
| `--password-stdin` | Reads from piped stdin; **rejects** a TTY (use `--password-prompt` instead) |
| `--password-prompt` | Interactive, no-echo terminal read via `termios` |
| `--password` | `[INSECURE]` — password on the command line, visible in `ps`/shell history. Documented as such, not hidden. |

`inspect` reports header fields (version byte, salt, overhead) **without**
requiring a password — useful for triaging a ciphertext file before you have
the key.

Exit codes: `0` success, `1` usage error, `2` I/O error, `3` auth/decrypt
failure, `4` internal error.

## 13. Language wrappers

| Language | Entry points | Role |
|---|---|---|
| Python | `cagoule.encrypt`/`decrypt`, `cagoule.cipher_ctr.encrypt_ctr` | Primary |
| C | `cagoule_encrypt_v3`/`cagoule_decrypt_v3`, `*_with_handle` variants | Unified C API |
| CLI | `cagoule encrypt`/`decrypt`/`inspect`/`stream-encrypt` | Thin wrapper over the C API |
| WASM | `cagoule_wasm_encrypt` | Browser demo — the raw algebraic CTR layer in isolation, structurally the retired `0x03` shape (no outer AEAD) |

One API, four spellings — and the `encrypt_v3`/`encrypt_ctr` naming collision
from §4 is the sharpest edge in this table: `encrypt_v3` is named after the
*library's* 3.x version line, not after wire-format byte `0x03` (which it
does not produce or accept — see §22).

## 14. Validation

**C: 17/17 binaries passing** — `test_math`, `test_matrix`, `test_sbox`,
`test_cipher`, `test_omega`, `test_ctr`, `test_format`, `test_api_raw`,
`test_params_kat`, `test_stream`, `test_error_paths`,
`test_wasm_cross_validation`, `test_mersenne`, plus the AVX2 variants
(`test_math_avx2`, `test_matrix_avx2`, `test_sbox_avx2`,
`test_cipher_pipeline4`). (The badge/text/Project-Structure count
inconsistency the audit flags at finding 70 is about this same number — 17
is what a clean build and `make tests` report against this tree.)

**Python: 688 passed, 12 skipped** against this tree (see §1's note on why
this number, not 687 or 722, is the one used here).

**Fuzzing**: libFuzzer, 1M+ runs covering both CBC and CTR; 1.6M+ adversarial
trials specifically targeting the AVX2 lazy-reduction fix.

**Constant-time testing (dudect)**: both a C harness and a Python wrapper
exist. Honest caveat, not glossed over: the **primitive-level** dudect test
(isolated S-box/matrix operations) is unstable — noisy enough not to trust on
its own. The **CTR keystream generation** test (the operation that actually
matters for real usage) is clean. The **wrapper test** around it is clean and
reproducible. Read that as "the thing you'd actually run in production has
solid constant-time evidence; a microbenchmark of one internal operation in
isolation does not," not as "constant-time, full stop."

## 15. Continuous integration

`.github/workflows/ci.yml` is the CI this repository actually runs on every
push. `ci-examples/` (GitHub Actions, GitLab CI, Jenkins) are explicitly
**examples** — illustrations of how you might wire CAGOULE into your own
pipeline, not live CI for this project, and the audit found real problems in
them on that basis (findings 42, 43, 89) that a live CI gate would have
caught immediately. The WASM build is **not** run in CI: `make wasm` needs
`emcc`, which needs the Emscripten SDK, which this environment's own history
shows isn't reachable from here (§17's Item-1 story below touches on this —
the real `emcc` toolchain binaries 403 from outside the sandbox's allowed
network domains).

## 16. Release pipeline

- `make release` — LTO + `NDEBUG` + strip.
- `make dist` — the distributable tarball.
- `make benchmark` — repeated runs with warmup; reports mean/min/max.
- `make test-scalar` — forces the scalar fallback path; **now includes the
  CBC tests** (finding 29: the CBC scalar fallback was previously untested —
  only `matrix_avx2`/`sbox_avx2` were in the target).
- `scripts/bench_pinned.sh` — the pinned-core benchmark methodology
  (Item 0b): the project's own data shows *why* this matters — the same
  build measured 42.3 MB/s and 66.1 MB/s depending on which physical core
  (P-core vs E-core on a hybrid CPU) the benchmark happened to land on.

## 17. Versioning

Eight places the version string lives, and they agree at `3.2.0`:
`pyproject.toml`, `cagoule/__version__.py` (`__release_date__ = 2026-08-17`),
the README badge, CHANGELOG.md's v3.2.0 entry, the C `CLI_VERSION` string,
`cagoule_wasm_version()`, `cagoule_omega_version()` (`"3.2.0-wasm"`), and the
C test binaries' startup banner.

**One deliberate exception**: `tests/test_kat.py`'s version allowlist does
**not** list `"3.2.0"`. This isn't an oversight — `cagoule/kat_vectors.json`
and `tests/kat_omega_vectors.json` both still carry `"version": "3.1.0"`,
checked against a clean v3.2.0 rebuild via `regenerate_kat.py --all --check`
(both report existing vectors valid, byte-for-byte, against the current
library). Nothing in v3.2.0's actual scope — unified C API, streaming API,
CLI, `decrypt_into`/`mlock`, key-wrap API, the WASM include-guard fix, the
Python wrapper overhead fix, `0x03` retirement — touches the KDF, matrix,
S-box, or round-key derivation these vectors exercise. The allowlist records
one entry per KAT *regeneration*, not one per release; several past releases
never got a new entry for the same reason. If a future change does touch the
algebraic core: regenerate with `--all` (not `--check`), update both JSON
files' version field, and add the new string to the allowlist — in the same
commit, all three together.

## 18. Project structure

```
cagoule/                       # Python package (primary wrapper)
├── __init__.py                   # public encrypt()/decrypt(), VERSION dispatch
├── __version__.py                # 3.2.0, __release_date__
├── cipher.py / decipher.py       # CBC (0x01, legacy) encrypt/decrypt
├── cipher_ctr.py / decipher_ctr.py  # CTR (0x02, default) encrypt/decrypt
├── cipher_ctr_raw.py             # retired 0x03 — Version0x03RetiredError
├── params.py                     # CagouleParams: KDF, prime selection, zeroize()
├── format.py                     # CGL1 header parse/build, SUPPORTED_VERSIONS
├── matrix.py / sbox.py / omega.py / mu.py / fp2.py  # algebraic-layer Python reference
├── stream.py                     # streaming API wrapper
├── logger.py / utils.py          # shared helpers
├── _binding.py                   # ctypes binding to libcagoule.so, _find_lib()
├── _buffer_pool.py               # reentrancy-guarded buffer pool
├── kat_vectors.json               # Python KAT (fast_mode=True) — §10, §17
└── c/                            # C backend
    ├── Makefile                     # all targets: tests, release, benchmark, wasm, ...
    ├── include/                     # public + internal headers, one per module
    ├── src/                         # math, matrix, sbox, cipher, ctr, omega, api, kdf, params, stream
    │   ├── cagoule_matrix_avx2.c / cagoule_sbox_avx2.c   # AVX2-specific
    │   └── cagoule_matrix_neon.c                         # ARM NEON (aarch64 only)
    ├── tests/                       # 17 C test binaries, one file per
    ├── fuzz/                        # fuzz_cipher.c — libFuzzer harness
    ├── cli/                         # cagoule_cli.c — the 4-subcommand CLI
    └── wasm/                        # cagoule_wasm.c, cagoule_omega_wasm.c, html/ (browser demo)
tests/                           # Python test suite — 688 passed / 12 skipped
docs/                            # see §19
scripts/                         # bench_pinned.sh, wrapper_dudect.py
ci-examples/                     # GitHub Actions / GitLab CI / Jenkins — EXAMPLES, not live CI
docker/                          # Dockerfile (unbuilt, §21) + README.md explaining why
regenerate_kat.py                # KAT regeneration, --all / --check
cagoule_bench.toml               # external cagoule-bench tool config
ARCHITECTURE.md / SECURITY.md / CHANGELOG.md
```

## 19. Documentation index

| Document | Covers |
|---|---|
| `SECURITY.md` | Threat model, the `0x03` retirement, dudect evidence, the Python-vs-C bulk-encryption tradeoff (§5.5) |
| `ARCHITECTURE.md` | The construction, the data-flow pipeline, the retirement, performance figures |
| `CHANGELOG.md` | v3.2.0 entries: the KAT-version decision (§17), the WASM `emcc` fix, the Item 1 retirement, the Item 0 perf fix |
| `docs/item1_indcpa_proof_attempt_v1.md` | The IND-CPA proof attempt and its negative conclusion (§7) |
| `docs/item1b_security_margin.md` | The security-margin document that replaced the proof goal (§7) |
| `docs/item11_keywrap_spec.md` | Key-wrap API spec |
| `docs/items_7_10_11_scope_plan.md` | Scope plan (title says "not implemented this pass" — all three items *are* implemented; finding 92, open) |
| `docs/paper/item12_paper_skeleton.md` | ePrint paper skeleton |
| `docs/paper_branch_b_abstract.md` | Paper's honest-negative-result section abstract |
| `docs/api.md` | C API reference |
| `docs/audit_v3.2.0.md` | The 124-finding audit (§9) |
| `docker/README.md` | Why the Dockerfile is unbuilt, and how to verify it yourself |

## 20. Contributing

1. Read `SECURITY.md` first — specifically the current IND-CPA status (§7),
   so you're not re-litigating a settled negative result.
2. Read `ARCHITECTURE.md`.
3. Run the full suite: `pytest tests/ -q` and, in `cagoule/c/`, `make tests`.
4. **Any change to the cryptographic core requires regenerating the KAT
   vectors**: `python3 regenerate_kat.py --all`, and updating the version
   allowlist per §17 in the same commit.
5. Security findings: open a GitHub issue tagged `[SECURITY]`. No exploit
   code in public issues.

## 21. Known limitations

- The algebraic layer has **no IND-CPA proof** — the proof attempt concluded
  it does not converge (the single round, the homomorphism, the 64-block
  round-key reuse; §7).
- The ζ(2n) round-key schedule collapses to `1.0` for `n ≥ 27` — about
  99.96% of the selectable range — at which point the schedule is
  effectively salt-and-index via HKDF, not ζ(2n)-derived (§6).
- The ARM NEON backend is compiled, cross-compiled, and **QEMU-validated**
  — the `test_matrix` / `test_cipher` / `test_sbox` / `test_math` /
  `test_omega` C tests run under `qemu-aarch64` on the ARM64 CI job;
  `test_matrix` passes its 50 correctness assertions (the 2 perf failures
  were the x86_64-calibrated thresholds, now skipped under QEMU via
  `CAGOULE_SKIP_PERF`). **Real ARM hardware is still pending** — the QEMU
  evidence is emulation, not silicon. The ARM64 CI job is now **blocking**
  (was `continue-on-error: true`), so a regression in the NEON path fails
  the workflow. Findings 1/2's caveat — the NEON arithmetic bugs caught by
  re-derivation against source — is what the QEMU run now covers. The
  README badge no longer says "ARM64 experimental" (no badge in the
  rewritten README); the "At a glance" table states the QEMU-validated
  status.
- The Dockerfile is **unbuilt** — no `docker` binary in the dev sandbox
  (finding 7's caveat; `docker/README.md` says so and gives the verification
  steps).
- The streaming API is **C-API only** in v3.2.0 — no CGL1 VERSION byte; the
  caller owns the framing.
- No forward secrecy; no key management (key storage, rotation, revocation,
  key agreement are all out of scope — see `SECURITY.md` §5.3).
- The Python wrapper is **not constant-time** (the C layer is, with one
  documented exception — see §14's dudect note and finding 15).
- The dudect **primitive-level** test is unstable; the CTR keystream test and
  its wrapper are clean and reproducible (§14).
- Tier 3 (50 findings) and Tier 4 (31 findings) are **open** — the docs-sweep
  and cosmetic-cleanup workstreams, respectively (§9).
- `pyproject.toml` and `cagoule/__version__.py` are both `3.2.0` — the
  version-drift CHANGELOG.md once flagged as out-of-scope is fixed as of this
  release.
- The KAT version field deliberately stays at `3.1.0` — no algebraic core
  changed in v3.2.0 (§17).
- The `encrypt_v3`/`decrypt_v3` naming is a collision waiting to confuse
  someone: it's named after the *library* version, not after the retired
  wire-format byte `0x03` (§4, §13, §22).
- `0x03` ciphertexts produced under v3.1.0 can still be decrypted by
  hand-calling the retired-but-not-deleted C implementation directly — see
  `SECURITY.md` §9 — even though there is no supported, documented path to do
  so and no opt-in flag anywhere in the public API.
- Several resolved Tier 1/2 fixes carry an in-code "v3.2.1" attribution label
  despite being present in this v3.2.0 tree (§9) — a labeling anachronism,
  not a functional gap.
- The "at a glance" Python test count in this document (688/12) does not
  match any of the three figures already circulating in this project's own
  docs (687, 722, 687) — see §1 and finding 71.

## 22. FAQ

**Why is the algebraic layer not IND-CPA-proven?**
Because the proof attempt looked for a reduction and concluded none
converges — one algebraic round (no iteration to diffuse a weak round across
further rounds), a provable multiplicative homomorphism in the S-box's round
function, and no standard hardness assumption to anchor a reduction to. See
§7 for the full argument.

**Why is VERSION `0x03` retired instead of left "experimental forever"?**
Because the proof attempt's kill criterion fired. Retirement is the honest
outcome of that result, not a stopgap pending further study — there's no
opt-in path left anywhere in the public API.

**What's the difference between `encrypt_ctr` and `encrypt_v3`?**
`encrypt_ctr` is the production path (default mode, `0x02`). `encrypt_v3` is
the C API / KAT-and-testing entry point, named after the library's 3.x
version line — it has nothing to do with the retired wire-format byte `0x03`
and does not produce `0x03` output.

**Why does the README say "ARM64 experimental"?**
It no longer does — the "At a glance" table and §21 state **QEMU-validated**
instead. NEON is compiled, cross-compiled, and now runs under `qemu-aarch64`
in the ARM64 CI job: `test_matrix` passes its 50 correctness assertions
(the 2 perf failures were the x86_64-calibrated thresholds, skipped under
QEMU via `CAGOULE_SKIP_PERF`). Findings 1 and 2 — the `mulmod64x2_neon`
Barrett quotient and the `addmod64x2_neon` overflow check — are what the
QEMU run now covers. Real ARM hardware is still pending — the QEMU evidence
is emulation, not silicon. The ARM64 CI job is now blocking.

**Why is the Dockerfile unbuilt?**
No `docker` binary was available in the development sandbox. `docker/README.md`
gives the exact commands to verify it yourself on a host that has Docker.

**Why is the ζ(2n) round-key schedule "not meaningfully ζ(2n)" for most keys?**
Because `ζ(2n)` collapses to `1.0` at double precision for `n ≥ 27` — about
99.96% of the range `n` is ever HKDF-selected from — and past that point the
derivation reduces to salt-and-index. See §6.

**How does the Python-vs-C bulk-encryption salt tradeoff work?**
Python's shared-params bulk mode reuses one header salt across a batch:
ciphertexts become **linkable** (an observer can tell they share a key) but
the password is **recoverable** from a single ciphertext plus the salt. The
C bulk path (`cagoule_encrypt_with_handle`) is the opposite: **unlinkable**
but **not** password-recoverable from ciphertext alone. These are opposite
tradeoffs, deliberately, not a bug in either — see `SECURITY.md` §5.5.

**Why does the Python test use `fast_mode=True` when the C-side KAT is
`fast_mode=False`?**
Because they're two separate KAT sets exercising different inputs by design
— not a mismatch (finding 34). See §10.

**What does the audit's Tier 1/2/3/4 mean?**
Tier 1/2 are "must fix" and are closed (8/8, 35/35). Tier 3/4 are
"should fix" / "nice to fix" and are open (0/50, 0/31). See §9.

**What's the relationship to the ePrint paper?**
On hold until v3.2.0 is judged production-ready for the paper's purposes
(Tier 1+2 complete, which they now are). The skeleton lives at
`docs/paper/item12_paper_skeleton.md`.

**Is CAGOULE production-ready?**
No — it's a research project. The default mode's outer ChaCha20-Poly1305 is
proven and you can rely on it today; the algebraic layer riding alongside it
is the open research question this whole README is about. See §2.

## 23. Consumed by

This repository's own tree contains no references to consumers, a
parent-platform integration graph, or a `--cross-registry` check — unlike
this project's sibling registries (ISO 3166, ISO 10383), which do carry that
kind of cross-registry machinery in their own repos. Anything stated here
about CAGOULE's place in a larger platform (QuantOS and any services or
tooling built on top of it) is **asserted context from outside this tree,
not something the audit script or this repo's own files can confirm** —
flagged explicitly rather than presented as an audited fact. If that
integration graph matters to you, verify it from the consuming repositories
directly rather than from anything in this file.

## 24. License and author

**MIT License** (see `LICENSE`) — not Apache 2.0; there is no separate
`DATA_LICENSE.md` in this tree, so there is no code/data license split to
document.

**Author**: Slim Issa (LASS) — Kairouan, Tunisia. Part of the QuantOS
platform.

## 25. What's next

| Item | Trigger |
|---|---|
| v3.4.0 — multi-round successor (working name retired; see `docs/paper/item12_paper_skeleton.md` §7 on the naming history) | A security-margin argument for a multi-round design exists |
| v3.3.0 — AES-GCM mode, AAD wire-format hardening, AVX-512 IFMA, full NEON pipeline | The v3.2.0 paper is submitted |
| Tier 3 docs sweep (50 findings) | Batched by file |
| Tier 4 cosmetic batch (31 findings) | After the Tier 3 sweep |
| The ePrint paper | v3.2.0 judged production-ready (Tier 1+2 complete — now true); currently on hold regardless, pending a submission decision |
| Poseidon-over-Mersenne ZK-friendly hash | The Verifiable AI Agent project's binding circuit needs it |
| ARM64 NEON validation on real hardware | Real ARM hardware becomes available (QEMU validation done; CI now blocking) |
| Dockerfile verification | A musl host with Docker becomes available |
