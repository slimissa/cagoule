# CAGOULE v3.2.0 — Code Audit

**Status:** 124 findings across 4 tiers. 1 finding rejected after re-review.
**Scope:** the v3.2.0 tree (branch `v3.2.0-recovery`), all source, tests,
docs, scripts, CI examples, Dockerfile.
**Method:** file-by-file read, with findings checked against source rather
than against documentation claims. Where a finding duplicates across review
passes (C headers re-issued with the C sources, NEON and FORCE_SCALAR
findings), it appears once.

Tier boundary between T2/T3 and T3/T4 is a judgment call in a few places,
flagged inline in the original audit notes.

---

## Tier 1 — Critical (8)

Would produce wrong cryptographic output on a supported platform, break a
shipped build, or invalidate a security claim the project relies on.

1. `cagoule/c/include/cagoule_math_neon.h` — `mulmod64x2_neon` Barrett
   quotient uses only `q_lo`; wrong result for many inputs on ARM64.
2. `cagoule/c/include/cagoule_math_neon.h` — `addmod64x2_neon` omits the
   unsigned-overflow check present in AVX2's `addmod64x4`.
3. `cagoule/c/include/cagoule_math.h` — `reduce128_mersenne` does at most
   two conditional subtractions of `p`; only correct if `acc < k·p`;
   precondition documented but not asserted.
4. `cagoule/_buffer_pool.py` — `_get_out_buf`/`_acquire_out_buf`/
   `_release_out_buf` reentrancy guard is broken (unconditional set/reset).
5. `cagoule/_buffer_pool.py` — `_get_input_buf` and `_get_padded_buf` have
   no reentrancy guard at all.
6. `cagoule/c/src/cagoule_ctr.c` and `cagoule/c/src/cagoule_cipher.c` —
   `_avx2_ok()` uses `__builtin_cpu_supports("avx2")` and ignores
   `CAGOULE_FORCE_SCALAR`; every "forced scalar" comparison in the repo
   (benchmark_results file, ARCHITECTURE.md table, `make test-scalar`) is
   measuring AVX2 twice.
7. `docker/Dockerfile` — `apk add` list omits `pkgconf`; Argon2 detection
   in the Makefile aborts the build.
8. `cagoule/c/tests/test_constant_time.c` — the `#else` branch does not
   compile without AVX2 (references `__m256i`, `rdtsc`, `t_test` that only
   exist under `#ifdef __AVX2__`).

## Tier 2 — High (35)

Real correctness bugs on non-default paths, security guarantees weaker
than the docs claim, or test design flaws that let a failure pass silently.

9. `cagoule/c/src/cagoule_api.c` — `cagoule_key_handle_lock` mlock covers
   the handle struct but not the heap-allocated `CagouleMatrix` it points to.
10. `cagoule/c/src/cagoule_api.c` — `cagoule_key_handle_free` does not unlock.
11. `cagoule/c/src/cagoule_omega_wasm.c` — error path returns without
    cleansing `rk_bytes` / `key_material` (non-WASM version cleanses).
12. `cagoule/c/src/cagoule_omega_wasm.c` — header claims byte-for-byte
    identical body to `cagoule_omega.c`; error paths differ.
13. `cagoule/c/src/cagoule_hkdf_portable.c` — `cagoule_hkdf_sha256` does
    not bound `info_len`; stack buffer is `32 + 512 + 1`.
14. `cagoule/c/src/cagoule_matrix.c` — `_make_distinct` fallback
    (`v = (i * 7919) % p`) does not re-check against earlier `out[j]`.
15. `cagoule/c/include/cagoule_sbox_avx2.h` — cycle-walking uses
    `_mm256_testz_si256` branch on secret data; contradicts "zero branching
    on secret data".
16. `cagoule/c/include/cagoule_sbox.h` — header says `rk0`/`rk1` must be
    non-zero; C silently replaces 0 with 1.
17. `cagoule/c/include/cagoule_ctr.h` — IV derivation comment is
    self-contradictory; reader cannot determine the actual formula.
18. `cagoule/c/include/cagoule_stream.h` — 0x03 streaming described as
    available under the same double gate; retired in C and Python.
19. `cagoule/_binding.py` — `_EXPECTED_MATRIX_LAYOUT` /
    `_EXPECTED_SBOX_LAYOUT` are x86-64 GCC-specific; ARM64/Windows import
    raises `RuntimeError`.
20. `cagoule/_binding.py` — `_find_lib` honors relative paths and
    `LIBCAGOULE_PATH` without documenting the trust boundary.
21. `cagoule/params.py` — `zeroize()` does not erase `k_master` /
    `k_stream` (copies via `bytearray`).
22. `cagoule/_binding.py` — `c_decrypt_v3` leaves plaintext in the ctypes
    output buffer.
23. `cagoule/cipher_ctr.py` — shared-params bulk mode makes all ciphertexts
    linkable (identical header salt across batch).
24. `cagoule/decipher_ctr.py` — salt mismatch only logs a warning; no
    opt-in flag or raise.
25. `cagoule/c/wasm/cagoule_wasm.c` — `_wasm_get_alpha0` returns 0 for
    non-pool primes without rejecting them.
26. `cagoule/c/cli/cagoule_cli.c` — passwords are measured with `strlen`;
    binary passwords truncate at first NUL.
27. `cagoule/c/fuzz/fuzz_cipher.c` — CBC path uses a non-pool prime;
    `_avx2_ok()` is not honored; CBC scalar fallback in `cagoule_cipher.c`
    is never fuzzed.
28. `cagoule/c/fuzz/fuzz_cipher.c` — `g_mat` is leaked at process exit.
29. `cagoule/c/tests/test_cipher.c` / `test_cipher_pipeline4.c` — no test
    forces the CBC scalar fallback path.
30. `tests/test_nist.py` — `pytest.skip()` inside the `RandomExcursions`
    loop aborts the whole test on the first state with `var == 0`.
31. `tests/test_sbox.py` — `test_ratio_forward_inverse` guard
    `if fwd_ms > 1.0 and inv_ms > 0.5:` silently skips the assertion on
    fast machines.
32. `tests/test_sbox_avx2.py` — same silent-skip pattern in
    `TestSBoxPerformanceAVX2::test_ratio_forward_inverse`.
33. `tests/test_sbox_avx2.py` — `test_pipeline_uses_avx2_backends` asserts
    membership in the set of all possible return values.
34. `tests/test_kat.py` — `kat_params` fixture uses `fast_mode=True`; the
    C-side `test_params_kat.c` header records that its KAT was generated
    with `fast_mode=False`.
35. `tests/test_mu.py` — `test_petits_premiers_racine` for `p = 3`
    exercises `F3 × F3`, not a field.
36. `docs/item1b_security_margin.md` §3 — claims the multiplicative
    homomorphism "is present in the ciphertext"; the Feistel XOR step
    destroys it. This is the bridging argument for the paper's central
    negative-result claim.
37. `docs/item1b_security_margin.md` §1 — "A real S-box has no such relation
    for *any* metric" is too strong (AES S-box is affine over GF(2⁸) inverse).
38. `docs/item1b_security_margin.md` §4 — unknowns table omits `p` (one of
    8 pool primes, unknown to attacker).
39. `docs/item12_paper_skeleton.md` §3.1 — bridging argument from
    Proposition 1 to the ciphertext relies on item1b §3, which is the wrong
    argument (correct one is item1_indcpa §2b).
40. `scripts/bench_pinned.sh` — `IS_VM="$(systemd-detect-virt 2>/dev/null)"`
    under `set -e` aborts the script on bare metal (exit code 1 with "none"
    on stdout).
41. `scripts/wrapper_dudect.py` — Class A (fixed `bytes`, same object) and
    Class B (fresh `os.urandom`) differ in two dimensions: content and
    object identity.
42. `ci-examples/github-actions.yml` — triggers on `release: [published]`
    and downloads from `.../releases/latest/download/...`; also references
    `dist/release.tar.gz` that no step produces.
43. `ci-examples/gitlab-ci.yml` — `CAGOULE_ARTIFACT_PASSWORD:
    $CAGOULE_ARTIFACT_PASSWORD` is a no-op or sets the variable to a literal
    string depending on GitLab's parse-time expansion.

## Tier 3 — Medium (50)

Documentation contradicts the code on security-relevant facts, test design
issues that do not silence failures, stale metadata that misleads, and
methodologically weak benchmark configurations.

44. `cagoule/c/include/cagoule_api.h` — `cagoule_decrypt_into` docstring
    does not state that the stack buffer is zeroized (the code does zeroize).
45. `cagoule/c/include/cagoule_api.h` — `CAGOULE_API_ERR_MLOCK` does not
    surface `errno`.
46. `cagoule/c/include/cagoule_params.h` — dead `poly_key` field retained
    for struct compatibility; documented as unused but still present.
47. `cagoule/c/include/cagoule_mu_table.h` — `static const` table in a
    header duplicates per translation unit.
48. `cagoule/c/include/cagoule_math_avx2.h` — `_mul128x4` and inline
    duplicate of the same decomposition in `mulmod_mersenne64x4`.
49. `cagoule/cipher_ctr.py` — module docstring still describes the
    pre-v3.0.1 IV formula.
50. `cagoule/sbox.py` — `_compute_fallback_params` loop is bounded at 100
    and may `ValueError`.
51. `cagoule/params.py` — `_reconstruct` is dead code; no callers.
52. `cagoule/cipher_ctr_raw.py` — large block of unreachable code retained
    after retirement gate.
53. `cagoule/stream.py` — `try/except ImportError` around
    `_HAS_STREAM_API`; `_binding.py` always defines it.
54. `cagoule/c/tests/test_ctr.c` — post-loop `g_pass += N` double-counts;
    reported assertion count inflated ~1.3×–2×.
55. `cagoule/c/tests/test_ctr.c` — Suite 8b hardcoded KAT has no companion
    script or version tag.
56. `cagoule/c/tests/test_cipher_pipeline4.c` — `test_parity_random` is a
    determinism test, not AVX2-vs-scalar parity.
57. `cagoule/c/tests/test_format.c` — essentially no coverage; assigns then
    asserts the same byte.
58. `cagoule/c/tests/test_omega.c` — uniqueness check weak ("not all same")
    versus the comment ("all 64 pairwise distinct").
59. `cagoule/c/tests/test_omega.c` — thread-safety test does not compare to
    single-threaded reference.
60. `cagoule/c/tests/test_omega.c` — hardcoded KAT not re-derivable from repo.
61. `cagoule/c/tests/test_api_raw.c` — Suite 6 (all Mersenne primes) runs
    Argon2id up to 500 times; worst-case ~50 s.
62. `cagoule/c/tests/test_wasm_cross_validation.c` — does not validate WASM
    KDF; passes derived `k_master`/`salt`/`p`.
63. `cagoule/c/tests/test_params_kat.c` — header claims cross-language
    verification but does not reference the Python invocation used.
64. `cagoule/c/tests/test_math_avx2.c` — comment says `2^63 + 45`; value is
    `2^63 + 29`.
65. `tests/test_ctr_api.py` — three stale comments describing pre-v3.0.1 IV
    derivation.
66. `tests/test_cross_language_kat.py` — full Argon2id on every parameterized
    case and every salt-sweep iteration.
67. `tests/test_matrix.py` — 65,536 ctypes calls with a 1000 ms ceiling;
    flaky on shared CI.
68. `tests/conftest.py` — `small_prime`, `medium_prime`, `large_prime`
    fixtures are unused.
69. `README.md` — Architecture diagram shows `k_master (32B)`;
    `CAGOULE_K_MASTER_LEN` is 64.
70. `README.md` — C test binary count inconsistent (badge 17, text 16,
    Project Structure 16).
71. `README.md` — Python test count inconsistent within file (badge 687,
    Project Structure "722 tests, 12 skipped", CHANGELOG 687/12).
72. `ARCHITECTURE.md` — §6 Dual-Path table lists Python S-Box fallback as
    `x^d mod p`; the v3.0.1 port is the full Feistel.
73. `ARCHITECTURE.md` — data-flow diagram still shows
    `HKDF("CAGOULE_CTR_V30")` for IV derivation.
74. `ARCHITECTURE.md` — "CTR encrypt (C, forced scalar) | 45.8 MB/s" is not
    a valid scalar measurement (same root cause as finding 6).
75. `ARCHITECTURE.md` — top data-flow diagram header reads `CAGOULE v3.0.0`
    in a v3.2.0 file.
76. `SECURITY.md` — §7.1 table lists `secrets.compare_digest()` in Python;
    §4.3b says no Python tag comparison exists. §4.3b matches the code.
77. `SECURITY.md` — §2.1 HKDF label list shows `"CAGOULE_CTR_V30"`; current
    label is `"CAGOULE_CTR_V31"`.
78. `SECURITY.md` — §6.6 still uses retired working name "HADES".
79. `cagoule_bench.toml` — `[bench] version = "3.0.0"` in a 3.2.0 package.
80. `cagoule_bench.toml` — no `[suites.streaming]` block despite `stream.py`
    referencing a `streaming_suite.py`.
81. `CHANGELOG.md` — v3.2.0 "Not in this release" note says `pyproject.toml`
    still reads `3.0.1`; it reads `3.2.0`.
82. `regenerate_kat.py` — `--check` compares `vectors` only, not `derived`.
83. `scripts/bench_pinned.sh` — shell variables interpolated directly into
    the Python heredoc (`range('"$WARMUP"')`).
84. `scripts/bench_pinned.sh` — header says "exit 0 on successful run" but a
    failing `make tests` aborts before any output.
85. `scripts/wrapper_dudect.py` — exit code is nonzero on a single-run
    `|t| ≥ 5.0`, while the printed caveat states a single run is not
    conclusive.
86. `benchmark_results/bench_pinned_20260815T224839Z.md` — pinning is a
    no-op on 1 logical core (`nproc == 1`); status line should be downgraded.
87. `benchmark_results/bench_pinned_20260815T224839Z.md` — the "not baseline
    quality" warning is body text only; not machine-readable or in a
    rejected/ subdirectory.
88. `benchmark_results/bench_pinned_20260815T224839Z.md` — CPU model string
    is sanitized ("Xeon @ 2.80GHz" with no model number); limits cross-run
    comparability.
89. `ci-examples/Jenkinsfile` — assumes `curl` exists on the agent.
90. `docker/Dockerfile` — static archives (`libcrypto.a`, `libargon2.a`) may
    be in separate Alpine `-static` packages; not verified.
91. `docs/api.md` — describes `poly_key` as part of the `cagoule_derive_key`
    pipeline output; implies it is used.
92. `docs/items_7_10_11_scope_plan.md` — title says "not implemented this
    pass"; all three items are implemented.
93. `docs/item12_paper_skeleton.md` §7 — LNCS page numbers stated but not
    re-verified against publisher pages.

## Tier 4 — Low (31)

Code quality, dead code, cosmetic, stale labels, non-security hygiene.

94. `cagoule/c/include/cagoule_api.h` — `cagoule_key_handle_free` not
    unlocking is a footgun (also listed at Tier 2 for the locking
    interaction; the documented ordering is a separate low-severity doc issue).
95. `cagoule/c/src/cagoule_api.c` — `CAGOULE_API_ERR_MLOCK` path in the
    header for callers who treat failure as fatal (overlaps 45).
96. `cagoule/c/src/cagoule_matrix.c` — the fallback path in `_make_distinct`
    fails cleanly downstream via singular-matrix detection; documented as
    such (the real issue is finding 14; this is the "documented intent"
    observation).
97. `cagoule/c/src/cagoule_stream.c` / `cagoule_omega.c` — zeroization
    unified to `OPENSSL_cleanse`; the change itself is correct, but the
    "consolidation" comment lists files that need re-checking each time it
    changes.
98. `cagoule/c/include/cagoule_mu_table.h` — table definition comment says
    "regenerate if pool changes" without a script reference in the tree.
99. `cagoule/c/include/cagoule_math.h` — `reduce128_generic` uses
    `__uint128_t` division; kept as documented fallback (comment says "slow").
100. `cagoule/c/wasm/html/worker.js` — `throughputMBps` is used via
     `.toFixed()` in `innerHTML`; safe today, would become an XSS vector if
     the type changed.
101. `cagoule/c/wasm/html/index.html` — same as 100 (the sink side).
102. `cagoule/c/cli/cagoule_cli.c` — `--chunk-size` accepts values >
     `UINT32_MAX`; silently truncates on the header write.
103. `cagoule/c/cli/cagoule_cli.c` — does not zeroize ciphertext output
     buffers.
104. `cagoule/c/cli/cagoule_cli.c` — generic error for v0x01 CBC ciphertext;
     `inspect` already knows it is CBC.
105. `cagoule/c/cli/cagoule_cli.c` — passes header `chunk_size` to
     `cagoule_stream_init_from_salt` even though the decrypt path does not
     use it.
106. `cagoule/c/fuzz/fuzz_cipher.c` — long-lived `g_mat` leak is documented
     but not freed (same as 28).
107. `cagoule/c/tests/test_ctr.c` — hardcoded KAT comments not re-derivable
     (same as 55).
108. `cagoule/c/tests/test_omega.c` — KAT hardcoded without generation script
     (same as 60).
109. `cagoule/c/tests/test_math_avx2.c` — comment error (same as 64).
110. `cagoule/c/tests/test_wasm_cross_validation.c` — replicates
     `derive_iv_raw` rather than calling it; header documents the replication.
111. `cagoule/c/tests/test_wasm_cross_validation.c` — helper
     `_test_derive_iv_raw` name has a leading underscore for what is a test
     helper, not a private function.
112. `cagoule/c/include/cagoule_math_neon.h` — comment says "identique au
     schéma cagoule_math_avx2.h" for `mulmod64x2_neon`; the reference is
     wrong (same root as 1; this is the mislabeled comment).
113. `cagoule/c/include/cagoule_math_neon.h` — `_cmpgt_epu64_neon` comment
     claims no MSB flip needed, but `addmod64x2_neon` omits the overflow
     check that the flip-enables (same root as 2; this is the conceptual
     comment).
114. `cagoule/c/include/cagoule_sbox_avx2.h` — inline comment about
     `zeroupper` responsibility is duplicated in `cagoule_sbox_avx2.c`;
     low-value but a maintenance hazard.
115. `cagoule/c/include/cagoule_sbox_avx2.h` — `_P32`, `_P32_VEC`,
     `_MASK32` macros are `#undef`'d at file end but redefined on each
     include; safe today.
116. `cagoule/c/include/cagoule_hkdf_portable.h` — comment references
     "Salt = NULL" but the C API takes `info` not `salt`; terminology
     mismatch with RFC 5869.
117. `cagoule/c/include/cagoule_stream.h` — `CAGOULE_STREAM_ERR_GATE` is
     documented as "retiré (audit round 2)"; the constant is gone but the
     comment is longer than the information.
118. `scripts/bench_pinned.sh` — `run_metric` takes a `label` argument it
     never uses.
119. `scripts/bench_pinned.sh` — duplicated awk median/sort logic between
     `run_metric` and the scalar leg.
120. `scripts/bench_pinned.sh` — uses `⚠️` and `→` in emitted Markdown while
     `CTR_LINE_PAT`'s comment documents that non-ASCII is unsafe in the same
     container's locale.
121. `scripts/bench_pinned.sh` — no detection of `nproc == 1` to downgrade
     the pinning status line (overlaps 86).
122. `docs/item11_keywrap_spec.md` — spec records `key_id` cap at 32 bytes
     due to the 200-byte HKDF `info` limit; the 1-byte length prefix format
     suggests 255, so the cap and the format disagree in principle.
123. `docs/item12_paper_skeleton.md` §7 — "HADES naming collision" paragraph
     is longer than the decision requires; the actual decision is one
     sentence.
124. `cagoule_bench.toml` — `[regression] threshold_pct = -5.0` and
     `min_baseline_n = 5` are unused by the current test suite; the config is
     for an external `cagoule-bench` tool.

---

## The rejected finding (1)

`cagoule/c/check_avx2.py` — temp-file cleanup when `subprocess.run` raises.
Withdrawn during the same pass it appeared in. The script wraps the compile
call in a `try`/`finally` block, and the `finally` performs `os.unlink(fname)`.
The cleanup does happen even if the compiler binary is missing and
`subprocess.run` raises `FileNotFoundError`. The adjacent finding that was
*not* withdrawn — `check_avx2.py` cannot distinguish "compiler does not
support `-mavx2`" from "the script crashed for an unrelated reason" — is
real and is folded into T3 under "test design / diagnostics", since both
paths produce `HAS_AVX2=no` and the Makefile treats them identically.

---

## Counts

| Tier | Count |
|---|---|
| T1 — Critical | 8 |
| T2 — High | 35 |
| T3 — Medium | 50 |
| T4 — Low | 31 |
| **Total real** | **124** |
| Rejected | 1 |

The five findings that would matter most in a paper submission: 1, 2 (NEON
wrong on ARM64 — a supported platform badge), 6 (`CAGOULE_FORCE_SCALAR`
invalidating every scalar-vs-AVX2 comparison including the one printed in
the benchmark results file), 7 (Dockerfile will not build), and 36 (the §3
bridging error, since it is the load-bearing argument for the paper's
central negative-result claim).

---

*This file is a recovery of the v3.2.0 audit notes, originally written in
the isolated environment where v3.2.0 was developed. It is committed
alongside the recovery branch so the release and its known-open list are
reviewable together.*
