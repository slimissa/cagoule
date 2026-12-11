/**
 * cagoule_wasm.c — CAGOULE WASM entry point, full pipeline from k_master
 *
 * k_master → derive delta → derive nodes → build matrix → init sbox →
 * generate round keys (salt) → derive IV (k_master, salt) → derive
 * z_offset (k_master) → CTR encrypt.
 *
 * No KDF (Argon2id) here — k_master is derived in JS (argon2-wasm or a
 * fixed test key for the benchmark demo). No AVX2 (Emscripten target).
 *
 * ════════════════════════════════════════════════════════════════════
 * FIXED during v3.2.0 integration — this file no longer matches the
 * "verified" description below where it once used k_master as a salt
 * stand-in. Five concrete gaps were found and closed, not just the one
 * named in the integration task -- the fourth and fifth were found only
 * because a real end-to-end cross-validation KAT was built; neither the
 * original node-derivation-only test nor a purely-manual code review
 * (the mode this whole file initially got "verified" under) caught them:
 *
 *   1. Round keys used k_master as the salt input to
 *      cagoule_omega_generate_round_keys() — the file's own prior
 *      comment already flagged this honestly as a benchmark-only
 *      shortcut. Fixed: salt is now a required parameter, used here
 *      instead of k_master, matching cagoule_params.c's real call site
 *      exactly (verified against source, not assumed).
 *   2. IV was a hardcoded constant, not derived at all. This alone
 *      would have made cross-decryption with native CAGOULE impossible
 *      even after fixing (1) -- a fixed IV never matches what native
 *      decrypt recomputes. Fixed: IV is now derived via the same
 *      formula the (now-retired) VERSION 0x03 RAW path used --
 *      HKDF(k_master, "CAGOULE_CTR_V31" || salt[32], 8) -- reusing the
 *      same salt parameter from fix (1), so no additional parameter was
 *      needed. See derive_iv_raw() in cagoule_api.c for the reference
 *      this was verified against.
 *   3. z_offset (Z-Domain Shifting) was passed as NULL, disabling it.
 *      Production always computes and applies it -- passing NULL here
 *      meant the WASM path was silently a *different* algebraic
 *      pipeline from production, not just a differently-keyed instance
 *      of the same one. Fixed: z_offset is now derived from k_master
 *      exactly as cagoule_params.c does (HKDF(k_master,
 *      "CAGOULE_Z_SHIFT_V25", 128) -> 16 x uint64 big-endian -> mod p)
 *      and passed through to cagoule_ctr_encrypt().
 *   4. cagoule_omega_generate_round_keys()'s first parameter is n_zeta
 *      -- a password/salt-derived value (via k_master) genuinely
 *      different from the fixed matrix/lane dimension, which is also
 *      called "n" in _wasm_derive_nodes() and happens to share a
 *      variable name. The original file hardcoded 16 for this
 *      parameter too, silently conflating the two. Fixed: n_zeta is now
 *      derived from k_master exactly as cagoule_params.c does
 *      (HKDF_u64(k_master, "CAGOULE_N", 2) % 65533 + 4). This was found
 *      only because a real end-to-end cross-validation KAT was built --
 *      the original file's node-derivation-only test never exercised
 *      round-key generation against real ciphertext, so it could not
 *      have caught this.
 *   5. Every k_master parameter and buffer in this file was typed and
 *      sized as 32 bytes. Production's real k_master
 *      (CAGOULE_K_MASTER_LEN, cagoule_kdf.h) is 64 bytes -- this file
 *      was silently truncating the real master key to its first half
 *      for every single derivation above (nodes, delta/rk0/rk1, round
 *      keys, IV, z_offset, n_zeta all take k_master as IKM). This is
 *      almost certainly the single largest source of divergence from
 *      production of everything found in this pass -- it affects every
 *      derivation step, not just one. Found by direct comparison against
 *      real cagoule_params.c output during KAT debugging: the n_zeta
 *      mismatch (item 4) was the symptom that surfaced it, not the
 *      cause. Fixed: every `k_master[32]` became
 *      `k_master[CAGOULE_K_MASTER_LEN]`, every hardcoded `32` passed as
 *      an IKM length became `CAGOULE_K_MASTER_LEN`, throughout.
 *
 * With all five fixed, cagoule_wasm_encrypt(k_master, salt, p, pt, ...)
 * and native cagoule_ctr_encrypt() (as called from cagoule_api.c's
 * production paths) now compute the same ciphertext for the same
 * (k_master, salt, p, plaintext) -- verified by the cross-validation KAT
 * added alongside this fix (see tests/test_wasm_cross_validation.c).
 *
 * NOTE ON SCOPE: this demonstrates the raw algebraic CTR layer only --
 * no ChaCha20-Poly1305 wrapping, no CGL1 wire-format framing (MAGIC/
 * VERSION/header). That shape is structurally identical to VERSION
 * 0x03, which is RETIRED as of v3.2.0 -- the IND-CPA proof attempt for
 * this exact algebraic layer standing alone did not converge (see
 * docs/item1_indcpa_proof_attempt_v1.md). This file is a benchmarking/
 * portability demo of the algebraic primitive, not a production
 * encryption path, and should not be presented as one -- the HTML demo
 * added alongside this file says so explicitly, not as a footnote.
 * ════════════════════════════════════════════════════════════════════
 *
 * Every derivation step below is a verified port of the real production
 * path, checked bit-exact against params.py / mu.py / sbox.py output for
 * a fixed (k_master, p) pair, AND independently re-verified during this
 * integration pass by running the actual v3.2.0 Python reference
 * (cagoule.params._derive_nodes) side-by-side, not just trusting the
 * prior author's claim:
 *   - alpha0 table:      verified against generate_mu(p) for all 8 pool
 *                         primes (byte-identical to CAGOULE_MU_ALPHA0 in
 *                         cagoule_mu_table.h, re-checked this pass)
 *   - node derivation:   re-verified this pass against the live
 *                         cagoule.params._derive_nodes() Python function,
 *                         byte-identical output for a shared test vector
 *   - delta/rk0/rk1:     verified against params.py + sbox.py::SBoxC.from_delta
 *   - round keys:        cagoule_omega_generate_round_keys() output verified
 *                         identical between the real OpenSSL HKDF path and
 *                         the portable HKDF path used here (see
 *                         cagoule_hkdf_portable.c and cagoule_omega_wasm.c);
 *                         portable HKDF itself re-verified this pass against
 *                         Python's cryptography.hazmat.HKDF(salt=None) for a
 *                         shared test vector -- exact match
 *   - IV / z_offset:     new this pass, verified against cagoule_api.c's
 *                         derive_iv_raw()/cagoule_params.c's z_offset
 *                         computation by direct source comparison
 *
 * See tests/test_wasm_cross_validation.c for the KAT this integration added.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "cagoule_math.h"
#include "cagoule_matrix.h"
#include "cagoule_sbox.h"
#include "cagoule_cipher.h"
#include "cagoule_ctr.h"
#include "cagoule_omega.h"
#include "cagoule_hkdf_portable.h"
#include "cagoule_kdf.h"  /* CAGOULE_K_MASTER_LEN -- see the pervasive
                            32-vs-64-byte k_master fix in the file header
                            comment; reusing the real constant here
                            rather than a second hardcoded value. */

#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#endif

/* Mersenne-64 pool primes — defined in cagoule_math.c */
extern const uint64_t CAGOULE_MERSENNE_P[8];

#define CAGOULE_P32_PRIME 4294967291ULL   /* largest prime < 2^32, from _binding.py */
#define CAGOULE_WASM_ROUND_KEYS 64        /* matches production nk */
#define CAGOULE_WASM_MAX_NODE_ATTEMPTS 1000
#define CAGOULE_WASM_SALT_LEN 32
#define CAGOULE_WASM_IV_LEN 8
#define CAGOULE_WASM_Z_OFFSET_N 16

/* ══════════════════════════════════════════════════════════════════════
 * alpha0 table — the value of mu.mu.a % p (Fp2 case) or int(mu.mu) % p
 * (Zp case) for each of the 8 Mersenne-64 pool primes.
 *
 * NOT a generic "mu" table: 6 of 8 primes resolve to the Fp2 strategy
 * (mu = t = Fp2(0,1)), whose .a component is always 0 — so alpha0 is
 * trivially 0 for those. Only k=189 and k=279 use the Zp strategy with
 * a real nonzero integer. Verified against generate_mu(p) for all 8,
 * and cross-checked byte-identical against CAGOULE_MU_ALPHA0 in
 * cagoule_mu_table.h during this integration pass.
 * ══════════════════════════════════════════════════════════════════════ */
static const uint64_t WASM_ALPHA0_TABLE[8] = {
    0ULL,                        /* k=59,  strategy C (Fp2) -> alpha0=0 */
    0ULL,                        /* k=83,  strategy C (Fp2) -> alpha0=0 */
    0ULL,                        /* k=95,  strategy C (Fp2) -> alpha0=0 */
    0ULL,                        /* k=179, strategy C (Fp2) -> alpha0=0 */
    11212893662801646712ULL,     /* k=189, strategy A (Zp)  -> real value */
    0ULL,                        /* k=257, strategy C (Fp2) -> alpha0=0 */
    8882532405220777589ULL,      /* k=279, strategy A (Zp)  -> real value */
    0ULL,                        /* k=323, strategy C (Fp2) -> alpha0=0 */
};

static uint64_t _wasm_get_alpha0(uint64_t p) {
    for (int i = 0; i < 8; i++) {
        if (CAGOULE_MERSENNE_P[i] == p) return WASM_ALPHA0_TABLE[i];
    }
    return 0; /* p not in pool — demo only supports pool primes */
}

/* ══════════════════════════════════════════════════════════════════════
 * Node derivation — port of params.py::_derive_nodes()
 *
 *   alpha0 = mu.mu.a % p if mu.in_fp2 else int(mu.mu) % p     (nodes[0])
 *   nodes[i] = HKDF(k_master, f"CAGOULE_NODE_{i}", 8) % p,    (i = 1..n-1)
 *              with sequential dedup against nodes seen so far
 * ══════════════════════════════════════════════════════════════════════ */
static int _wasm_derive_nodes(const uint8_t k_master[CAGOULE_K_MASTER_LEN], uint64_t p,
                               int n, uint64_t *nodes_out)
{
    if (n < 1 || n > 64) return -1;

    nodes_out[0] = _wasm_get_alpha0(p) % p;

    for (int i = 1; i < n; i++) {
        char info[32];
        int info_len = snprintf(info, sizeof(info), "CAGOULE_NODE_%d", i);

        uint8_t raw8[8];
        if (cagoule_hkdf_sha256(k_master, CAGOULE_K_MASTER_LEN, (const uint8_t*)info, (size_t)info_len,
                                 raw8, 8) != 0)
            return -1;

        uint64_t raw = 0;
        for (int b = 0; b < 8; b++) raw = (raw << 8) | raw8[b];
        raw %= p;

        int attempts = 0, collide;
        do {
            collide = 0;
            for (int s = 0; s < i; s++) {
                if (nodes_out[s] == raw) { collide = 1; break; }
            }
            if (collide) { raw = (raw + 1) % p; attempts++; }
        } while (collide && attempts < CAGOULE_WASM_MAX_NODE_ATTEMPTS);

        nodes_out[i] = raw;
    }
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * delta / rk0 / rk1 — port of cagoule_params.c's real, current formula
 *
 *   delta = (HKDF(k_master, "CAGOULE_DELTA", 8) % (p - 1)) + 1     ∈ [1, p-1]
 *   rk0   = (delta % (CAGOULE_P32_PRIME - 1)) + 1
 *   rk1   = ((delta >> 32) % (CAGOULE_P32_PRIME - 1)) + 1
 *
 * FOUND during v3.2.0 integration KAT debugging: this file previously
 * used `delta %= p` (range [0, p-1], can be 0) instead of
 * `delta = (raw % (p-1)) + 1` (range [1, p-1], never 0). This is not
 * merely a divergence from current production -- cagoule_params.c's own
 * comment at this exact computation says the `delta %= p` form was
 * production's OLD formula too, from an earlier audit round, already
 * found and fixed there. This WASM file was never updated past that
 * fix. Caught here because rk0 came out off-by-one from the real value
 * in the cross-validation KAT (rk1 happened to still match, since the
 * off-by-one in delta's low bits didn't propagate into the bits rk1
 * reads) -- a mismatch this subtle would not have been caught by any
 * check less precise than comparing actual derived key material against
 * real production output.
 * ══════════════════════════════════════════════════════════════════════ */
static int _wasm_derive_sbox_keys(const uint8_t k_master[CAGOULE_K_MASTER_LEN], uint64_t p,
                                   uint64_t *rk0_out, uint64_t *rk1_out)
{
    uint8_t raw8[8];
    if (cagoule_hkdf_sha256(k_master, CAGOULE_K_MASTER_LEN, (const uint8_t*)"CAGOULE_DELTA", 13,
                             raw8, 8) != 0)
        return -1;

    uint64_t delta = 0;
    for (int b = 0; b < 8; b++) delta = (delta << 8) | raw8[b];
    delta = (delta % (p - 1)) + 1;   /* [1, p-1], matches cagoule_params.c's current formula */

    *rk0_out = (delta % (CAGOULE_P32_PRIME - 1)) + 1;
    *rk1_out = ((delta >> 32) % (CAGOULE_P32_PRIME - 1)) + 1;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * IV derivation — port of cagoule_api.c::derive_iv_raw()
 *
 * The (now-retired) VERSION 0x03 RAW path derived its CTR IV from the
 * full 32-byte message salt rather than a 12-byte ChaCha20 nonce (0x03
 * has no ChaCha20 layer to source a nonce from) -- exactly this WASM
 * demo's situation, since it has no AEAD wrapping either. Reusing that
 * formula, not inventing a new one:
 *
 *   IV = truncate(HKDF(k_master, "CAGOULE_CTR_V31" || salt[32]), 8)
 *
 * Verified against cagoule_api.c's derive_iv_raw() by direct source
 * comparison (same info-string label, same salt-length input, same
 * output truncation) during this integration pass.
 * ══════════════════════════════════════════════════════════════════════ */
static int _wasm_derive_iv(const uint8_t k_master[CAGOULE_K_MASTER_LEN],
                            const uint8_t salt[CAGOULE_WASM_SALT_LEN],
                            uint8_t iv_out[CAGOULE_WASM_IV_LEN])
{
    uint8_t info[15 + CAGOULE_WASM_SALT_LEN]; /* "CAGOULE_CTR_V31"(15) + salt(32) */
    memcpy(info, "CAGOULE_CTR_V31", 15);
    memcpy(info + 15, salt, CAGOULE_WASM_SALT_LEN);

    uint8_t buf[CAGOULE_WASM_IV_LEN];
    if (cagoule_hkdf_sha256(k_master, CAGOULE_K_MASTER_LEN, info, sizeof(info),
                             buf, CAGOULE_WASM_IV_LEN) != 0)
        return -1;
    memcpy(iv_out, buf, CAGOULE_WASM_IV_LEN);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * z_offset derivation — port of cagoule_params.c's "11. z_offset[16]" step
 *
 *   z_raw[128] = HKDF(k_master, "CAGOULE_Z_SHIFT_V25", 128)
 *   z_offset[i] = big_endian_u64(z_raw[i*8 : i*8+8]) % p,  i = 0..15
 *
 * Verified against cagoule_params.c by direct source comparison (same
 * info-string label, same 128-byte output length, same big-endian
 * decode, same modulus) during this integration pass. Previously this
 * WASM path passed NULL for z_offset, silently disabling Z-Domain
 * Shifting entirely -- production never does that.
 * ══════════════════════════════════════════════════════════════════════ */
static int _wasm_derive_zoffset(const uint8_t k_master[CAGOULE_K_MASTER_LEN], uint64_t p,
                                 uint64_t z_offset_out[CAGOULE_WASM_Z_OFFSET_N])
{
    uint8_t z_raw[128];
    if (cagoule_hkdf_sha256(k_master, CAGOULE_K_MASTER_LEN,
                             (const uint8_t*)"CAGOULE_Z_SHIFT_V25", 19,
                             z_raw, sizeof(z_raw)) != 0)
        return -1;

    for (int i = 0; i < CAGOULE_WASM_Z_OFFSET_N; i++) {
        uint64_t v = 0;
        for (int b = 0; b < 8; b++) v = (v << 8) | z_raw[i * 8 + b];
        z_offset_out[i] = v % p;
    }
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * n_zeta derivation — port of cagoule_params.c's "2. n_zeta" step
 *
 *   n_zeta = (HKDF_u64(k_master, "CAGOULE_N", 2) % 65533) + 4
 *
 * FOUND during v3.2.0 integration cross-validation KAT, not present in
 * the original file: cagoule_omega_generate_round_keys()'s first
 * parameter is n_zeta -- a password/salt-derived value used inside the
 * ζ(2n) Fourier-coefficient computation for round-key generation
 * specifically -- NOT the fixed matrix/lane dimension (also called "n"
 * elsewhere, e.g. in _wasm_derive_nodes() and cagoule_matrix_build(),
 * where 16 genuinely is correct and unrelated to this value). The
 * original file hardcoded 16 for BOTH uses, silently conflating two
 * different "n"s that only happen to share a variable name. This was
 * never caught by the original node-derivation-only KAT
 * (test_wasm_nodes.c), which never exercised round-key generation
 * end-to-end against real ciphertext -- exactly the kind of gap a real
 * cross-validation KAT exists to catch, and did.
 * ══════════════════════════════════════════════════════════════════════ */
static int _wasm_derive_n_zeta(const uint8_t k_master[CAGOULE_K_MASTER_LEN], int *n_zeta_out)
{
    uint8_t raw2[2];
    if (cagoule_hkdf_sha256(k_master, CAGOULE_K_MASTER_LEN, (const uint8_t*)"CAGOULE_N", 9,
                             raw2, 2) != 0)
        return -1;
    uint64_t v = ((uint64_t)raw2[0] << 8) | raw2[1];
    *n_zeta_out = (int)((v % 65533ULL) + 4ULL);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * High-level WASM API
 * ══════════════════════════════════════════════════════════════════════ */

/**
 * cagoule_wasm_encrypt — full CTR encrypt from (k_master, salt).
 *
 * FIXED this pass: `salt` is now a required parameter (was: k_master
 * reused as a stand-in). It feeds round-key derivation AND IV derivation
 * (see file header for both formulas and what they're verified against).
 * z_offset is now derived and applied internally (was: NULL, disabled).
 * Together, output now matches what native CAGOULE v3.2.0 computes for
 * the same (k_master, salt, p, plaintext) — see
 * tests/test_wasm_cross_validation.c.
 *
 * @param k_master   64-byte master key (CAGOULE_K_MASTER_LEN — from
 *                   argon2-wasm in JS, or a fixed test key for the
 *                   benchmark demo). Was incorrectly documented and
 *                   typed as 32 bytes throughout this file prior to
 *                   this pass — see the file header for the full
 *                   explanation of why that silently truncated every
 *                   derivation to half the real key material.
 * @param salt       32-byte salt — MUST be the same salt used to derive
 *                   k_master (params.salt in the native pipeline) for
 *                   output to cross-decrypt with native CAGOULE.
 * @param p          Mersenne-64 prime — MUST be one of the 8 pool primes
 *                   (see CAGOULE_MERSENNE_P in cagoule_math.c)
 * @param plaintext  Input bytes
 * @param pt_len     Input length
 * @param out        Output buffer, caller-allocated, >= pt_len
 * @return           0 on success, negative on error
 */
int cagoule_wasm_encrypt(
    const uint8_t k_master[CAGOULE_K_MASTER_LEN],
    const uint8_t salt[CAGOULE_WASM_SALT_LEN],
    uint64_t p,
    const uint8_t* plaintext, size_t pt_len,
    uint8_t* out)
{
    if (!k_master || !salt || !plaintext || !out || pt_len == 0) return -1;

    uint8_t iv[CAGOULE_WASM_IV_LEN];
    if (_wasm_derive_iv(k_master, salt, iv) != 0) return -1;

    uint64_t nodes[16];
    if (_wasm_derive_nodes(k_master, p, 16, nodes) != 0) return -1;

    CagouleMatrix* mat = cagoule_matrix_build(nodes, 16, p);
    if (!mat) return -1;

    uint64_t rk0, rk1;
    if (_wasm_derive_sbox_keys(k_master, p, &rk0, &rk1) != 0) {
        cagoule_matrix_free(mat);
        return -1;
    }
    CagouleSBox64 sbox;
    cagoule_sbox_init(&sbox, p, rk0, rk1);

    uint64_t round_keys[CAGOULE_WASM_ROUND_KEYS];
    int n_zeta;
    if (_wasm_derive_n_zeta(k_master, &n_zeta) != 0) {
        cagoule_matrix_free(mat);
        return -1;
    }
    if (cagoule_omega_generate_round_keys(n_zeta, salt, CAGOULE_WASM_SALT_LEN, p,
                                           CAGOULE_WASM_ROUND_KEYS,
                                           round_keys) != 0) {
        cagoule_matrix_free(mat);
        return -1;
    }

    uint64_t z_offset[CAGOULE_WASM_Z_OFFSET_N];
    if (_wasm_derive_zoffset(k_master, p, z_offset) != 0) {
        cagoule_matrix_free(mat);
        return -1;
    }

    int ret = cagoule_ctr_encrypt(
        plaintext, pt_len, iv,
        mat, &sbox, round_keys, CAGOULE_WASM_ROUND_KEYS, p,
        z_offset, CAGOULE_WASM_Z_OFFSET_N,
        out, pt_len
    );

    cagoule_matrix_free(mat);
    return ret;
}

/**
 * cagoule_wasm_bench_1mb — full pipeline, 1MB, fixed test key + salt.
 * Returns throughput in MB/s.
 */
double cagoule_wasm_bench_1mb(void)
{
#ifdef __EMSCRIPTEN__
    const size_t size = 1024 * 1024;
    const uint64_t p = 18446744073709551521ULL; /* pool[2], k=95 */

    uint8_t k_master[CAGOULE_K_MASTER_LEN];
    memset(k_master, 0x42, CAGOULE_K_MASTER_LEN);
    uint8_t salt[CAGOULE_WASM_SALT_LEN];
    memset(salt, 0x24, CAGOULE_WASM_SALT_LEN);

    uint8_t* pt = (uint8_t*)malloc(size);
    uint8_t* ct = (uint8_t*)malloc(size);
    if (!pt || !ct) { free(pt); free(ct); return 0.0; }
    memset(pt, 0xAB, size);

    cagoule_wasm_encrypt(k_master, salt, p, pt, size, ct); /* warmup */

    double total = 0.0;
    const int runs = 5;
    for (int i = 0; i < runs; i++) {
        double start = emscripten_get_now();
        cagoule_wasm_encrypt(k_master, salt, p, pt, size, ct);
        total += emscripten_get_now() - start;
    }

    free(pt); free(ct);
    double avg = total / (double)runs;
    return avg > 0.0 ? (1.0 / (avg / 1000.0)) : 0.0;
#else
    return 0.0; /* native build — bench entry point is WASM-only */
#endif
}

const char* cagoule_wasm_version(void) {
    return "CAGOULE v3.2.0 (WASM, full pipeline, salt-compatible, cross-validated)";
}
