/**
 * test_wasm_cross_validation.c — roadmap: WASM v3.2.0 integration
 *
 * Verifies cagoule_wasm_encrypt() (cagoule/c/wasm/cagoule_wasm.c) produces
 * byte-identical output to native CAGOULE for the same (password, salt,
 * plaintext) inputs, at the raw algebraic CTR layer.
 *
 * Methodology, and why this is a genuine cross-validation rather than a
 * comparison of two reimplementations against each other: the "native"
 * side of every comparison below uses cagoule_params_derive() — the
 * real, public, already-audited production derivation function — not a
 * second hand-written reimplementation. Its output (k_master, matrix,
 * sbox, round_keys, z_offset, salt) is what actually ships. Only the IV
 * computation has to be replicated here rather than called directly,
 * because derive_iv_raw() is `static` inside cagoule_api.c (private to
 * that translation unit, tied to VERSION 0x03's now-retired code path —
 * see SECURITY.md §6.6). That one replication is cited against its exact
 * source location below, matching the same disclosure practice used in
 * cagoule_wasm.c itself.
 *
 * Scope note: this validates the raw algebraic CTR layer only — no
 * ChaCha20-Poly1305, no CGL1 wire format. That shape matches the now-
 * retired VERSION 0x03, not the production VERSION 0x02 path (which
 * wraps this same layer in AEAD). See cagoule_wasm.c's header comment
 * for the full scope discussion.
 *
 * Tier 3 finding 62: this test does NOT validate the WASM KDF —
 * cagoule_wasm_encrypt() takes k_master as a parameter (derived in JS
 * by argon2-wasm or a fixed test key); there is no KDF in the WASM
 * path to validate. The cagoule_params_derive() call on the native
 * side is the *reference* derivation, not something the WASM side
 * replicates. A separate KAT for the JS-side argon2-wasm derivation
 * would live in the JS/demo layer, not here.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "cagoule_params.h"
#include "cagoule_ctr.h"
#include "cagoule_kdf.h"

/* Declared in cagoule/c/wasm/cagoule_wasm.c — not exposed via a public
 * header (the WASM entry points are consumed via Emscripten's exported-
 * symbols mechanism in the real build, not a C header), so declared
 * here matching that file's exact signature. */
extern int cagoule_wasm_encrypt(
    const uint8_t k_master[32],
    const uint8_t salt[32],
    uint64_t p,
    const uint8_t* plaintext, size_t pt_len,
    uint8_t* out);

static long g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("  FAIL: %s\n", msg); } \
} while (0)

/* Replicated from cagoule_api.c::derive_iv_raw() -- that function is
 * `static`, private to VERSION 0x03's (retired) translation unit, so it
 * cannot be called directly from here. Verified identical to its exact
 * source (info string, salt length, output truncation) by direct
 * comparison during the v3.2.0 WASM integration pass -- re-verify
 * against cagoule_api.c if this test ever starts failing after a
 * cagoule_api.c change, since this is the one piece of the "native"
 * side that is NOT calling production code directly. */
static int _test_derive_iv_raw(const uint8_t k_master[CAGOULE_K_MASTER_LEN],
                                const uint8_t salt[32],
                                uint8_t iv_out[8])
{
    uint8_t info[15 + 32];
    memcpy(info, "CAGOULE_CTR_V31", 15);
    memcpy(info + 15, salt, 32);
    uint8_t buf[8];
    if (cagoule_kdf_hkdf(k_master, CAGOULE_K_MASTER_LEN, info, sizeof(info),
                          buf, 8) != CAGOULE_KDF_OK)
        return -1;
    memcpy(iv_out, buf, 8);
    return 0;
}

static void run_one_kat(const char *label,
                         const uint8_t *password, size_t pwd_len,
                         const uint8_t salt[32],
                         const uint8_t *plaintext, size_t pt_len)
{
    printf("  KAT: %s (pt_len=%zu)\n", label, pt_len);

    CagouleDerivedParams params;
    memset(&params, 0, sizeof(params));
    int ret = cagoule_params_derive(password, pwd_len, salt, 32, &params);
    CHECK(ret == CAGOULE_PARAMS_OK, "cagoule_params_derive succeeds");
    if (ret != CAGOULE_PARAMS_OK) return;

    /* ── WASM side ────────────────────────────────────────────────── */
    uint8_t *wasm_out = malloc(pt_len);
    int wret = cagoule_wasm_encrypt(params.k_master, params.salt, params.p,
                                     plaintext, pt_len, wasm_out);
    CHECK(wret == 0, "cagoule_wasm_encrypt succeeds");

    /* ── Native side: real production-derived matrix/sbox/round_keys/
     * z_offset, only the IV is replicated (see comment above) ───────── */
    uint8_t iv[8];
    int iret = _test_derive_iv_raw(params.k_master, params.salt, iv);
    CHECK(iret == 0, "native IV derivation succeeds");

    uint8_t *native_out = malloc(pt_len);
    int nret = cagoule_ctr_encrypt(plaintext, pt_len, iv,
                                    params.matrix, &params.sbox,
                                    params.round_keys, CAGOULE_NUM_ROUND_KEYS,
                                    params.p, params.z_offset, CAGOULE_Z_OFFSET_N,
                                    native_out, pt_len);
    CHECK(nret == CAGOULE_OK, "native cagoule_ctr_encrypt succeeds");

    /* ── The actual cross-validation ─────────────────────────────────── */
    if (wret == 0 && nret == CAGOULE_OK) {
        int match = (memcmp(wasm_out, native_out, pt_len) == 0);
        CHECK(match, "WASM and native ciphertext byte-identical");
        if (!match) {
            printf("    first mismatch at byte: ");
            for (size_t i = 0; i < pt_len; i++) {
                if (wasm_out[i] != native_out[i]) {
                    printf("%zu (wasm=%02x native=%02x)\n", i, wasm_out[i], native_out[i]);
                    break;
                }
            }
        }
    }

    /* ── Determinism sanity check: same inputs, called twice, must
     * produce the same output on the WASM side too (round-key
     * derivation, IV derivation, everything here is deterministic by
     * design -- no per-call randomness anywhere in this raw layer). */
    uint8_t *wasm_out2 = malloc(pt_len);
    cagoule_wasm_encrypt(params.k_master, params.salt, params.p,
                          plaintext, pt_len, wasm_out2);
    CHECK(memcmp(wasm_out, wasm_out2, pt_len) == 0,
          "WASM output deterministic across repeated calls");

    free(wasm_out); free(wasm_out2); free(native_out);
    cagoule_params_free(&params);
}

int main(void) {
    puts("=== test_wasm_cross_validation CAGOULE v3.2.0 ===");
    puts("  Validates cagoule_wasm.c against real cagoule_params_derive()");
    puts("  output -- see file header for exactly what is and isn't");
    puts("  independently-derived vs. replicated in this comparison.");

    /* KAT 1: small message, ASCII password */
    {
        const uint8_t salt[32] = {
            1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
            17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
        };
        const uint8_t pt[] = "CAGOULE WASM cross-validation KAT, small message.";
        run_one_kat("small message, fixed salt", (const uint8_t*)"test-password-1",
                    15, salt, pt, sizeof(pt) - 1);
    }

    /* KAT 2: different password AND different salt -- must give a
     * genuinely different (k_master, salt) pair, not accidentally reuse
     * KAT 1's derived values. */
    {
        const uint8_t salt[32] = {
            0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x11,
            0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,
            0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x11,
            0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99
        };
        const uint8_t pt[] = "A different password and salt entirely.";
        run_one_kat("different password/salt", (const uint8_t*)"another-password-2",
                    19, salt, pt, sizeof(pt) - 1);
    }

    /* KAT 3: larger message, spanning multiple 16-lane blocks, and
     * containing every byte value to catch any lane- or offset-specific
     * mismatch a short message could hide. */
    {
        const uint8_t salt[32] = {
            5,10,15,20,25,30,35,40,45,50,55,60,65,70,75,80,
            85,90,95,100,105,110,115,120,125,130,135,140,145,150,155,160
        };
        uint8_t pt[4096];
        for (size_t i = 0; i < sizeof(pt); i++) pt[i] = (uint8_t)(i * 37 + 11);
        run_one_kat("4096-byte message, multi-block", (const uint8_t*)"third-pw",
                    8, salt, pt, sizeof(pt));
    }

    /* KAT 4: empty-adjacent edge case -- 1-byte plaintext. */
    {
        const uint8_t salt[32] = {0};
        const uint8_t pt[1] = { 0x42 };
        run_one_kat("1-byte plaintext, zero salt", (const uint8_t*)"pw4",
                    3, salt, pt, 1);
    }

    printf("\n=== %ld passed / %ld failed ===\n", g_pass, g_fail);
    return g_fail > 0 ? 1 : 0;
}
