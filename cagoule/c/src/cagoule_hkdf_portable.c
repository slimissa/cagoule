/**
 * cagoule_hkdf_portable.c — public-domain SHA256 + HMAC-SHA256 + HKDF-SHA256
 *
 * SHA256 core adapted from the well-known public-domain implementation
 * (Brad Conte, https://github.com/B-Con/crypto-algorithms, public domain).
 * Rewritten here to avoid any external dependency for the wasm32 build.
 */

#include "cagoule_hkdf_portable.h"
#include <string.h>

/* ── SHA256 core ─────────────────────────────────────────────────────── */

typedef struct {
    uint8_t  data[64];
    uint32_t datalen;
    uint64_t bitlen;
    uint32_t state[8];
} _sha256_ctx;

static const uint32_t _sha256_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define _ROTR(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define _CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define _MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define _EP0(x) (_ROTR(x,2) ^ _ROTR(x,13) ^ _ROTR(x,22))
#define _EP1(x) (_ROTR(x,6) ^ _ROTR(x,11) ^ _ROTR(x,25))
#define _SIG0(x) (_ROTR(x,7) ^ _ROTR(x,18) ^ ((x) >> 3))
#define _SIG1(x) (_ROTR(x,17) ^ _ROTR(x,19) ^ ((x) >> 10))

static void _sha256_transform(_sha256_ctx *ctx, const uint8_t data[]) {
    uint32_t a,b,c,d,e,f,g,h,i,j,t1,t2,m[64];

    for (i=0,j=0; i<16; ++i,j+=4)
        m[i] = ((uint32_t)data[j]<<24) | ((uint32_t)data[j+1]<<16) |
               ((uint32_t)data[j+2]<<8) | ((uint32_t)data[j+3]);
    for (; i<64; ++i)
        m[i] = _SIG1(m[i-2]) + m[i-7] + _SIG0(m[i-15]) + m[i-16];

    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];

    for (i=0; i<64; ++i) {
        t1 = h + _EP1(e) + _CH(e,f,g) + _sha256_k[i] + m[i];
        t2 = _EP0(a) + _MAJ(a,b,c);
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }

    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

static void _sha256_init(_sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85;
    ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c;
    ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
}

static void _sha256_update(_sha256_ctx *ctx, const uint8_t data[], size_t len) {
    for (size_t i=0; i<len; ++i) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 64) {
            _sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void _sha256_final(_sha256_ctx *ctx, uint8_t hash[32]) {
    uint32_t i = ctx->datalen;

    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        _sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8;
    ctx->data[63] = (uint8_t)(ctx->bitlen);
    ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
    _sha256_transform(ctx, ctx->data);

    for (i=0; i<4; ++i) {
        for (int j=0; j<8; ++j) {
            hash[j*4+i] = (uint8_t)(ctx->state[j] >> (24 - i*8));
        }
    }
}

static void _sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    _sha256_ctx ctx;
    _sha256_init(&ctx);
    _sha256_update(&ctx, data, len);
    _sha256_final(&ctx, out);
}

/* ── HMAC-SHA256 (RFC 2104) ─────────────────────────────────────────── */

#define _SHA256_BLOCK 64

void cagoule_hmac_sha256(const uint8_t *key, size_t key_len,
                          const uint8_t *data, size_t data_len,
                          uint8_t out[CAGOULE_SHA256_LEN])
{
    uint8_t k[_SHA256_BLOCK];
    uint8_t k_ipad[_SHA256_BLOCK], k_opad[_SHA256_BLOCK];
    uint8_t tmp_hash[CAGOULE_SHA256_LEN];

    memset(k, 0, _SHA256_BLOCK);
    if (key_len > _SHA256_BLOCK) {
        _sha256(key, key_len, k);      /* k = SHA256(key), rest zero-padded */
    } else {
        memcpy(k, key, key_len);
    }

    for (int i = 0; i < _SHA256_BLOCK; i++) {
        k_ipad[i] = k[i] ^ 0x36;
        k_opad[i] = k[i] ^ 0x5c;
    }

    /* inner = SHA256(k_ipad || data) */
    {
        _sha256_ctx ctx;
        _sha256_init(&ctx);
        _sha256_update(&ctx, k_ipad, _SHA256_BLOCK);
        _sha256_update(&ctx, data, data_len);
        _sha256_final(&ctx, tmp_hash);
    }
    /* out = SHA256(k_opad || inner) */
    {
        _sha256_ctx ctx;
        _sha256_init(&ctx);
        _sha256_update(&ctx, k_opad, _SHA256_BLOCK);
        _sha256_update(&ctx, tmp_hash, CAGOULE_SHA256_LEN);
        _sha256_final(&ctx, out);
    }
}

/* ── HKDF-SHA256 (RFC 5869) ─────────────────────────────────────────── */

int cagoule_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                         const uint8_t *info, size_t info_len,
                         uint8_t *out, size_t length)
{
    uint8_t salt_zero[CAGOULE_SHA256_LEN];
    uint8_t prk[CAGOULE_SHA256_LEN];
    uint8_t t[CAGOULE_SHA256_LEN];
    size_t t_len = 0;
    size_t pos = 0;
    uint8_t counter = 1;

    if (length > 255 * CAGOULE_SHA256_LEN) return -1;
    /* Tier 2 finding 13: info_len was unbounded. buf is 32 (t) + 512 (info)
     * + 1 (counter) = 545 bytes; without this check, info_len > 512 writes
     * past the end of buf (stack buffer overflow). Tightest bound across
     * all iterations is 512 (first iteration: 0+512+1=513 ≤ 545; later
     * iterations: 32+512+1=545 ≤ 545). */
    if (info_len > 512) return -1;
    /* Tier 2 finding 13: info_len was unbounded. buf is 32 (t) + 512 (info)
     * + 1 (counter) = 545 bytes; without this check, info_len > 512 writes
     * past the end of buf (stack buffer overflow). Tightest bound across
     * all iterations is 512 (first iteration: 0+512+1=513 ≤ 545; later
     * iterations: 32+512+1=545 ≤ 545). */
    if (info_len > 512) return -1;

    /* Extract: PRK = HMAC(salt=zeros, IKM) — matches `cryptography`'s
       HKDF(salt=None) behavior (RFC 5869 §2.2: salt defaults to zeros). */
    memset(salt_zero, 0, CAGOULE_SHA256_LEN);
    cagoule_hmac_sha256(salt_zero, CAGOULE_SHA256_LEN, ikm, ikm_len, prk);

    /* Expand */
    while (pos < length) {
        uint8_t buf[CAGOULE_SHA256_LEN + 512 + 1]; /* T(i-1) || info || counter */
        size_t buf_len = 0;

        if (t_len > 0) { memcpy(buf, t, t_len); buf_len += t_len; }
        memcpy(buf + buf_len, info, info_len); buf_len += info_len;
        buf[buf_len++] = counter;

        cagoule_hmac_sha256(prk, CAGOULE_SHA256_LEN, buf, buf_len, t);
        t_len = CAGOULE_SHA256_LEN;

        size_t copy_len = (length - pos) < CAGOULE_SHA256_LEN ? (length - pos) : CAGOULE_SHA256_LEN;
        memcpy(out + pos, t, copy_len);
        pos += copy_len;
        counter++;
    }

    return 0;
}
