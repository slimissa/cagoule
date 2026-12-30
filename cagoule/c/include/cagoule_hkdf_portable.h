/**
 * cagoule_hkdf_portable.h — Self-contained SHA256 / HMAC-SHA256 / HKDF-SHA256
 *
 * Dependency-free replacement for the OpenSSL calls in cagoule_omega.c,
 * used only when __EMSCRIPTEN__ is defined (no libcrypto available for wasm32).
 *
 * HKDF per RFC 5869. The salt is implicitly zero-filled (RFC 5869 §2.2
 * default) — the C API does not take a salt parameter; all CAGOULE call
 * sites use the default. Matches params.py::hkdf_derive, which calls
 * HKDF(..., salt=None, ...) — the `cryptography` library treats salt=None
 * as a zero-filled block of hash-length bytes.
 */

#ifndef CAGOULE_HKDF_PORTABLE_H
#define CAGOULE_HKDF_PORTABLE_H

#include <stdint.h>
#include <stddef.h>

#define CAGOULE_SHA256_LEN 32

/* HMAC-SHA256(key, key_len, data, data_len) -> out[32] */
void cagoule_hmac_sha256(const uint8_t *key, size_t key_len,
                          const uint8_t *data, size_t data_len,
                          uint8_t out[CAGOULE_SHA256_LEN]);

/* HKDF-SHA256(ikm, ikm_len, info, info_len, length) -> out[length]
 * No salt parameter — the salt is the RFC 5869 zero-filled default.
 * length <= 255*32. */
int cagoule_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                         const uint8_t *info, size_t info_len,
                         uint8_t *out, size_t length);

#endif /* CAGOULE_HKDF_PORTABLE_H */
