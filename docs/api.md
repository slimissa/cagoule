# CAGOULE C API Reference — `cagoule_api.h`

Reference for the unified C wrapper (`libcagoule.so`). This is a
reference, not a tutorial — see `README.md` for usage examples. All
functions declared in `cagoule_api.h`; implementation in `cagoule_api.c`.

For the *why* behind IV/key derivation choices, cross-message-forgery
history, and the AEAD-vs-RAW security tradeoff, see `SECURITY.md` — this
document only covers the calling contract.

## Two usage patterns

1. **Mono-message** (`cagoule_encrypt_v3` / `cagoule_decrypt_v3`): derive,
   encrypt/decrypt, and discard the key in one call. Simplest, but pays
   the full Argon2id cost (~114 ms default params) per message. **This is
   KAT/testing infrastructure** — the same functions `cagoule-bench` calls
   and the KAT vector tests validate against — not a lower-ceremony
   alternative to the bulk path for applications encrypting more than a
   handful of messages. Already exported publicly; this note documents
   the distinction, it does not change the export (roadmap Item 5).
2. **Bulk / handle-based** (`cagoule_derive_key` + `*_with_handle*`):
   derive once, amortize the Argon2id cost across N messages sharing the
   same handle. This is the intended pattern for encrypting many messages
   under one password — the production path.

At the Python level, this same distinction maps to `encrypt_ctr()`/
`decrypt_ctr()` (`cagoule.cipher_ctr`, production — pre-derived
`CagouleParams` passed explicitly) vs `encrypt_v3()`/`decrypt_v3()`
(`cagoule._binding`, wrapping the C mono-message functions above, KAT/
testing). See README.md's "Choosing an API" section for the full
explanation, including the naming collision worth knowing about:
`encrypt_v3()`/`decrypt_v3()` are named after the *library* version
(v3.1.0), not VERSION 0x03 (the retired wire format, see below) — they
produce ordinary VERSION 0x02 ciphertexts.

Each pattern has two wire variants: **0x02 (AEAD, default)** —
ChaCha20-Poly1305 outer layer — and **0x03 (RAW) — RETIRED as of
v3.2.0**. `*_with_handle_raw()` still exist (see the section below) but
now refuse unconditionally; there is no gate combination that activates
RAW mode anymore. See `SECURITY.md` §6.6 and
`docs/item1_indcpa_proof_attempt_v1.md` for why (an internal IND-CPA
proof attempt for the algebraic layer standing alone concluded it does
not converge, not merely that it remained undocumented).

---

## Handle lifecycle

### `cagoule_derive_key`
```c
CagouleKeyHandle* cagoule_derive_key(const uint8_t* password, size_t pwd_len,
                                      const uint8_t* salt, size_t salt_len);
```
Runs the full KDF pipeline (Argon2id → matrix → S-box → round keys →
z_offset → k_stream → poly_key) and returns an opaque handle.

- **Cost**: ~Argon2id(64 MiB, t=3) — the expensive part. Amortize this
  over multiple `*_with_handle*` calls rather than re-deriving per message.
- **Returns**: allocated handle, or `NULL` on KDF failure or invalid
  parameters (e.g. wrong `salt_len`).
- **Thread safety**: safe to call concurrently from multiple threads —
  each call derives an independent handle with no shared mutable state.

### `cagoule_key_handle_free`
```c
void cagoule_key_handle_free(CagouleKeyHandle* handle);
```
Frees the handle and zeroizes `k_master`, `k_stream`, `poly_key`,
`round_keys`, and `z_offset` (`OPENSSL_cleanse`, not a plain `free`).
Safe to call with `handle == NULL` (no-op). Do not call while another
thread is still using the same handle for encrypt/decrypt — the caller
is responsible for that synchronization; freeing is not itself atomic
with respect to in-flight calls on the same handle.

---

## Buffer-sizing helpers

Static inline, header-only — call before allocating `out`:

```c
size_t cagoule_api_encrypt_out_len(size_t pt_len);       // 0x02 encrypt: pt_len + 65
size_t cagoule_api_encrypt_raw_out_len(size_t pt_len);    // 0x03 (RETIRED) sizing helper — still callable, harmless; the encrypt/decrypt calls themselves refuse
size_t cagoule_api_decrypt_out_len(size_t ct_len);        // 0x02 decrypt: ct_len - 65, or 0 if ct_len < 65
size_t cagoule_api_decrypt_raw_out_len(size_t ct_len);    // 0x03 (RETIRED) sizing helper — see above
```

Overhead breakdown: 0x02 = `MAGIC(4) + VERSION(1) + SALT(32) + NONCE(12) +
TAG(16)` = 65 bytes. 0x03 (retired) was `MAGIC(4) + VERSION(1) + SALT(32) +
TAG(16)` = 53 bytes (no nonce — RAW mode had no ChaCha20 layer); the
`_raw_out_len` helpers remain for callers that still reference the retired
format's arithmetic, but the encrypt/decrypt functions they'd size a
buffer for now always return `CAGOULE_API_ERR_RETIRED` without writing
anything.

---

## Bulk / handle-based functions

### `cagoule_encrypt_with_handle` / `cagoule_decrypt_with_handle` (0x02, default)

```c
int cagoule_encrypt_with_handle(CagouleKeyHandle* handle,
                                 const uint8_t* pt, size_t pt_len,
                                 uint8_t* out, size_t* out_len);
int cagoule_decrypt_with_handle(CagouleKeyHandle* handle,
                                 const uint8_t* ct, size_t ct_len,
                                 uint8_t* out, size_t* out_len);
```

| Param | Meaning |
|---|---|
| `handle` | From `cagoule_derive_key`. Not consumed — reusable across calls. |
| `pt`/`ct` | Input buffer, caller-owned. |
| `out` | Caller-allocated, capacity ≥ `cagoule_api_encrypt_out_len(pt_len)` (encrypt) or ≥ `cagoule_api_decrypt_out_len(ct_len)` (decrypt). |
| `out_len` | **In**: capacity of `out`. **Out**: bytes actually written. |

**Returns**: `CAGOULE_API_OK` (0) on success, or a negative error code
(see table below). On decrypt failure (`CAGOULE_API_ERR_AUTH` or any
other error), `out` is **never written** — the MAC is verified in an
internal buffer before any plaintext reaches the caller's buffer. No
partial/unauthenticated plaintext is ever exposed.

**Thread safety**: safe to call concurrently on the *same* handle from
multiple threads — each call is a pure function of `(handle, input)` with
its own fresh random nonce/salt (`RAND_bytes` per call) and its own output
buffer; no shared mutable state is touched. OpenSSL's own thread-safety
guarantees apply to the underlying EVP/HMAC calls (OpenSSL ≥ 1.1.0 is
thread-safe by default, no explicit locking callback needed).

### `cagoule_encrypt_with_handle_raw` / `cagoule_decrypt_with_handle_raw` (0x03 — RETIRED, v3.2.0)

```c
int cagoule_encrypt_with_handle_raw(CagouleKeyHandle* handle, int allow_experimental,
                                     const uint8_t* pt, size_t pt_len,
                                     uint8_t* out, size_t* out_len);
int cagoule_decrypt_with_handle_raw(CagouleKeyHandle* handle, int allow_experimental,
                                     const uint8_t* ct, size_t ct_len,
                                     uint8_t* out, size_t* out_len);
```

**Retired as of v3.2.0.** Both functions now return
`CAGOULE_API_ERR_RETIRED` (-9) unconditionally, on the first line of the
function body, before any argument is dereferenced — a `NULL` `handle`,
`pt`, or `out` is safe to pass and still returns cleanly rather than
crashing. `*out_len` is left unmodified. Reasoning: an internal IND-CPA
proof attempt (roadmap Item 1, v3.2.0) for the algebraic layer standing
alone concluded it does not converge — see `SECURITY.md` §6.6 and
`docs/item1_indcpa_proof_attempt_v1.md` for the full analysis. This isn't
the double-gate behavior below remaining closed; there is no longer a
gate to open.

Signature and parameter list are unchanged from v3.1.0 for ABI
compatibility with existing callers — only the behavior changed. The
`allow_experimental` parameter is still accepted but has no effect; the
description below of the double-gate mechanism is retained as a record
of v3.1.0's actual behavior, not as current guidance:

- `allow_experimental`: **formerly** the caller's intent to use RAW mode,
  not sufficient by itself.
- **Formerly a double gate**: RAW mode activated if `allow_experimental != 0`
  **and** the environment variable `CAGOULE_EXPERIMENTAL_NO_AEAD=1` was set
  at call time. As of v3.2.0 this environment variable is no longer read
  by these functions at all.
- The old error code for the gate-closed case,
  `CAGOULE_API_ERR_EXPERIMENTAL_DISABLED` (-8), is superseded by
  `CAGOULE_API_ERR_RETIRED` (-9) — the header documents -8 as
  functionally unreachable now, kept only for source compatibility with
  any code that still switches on it.

---

## Mono-message functions

```c
int cagoule_encrypt_v3(const uint8_t* password, size_t pwd_len,
                        const uint8_t* pt, size_t pt_len,
                        uint8_t* out, size_t* out_len);
int cagoule_decrypt_v3(const uint8_t* password, size_t pwd_len,
                        const uint8_t* ct, size_t ct_len,
                        uint8_t* out, size_t* out_len);
```

Derive + encrypt/decrypt + free in one call — always VERSION 0x02
(AEAD). No handle to manage. Bit-for-bit compatible with Python's
`encrypt_ctr()`/`decrypt_ctr()` for the same `(password, salt)` — same IV
formula, no bulk-safe salt handling needed since `k_master` is freshly
derived (and freshly salted) on every call.

**Thread safety**: safe to call concurrently — each call derives its own
independent key material, used once, and discarded internally before
returning.

---

## Error codes

| Code | Value | Meaning |
|---|---|---|
| `CAGOULE_API_OK` | 0 | Success |
| `CAGOULE_API_ERR_NULL` | -1 | A required pointer argument was `NULL` |
| `CAGOULE_API_ERR_SIZE` | -2 | `*out_len` (input capacity) too small |
| `CAGOULE_API_ERR_AUTH` | -3 | MAC/tag verification failed — `out` untouched |
| `CAGOULE_API_ERR_FORMAT` | -4 | Bad `MAGIC` or unrecognized `VERSION` byte |
| `CAGOULE_API_ERR_KDF` | -5 | Argon2id or HKDF derivation failed |
| `CAGOULE_API_ERR_CRYPTO` | -6 | Internal OpenSSL EVP call failed |
| `CAGOULE_API_ERR_ALLOC` | -7 | Internal allocation failed |
| `CAGOULE_API_ERR_EXPERIMENTAL_DISABLED` | -8 | Legacy code — unreachable as of v3.2.0. Previously meant "RAW mode requested but the double gate is closed"; superseded by `CAGOULE_API_ERR_RETIRED` below, which is what `*_with_handle_raw()` calls now actually return in every case. Kept defined for source compatibility with code that still switches on it. |
| `CAGOULE_API_ERR_RETIRED` | -9 | VERSION 0x03 is retired (v3.2.0) — returned unconditionally by `cagoule_encrypt_with_handle_raw()`/`cagoule_decrypt_with_handle_raw()`, regardless of `allow_experimental` or any environment variable. See `SECURITY.md` §6.6 and `docs/item1_indcpa_proof_attempt_v1.md`. |

All error codes are negative; always check `ret != CAGOULE_API_OK` (or
`ret < 0`) rather than assuming a specific nonzero value means a specific
failure unless you need to distinguish cases from the table above.

---

## Wire format (for reference — not something callers construct by hand)

```
0x02 (AEAD, default):  MAGIC(4) VERSION(1) SALT(32) NONCE(12) CT(n) TAG(16)   — 65 bytes overhead
0x03 (RETIRED, v3.2.0): MAGIC(4) VERSION(1) SALT(32) CT(n) TAG(16)            — 53 bytes overhead
                         layout shown for reference only — cagoule_encrypt_with_handle_raw()/
                         cagoule_decrypt_with_handle_raw() no longer produce or accept this
                         format; see the RETIRED section above.
```

`SALT` is fresh per call (`RAND_bytes`), used to re-derive `k_master` on
decrypt via `cagoule_params_derive` — the handle's password is combined
with this per-message salt, not reused verbatim across messages. See
`SECURITY.md` §5.5 for how this differs from the Python bulk API's
salt-reuse tradeoff (they are deliberately opposite, not a bug).
