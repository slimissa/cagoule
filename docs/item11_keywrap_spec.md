# Item 11 Spec — Key-Wrap API (SIV-style)

Status: **REVIEWED AND APPROVED.** Decisions below are yours, not mine —
recorded here for the record, then implemented in this pass. Section 5
(security argument) was a hard gate you set: implement only if I could
produce a real argument for HKDF-Expand as a valid CMAC/S2V substitute,
or pivot to CMAC/`cryptography`'s SIV otherwise. The argument is below,
with citations verified via search rather than from memory, given what's
riding on it.

---

## 1. Scope — unchanged from the original draft

**Is:** wrap/unwrap a small, fixed-purpose symmetric key under a key
derived from `k_master`.

**Is not:** a general-purpose `encrypt()` replacement. Deterministic —
wrapping the same key value twice under the same wrapping key produces
the same ciphertext (RFC 5297 precedent, intentional, and it leaks
equality of wrapped values under a fixed key — acceptable for
key-wrapping, unacceptable for general plaintext, which is why this is a
visibly separate function).

**Maximum wrapped-key size: 64 bytes, enforced as a hard API limit**
(covers any symmetric key size CAGOULE itself uses). Carried over from
the original draft; not revisited in your review, so not changed.

## 2. Construction — as decided

### 2.1 Wrapping key

```
k_wrap = HKDF(k_master, info="CAGOULE_WRAP_KEY", 32)
```

Direct from `k_master` (64 bytes, `CAGOULE_K_MASTER_LEN`), not tied to a
`CagouleKeyHandle`. Function signatures take `master_key` as a raw
64-byte buffer the caller supplies — decoupled from the handle
abstraction entirely, per your decision.

### 2.2 Synthetic nonce — with one addition to close a real gap

Your specification:

```
nonce = HKDF(k_master, "CAGOULE_WRAP_NONCE" || key_id || plaintext, 12)
```

**Addition made here, flagged rather than silently applied:** naive
concatenation of variable-length `key_id` and `plaintext` is ambiguous —
`key_id="AB", plaintext="CD"` and `key_id="A", plaintext="BCD"` both
concatenate to `"ABCD"`, which would derive the *same* nonce for two
different, unrelated wrap operations. This is exactly the shape of bug
this review process exists to catch (a value unintentionally shared
across what should be distinct contexts), so it's closed here rather
than left as written:

```
info = "CAGOULE_WRAP_NONCE" || len(key_id) as 1 byte || key_id || plaintext
nonce = HKDF-Expand(PRK, info, 12)   -- PRK from HKDF-Extract(k_master)
```

A 1-byte length prefix caps `key_id` at 255 bytes, which comfortably
exceeds any reasonable purpose-string use case; `key_id` defaults to
empty (length-prefix byte `0x00`), matching your spec. This closes the
ambiguity: two different `(key_id, plaintext)` pairs now produce
different `info` strings unless the pairs are identical.

`info_len` bound check: `cagoule_kdf_hkdf`'s existing implementation
(`hkdf_expand`, `cagoule_kdf.c`) rejects `info_len > 200`. With
`"CAGOULE_WRAP_NONCE"` (19 bytes) + 1-byte length prefix + up to 255
bytes `key_id` + up to 64 bytes `plaintext`, the theoretical max is 339
bytes — **over the existing 200-byte limit**. Capping `key_id` at 32
bytes instead of the full 255 the length-prefix format could technically
support keeps the total well under 200 (19+1+32+64=116) without changing
`cagoule_kdf.c`'s existing, already-audited limit. Flagging this as a
real constraint discovered while writing the spec, not an arbitrary
choice — 32 bytes is still generous for a purpose-string identifier.

### 2.3 Wrap / unwrap — signatures, reconciling one apparent tension

Your message says both "two parameters: `wrap_key(key_to_wrap,
master_key)`" (§3) and "`key_id` is optional caller-provided, defaults to
empty" (§2). Reconciling: `key_id` is a third, optional parameter — "two
parameters" describes the common call shape, not a hard limit on the
signature. `key_id` affects nonce derivation only; it is not exposed as
AEAD associated data (your §3 "no AAD" rules out a formal AAD parameter
on the underlying ChaCha20-Poly1305 call specifically — a different,
broader mechanism than the narrower key_id-in-nonce-derivation feature
your §2 asked for). Stating this reconciliation explicitly since it
wasn't unambiguous from the decisions as written, rather than resolving
it silently:

```c
int cagoule_wrap_key(const uint8_t *key_to_wrap, size_t key_len,
                      const uint8_t *master_key /* 64 bytes */,
                      const uint8_t *key_id, size_t key_id_len, /* optional, NULL/0 = empty */
                      uint8_t *out, size_t *out_len);

int cagoule_unwrap_key(const uint8_t *wrapped, size_t wrapped_len,
                        const uint8_t *master_key /* 64 bytes */,
                        const uint8_t *key_id, size_t key_id_len, /* must match what was used to wrap */
                        uint8_t *out, size_t *out_len);
```

Wire format: `MAGIC("CGLW", 4) || VERSION(1)=0x01 || NONCE(12) || ciphertext(key_len) || TAG(16)`.

**Correction made during implementation, not part of the reviewed
decisions above:** the original text here claimed no nonce field was
needed ("the receiver already has master_key and can recompute
everything"). That's wrong — the nonce is derived from the plaintext,
which is exactly what unwrap is trying to recover; a receiver can't
compute the nonce needed to decrypt without already having decrypted.
Every real SIV construction transmits the synthetic IV for exactly this
reason — "synthetic" describes how it's derived, not that it's withheld.
Fixed: the nonce is transmitted. Unwrap decrypts with it, then
re-derives the *expected* nonce from the recovered plaintext and
verifies it matches via `CRYPTO_memcmp` — a consistency check on the
deterministic scheme, not an independent security mechanism (the
ChaCha20-Poly1305 tag already provides the actual authenticity
guarantee regardless of nonce origin). This was caught while writing the
implementation, reported immediately rather than silently patched.

## 3. Security argument for HKDF-Expand as a valid substitute for CMAC-based S2V

**Claim:** substituting HKDF-Expand (HMAC-SHA256-based) for RFC 5297's
CMAC-based S2V, in this specific simplified context (single fixed-order
input, no AD vector), does not weaken the construction's security
argument relative to the original RFC 5297 design.

**Step 1 — DAE/SIV security is generic over the choice of PRF, not
CMAC-specific.** Rogaway and Shrimpton's original treatment (*Deterministic
Authenticated-Encryption: A Provable-Security Treatment of the Key-Wrap
Problem*, EUROCRYPT 2006, LNCS 4004, pp. 373–390 — verified via search,
not memory) defines deterministic authenticated-encryption (DAE) security
generically and builds SIV from "a PRF," with the paper's own abstract
noting the construction "incorporates a method to turn a PRF that
operates on a string into an equally efficient PRF that operates on a
vector of strings" — CMAC is the concrete PRF instantiation RFC 5297
chose for a block-cipher-only setting (AES hardware, no hash function
dependency), not a requirement of the security proof itself. NIST SP
800-38F standardizes the same construction with CMAC for the same
practical reason. Nothing in the DAE security definition or proof ties
the result to CMAC specifically.

**Step 2 — HMAC is an independently, rigorously proven secure PRF.**
Originally proven a PRF by Bellare, Canetti, and Krawczyk (*Keying Hash
Functions for Message Authentication*, CRYPTO 1996, LNCS 1109) under two
assumptions: the compression function is a PRF, and the iterated hash is
weakly collision-resistant. The second assumption is exactly what later
attacks broke for MD5/SHA-1 — irrelevant here, since this codebase uses
SHA-256, which has no known collision or near-collision attacks. Bellare
subsequently *removed* the collision-resistance dependency entirely
(*New Proofs for NMAC and HMAC: Security Without Collision-Resistance*,
CRYPTO 2006, LNCS 4117, pp. 602–619 — verified via search): HMAC is a
secure PRF under the sole assumption that the compression function is a
PRF, which no known attack against SHA-256 contradicts. This is at least
as well-established a foundation as CMAC's own security (which reduces to
AES being a secure PRP under the CBC-MAC security proof).

**Step 3 — this specific instantiation is a single truncated HMAC call,
not a multi-block HKDF chain.** Verified directly against
`cagoule_kdf.c`'s `hkdf_expand()`: for a 12-byte output with SHA-256
(32-byte native output), `n_blocks = ceil(12/32) = 1` — exactly one
iteration, computing `T(1) = HMAC-SHA256(PRK, info || 0x01)`, truncated
to 12 bytes. There is no exotic multi-block HKDF behavior to reason
about; the nonce derivation *is*, concretely, `truncate(HMAC-SHA256(PRK,
info), 12)`. This makes Step 2's PRF argument apply directly, not by
analogy through an intermediate construction.

**Step 4 — domain separation matches this codebase's existing, audited
pattern.** DAE security requires the nonce-generating PRF be
independently keyed from the actual encryption key — using the same key
for both breaks the proof. Here, `k_wrap` (info=`"CAGOULE_WRAP_KEY"`) and
the nonce-derivation PRK (info=`"CAGOULE_WRAP_NONCE"||...`) are both
derived from `k_master` via HKDF-Extract-then-Expand with *distinct info
labels* — the same domain-separation mechanism this codebase already
relies on to separate `k_master`, `k_stream`, and the algebraic-layer
round keys from each other (`cagoule_omega.c`). Two different HKDF
outputs from distinct info strings are computationally independent under
the standard HKDF/PRF assumption already Step 2 establishes; this isn't
a new trust assumption, it's the same one the rest of this codebase's key
schedule already rests on.

**Step 5 — simplification from removing the AD vector.** RFC 5297's full
S2V handles a *variable-length vector* of associated-data strings via a
doubling/XOR cascade specifically to avoid concatenation ambiguity across
a variable *number* of components. Per your decision (§3, no AAD), this
construction has a *fixed* two-component input (`key_id`, `plaintext`) —
the cascade machinery is unnecessary; a single PRF call over an
unambiguously-encoded concatenation (Step 2.2's length-prefix fix)
suffices and is simpler than what it replaces, not a weaker approximation
of it.

**Conclusion:** the substitution is sound. Each step above closes a
specific gap rather than asserting "HKDF is generally trusted" — Step 1
establishes CMAC isn't required by the proof, Step 2 establishes HMAC has
an independent proof at least as strong as CMAC's, Step 3 establishes
this specific call is HMAC directly (no intermediate construction to
distrust), Step 4 establishes the domain-separation requirement is met
via an already-audited pattern, Step 5 establishes the simplification
from S2V's full generality is justified by the narrower scope, not a
shortcut around it.

## 4. Resolved — implementation proceeds

All open questions from the original draft are closed by your decisions
above. Implementation follows in this pass.

