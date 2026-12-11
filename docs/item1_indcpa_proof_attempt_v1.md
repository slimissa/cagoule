# Item 1 — VERSION 0x03 IND-CPA Gap: Week-0/1 Proof Attempt

Status: **week 0/1 deliverable — analysis only, no code changed.**
Verified against: `cagoule/c/src/cagoule_sbox.c`, `cagoule_matrix.c`, `cagoule_omega.c`,
`cagoule_cipher.c`, `cagoule/params.py` (this v3.1.0 tree, re-read for this document,
not taken from the roadmap's description).

---

## 0. What the construction actually is (corrected against source)

The roadmap's one-line description ("Vandermonde/Cauchy MDS diffusion + 2-round
Feistel S-box + ζ(2n)-derived round keys + CTR mode") is directionally right but
undersells how many independently-secret components are actually stacked. Per block
(`_enc_mono`, `cagoule_cipher.c:219-238`, CTR variant structurally identical minus
CBC chaining):

1. **Z-domain mask** — plaintext (or, in CTR, the counter) bytes get a secret
   per-lane additive offset mod 256, derived via HKDF from `k_master`
   (`params.py:258-259`, "Z-Domain Shifting").
2. **MDS matrix multiply** — a 16×16 Vandermonde (or Cauchy, if nodes collide)
   matrix over `Z/pZ`, `p` a 64-bit Mersenne prime. **The nodes are secret**,
   HKDF-derived from `k_master` (`params.py:155-161`, `_derive_nodes`), not public.
3. **S-box** — a 2-round Feistel on each of the 16 lanes independently, same
   `(rk0, rk1)` for all 16 lanes in a given call, round function
   `f(x, rk) = x·rk mod P32_PRIME` (`P32_PRIME = 4294967291 ≈ 2^32`,
   `cagoule_sbox.c:25-27`). `rk0, rk1` are themselves secret, key-derived.
4. **Round-key addition** — `rk[block_index % 64] mod p` added to the block
   post-S-box (`cagoule_cipher.c:233`; `NUM_ROUND_KEYS = 64`,
   `cagoule_params.h:67`). These 64 keys are generated via
   `HKDF-SHA256(ak_seed ‖ salt ‖ n_bytes, info="CAGOULE_ROUND_KEY_"‖k)`
   (`cagoule_omega.c:200-289`), where `ak_seed` is a **public**
   nothing-up-my-sleeve constant derived from the Fourier coefficients of
   `ζ(2n)` and `salt` carries the actual secrecy.

Two corrections to the roadmap's framing, both material to the proof:

- **The ζ(2n) values are public, not secret.** They function as a NUMS seed mixed
  into an HKDF call whose secrecy comes entirely from `salt`. Post-HKDF, under the
  standard HKDF-as-PRF assumption, the round keys are computationally
  indistinguishable from independent uniform draws — the ζ-specific number theory
  contributes nothing to the proof and cannot be used as a hardness anchor. `[Confirmed]`
- **This is exactly one algebraic round per block, not an iterated construction.**
  Steps 1–4 above happen once per block; there is no repetition of
  matrix→S-box→round-key across multiple internal rounds the way AES repeats its
  round function 10–14 times. `[Confirmed]`

---

## 1. What would need to be proven

Standard route for a CTR-mode cipher: IND-CPA security of `CTR[F]` reduces to `F`
being a secure PRF, via a textbook hybrid argument (Bellare–Rogaway /
Katz–Lindell §3.6). **This half is not the hard part** — it's an existing, known
1–2 page proof, contingent only on:

- Nonces/counters never repeating under the same key (needs a source-level audit
  of `cipher_ctr.py`'s nonce handling — separate, smaller task, not attempted here).
- `F` (steps 1–4 above, as a keyed function from a 16-lane block to a 16-lane
  block) being a secure PRF against chosen-plaintext distinguishers.

**The entire proof burden lands on one question:** is `F` — Z-mask, secret MDS
matrix, degree-≈1 Feistel S-box, secret round-key add, composed *once* — a secure
PRF?

A reduction-based answer would need one of:

- **(a)** A reduction from `F`'s PRF security to a standard hardness assumption
  (DDH, LWE, RSA, discrete log, etc.) — the way, e.g., a Naor–Reingold PRF reduces
  to DDH.
- **(b)** A reduction from `F`'s PRF security to the security of a *known* cipher
  primitive it's built from — not applicable here; `F` isn't built from AES,
  ChaCha, or any studied primitive, it's bespoke.
- **(c)** Absent a reduction, a *cryptanalytic security margin* argument: bounds on
  differential/linear characteristic probabilities, algebraic degree growth,
  Gröbner-basis attack complexity for this specific `(N, p, P32_PRIME)` — the
  standard "no reduction, but nobody's broken it and here's why" argument that
  AES, ChaCha, and essentially every deployed block cipher actually rests on.

---

## 2. Where this breaks — the hard parts, in order of severity

### 2a. One round is not a "hard part," it's very likely a fatal one

`[Likely]` No block-cipher design achieves PRF security with a single round,
independent of S-box quality. This isn't specific to CAGOULE — it's why every
studied SPN/Feistel construction (AES, DES, PRESENT, ...) uses 8+ rounds even with
S-boxes far stronger than a linear-multiplicative one. A single round means the
adversary sees `mask → matrix → sbox → rk-add` exactly once, with no wide-trail
diffusion of that round's weaknesses across further rounds to smooth them out.
This alone is close to disqualifying before the S-box's own properties are even
considered.

### 2b. The S-box's own degree-1 characterization compounds it

The team's own prior differential/linear audit (referenced in the roadmap, not
re-derived here — re-deriving it is out of scope for a week-0 skeleton) already
found the S-box has algebraic degree 1. One honest technical caveat worth flagging
for whoever does the re-derivation: `f(x,rk)=x·rk mod P32_PRIME` is linear over
`Z/P32_PRIME·Z`, but the Feistel combination step (`L1 XOR f(R0,rk0)`) mixes that
with bitwise XOR — which is linear over `GF(2)^32`, a *different* algebraic
structure. "Degree 1" is true within either structure taken alone; the map is not
cleanly degree-1 as a single polynomial over one ring once both operations are
composed. This doesn't reverse the finding — mixing multiplication-mod-p with XOR
is a known weak pattern precisely because it's *hard to control algebraically in
either direction*, which cuts against provability rather than for it — but the
proof-attempt should state the degree-1 claim's actual scope precisely rather than
inherit it as a flat fact, since a future reviewer will ask exactly this question.
`[Guess]` on how much this changes the attack complexity in practice; `[Confirmed]`
that the two operations belong to different algebraic structures, from source.

### 2c. Round-key reuse period is short relative to realistic message sizes

`NUM_ROUND_KEYS = 64`, cycling by `block_index % 64` (`cagoule_cipher.c:233`,
`cagoule_params.h:67`). Each block is 16 lanes; at ~8 bytes/lane that's ~128
bytes/block, so the round-key cycle repeats every ~8 KB of stream. `[Confirmed]`
from source. The 1 MB CTR benchmark already exercises ~128 repetitions of the same
round key. In CTR mode the adversary controls/knows the counter directly — this is
about as favorable an attack setting as exists (known, structured, adversary-chosen
inputs to a keyed function, with the same key materials recurring every 64 blocks).
`[Likely]` this reuse is exploitable for at least partial key/matrix recovery via
linear algebra over the many same-round-key samples an attacker can collect from a
single large ciphertext, given how much of `F` is linear or near-linear — but I
have not executed such an attack, so this stays a flagged risk, not a demonstrated
break.

### 2d. No existing hardness assumption models this specific composition

Route (a) above needs a target assumption. There isn't an obvious one: this isn't
a DDH-style construction (no group exponentiation structure being hidden), isn't
LWE-style (no explicit noise/lattice structure), isn't built on a block cipher with
its own security literature. It's a from-scratch composition of modular linear
algebra and Feistel-with-multiplicative-round-function. Absent a natural target
assumption, route (a) doesn't have a starting point, let alone a completed proof.

---

## 3. Honest assessment: converging or not

**Not converging, as a reduction-based IND-CPA proof.** `[Confirmed → this
conclusion, given 2a–2d above]`

This isn't "hard, needs more of the 4 weeks" — it's a structural mismatch between
what's being asked (a reduction proof) and what's on the table (a one-round,
from-scratch algebraic composition with no anchor assumption). More weeks spent
searching for a reduction wouldn't change 2a (one round) or 2d (no target
assumption); those aren't proof-technique gaps, they're facts about the
construction as currently specified.

**What would plausibly converge, and is worth the remaining budget instead:**

- A **cryptanalytic security-margin document** — route (c) above. Not an IND-CPA
  proof; a bounded, honest statement of "here is what a differential/linear/
  algebraic attacker's best known approach costs against these exact parameters,"
  which is the standard that essentially every deployed cipher's public
  documentation actually meets. This is achievable in the remaining timebox with
  concrete deliverables: differential probability bounds for the S-box (building on
  the team's existing round-2 audit), a Gröbner-basis complexity estimate for
  recovering the matrix/round-key material from known-plaintext CTR samples
  (directly informed by finding 2c above), and a precise, scoped restatement of the
  degree-1 finding per 2b.
- **Adding rounds** is the more direct fix to 2a specifically, but is a code
  change (out of scope for this analysis-only pass) with real performance cost on
  a project whose whole differentiator vs. AES-GCM is throughput; that tradeoff is
  a decision for you, not something this document should resolve.

**Recommendation: fire the kill criterion for the IND-CPA reduction-proof goal as
specified, and move to Item 1b** — assuming Item 1b is scoped as security-margin
documentation rather than reduction proof; I haven't seen Item 1b's text, only
that it exists as the fallback per your framing. If Item 1b is scoped differently,
that's the one place this recommendation could be wrong, and worth checking before
acting on it.

---

## 4. What this document is not

Not a break, not a proof, not a recommendation to ship or not ship v0x03 (that's a
product decision informed by this, not decided by it — v0x03 already ships with an
explicit "research only, do not use for real data" warning per `README.md:84`,
which this analysis doesn't change and doesn't need to). This is the week-0/1
skeleton requested: what would need proving, where it breaks, and an honest
convergence call.
