# Security-Margin Document — CAGOULE Algebraic Layer, Standing Alone

Status: companion to `docs/item1_indcpa_proof_attempt_v1.md`. That document
concluded no IND-CPA reduction proof is achievable; this one does what
route (c) of that document proposed instead — bound what a cryptanalyst's
best known approach costs, the way AES's own public documentation does
(AES has no reduction proof either; deployed confidence rests on this kind
of margin analysis plus years of public scrutiny, not a proof).

**This is not a security proof and is not a certification that the
construction is safe to use standing alone.** It exists to give the ePrint
paper's honest-negative-result section (Branch B) real numbers instead of
qualitative claims, and to give any future HADES v4.0 multi-round design a
concrete baseline of what one round already resists or doesn't.

All figures below are either (a) proven analytically from the exact
source formulas, or (b) empirical, from code run against the actual
compiled `libcagoule.so` in this session — not estimates from memory,
not roadmap figures. Each claim is tagged with which.

---

## 1. Multiplicative-differential structure — `[Confirmed, analytical]`

`f(x, rk) = x · rk mod P32_PRIME` (`P32_PRIME = 4294967291`,
`cagoule_sbox.c:25-27`) is a group homomorphism on `(Z/P32_PRIME·Z)^*`:
for any `x` and any nonzero `c`, `f(c·x, rk) = c · f(x, rk) mod P32_PRIME`
**with probability exactly 1** — not high, not approximately, exactly.
This is provable directly from the formula (multiplication mod a prime
distributes over itself) and was confirmed empirically in this session
(20,000/20,000 sampled pairs) as a sanity check on the reasoning, not as
the source of the claim.

This is the single most important number in this document, and it's not
really a "probability" in the differential-cryptanalysis sense — it's a
free algebraic relation. A well-designed S-box is built so that no
*exploitable* algebraic relation survives to the output in a way that
helps a distinguisher. This is weaker than "no relation whatsoever": many
real S-boxes do have underlying algebraic structure (the AES S-box is a
multiplicative inverse over GF(2^8), which is why its algebraic
properties are studied in detail). The design goal is that whatever
structure exists is not *useful* to an attacker; the claim here is that
CAGOULE's S-box round function `f(x, rk) = x·rk mod P32_PRIME` has a
*free* multiplicative homomorphism under a metric no one would normally
check, which is a strictly stronger (worse) property than the usual "no
exploitable relation". (Tier 2 finding 37: the previous phrasing "a real
S-box has no such relation for *any* metric" was too strong.) This one
has one for free,
under a metric no one would normally think to check, because the
"S-box" is, underneath the Feistel wrapping, `x ↦ x·rk`: a keyed linear
map of the multiplicative group, not a nonlinear substitution. This is
the precise, provable version of the "degree ~1" finding from Item 1's
proof attempt — not an estimate of low degree, a demonstration of an
exact algebraic identity.

**Practical implication:** an attacker who can obtain `f`'s output on
two inputs related by a known multiplicative ratio gets a free,
zero-cost linear check across those two outputs, independent of the
secret `rk`. This isn't yet a key-recovery attack on its own — CTR-mode
inputs (matrix output) aren't naturally multiplicatively related unless
the attacker engineers them to be — but it's exactly the kind of
structure that turns into a distinguisher or an equation-system
simplification once combined with the rest of the pipeline (§3).

## 2. XOR-differential sampling of the full S-box — `[Guess-bounded, empirical]`

Sampled `cagoule_sbox_forward` (the full 2-round Feistel, as an attacker
actually sees it — not the raw `f` above) at 5 fixed input differences,
200,000 random samples each, 64-bit XOR difference metric:

| Δin | max observed count / 200,000 | distinct Δout values |
|---|---|---|
| `0x1` | 2 | 199,987 |
| `0x2` | 2 | 199,981 |
| `0xff` | 2 | 199,998 |
| `0x80000000` | 2 | 199,993 |
| `0x123456789abcdef` | 2 | 199,992 |

No single output difference recurred more than twice in 200,000 samples
at any tested input difference — close to what a random 64-bit function
would show at this sample size (birthday-bound collision rate on a
2^64 output space at N=200,000 is negligible, consistent with what's
observed). **This is a negative result and should not be read as a
security claim.** Five input differences out of 2^64 possible ones, at
200,000 samples each, is nowhere near exhaustive — a real differential
cryptanalysis campaign tests structured differences (low Hamming weight,
byte-aligned, chosen to interact with the field's structure) across many
more points, and would need to search specifically for the interaction
between the multiplicative structure in §1 and XOR differences, not just
sample randomly. What this sampling rules out: an obvious, high-probability
single characteristic sitting in the first few differences anyone would
try. What it does not rule out: a structured differential trail an actual
cryptanalysis campaign would find. Absence of a hit in a small random
sample is not evidence of absence.

## 3. Why one round changes what these two findings mean — `[Confirmed, analytical]`

**Correction (Tier 2 finding 36):** the previous version of this section
claimed the multiplicative homomorphism from §1 "is present in the
ciphertext directly, filtered only by one MDS matrix multiplication and
one round-key addition". That is **wrong** — the homomorphism is a
property of the raw round function `f(x, rk) = x·rk mod P32_PRIME`, but
the **full S-box** is a 2-round Feistel that combines `f` with **XOR**
(`L1 XOR f(R0, rk0)`). XOR is linear over `GF(2)^32`, a different
algebraic structure than `Z/P32_PRIME·Z`. The Feistel XOR step **destroys**
the multiplicative homomorphism — it does not survive to the full S-box
output, let alone to the ciphertext. The correct argument is in
`item1_indcpa_proof_attempt_v1.md` §2b: the composition of
multiplication-mod-p with XOR is a known weak pattern precisely because
it is *hard to control algebraically in either direction* (degree is
ill-defined across the two structures once composed). That — not a
surviving homomorphism — is what the proof-attempt could not derive a
reduction from.

§1 and §2 describe the S-box in isolation. The full per-block pipeline
(§0 of the proof-attempt document) is `Z-mask → matrix → S-box → round-key
add`, once. In a multi-round cipher, a single-round structural weakness
gets diffused and re-mixed by subsequent rounds — that is what rounds
are *for*. Here there are no subsequent rounds. The relevant structural
fact is §1 (the round function `f` has a free algebraic relation) plus
the fact that the Feistel XOR does **not** remove it cleanly (it mixes
structures rather than diffusing the relation) — as `item1` §2b
explains, this composition is hard to control algebraically. The result
is not "a homomorphism that survives to the ciphertext"; it is "the
single-round, ill-defined-across-structures composition gives the proof
attempt no reduction target". See `item1_indcpa_proof_attempt_v1.md`
§2b for the precise statement.

## 4. Equation-system / Gröbner-basis attack surface — `[Guess, structural estimate only]`

**No Gröbner basis computation was run.** This is an unknowns-vs-structure
count, not a measured attack complexity — treat it as scoping information
for whoever does that work next, not as a result.

Per-key secret unknowns, counted from source, not from the roadmap:

| Component | Count | Source |
|---|---|---|
| Matrix nodes (Vandermonde) | 16 | `params.py:155-161` |
| S-box round keys (`rk0`, `rk1`) | 2 | `cagoule_sbox.h:38-39` |
| CTR round keys | 64 | `cagoule_params.h:67` |
| Z-domain offsets | 16 | `cagoule_params.h:68` |
| Prime `p` (or index into the 8-prime Mersenne pool) | 1 | `params.py` (HKDF-derived) |
| **Total** | **99** | |

One correction to how the proof-attempt document characterized the
matrix: the matrix *acts* linearly on a block once its entries are fixed,
but the entries themselves are **not** linear in the true secret (the 16
nodes) — `M[i][j] = nodes[i]^j mod p` (`cagoule_matrix.c:43`), degree up
to 15 in `nodes[i]`. An attacker trying to recover the nodes directly
(rather than treating the matrix as 256 independent unknowns, which it
isn't) faces a degree-≤15 system, not a linear one, for that component.
This raises the attack's genuine algebraic degree for the matrix
specifically, even though the matrix's *action on a given block* is
linear — these are different statements and are easy to conflate.

Each encrypted CTR block yields 16 field-element equations (one per lane)
in these 99 unknowns (98 key-derived unknowns plus the working prime p, which is one of 8 pool primes -- see the table above), degree bounded by the composition of degree-≤15
(matrix) and the S-box's own degree (per Item 1's finding, ~1 within
either algebraic structure alone, ill-defined precisely across both —
see that document §2b). With round keys cycling every 64 blocks, an
attacker gets to accumulate equations against the *same* 99 unknowns from
every block sharing a round-key-cycle position, across an entire large
ciphertext — a 1 MB message gives roughly 128 blocks per cycle position,
16 equations each, ~2,000 equations against a fixed unknown set that's
under 100 variables. Whether that's solvable in practice depends on
degree growth under composition and the specific behavior of Gröbner
basis algorithms (F4/F5) on this exact system — genuinely not something
to estimate from unknown/equation counts alone, which is why this section
is capped at "worth running," not "here's the cost."

## 5. What this document licenses and what it doesn't

Licenses: citing §1 as a concrete, provable structural finding in the
ePrint paper's Branch B section, in place of the qualitative "degree ~1"
language alone. Licenses scoping a real Gröbner-basis or differential
cryptanalysis campaign using §4's unknown count as a starting parameter
set, if that work is wanted for the paper.

Does not license: any claim that v0x03 was "nearly secure" or "close to
provable" — §1 shows a certain, exploitable-in-principle structural
defect, not a near-miss. Does not license treating §2's negative result
as evidence of S-box strength. Does not license a specific attack-cost
number for §4 — none was computed.
