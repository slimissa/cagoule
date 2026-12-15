# CAGOULE Paper — Branch B Abstract

Status: draft, for review. Branch B per your framing: the honest-negative-
result branch, not the (unattempted, and per the analysis probably
unreachable without a redesign) "algebraic layer is IND-CPA-secure"
branch.

---

## Abstract

We present CAGOULE, a hybrid authenticated cipher combining a
from-scratch algebraic diffusion layer — Vandermonde/Cauchy MDS mixing
over prime fields, a multiplicative-Feistel S-box, and ζ(2n)-seeded round
keys — with a standard ChaCha20-Poly1305 AEAD outer layer. We report a
completed security analysis of the algebraic layer standing alone, and
its consequence for the construction's design.

We attempted to establish an IND-CPA security reduction for the
algebraic layer independent of the outer AEAD. The attempt did not
converge, and we identify why in a way we believe is more precise than
"insufficiently analyzed": the construction applies its diffusion and
substitution steps exactly once per block — not as an iterated round
function — and its S-box round function, `f(x,rk) = x·rk mod p`, is
provably a group homomorphism under multiplicative difference, with
probability exactly 1, rather than an approximately-low-degree
nonlinear map. We confirm this identity both analytically, from the
closed-form definition, and empirically against the reference
implementation. Combined with a 64-block round-key reuse period under
CTR mode's known-input setting, we conclude no standard hardness
assumption models this composition, and that additional analysis time
would not change this conclusion — it is a structural property of a
single-round construction, not a gap in proof technique.

We report this as a negative result rather than omit or soften it. The
practical consequence is limited: CAGOULE's default and only supported
mode wraps this algebraic layer in ChaCha20-Poly1305, whose IND-CCA2
security is standard and does not depend on the algebraic layer's own
strength. We formally retire the experimental standalone mode (VERSION
0x03) that had exposed the algebraic layer directly, converting its
existing test suite into permanent regression tests enforcing the
retirement rather than deleting them. We further provide a bounded
security-margin analysis in place of the unattainable proof — an
analytical statement of the multiplicative-homomorphism weakness, an
empirical differential sampling (reported as inconclusive at the sample
sizes tested, not as a security claim), and an unknowns-vs-equations
scoping for a Gröbner-basis attack, intended as a starting point rather
than a completed cryptanalysis.

We position this work as a case study in a from-scratch cipher design
process, including the point at which formal analysis correctly overrode
design intent, and outline the path to a multi-round successor
construction (working name pending — see naming note below) intended to
address the single-round finding directly.

---

## Notes for whoever revises this

- **What's actually claimed vs. suggested:** the abstract claims the
  homomorphism result as proven ("provably," "we confirm... analytically
  and empirically") because it is — see
  `docs/item1b_security_margin.md` §1. It does *not* claim a completed
  differential or Gröbner-basis attack, because none was run — see the
  same document's §2 and §4, which are explicit about being a negative
  sample and a scoping estimate respectively, not results. If a reviewer
  asks "so is it broken," the honest answer per the analysis is "a
  concrete structural weakness is proven; a full break was not
  attempted," and the paper should keep drawing that line as sharply as
  this abstract does.
- **"Case study" framing** in the last paragraph is doing real work —
  it's the difference between "we tried and failed" (weaker framing) and
  "we built a process that correctly kills a design that doesn't meet
  its bar" (the actual, more publishable contribution, and the one that
  matches how this was actually run: a timeboxed item with a stated kill
  criterion that fired as designed). Keep that framing; it's accurate,
  not spin.
- **Naming note (resolved during Item 12 continuation):** the v4.0
  multi-round successor was previously referred to by the working name
  "HADES." That name collides with an established term in exactly this
  paper's related-work area — "the HADES design strategy" (Grassi et
  al., *On a Generalization of Substitution-Permutation Networks: The
  HADES Design Strategy*, EUROCRYPT 2020), the basis for Poseidon and
  Starkad, with its own dedicated cryptanalysis literature (e.g.,
  *Algebraic Cryptanalysis of the HADES Design Strategy: Application to
  Poseidon and Poseidon2*). Decision: **renamed, not kept as a
  deliberate reference** — v4.0 has no confirmed design yet beyond
  "multi-round successor," so claiming the name as an intentional nod to
  HadesMiMC's specific technique (alternating full and partial S-box
  rounds) would assert a design commitment that hasn't actually been
  made. Keeping the collision risks reviewers confusing CAGOULE's
  unbuilt v4.0 with the real, actively-studied HADES strategy and its
  published attacks. The real HadesMiMC/Poseidon literature is still
  directly relevant prior art for v4.0's eventual design and is cited on
  its own merits in Related Work — this is a naming fix, not a decision
  to ignore that literature. No permanent replacement name is chosen
  here; that's a separate decision for whoever owns v4.0, out of scope
  for resolving the collision itself.
- This is an abstract, not the paper. The body will need the actual
  IACR ePrint formatting, related-work citations, and probably a formal
  statement of the homomorphism claim as a numbered proposition with
  the one-line proof (multiplication distributes over itself mod a
  prime) rather than prose — that part should be easy, it's genuinely a
  two-line proof once stated formally.
