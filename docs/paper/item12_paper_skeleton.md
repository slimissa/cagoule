# CAGOULE — IACR ePrint Paper Skeleton (Item 12)

Status: **skeleton and section-by-section status, not a finished paper.**
The roadmap's own estimate is 2-4 weeks for Item 12; nothing below
pretends to compress that. This is the scaffolding to build on, with
what already exists from this session slotted into place and everything
still missing marked as missing, not glossed over.

**One correction to how Item 12 was originally scoped:** §7's "two-branch
story" was designed to be written *before* Item 1 resolved, as a hedge
against the paper's scope depending on an unknown outcome. Item 1 has
since resolved — the kill criterion fired, VERSION 0x03 is retired. That
hedge's time window has passed. Writing a parallel "Branch A: 0x03
survives" abstract now would mean writing a fictional account of an
outcome that didn't happen, which doesn't serve the original purpose
(the original purpose was *not knowing yet*, which is no longer true).
Branch B — already drafted (`docs/paper_branch_b_abstract.md`) — is the
paper's actual narrative. Branch A is mentioned below only as part of the
paper's honest account of its own process, not maintained as a parallel
draft.

---

## Section status

| Section | Status | Notes |
|---|---|---|
| Abstract | **Done** (draft) | `docs/paper_branch_b_abstract.md` — reviewer notes attached distinguishing proven vs. scoped-but-unattempted claims |
| 1. Introduction | **Done** (draft) | See §1 below |
| 2. Construction | **Partial** | The hybrid architecture (algebraic layer + ChaCha20-Poly1305) is fully described across ARCHITECTURE.md and this session's docs; needs consolidating into paper prose and proper notation, not a new description |
| 3. The IND-CPA Analysis (Item 1) | **Substantially done** | `docs/item1_indcpa_proof_attempt_v1.md` is most of this section's content already; needs the formal proposition below (§3.1 here) folded in as a numbered theorem, not just prose |
| 4. Security-Margin Evidence (Item 1b) | **Done** | `docs/item1b_security_margin.md` — differential/Gröbner-basis scoping |
| 5. Constant-Time Evidence (Items 6, 6b) | **Done, with an honest caveat carried through** | SECURITY.md §7.1b/§7.1c — the primitive-level instability finding needs to appear in the paper as what it is (inconclusive on this hardware, not "confirmed safe"), not smoothed over for a cleaner-looking paper |
| 6. Performance | **Blocked** | See below — do not draft this section's numbers yet |
| 7. Related Work | **Done** (draft) | See §7 below — includes the HADES naming-collision resolution |
| 8. The Retirement Decision as Process | **Substantially done** | This is the "case study" framing from the Branch B abstract's notes — the actual sequence (Item 1 → kill criterion → Item 1b retirement → regression tests → this paper) is itself the content, already fully documented across CHANGELOG.md's Item 1/1b entries |
| 9. Future Work (v4.0 multi-round successor) | Barely started | Only "multi-round successor" exists as design intent — no confirmed technique yet. Previously called "HADES," renamed this pass (§7 below) due to a real collision with the established HADES design strategy (Poseidon/Starkad's basis) in the exact literature this paper's related work covers |
| Conclusion | Not started | Should mirror the abstract, written last |

## 1. Introduction (draft)

Symmetric ciphers built from scratch, outside the small set of primitives
with decades of public cryptanalysis behind them, carry a specific
burden: the confidence AES or ChaCha20 command did not come from a
proof, it came from years of the cryptographic community trying and
failing to break them. A from-scratch design has none of that history
yet, and cannot manufacture it — the only honest options are to earn
scrutiny by publishing openly, or to avoid making claims the design
hasn't earned.

CAGOULE originated from a mathematical construction in the 2025
Senegalese General Competition (CGS2025), built around a Vandermonde/
Cauchy MDS diffusion layer and a Feistel-structured S-box over prime
fields related by $\zeta(2n)$-derived constants. The competition-derived
core was extended into a full authenticated cipher: an algebraic
diffusion-and-substitution layer wrapping a counter-mode keystream,
itself further wrapped in ChaCha20-Poly1305 for its default, production
mode (CGL1 VERSION 0x02). This hybrid structure — a novel algebraic core
inside a standard, already-proven AEAD envelope — is deliberate: it lets
the algebraic layer's own security status be evaluated independently
without deciding the security of the whole system on it. VERSION 0x02's
IND-CCA2 security holds regardless of what this paper concludes about the
algebraic layer standing alone.

That independence is what makes this paper possible to write honestly.
An earlier release (v3.1.0) additionally exposed a second mode, VERSION
0x03, which removed the ChaCha20-Poly1305 wrapping to expose the
algebraic layer directly — motivated by wanting to benchmark and
eventually publish security claims about that layer on its own terms,
not merely as an opaque component inside a hybrid construction. This
paper reports the result of actually attempting that: a structured
IND-CPA security argument for the algebraic layer standing alone (§3),
why it does not converge (a precise, provable structural finding, not a
vague "more analysis needed"), the consequent retirement of VERSION 0x03
rather than continuing to ship it as "experimental" (§8), and a
security-margin analysis offered in place of the unattainable proof (§4)
— the same kind of evidence essentially every deployed block cipher
actually rests on, AES and ChaCha20 included, neither of which has a
reduction proof to a standard hardness assumption either.

We consider this outcome — a documented, specific negative result,
reached through a process with an explicit kill criterion that was
allowed to actually fire — a more useful contribution than either
silence about the attempt or an inflated claim about its result. §8
treats the retirement process itself as part of the paper's content, not
merely its methodology section.

## 3.1 — The formal proposition, stated properly (for Section 3)

The abstract's own reviewer notes flagged this as needing to move from
prose to a numbered proposition with a formal proof. Here it is, ready to
drop into the paper:

> **Proposition 1.** Let $p = $ `P32_PRIME` $= 4294967291$ (prime), and
> let $f: \mathbb{Z}/p\mathbb{Z} \times (\mathbb{Z}/p\mathbb{Z})^* \to
> \mathbb{Z}/p\mathbb{Z}$ be defined by $f(x, rk) = x \cdot rk \bmod p$.
> Then for all $x \in \mathbb{Z}/p\mathbb{Z}$, all $rk \in
> (\mathbb{Z}/p\mathbb{Z})^*$, and all $c \in (\mathbb{Z}/p\mathbb{Z})^*$:
> $$f(c \cdot x, rk) = c \cdot f(x, rk) \pmod p$$
> with probability exactly 1.
>
> **Proof.** $f(c \cdot x, rk) = (c \cdot x) \cdot rk \bmod p = c \cdot (x
> \cdot rk) \bmod p = c \cdot f(x, rk) \bmod p$, by associativity and
> commutativity of multiplication in $\mathbb{Z}/p\mathbb{Z}$. $\blacksquare$

Genuinely a two-line proof, as flagged. The paper's job is connecting
this to *why it matters* (§2b of the proof-attempt document already does
this — the composition of multiplication-mod-p with XOR is ill-defined
across the two algebraic structures, which is what blocks a PRF-security
reduction to any standard assumption; §3 of that document is the
conclusion, not the argument), not making the proof itself harder than
it is. (Tier 2 finding 39: the previous version cited §3 of the
proof-attempt document, which is the conclusion section; the actual
argument is in §2b.)

## Performance section — blocked, and here's exactly why

Roadmap text, quoted directly rather than paraphrased loosely:

> **Dependency:** Cannot be finalized before Item 0b (methodology) and
> Item 0 (accurate overhead figure) both close. Included in Item 12's
> 2-4 week estimate, not additional.

Item 0 closed this session (root cause found and fixed — `c_uint8_to_bytes`,
see CHANGELOG.md). **Item 0b has not closed.** Every pinned-hardware run
so far — including the real-hardware submission processed this session —
had governor and/or Turbo Boost uncontrolled (`cpupower... needs root`).
The sandbox-measured before/after improvement (18.13 → 41.52 MB/s,
~60%→~21% overhead) is real and belongs in CHANGELOG.md, but citing it as
*the* paper's performance figure would be exactly the mistake Item 0b's
acceptance bar exists to prevent — a number from uncontrolled hardware,
dressed up as final because it's convenient timing, not because it's
trustworthy.

**What's needed before this section can be drafted:** a `bench_pinned.sh`
run with `Governor: set to performance` and `Turbo Boost: disabled`
actually appearing in its own output — i.e., real root access on real,
non-virtualized hardware, not another sandbox or unprivileged-VM run.

## Recommended order for the remaining 2-4 weeks

1. Get Item 0b's acceptance bar actually met (root on real hardware) —
   this unblocks the performance section, which is otherwise the paper's
   biggest remaining gap.
2. Section 1 (Introduction) and Section 7 (Related Work) — the two
   sections with zero existing content, best started early since they're
   also the sections most likely to need iteration/feedback.
3. Consolidate Sections 2-5 from existing docs into paper prose and
   notation — mechanical work, lower risk, can happen in parallel with
   (1) and (2).
4. Section 6 (Performance) — once (1) unblocks it.
5. Section 8 (retirement-as-process) and Conclusion — write these last,
   once the rest of the paper's actual content is stable, since they're
   framing sections that should reflect the finished paper, not
   anticipate it.

## 7. Related Work (draft)

All citations below verified via search against publisher/ePrint pages
this session, not drawn from memory — venue and year confirmed for each.

**Deterministic authenticated-encryption / key-wrapping.** The Item 11
key-wrap API (not part of the core cipher's security claims, but part of
this codebase) is built on Rogaway and Shrimpton's DAE/SIV construction
[Rogaway–Shrimpton, EUROCRYPT 2006, LNCS 4004, pp. 373–390], instantiated
with HKDF-Expand (HMAC-based) rather than the original's CMAC, justified
in `docs/item11_keywrap_spec.md` §3 via HMAC's independent PRF-security
proof [Bellare, CRYPTO 2006, LNCS 4117, pp. 602–619, removing the
collision-resistance dependency the original NMAC/HMAC proof needed —
Bellare, Canetti, Krawczyk, CRYPTO 1996, LNCS 1109, pp. 1–15].

**Algebraic ciphers over prime fields — the most directly relevant prior
art for CAGOULE's own design and for the failure mode this paper
reports.** MiMC [Albrecht, Grassi, Rechberger, Roy, Tiessen, ASIACRYPT
2016] is the closest point of comparison: an algebraic cipher built by
iterating a low-degree round function (cubing) over $\mathbb{F}_p$ or
$\mathbb{F}_{2^n}$, with round count *explicitly derived from
cryptanalytic margin* rather than fixed arbitrarily — the design's own
stated goal is minimal multiplicative complexity, but with rounds chosen
specifically so the low algebraic degree per round doesn't survive to an
attackable degree in the full cipher. This is the exact property
CAGOULE's algebraic layer lacks at one round (§3): MiMC's designers spend
real analysis deciding *how many* rounds are needed for a degree-1-ish
round function to be safe; CAGOULE's VERSION 0x03 never asked that
question, because it never iterated at all. Even MiMC, with that
analysis done, is not invulnerable — later work found key-recovery
attacks on full-round MiMC over $\mathbb{F}_{2^n}$ [Eichlseder, Grassi,
Lüftenegger, Øygarden, Rechberger, Schofnegger, Wang, ASIACRYPT 2020,
*An Algebraic Attack on Ciphers with Low-Degree Round Functions:
Application to Full MiMC*], though the same paper notes explicitly that
this attack does not extend to MiMC over prime fields — a reminder that
even well-analyzed algebraic ciphers face live, published cryptanalytic
pressure, and that field choice matters to which attacks apply.

**The HADES design strategy and the naming decision it forced.** Grassi,
Lüftenegger, Rechberger, Rotaru, and Schofnegger's HADES strategy
[EUROCRYPT 2020, *On a Generalization of Substitution-Permutation
Networks: The HADES Design Strategy*] generalizes SPN design to mix full
S-box rounds (all lanes nonlinear) with partial S-box rounds (one lane
nonlinear, the rest linear-only), balancing security margin against
per-round cost — the basis for Poseidon and Starkad [Grassi, Kales,
Khovratovich, Roy, Rechberger, Schofnegger, *Starkad and POSEIDON: New
Hash Functions for Zero Knowledge Proof Systems*, ePrint 2019/458; POSEIDON
proper at USENIX Security 2021]. This strategy has its own dedicated,
active cryptanalysis literature — e.g. *Algebraic Cryptanalysis of the
HADES Design Strategy: Application to Poseidon and Poseidon2* and *Mind
the Middle Layer: The HADES Design Strategy Revisited* [Springer,
2021/2024] — real, published attacks and security re-analyses against
the actual HADES strategy, not against CAGOULE.

CAGOULE's planned v4.0 multi-round successor was, until this pass,
referred to by the working name "HADES." **That name is retired here,
before any v4.0 design work begins**, not after — see the naming note in
`docs/paper_branch_b_abstract.md`. The decision is a rename, not a
citation-as-homage: v4.0 has no confirmed design yet, so keeping a name
that implies alignment with HadesMiMC's specific technique (partial
S-box rounds) would assert a design commitment that hasn't been made,
and risks reviewers conflating an unbuilt CAGOULE successor with the
real, separately-analyzed HADES strategy and its published attacks. The
HadesMiMC/Poseidon line of work remains directly relevant prior art for
v4.0's eventual design regardless of naming — cited here on its own
merits, not diminished by the rename.
