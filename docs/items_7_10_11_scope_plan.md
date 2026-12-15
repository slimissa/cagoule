# Items 7, 10, 11 — Scope Plan (not implemented this pass)

Status: planning only, per explicit pacing decision. Roadmap's own effort
estimates (7: 2-3 days, 10: 1 day, 11: 1 day + spec review) don't compress
into a single response without producing something rushed — this is the
plan for the next several turns, not a substitute for doing the work.

## Item 7 — CLI Binary (2-3 days, roadmap estimate) — do this one first

Everything else in this file (and Items 8/9, already drafted) is blocked
on this. Real dependency chain, not arbitrary sequencing.

Concrete subtasks, in the order I'd actually do them:
1. Argv contract first, as a spec, before any code: subcommands
   (`encrypt`, `decrypt`, `inspect`, `stream-encrypt`), flag names
   (`--password-stdin`, `--password-prompt`, `--password` marked
   `[INSECURE]` in `--help` per the roadmap's explicit requirement),
   input/output file handling, exit codes. Get this right before writing
   any C, since `docker/Dockerfile.draft` and all three `ci-examples/*`
   drafts already assume specific flag names that need to match exactly.
2. Thin wrapper over `cagoule_api.c` — the roadmap is explicit this
   should not be new cryptographic logic, so implementation should be
   argument parsing + calling the already-tested handle-based API,
   nothing else.
3. `--password-stdin`: read from stdin, reject if stdin is a TTY (forces
   the caller to actually pipe something, catches the "I forgot the
   pipe" mistake at the CLI level rather than silently blocking on
   terminal input).
4. `--password-prompt`: no-echo terminal input (termios on Linux/macOS).
5. `--password` (insecure): implement last, exactly as specified —
   visible in `--help` with the `[INSECURE]` tag, not hidden, so the
   danger is documented not just real.
6. Test plan: argument parsing edge cases (missing required args,
   conflicting password-source flags), and an actual `ps aux` capture
   during a `--password` (insecure) run to *demonstrate* the exposure
   the flag warns about, rather than just asserting it in docs.

## Item 10 — decrypt_into(buf) API (1 day, roadmap estimate)

- New C entry point: caller-owned output buffer, no allocation inside
  the library for the plaintext. Signature needs to handle the
  buffer-too-small case cleanly (return required size, same pattern as
  the existing `cagoule_api_decrypt_out_len()` sizing helpers).
- `cagoule_key_handle_lock(handle)`: `mlock()` wrapper, Linux-only per
  the roadmap, needs a graceful no-op or clear error on platforms
  without `mlock` (or without `CAP_IPC_LOCK` / sufficient `RLIMIT_MEMLOCK`
  — `mlock()` can fail for permission reasons even on Linux, and that
  failure needs to be surfaced to the caller, not swallowed).
- Test plan: verify the output buffer is genuinely caller-owned (no
  internal copy happening that defeats the purpose), verify `mlock()`
  failure paths don't crash or silently no-op in a way that gives false
  confidence about memory protection.

## Item 11 — Key-Wrap API, SIV-style (1 day + spec review, roadmap estimate)

**This one gets a spec review before implementation, per the roadmap's
own scope constraint** — not optional, and not something to compress.
The deterministic nonce derivation (`HKDF(k_master, "CAGOULE_WRAP_NONCE"
|| plaintext, 12)`) is intentional and correct for key-wrapping
specifically (RFC 5297 SIV precedent — idempotent re-wrap is a feature),
but this project has a real history of nonce/IV mistakes reaching
production before being caught (the v3.0.1 CTR IV fix, the v3.1.0 C2
Poly1305 key-reuse fix, both cited by the roadmap itself as precedent for
why this needs scrutiny). Given that history, treating "well-precedented"
as a reason to skip review would be the exact mistake the roadmap is
explicitly trying to avoid repeating.

Subtasks:
1. Write the spec first — nonce derivation, exact HKDF parameters, wire
   format for a wrapped key — as a standalone document, before any code.
2. Get that spec reviewed (by you, presumably, given you're the one who
   flagged the scope constraint) before implementation starts.
3. `wrap_key()` / `unwrap_key()` implementation, once the spec is
   approved.
4. Documentation must state the scope boundary explicitly and
   prominently: this is not a general-purpose `encrypt()` replacement,
   it leaks plaintext equality under a fixed key by design, and using it
   outside key-wrapping is a real mistake to guard against in the docs,
   not just a footnote.

## Recommended order

7 → (8, 9 become mechanical once 7's flag names are final) → 10 → 11,
with 11 gated on your spec review landing before implementation starts,
not before planning starts.
