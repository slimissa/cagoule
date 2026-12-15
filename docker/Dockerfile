# quantos/cagoule:3.2.0 -- Item 8, rewritten now that Item 7's static
# binary is real (cagoule-static, glibc build: 5.38MB stripped, zero
# runtime deps -- `ldd` reports "not a dynamic executable").
#
# STILL NOT BUILT OR RUN: no `docker` binary in the sandbox this was
# written in. This is architecturally correct and everything below is
# consistent with verified facts about the real binary (its Makefile
# target, its flags, its actual --help output), but the final image size
# on musl and whether the build succeeds on musl at all are BOTH
# unverified. cagoule-static was only ever built and tested on this
# sandbox's glibc/Ubuntu host. musl is generally friendlier to static
# linking than glibc (no NSS-related linker warnings, no dynamic-loading
# surprises), so there's real reason to expect this works, but "reason to
# expect" is not the same as "verified" -- build this for real before
# shipping it.

# ── Builder stage (musl) ─────────────────────────────────────────────
FROM alpine:3.20 AS builder

RUN apk add --no-cache \
    build-base \
    pkgconf \
    openssl-dev \
    argon2-dev
# NOTE: on this session's Debian/Ubuntu host, `openssl-dev`'s equivalent
# (`libssl-dev`) was directly confirmed to already bundle the .a static
# archives needed for -static linking (dpkg -L libssl-dev | grep '\.a$'
# returned real paths, checked during Item 7). Alpine's package split may
# differ -- if `make cagoule-static` fails here with missing .a files,
# check whether Alpine needs a separate static-libs package before
# assuming the Makefile target itself is broken.

WORKDIR /build
COPY . .

# Same target verified working on glibc in Item 7 -- `make cagoule-static`
# links cli/cagoule_cli.c directly against $(OBJS) (not through the .so)
# plus -static, producing a single self-contained binary. See
# cagoule/c/Makefile's `cagoule-static` target for the exact link line;
# nothing in this Dockerfile duplicates that logic, it just invokes it.
RUN cd cagoule/c && make clean && make cagoule-static -j"$(nproc)"
RUN strip cagoule/c/cagoule-static

# ── Final stage: just the binary, nothing else ─────────────────────────
FROM scratch

COPY --from=builder /build/cagoule/c/cagoule-static /usr/local/bin/cagoule

ENTRYPOINT ["/usr/local/bin/cagoule"]
CMD ["--help"]

# No shell, no libc, no package manager in this stage -- `docker run
# quantos/cagoule:3.2.0 --help` should be the entire attack surface,
# assuming the static binary itself has no dynamic dependencies (verified
# on glibc via `ldd` returning "not a dynamic executable"; re-verify the
# same check on the musl build before trusting this FROM scratch approach
# works as-is -- if musl static linking behaves differently than expected
# here, `FROM scratch` with a not-actually-static binary fails immediately
# and loudly, which is at least a safe failure mode to discover in CI
# rather than production).
