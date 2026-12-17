# docker/

**The Dockerfile is unbuilt.** No `docker` binary was available in the
sandbox where it was written. It is architecturally correct (alpine-musl
builder → `FROM scratch` with the static binary), but the musl static
build and the `FROM scratch` stage have not been verified end-to-end.

The `apk add` line was fixed in v3.2.1 (finding 7: `pkgconf` was missing,
and the Makefile's Argon2 detection aborts the build without it).

**Before trusting the `FROM scratch` stage**, verify on a host with Docker:

    docker build -t quantos/cagoule:3.2.0 -f docker/Dockerfile .
    # check the static binary has no dynamic deps:
    ldd cagoule/c/cagoule-static    # should say "not a dynamic executable"
    # check the CLI works from the scratch image:
    docker run quantos/cagoule:3.2.0 --help

Finding 90 (static archives `libcrypto.a` / `libargon2.a` may be in
separate Alpine `-static` packages) remains open — that one needs a
real musl host to verify, not a source edit.
