#!/usr/bin/env python3
"""
scripts/wrapper_dudect.py — CAGOULE v3.2.0, roadmap Item 6b

Wrapper-level dudect: tests encrypt_ctr() end-to-end through the Python
wrapper (ctypes dispatch, buffer marshaling, AEAD call), not just the C
primitive in isolation. Item 0's profiling found a fixed O(n) overhead
(c_uint8_to_bytes, see CHANGELOG.md) rather than data-dependent timing, so
this item's automatic Blocker-promotion trigger did not fire -- this run
is a normal-priority evidence-gathering pass, not an escalation response.

Deliberately NOT part of the pytest suite: timing-sensitive tests are
inherently more prone to environmental flakiness than correctness tests,
and a flaky CI gate teaches people to ignore failures rather than
investigate them. Run manually or as a separate, explicitly-invoked CI
step, not as part of `pytest tests/`.

Methodology: same Welch's t-test / |t|>=5 threshold as the C-level dudect
harness (cagoule/c/tests/test_constant_time.c) for consistency with this
project's existing convention, though Python's much higher timing
variance (interpreter overhead, GC, ctypes dispatch) makes this threshold
more prone to false positives here than in the C harness -- interpret
accordingly, and see the C-level Item 6 findings in SECURITY.md §7.1b for
what "the calibration test alone isn't sufficient" looked like there.

Classes measured:
  A (fixed):  the same all-zero payload object, every iteration
  B (random): a freshly generated random payload, every iteration
Both classes are the same length. Measurement is interleaved (A, B, A, B,
...) per iteration, matching the one variant of the C-level test that
stayed clean across repeated runs (cagoule_ctr_keystream, §7.1b) -- not
because interleaving is proven sufficient (the C-level experiment showed
it isn't sufficient on its own for the isolated microbenchmarks), but
because there's no reason to use the weaker sequential-block methodology
when the interleaved one is no more expensive to run.
"""
import os
import sys
import time
import statistics

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cagoule.cipher_ctr import encrypt_ctr
from cagoule.params import CagouleParams

PAYLOAD_LEN = 4096   # smaller than the 1MB bench payload -- dudect wants
                      # many fast samples, not few large ones
N = 5000
PASSWORD = b"wrapper-dudect-item-6b"


def t_test(a, b):
    mean_a, mean_b = statistics.mean(a), statistics.mean(b)
    var_a, var_b = statistics.variance(a), statistics.variance(b)
    n = len(a)
    denom = ((var_a / n) + (var_b / n)) ** 0.5
    if denom == 0:
        return 0.0
    return (mean_a - mean_b) / denom


def main():
    params = CagouleParams.derive(PASSWORD)
    try:
        fixed_payload = b"\x00" * PAYLOAD_LEN

        # Warmup -- let the interpreter/allocator reach steady state
        # before any timed iteration, same rationale as the C harness's
        # CPU-frequency warmup loop.
        for _ in range(50):
            encrypt_ctr(fixed_payload, PASSWORD, params=params)
            encrypt_ctr(os.urandom(PAYLOAD_LEN), PASSWORD, params=params)

        samples_a = []
        samples_b = []
        for _ in range(N):
            # Tier 2 finding 41: was `encrypt_ctr(fixed_payload, ...)` for
            # Class A (same bytes object every iteration) vs
            # `os.urandom(PAYLOAD_LEN)` for Class B (fresh object every
            # iteration) -- the two classes differed in content AND object
            # identity. If the timing depends on object identity (allocation
            # / GC effects), the measured difference could reflect that,
            # not the content difference. Fixed: Class A now allocates a
            # fresh zero-filled bytes object per iteration too, matching
            # Class B's fresh-object pattern -- the only remaining
            # difference between the two classes is the CONTENT (zeros vs
            # random). Both allocations happen outside the timed window
            # (t0 is captured after the payload is constructed).
            payload_a = bytes(PAYLOAD_LEN)
            t0 = time.perf_counter_ns()
            encrypt_ctr(payload_a, PASSWORD, params=params)
            samples_a.append(time.perf_counter_ns() - t0)

            payload_b = os.urandom(PAYLOAD_LEN)
            t0 = time.perf_counter_ns()
            encrypt_ctr(payload_b, PASSWORD, params=params)
            samples_b.append(time.perf_counter_ns() - t0)

        t = t_test(samples_a, samples_b)
        mean_a_us = statistics.mean(samples_a) / 1000
        mean_b_us = statistics.mean(samples_b) / 1000

        print(f"Wrapper dudect -- encrypt_ctr(), {PAYLOAD_LEN}B payload, N={N}")
        print(f"  Class A (fixed, all-zero):   mean={mean_a_us:.2f}us")
        print(f"  Class B (random each iter):  mean={mean_b_us:.2f}us")
        print(f"  t = {t:.2f}  ({'LEAK candidate' if abs(t) >= 5.0 else 'no leak detected'})")
        print()
        print("Same caveat as SECURITY.md SS7.1b: a single run's |t| alone is")
        print("not conclusive on unpinned hardware -- rerun several times and")
        print("check for reproducibility of which direction/magnitude before")
        print("treating a single |t|>=5 as a confirmed finding.")

        return 1 if abs(t) >= 5.0 else 0
    finally:
        params.zeroize()


if __name__ == "__main__":
    sys.exit(main())
