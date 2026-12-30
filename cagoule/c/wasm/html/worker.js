/**
 * worker.js — CAGOULE WASM benchmark, runs off the main thread.
 *
 * The whole reason this file exists rather than calling the WASM module
 * directly from index.html: cagoule_wasm_bench_1mb() does real,
 * synchronous CPU work (encrypting 1MB, 5 times, inside the C function
 * itself). Calling that directly on the main thread blocks it for the
 * entire duration -- no repaint, no input handling, a frozen tab. A Web
 * Worker runs on its own thread; postMessage() is the only way in or out,
 * which is exactly the boundary needed to keep the benchmark's blocking
 * C call away from the UI thread.
 *
 * NOT tested in a real browser -- no browser environment was available
 * where this was written (see the integration report for why real emcc
 * compilation itself wasn't possible either, in the same sandbox). This
 * follows Emscripten's documented MODULARIZE=1 loading pattern precisely
 * (matches the Makefile's `wasm` target: -s MODULARIZE=1 -s
 * EXPORT_NAME='CagouleWasm'), but "follows the documented pattern
 * correctly" and "verified working" are different claims -- treat this
 * as needing a real-browser smoke test before trusting it, the same way
 * the Dockerfile from Item 8 needed a real Docker daemon.
 */

importScripts('../dist/cagoule.js');

let cagouleModule = null;

async function ensureLoaded() {
    if (cagouleModule) return cagouleModule;
    // CagouleWasm() is the MODULARIZE=1 factory function Emscripten
    // generates -- returns a Promise resolving to the initialized Module.
    cagouleModule = await CagouleWasm();
    return cagouleModule;
}

self.onmessage = async function (e) {
    if (e.data.type !== 'run-benchmark') return;

    try {
        const Module = await ensureLoaded();

        // cwrap wraps the C function cagoule_wasm_bench_1mb() -- no
        // arguments, returns a double (throughput in MB/s). See
        // cagoule_wasm.c: this function is #ifdef __EMSCRIPTEN__-only,
        // returns 0.0 on any other target, by design (native builds
        // have their own benchmark path, scripts/bench_pinned.sh).
        const benchFn = Module.cwrap('cagoule_wasm_bench_1mb', 'number', []);

        const throughputMBps = benchFn();  // number (C double via cwrap)

        // Tier 3 finding 100: this is a JS number from cwrap('number').
        // The index.html sink coerces to Number() before .toFixed() as
        // defense-in-depth — see that file. This side is the producer;
        // keeping the type as number (not a string) is the correct shape.
        self.postMessage({
            type: 'benchmark-result',
            throughputMBps: throughputMBps,
            success: throughputMBps > 0,
        });
    } catch (err) {
        self.postMessage({
            type: 'benchmark-error',
            message: err && err.message ? err.message : String(err),
        });
    }
};
