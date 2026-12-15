/*
 * cagoule_cli.c — CAGOULE CLI binary, roadmap Item 7.
 *
 * Thin wrapper over cagoule_api.c / cagoule_stream.c. No new cryptographic
 * logic — every encrypt/decrypt/derive call below is a direct call into
 * the already-tested, already-audited unified C API. The only things this
 * file adds are: argv parsing, password-input handling, file I/O, and a
 * small file-level framing format for `stream-encrypt` (session_salt +
 * chunk_size header, length-prefixed chunks) since the streaming API
 * itself operates on raw chunks and doesn't define a file format --
 * that framing decision is new (it has to be, something has to define a
 * file layout), but it is serialization glue, not cryptography: it does
 * not touch key material, does not choose any cryptographic parameter,
 * and every byte it writes besides length prefixes and the session salt
 * (retrieved via the existing cagoule_stream_session_salt() accessor) is
 * exactly what cagoule_stream_update() already produced.
 *
 * Subcommands: encrypt, decrypt, inspect, stream-encrypt.
 * `decrypt` auto-detects mono-message (CGL1) vs streaming (CGLS) format
 * by magic bytes -- there is no separate stream-decrypt subcommand; the
 * roadmap only names stream-encrypt, and one decrypt entry point that
 * dispatches on the file's own self-describing header seemed like the
 * smaller, more consistent surface than inventing an asymmetric fourth
 * subcommand. Flagging this as a real design choice, not something the
 * roadmap specified explicitly.
 *
 * Build: see cagoule/c/Makefile, target `cagoule` (dynamic) or
 * `cagoule-static` (static, best-effort -- see that target's own
 * comment for what "static" actually means on this build host).
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <getopt.h>
#include <termios.h>
#include <errno.h>

#include "../include/cagoule_api.h"
#include "../include/cagoule_stream.h"

#define CLI_VERSION "3.2.0"

/* CGL1 magic + version bytes are public wire-format constants, documented
 * extensively in README.md/SECURITY.md/ARCHITECTURE.md/docs/api.md --
 * not exposed as a symbol from cagoule_api.h (that header only exposes
 * CAGOULE_API_VERSION_AEAD/RAW, not the magic string itself), so this is
 * a literal transcription of a public, stable format, not new logic. */
static const uint8_t CGL1_MAGIC[4] = { 'C', 'G', 'L', '1' };
#define CGL1_VERSION_CBC  0x01
#define CGL1_VERSION_AEAD 0x02
#define CGL1_VERSION_RAW  0x03  /* retired, v3.2.0 -- see SECURITY.md §6.6 */

/* CLI-invented file-level framing for stream-encrypt output. "CGLS" (not
 * "CGL1") is deliberately a different magic so `decrypt`'s auto-detect
 * can never confuse the two formats. */
static const uint8_t CGLS_MAGIC[4] = { 'C', 'G', 'L', 'S' };
#define CGLS_VERSION 0x01

#define EXIT_USAGE   1
#define EXIT_IO      2
#define EXIT_AUTH    3
#define EXIT_INTERNAL 4

static void die(int code, const char *fmt, ...) __attribute__((noreturn));
static void die(int code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "cagoule: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    exit(code);
}

/* ── Password input ──────────────────────────────────────────────────── */

typedef enum { PW_NONE, PW_STDIN, PW_PROMPT, PW_INSECURE_ARG } pw_mode_t;

/* Reads a line (password) from stdin, strips a single trailing newline.
 * Rejects a TTY stdin -- --password-stdin exists specifically so the
 * password never has to touch argv or a terminal; if stdin is a TTY the
 * caller almost certainly forgot to pipe something in, and silently
 * falling into interactive-read-from-terminal behavior here would give
 * the exact opposite of --password-stdin's security property (no echo
 * suppression is applied on this path -- that's --password-prompt's job). */
static char *read_password_stdin(void) {
    if (isatty(STDIN_FILENO)) {
        die(EXIT_USAGE,
            "--password-stdin requires piped input (stdin is a terminal). "
            "Use: echo -n 'password' | cagoule ... --password-stdin\n"
            "       or use --password-prompt for interactive terminal input.");
    }
    size_t cap = 256, len = 0;
    char *buf = malloc(cap);
    if (!buf) die(EXIT_INTERNAL, "out of memory reading password from stdin");
    int c;
    while ((c = fgetc(stdin)) != EOF && c != '\n') {
        if (len + 1 >= cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) { free(buf); die(EXIT_INTERNAL, "out of memory reading password from stdin"); }
            buf = nb;
        }
        buf[len++] = (char)c;
    }
    buf[len] = '\0';
    if (len == 0) { free(buf); die(EXIT_USAGE, "empty password read from stdin"); }
    return buf;
}

/* No-echo terminal read via termios. Writes the prompt to stderr (not
 * stdout) so `cagoule encrypt ... --password-prompt > out.cagoule` doesn't
 * corrupt redirected output with prompt text. */
static char *read_password_prompt(void) {
    if (!isatty(STDIN_FILENO)) {
        die(EXIT_USAGE,
            "--password-prompt requires an interactive terminal on stdin. "
            "Use --password-stdin for piped/scripted input instead.");
    }
    struct termios old_t, new_t;
    if (tcgetattr(STDIN_FILENO, &old_t) != 0)
        die(EXIT_INTERNAL, "tcgetattr failed: %s", strerror(errno));
    new_t = old_t;
    new_t.c_lflag &= ~ECHO;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &new_t) != 0)
        die(EXIT_INTERNAL, "tcsetattr failed: %s", strerror(errno));

    fprintf(stderr, "Password: ");
    fflush(stderr);

    size_t cap = 256, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_t);
        die(EXIT_INTERNAL, "out of memory reading password");
    }
    int c;
    while ((c = fgetc(stdin)) != EOF && c != '\n') {
        if (len + 1 >= cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) {
                free(buf);
                tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_t);
                die(EXIT_INTERNAL, "out of memory reading password");
            }
            buf = nb;
        }
        buf[len++] = (char)c;
    }
    buf[len] = '\0';

    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_t);
    fprintf(stderr, "\n");

    if (len == 0) { free(buf); die(EXIT_USAGE, "empty password entered"); }
    return buf;
}

/* ── File I/O helpers ────────────────────────────────────────────────── */

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) die(EXIT_IO, "cannot open '%s' for reading: %s", path, strerror(errno));
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); die(EXIT_IO, "fseek failed on '%s'", path); }
    long size = ftell(f);
    if (size < 0) { fclose(f); die(EXIT_IO, "ftell failed on '%s'", path); }
    rewind(f);
    uint8_t *buf = malloc((size_t)size > 0 ? (size_t)size : 1);
    if (!buf) { fclose(f); die(EXIT_INTERNAL, "out of memory reading '%s' (%ld bytes)", path, size); }
    if (size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size) {
        fclose(f); free(buf);
        die(EXIT_IO, "short read on '%s'", path);
    }
    fclose(f);
    *out_len = (size_t)size;
    return buf;
}

static void write_file(const char *path, const uint8_t *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) die(EXIT_IO, "cannot open '%s' for writing: %s", path, strerror(errno));
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        fclose(f);
        die(EXIT_IO, "short write on '%s'", path);
    }
    fclose(f);
}

/* ── Shared CLI option parsing ───────────────────────────────────────── */

typedef struct {
    const char *input;
    const char *output;
    pw_mode_t   pw_mode;
    const char *pw_arg;      /* only for PW_INSECURE_ARG */
    size_t      chunk_size;  /* stream-encrypt only */
} cli_opts_t;

static char *resolve_password(const cli_opts_t *o) {
    switch (o->pw_mode) {
        case PW_STDIN:        return read_password_stdin();
        case PW_PROMPT:       return read_password_prompt();
        case PW_INSECURE_ARG: return strdup(o->pw_arg);
        default:
            die(EXIT_USAGE,
                "no password source given -- use --password-stdin, "
                "--password-prompt, or (insecure) --password VALUE");
    }
    return NULL; /* unreachable */
}

/* ── inspect ──────────────────────────────────────────────────────────── */

static int cmd_inspect(int argc, char **argv) {
    static struct option longopts[] = {
        {"input", required_argument, 0, 'i'},
        {"help",  no_argument,       0, 'h'},
        {0,0,0,0}
    };
    const char *input = NULL;
    int c;
    optind = 1;
    while ((c = getopt_long(argc, argv, "i:h", longopts, NULL)) != -1) {
        switch (c) {
            case 'i': input = optarg; break;
            case 'h':
                printf("Usage: cagoule inspect --input FILE\n"
                       "Reports header fields without decrypting -- no password needed.\n");
                return 0;
            default: return EXIT_USAGE;
        }
    }
    if (!input) die(EXIT_USAGE, "inspect requires --input FILE");

    size_t len;
    uint8_t *data = read_file(input, &len);

    if (len >= 4 && memcmp(data, CGL1_MAGIC, 4) == 0) {
        printf("format:  CGL1 (mono-message / bulk-handle wire format)\n");
        if (len < 5) { printf("status:  truncated -- no VERSION byte\n"); free(data); return EXIT_IO; }
        uint8_t version = data[4];
        printf("version: 0x%02x  ", version);
        switch (version) {
            case CGL1_VERSION_CBC:  printf("(CBC, legacy -- not supported by this CLI build)\n"); break;
            case CGL1_VERSION_AEAD: printf("(CTR + ChaCha20-Poly1305, default/supported)\n"); break;
            case CGL1_VERSION_RAW:  printf("(RAW/Poly1305-only -- RETIRED v3.2.0, always rejected)\n"); break;
            default:                printf("(unrecognized)\n"); break;
        }
        printf("file size:      %zu bytes\n", len);
        if (version == CGL1_VERSION_AEAD) {
            size_t pt_len = cagoule_api_decrypt_out_len(len);
            printf("plaintext size: %zu bytes (if valid password/tag)\n", pt_len);
            if (len >= CAGOULE_API_OVERHEAD_AEAD) {
                printf("salt (hex):     ");
                for (int i = 0; i < 32; i++) printf("%02x", data[5 + i]);
                printf("\n");
            }
        }
    } else if (len >= 4 && memcmp(data, CGLS_MAGIC, 4) == 0) {
        printf("format:  CGLS (cagoule CLI streaming format)\n");
        if (len < 4 + 1 + 32 + 4) { printf("status:  truncated -- incomplete header\n"); free(data); return EXIT_IO; }
        uint8_t version = data[4];
        printf("version: 0x%02x\n", version);
        printf("session salt (hex): ");
        for (int i = 0; i < 32; i++) printf("%02x", data[5 + i]);
        printf("\n");
        uint32_t chunk_size;
        memcpy(&chunk_size, data + 5 + 32, 4);
        /* stored big-endian, see write_be32() in stream-encrypt below */
        chunk_size = ((chunk_size & 0xFF) << 24) | ((chunk_size & 0xFF00) << 8)
                   | ((chunk_size & 0xFF0000) >> 8) | ((chunk_size & 0xFF000000) >> 24);
        printf("chunk size:     %u bytes\n", chunk_size);
        printf("file size:      %zu bytes\n", len);
    } else {
        printf("format:  unrecognized (not a CGL1 or CGLS file)\n");
        printf("file size: %zu bytes\n", len);
        free(data);
        return EXIT_IO;
    }

    free(data);
    return 0;
}

/* ── encrypt / decrypt (mono-message, wraps cagoule_encrypt_v3/decrypt_v3) ── */

static int cmd_encrypt(int argc, char **argv) {
    static struct option longopts[] = {
        {"input",           required_argument, 0, 'i'},
        {"output",          required_argument, 0, 'o'},
        {"password-stdin",  no_argument,       0, 1001},
        {"password-prompt", no_argument,       0, 1002},
        {"password",        required_argument, 0, 1003},
        {"help",            no_argument,       0, 'h'},
        {0,0,0,0}
    };
    cli_opts_t o = {0};
    int c;
    optind = 1;
    while ((c = getopt_long(argc, argv, "i:o:h", longopts, NULL)) != -1) {
        switch (c) {
            case 'i': o.input = optarg; break;
            case 'o': o.output = optarg; break;
            case 1001: o.pw_mode = PW_STDIN; break;
            case 1002: o.pw_mode = PW_PROMPT; break;
            case 1003: o.pw_mode = PW_INSECURE_ARG; o.pw_arg = optarg; break;
            case 'h':
                printf("Usage: cagoule encrypt --input FILE --output FILE "
                       "(--password-stdin | --password-prompt | --password VALUE [INSECURE])\n"
                       "  --password VALUE  [INSECURE] visible in `ps aux`, shell history,\n"
                       "                    and any process trace for the command's lifetime.\n"
                       "                    Prefer --password-stdin or --password-prompt.\n");
                return 0;
            default: return EXIT_USAGE;
        }
    }
    if (!o.input || !o.output) die(EXIT_USAGE, "encrypt requires --input FILE and --output FILE");

    char *password = resolve_password(&o);
    size_t pt_len;
    uint8_t *pt = read_file(o.input, &pt_len);

    size_t out_cap = cagoule_api_encrypt_out_len(pt_len);
    uint8_t *out = malloc(out_cap > 0 ? out_cap : 1);
    if (!out) die(EXIT_INTERNAL, "out of memory allocating ciphertext buffer");
    size_t out_len = out_cap;

    int ret = cagoule_encrypt_v3((const uint8_t*)password, strlen(password),
                                  pt, pt_len, out, &out_len);

    /* Zeroize plaintext and password from our own memory as soon as
     * they're no longer needed -- best-effort in a CLI process (no mlock
     * here, that's Item 10's scope), but free-without-clearing is worse
     * than nothing. */
    if (pt_len > 0) memset(pt, 0, pt_len);
    memset(password, 0, strlen(password));
    free(pt); free(password);

    if (ret != CAGOULE_API_OK) {
        free(out);
        die(EXIT_INTERNAL, "encrypt failed: %s", cagoule_api_strerror(ret));
    }

    write_file(o.output, out, out_len);
    free(out);
    fprintf(stderr, "cagoule: encrypted %zu bytes -> %s (%zu bytes)\n", pt_len, o.output, out_len);
    return 0;
}

static int cmd_decrypt(int argc, char **argv) {
    static struct option longopts[] = {
        {"input",           required_argument, 0, 'i'},
        {"output",          required_argument, 0, 'o'},
        {"password-stdin",  no_argument,       0, 1001},
        {"password-prompt", no_argument,       0, 1002},
        {"password",        required_argument, 0, 1003},
        {"help",            no_argument,       0, 'h'},
        {0,0,0,0}
    };
    cli_opts_t o = {0};
    int c;
    optind = 1;
    while ((c = getopt_long(argc, argv, "i:o:h", longopts, NULL)) != -1) {
        switch (c) {
            case 'i': o.input = optarg; break;
            case 'o': o.output = optarg; break;
            case 1001: o.pw_mode = PW_STDIN; break;
            case 1002: o.pw_mode = PW_PROMPT; break;
            case 1003: o.pw_mode = PW_INSECURE_ARG; o.pw_arg = optarg; break;
            case 'h':
                printf("Usage: cagoule decrypt --input FILE --output FILE "
                       "(--password-stdin | --password-prompt | --password VALUE [INSECURE])\n"
                       "Auto-detects mono-message (CGL1) vs stream-encrypt (CGLS) format.\n");
                return 0;
            default: return EXIT_USAGE;
        }
    }
    if (!o.input || !o.output) die(EXIT_USAGE, "decrypt requires --input FILE and --output FILE");

    char *password = resolve_password(&o);
    size_t ct_len;
    uint8_t *ct = read_file(o.input, &ct_len);

    if (ct_len < 4) { free(ct); memset(password,0,strlen(password)); free(password);
        die(EXIT_IO, "input too short to be a valid cagoule file"); }

    int rc;
    if (memcmp(ct, CGL1_MAGIC, 4) == 0) {
        size_t pt_cap = cagoule_api_decrypt_out_len(ct_len);
        uint8_t *pt = malloc(pt_cap > 0 ? pt_cap : 1);
        if (!pt) die(EXIT_INTERNAL, "out of memory allocating plaintext buffer");
        size_t pt_len = pt_cap;

        int ret = cagoule_decrypt_v3((const uint8_t*)password, strlen(password),
                                      ct, ct_len, pt, &pt_len);
        memset(password, 0, strlen(password)); free(password);
        free(ct);

        if (ret != CAGOULE_API_OK) {
            if (pt_cap > 0) memset(pt, 0, pt_cap);
            free(pt);
            if (ret == CAGOULE_API_ERR_AUTH)
                die(EXIT_AUTH, "authentication failed -- wrong password or corrupted/tampered ciphertext");
            die(EXIT_INTERNAL, "decrypt failed: %s", cagoule_api_strerror(ret));
        }
        write_file(o.output, pt, pt_len);
        if (pt_cap > 0) memset(pt, 0, pt_cap);
        free(pt);
        fprintf(stderr, "cagoule: decrypted %zu bytes -> %s (%zu bytes)\n", ct_len, o.output, pt_len);
        rc = 0;
    } else if (memcmp(ct, CGLS_MAGIC, 4) == 0) {
        /* Stream format -- see cmd_stream_encrypt for the header layout
         * this must parse. Session salt lets us re-init the same
         * derived-key context the encrypt side used, per
         * cagoule_stream_init_from_salt()'s documented purpose. */
        if (ct_len < 4 + 1 + 32 + 4) {
            free(ct); memset(password,0,strlen(password)); free(password);
            die(EXIT_IO, "stream file truncated -- incomplete header");
        }
        const uint8_t *session_salt = ct + 5;
        uint32_t chunk_size_be;
        memcpy(&chunk_size_be, ct + 5 + 32, 4);
        size_t chunk_size = ((chunk_size_be & 0xFF) << 24) | ((chunk_size_be & 0xFF00) << 8)
                           | ((chunk_size_be & 0xFF0000) >> 8) | ((chunk_size_be & 0xFF000000) >> 24);

        CagouleStreamCtx *sctx = cagoule_stream_init_from_salt(
            (const uint8_t*)password, strlen(password), session_salt, chunk_size, 0);
        memset(password, 0, strlen(password)); free(password);
        if (!sctx) { free(ct); die(EXIT_INTERNAL, "failed to initialize decrypt stream context"); }

        FILE *outf = fopen(o.output, "wb");
        if (!outf) { free(ct); cagoule_stream_free(sctx); die(EXIT_IO, "cannot open '%s' for writing", o.output); }

        size_t pos = 4 + 1 + 32 + 4;
        size_t total_out = 0;
        while (pos < ct_len) {
            if (pos + 4 > ct_len) { fclose(outf); free(ct); cagoule_stream_free(sctx);
                die(EXIT_IO, "stream file truncated mid-chunk-length"); }
            uint32_t chunk_len_be;
            memcpy(&chunk_len_be, ct + pos, 4);
            uint32_t chunk_len = ((chunk_len_be & 0xFF) << 24) | ((chunk_len_be & 0xFF00) << 8)
                               | ((chunk_len_be & 0xFF0000) >> 8) | ((chunk_len_be & 0xFF000000) >> 24);
            pos += 4;
            if (pos + chunk_len > ct_len) { fclose(outf); free(ct); cagoule_stream_free(sctx);
                die(EXIT_IO, "stream file truncated mid-chunk-data"); }

            size_t out_cap = cagoule_stream_decrypt_out_len(sctx, chunk_len);
            uint8_t *chunk_out = malloc(out_cap > 0 ? out_cap : 1);
            if (!chunk_out) { fclose(outf); free(ct); cagoule_stream_free(sctx);
                die(EXIT_INTERNAL, "out of memory decrypting chunk"); }
            size_t chunk_out_len = out_cap;

            int ret = cagoule_stream_decrypt(sctx, ct + pos, chunk_len, chunk_out, &chunk_out_len);
            if (ret != CAGOULE_STREAM_OK) {
                if (out_cap > 0) memset(chunk_out, 0, out_cap);
                free(chunk_out); fclose(outf); free(ct); cagoule_stream_free(sctx);
                if (ret == CAGOULE_STREAM_ERR_AUTH)
                    die(EXIT_AUTH, "authentication failed on chunk at offset %zu -- wrong password or tampered stream", pos);
                die(EXIT_INTERNAL, "stream decrypt failed at offset %zu", pos);
            }
            if (chunk_out_len > 0 && fwrite(chunk_out, 1, chunk_out_len, outf) != chunk_out_len) {
                if (out_cap > 0) memset(chunk_out, 0, out_cap);
                free(chunk_out); fclose(outf); free(ct); cagoule_stream_free(sctx);
                die(EXIT_IO, "short write to '%s'", o.output);
            }
            total_out += chunk_out_len;
            if (out_cap > 0) memset(chunk_out, 0, out_cap);
            free(chunk_out);
            pos += chunk_len;
        }
        fclose(outf);
        free(ct);
        cagoule_stream_free(sctx);
        fprintf(stderr, "cagoule: decrypted stream -> %s (%zu bytes)\n", o.output, total_out);
        rc = 0;
    } else {
        free(ct); memset(password,0,strlen(password)); free(password);
        die(EXIT_IO, "input is not a recognized cagoule file (bad magic bytes)");
    }
    return rc;
}

/* ── stream-encrypt ──────────────────────────────────────────────────── */

static void write_be32(FILE *f, uint32_t v) {
    uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
    fwrite(b, 1, 4, f);
}

static int cmd_stream_encrypt(int argc, char **argv) {
    static struct option longopts[] = {
        {"input",           required_argument, 0, 'i'},
        {"output",          required_argument, 0, 'o'},
        {"chunk-size",      required_argument, 0, 'c'},
        {"password-stdin",  no_argument,       0, 1001},
        {"password-prompt", no_argument,       0, 1002},
        {"password",        required_argument, 0, 1003},
        {"help",            no_argument,       0, 'h'},
        {0,0,0,0}
    };
    cli_opts_t o = {0};
    o.chunk_size = 65536; /* default: 64 KiB chunks */
    int c;
    optind = 1;
    while ((c = getopt_long(argc, argv, "i:o:c:h", longopts, NULL)) != -1) {
        switch (c) {
            case 'i': o.input = optarg; break;
            case 'o': o.output = optarg; break;
            case 'c': o.chunk_size = (size_t)strtoul(optarg, NULL, 10); break;
            case 1001: o.pw_mode = PW_STDIN; break;
            case 1002: o.pw_mode = PW_PROMPT; break;
            case 1003: o.pw_mode = PW_INSECURE_ARG; o.pw_arg = optarg; break;
            case 'h':
                printf("Usage: cagoule stream-encrypt --input FILE --output FILE "
                       "[--chunk-size N] (--password-stdin | --password-prompt | --password VALUE [INSECURE])\n"
                       "Streams input in chunks (default 65536 bytes) -- for files too large\n"
                       "to comfortably hold in memory twice, unlike `cagoule encrypt`.\n");
                return 0;
            default: return EXIT_USAGE;
        }
    }
    if (!o.input || !o.output) die(EXIT_USAGE, "stream-encrypt requires --input FILE and --output FILE");
    if (o.chunk_size == 0) die(EXIT_USAGE, "--chunk-size must be > 0");

    char *password = resolve_password(&o);

    CagouleStreamCtx *sctx = cagoule_stream_init((const uint8_t*)password, strlen(password), o.chunk_size, 0);
    memset(password, 0, strlen(password)); free(password);
    if (!sctx) die(EXIT_INTERNAL, "failed to initialize stream context");

    FILE *inf = fopen(o.input, "rb");
    if (!inf) { cagoule_stream_free(sctx); die(EXIT_IO, "cannot open '%s' for reading: %s", o.input, strerror(errno)); }
    FILE *outf = fopen(o.output, "wb");
    if (!outf) { fclose(inf); cagoule_stream_free(sctx); die(EXIT_IO, "cannot open '%s' for writing: %s", o.output, strerror(errno)); }

    /* CLI-invented file header: CGLS | version(1) | session_salt(32) | chunk_size(4 BE) */
    fwrite(CGLS_MAGIC, 1, 4, outf);
    fputc(CGLS_VERSION, outf);
    fwrite(cagoule_stream_session_salt(sctx), 1, 32, outf);
    write_be32(outf, (uint32_t)o.chunk_size);

    uint8_t *inbuf = malloc(o.chunk_size);
    if (!inbuf) { fclose(inf); fclose(outf); cagoule_stream_free(sctx); die(EXIT_INTERNAL, "out of memory"); }
    size_t total_in = 0;

    for (;;) {
        size_t n = fread(inbuf, 1, o.chunk_size, inf);
        if (n == 0) break;
        total_in += n;

        size_t out_cap = cagoule_stream_update_out_len(sctx, n);
        uint8_t *outbuf = malloc(out_cap > 0 ? out_cap : 1);
        if (!outbuf) { free(inbuf); fclose(inf); fclose(outf); cagoule_stream_free(sctx); die(EXIT_INTERNAL, "out of memory"); }
        size_t out_len = out_cap;

        int ret = cagoule_stream_update(sctx, inbuf, n, outbuf, &out_len);
        if (ret != CAGOULE_STREAM_OK) {
            free(outbuf); free(inbuf); fclose(inf); fclose(outf); cagoule_stream_free(sctx);
            die(EXIT_INTERNAL, "stream encrypt failed after %zu input bytes", total_in);
        }

        write_be32(outf, (uint32_t)out_len);
        if (out_len > 0 && fwrite(outbuf, 1, out_len, outf) != out_len) {
            free(outbuf); free(inbuf); fclose(inf); fclose(outf); cagoule_stream_free(sctx);
            die(EXIT_IO, "short write to '%s'", o.output);
        }
        free(outbuf);

        if (n < o.chunk_size) break; /* last (short) chunk read */
    }

    memset(inbuf, 0, o.chunk_size);
    free(inbuf);
    fclose(inf);
    fclose(outf);
    cagoule_stream_free(sctx);
    fprintf(stderr, "cagoule: streamed %zu bytes -> %s\n", total_in, o.output);
    return 0;
}

/* ── main ─────────────────────────────────────────────────────────────── */

static void print_top_help(void) {
    printf(
        "cagoule %s -- thin CLI over the CAGOULE C API\n\n"
        "Usage: cagoule <command> [options]\n\n"
        "Commands:\n"
        "  encrypt         Encrypt a file (VERSION 0x02, ChaCha20-Poly1305)\n"
        "  decrypt         Decrypt a file (auto-detects mono-message vs stream format)\n"
        "  inspect         Show header fields without decrypting -- no password needed\n"
        "  stream-encrypt  Encrypt a large file in chunks\n\n"
        "Password input (encrypt/decrypt/stream-encrypt), exactly one required:\n"
        "  --password-stdin       Read password from stdin (piped). Rejects a TTY.\n"
        "  --password-prompt      Interactive, no-echo terminal prompt.\n"
        "  --password VALUE       [INSECURE] Visible in `ps aux`, shell history, and\n"
        "                         any process trace for this command's lifetime.\n"
        "                         Prefer --password-stdin or --password-prompt.\n\n"
        "Run `cagoule <command> --help` for command-specific options.\n"
        "Version: %s\n",
        CLI_VERSION, CLI_VERSION);
}

int main(int argc, char **argv) {
    if (argc < 2) { print_top_help(); return EXIT_USAGE; }

    const char *cmd = argv[1];
    /* Shift argv so subcommand handlers see argv[0]=program-name-ish,
     * consistent getopt_long behavior across subcommands. */
    int sub_argc = argc - 1;
    char **sub_argv = argv + 1;

    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) { print_top_help(); return 0; }
    if (strcmp(cmd, "--version") == 0) { printf("cagoule %s\n", CLI_VERSION); return 0; }
    if (strcmp(cmd, "encrypt") == 0)        return cmd_encrypt(sub_argc, sub_argv);
    if (strcmp(cmd, "decrypt") == 0)        return cmd_decrypt(sub_argc, sub_argv);
    if (strcmp(cmd, "inspect") == 0)        return cmd_inspect(sub_argc, sub_argv);
    if (strcmp(cmd, "stream-encrypt") == 0) return cmd_stream_encrypt(sub_argc, sub_argv);

    fprintf(stderr, "cagoule: unknown command '%s'\n\n", cmd);
    print_top_help();
    return EXIT_USAGE;
}
