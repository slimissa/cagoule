/**
 * cagoule_api.h — Wrapper C unifié — CAGOULE v3.1.0 Feature 2
 *
 * Élimine la surcharge ctypes (~28% mesuré v3.0.0/roadmap §3.1) en
 * exposant le pipeline complet (KDF → matrix/sbox → CTR → AEAD) comme
 * une poignée de fonctions C, buffer de sortie possédé par l'appelant.
 *
 * ════════════════════════════════════════════════════════════════════
 * ⚠️  RETIRED (v3.2.0, Item 1b) — VERSION 0x03 / *_raw() functions
 * ════════════════════════════════════════════════════════════════════
 * The roadmap Item 1 kill criterion fired: the IND-CPA proof attempt for
 * CAGOULE's algebraic layer standing alone (no ChaCha20-Poly1305) did not
 * converge. Reasons, in full, in docs/item1_indcpa_proof_attempt_v1.md:
 * single algebraic round per block (no iterated construction), an S-box
 * whose degree-~1 characterization mixes two incompatible algebraic
 * structures (multiplication mod p, XOR), a 64-block round-key reuse
 * period exploitable under CTR mode's known-input setting, and no
 * existing hardness assumption (DDH/LWE/RSA/discrete-log) that models
 * this specific composition.
 *
 * cagoule_encrypt_with_handle_raw()/cagoule_decrypt_with_handle_raw()
 * below now return CAGOULE_API_ERR_RETIRED unconditionally --
 * allow_experimental and CAGOULE_EXPERIMENTAL_NO_AEAD are both ignored.
 * There is no opt-in path. The rest of this header's discussion of the
 * 0x03 IV-derivation security argument (§ below) is preserved as
 * historical record of what was audited before retirement, not as a
 * live security guarantee for a mode that no longer runs. All of the
 * comments below that still describe 0x03 in the present tense predate
 * this retirement; read them as "this was true of the code while it was
 * reachable," not as current guidance.
 * ════════════════════════════════════════════════════════════════════
 * ⚠️  CONSTAT DE SÉCURITÉ — RÉUTILISATION DE HANDLE (lire avant usage)
 * ════════════════════════════════════════════════════════════════════
 * CORRECTIF (audit round 2, M1) : ce paragraphe décrivait à l'origine
 * un bug Python comme s'il était ENCORE PRÉSENT au présent de
 * l'indicatif ("dérive l'IV CTR UNIQUEMENT depuis k_master"). C'était
 * déjà FAUX au moment où ce fichier a été écrit : le bug qu'il décrit
 * est Bug 2 (two-time-pad CTR v3.0.0), corrigé en v3.0.1 -- voir
 * CAGOULE-2026-001 dans SECURITY.md et cipher_ctr.py::_derive_ctr_iv(),
 * qui lie l'IV au nonce depuis ce correctif, pas seulement à k_master.
 * Conservé ci-dessous en tant que contexte HISTORIQUE (pourquoi la
 * dérivation d'IV du wrapper C ci-dessous a été conçue avec cette
 * rigueur), reformulé au passé pour ne plus laisser croire que Python
 * est concerné aujourd'hui :
 *
 * En concevant ce module, la même classe de bug a été examinée par
 * précaution : dans le v3.0.0 originel (avant le correctif v3.0.1),
 * encrypt_bulk_ctr(params=...) (Python) dérivait l'IV CTR UNIQUEMENT
 * depuis k_master — donc IDENTIQUE pour tout message partageant le
 * même `params`. Deux messages de même taille chiffrés avec le même
 * `params` partagé auraient alors produit un keystream algébrique CTR
 * bit-à-bit identique (two-time-pad classique).
 *
 * Impact v0x02 (ChaCha20-Poly1305, défaut) : NON exploitable de
 * l'extérieur — le nonce ChaCha20 est frais à chaque message et
 * ré-randomise entièrement le ct_alg interne avant publication. C'est
 * une utilisation standard et sûre de ChaCha20-Poly1305 (clé fixe, nonce
 * frais par message).
 *
 * Impact v0x03 (Poly1305 seul, expérimental, roadmap §2) : CRITIQUE.
 * ct_alg est publié SANS ré-encryption — la réutilisation de keystream
 * entre deux messages partageant un handle expose XOR(pt1, pt2) à tout
 * observateur du ciphertext. Combiner v0x03 avec un handle bulk partagé
 * (exactement le scénario visé par §3.3/§6 pour la cible >150 MB/s)
 * aurait cassé la confidentialité dès le deuxième message si le C
 * wrapper avait reproduit la même dérivation naïve.
 *
 * FIX appliqué ICI (cagoule_api.c uniquement, pas de modification du
 * code Python v3.0.0 déjà audité/fermé) :
 *
 * CORRECTIF (audit round 2, N4) : le paragraphe ci-dessous décrivait à
 * l'origine un label HKDF distinct "CAGOULE_CTR_V31_BULK" pour
 * cagoule_encrypt_with_handle()/decrypt_with_handle() — CE LABEL N'A
 * JAMAIS ÉTÉ IMPLÉMENTÉ (grep confirmé : absent de cagoule_api.c). La
 * bonne nouvelle, vérifiée empiriquement (voir tests/test_api_raw.c,
 * "Suite : IV/ct_alg uniqueness under handle reuse") : le two-time-pad
 * décrit plus haut n'existe PAS dans le code actuel, mais pas pour la
 * raison documentée ici à l'origine. Voici ce qui protège réellement
 * chaque chemin :
 *
 *   - cagoule_encrypt_v3()/decrypt_v3() (mono-message) :
 *     IV = HKDF(k_master, "CAGOULE_CTR_V31" + nonce, 8). Sûr car
 *     k_master est unique par appel (salt Argon2id frais) ET nonce
 *     frais (RAND_bytes) — double garantie, compatible bit-à-bit avec
 *     encrypt_ctr()/decrypt_ctr() Python.
 *   - cagoule_encrypt_with_handle()/decrypt_with_handle() (bulk 0x02,
 *     k_master PARTAGÉ entre appels) : IV = HKDF(k_master,
 *     "CAGOULE_CTR_V31" + nonce, 8) — MÊME formule que mono-message,
 *     AUCUN label "_BULK". Sûr quand même car `nonce` (12 octets) est
 *     RAND_bytes-généré À CHAQUE APPEL, indépendamment du partage de
 *     k_master — le ct_alg interne ne se répète donc jamais, et n'a
 *     même pas besoin du masquage ChaCha20 externe pour rester unique
 *     (la couche ChaCha20 apporte la confidentialité/authentification,
 *     pas l'unicité de ct_alg, contrairement à ce que ce commentaire
 *     affirmait initialement).
 *   - cagoule_encrypt_with_handle_raw()/decrypt_with_handle_raw()
 *     (bulk 0x03, PAS de couche ChaCha20 — ct_alg publié directement) :
 *     IV = HKDF(k_master, "CAGOULE_CTR_V31" + msg_salt[32], 8) —
 *     CORRECTIF (audit round 2, M9) : msg_salt (32 octets,
 *     RAND_bytes frais à chaque appel) mélangé en entier dans l'IV.
 *     Avant ce correctif, seuls les 12 premiers octets de msg_salt
 *     étaient utilisés (réutilisation accidentelle du buffer nonce[12]
 *     de derive_iv()) — toujours suffisant pour l'unicité (96 bits
 *     d'entropie fraîche), mais incompatible avec Python (voir M9).
 *     Ce chemin est le plus critique (pas de ré-encryption externe) :
 *     msg_salt frais à chaque appel est donc le mécanisme de sécurité
 *     PRINCIPAL ici, pas un détail secondaire.
 *
 * Contrairement à l'affirmation initiale, aucun chemin ci-dessus ne
 * produit un ciphertext delibérément incompatible avec son équivalent
 * mono-message/Python pour des raisons de sécurité — la compatibilité
 * cross-langage de 0x03 a été restaurée par le correctif M9 (audit
 * round 2) précisément parce que rien dans le mécanisme de sécurité
 * réel n'en dépendait.
 * ════════════════════════════════════════════════════════════════════
 *
 * Format wire — identique à cipher_ctr.py / cipher_ctr_raw.py (Feature 1) :
 *   0x02 : MAGIC(4) VERSION(1) SALT(32) NONCE(12) CT(n) TAG(16) — overhead 65
 *   0x03 : MAGIC(4) VERSION(1) SALT(32) CT(n) TAG(16)            — overhead 53
 *
 * Garantie d'ordre (roadmap §3.1) : le MAC est TOUJOURS vérifié dans un
 * buffer interne avant tout déchiffrement CTR vers le buffer de sortie
 * de l'appelant — aucun plaintext non authentifié n'est jamais écrit
 * dans `out`.
 */
#ifndef CAGOULE_API_H
#define CAGOULE_API_H

#include <stdint.h>
#include <stddef.h>
#include "cagoule_params.h"

#define CAGOULE_API_OK            0
#define CAGOULE_API_ERR_NULL     -1
#define CAGOULE_API_ERR_SIZE     -2
#define CAGOULE_API_ERR_AUTH     -3   /* Échec vérification MAC */
#define CAGOULE_API_ERR_FORMAT   -4   /* Magic/version invalide */
#define CAGOULE_API_ERR_EXPERIMENTAL_DISABLED (-8) /* mode expérimental non activé */
#define CAGOULE_API_ERR_KDF      -5
#define CAGOULE_API_ERR_CRYPTO   -6   /* Échec OpenSSL EVP interne */
#define CAGOULE_API_ERR_ALLOC    -7
/* v3.2.0, Item 1b : VERSION 0x03 est RETIRÉ (kill criterion du roadmap
 * Item 1 déclenché — voir docs/item1_indcpa_proof_attempt_v1.md). Code
 * distinct de CAGOULE_API_ERR_EXPERIMENTAL_DISABLED : ce dernier signifiait
 * "pas encore activé, activable via allow_experimental + variable d'env" ;
 * celui-ci signifie qu'il n'existe plus aucun chemin d'activation, quels
 * que soient les flags passés. Nouveau code ajouté en fin de liste,
 * n'importe quelle valeur négative libre convient pour la stabilité ABI —
 * les valeurs existantes ne sont pas renumérotées. */
#define CAGOULE_API_ERR_RETIRED  -9   /* VERSION 0x03 retiré définitivement (v3.2.0) */
#define CAGOULE_API_ERR_MLOCK    -10  /* mlock()/munlock() a échoué -- voir errno côté appelant */

/**
 * Traduit un code de retour cagoule_api.h (CAGOULE_API_OK ou l'un des
 * CAGOULE_API_ERR_*) en message d'erreur humainement lisible, en anglais.
 *
 * @param code   Un code retourné par une fonction de ce header.
 * @return       Pointeur vers une chaîne statique, en lecture seule,
 *               ne nécessitant AUCUN free(). Jamais NULL — un code
 *               inconnu retourne une chaîne générique plutôt qu'un
 *               pointeur nul, pour que l'appelant puisse toujours
 *               logger/afficher un message sans vérification supplémentaire.
 * Thread-safe : ne lit ni n'écrit aucun état partagé, chaînes statiques
 * const en lecture seule uniquement.
 */
const char* cagoule_api_strerror(int code);

#define CAGOULE_API_VERSION_AEAD 0x02   /* ChaCha20-Poly1305 — défaut */
#define CAGOULE_API_VERSION_RAW  0x03   /* Poly1305 seul — RETIRÉ v3.2.0, voir CAGOULE_API_ERR_RETIRED */

#define CAGOULE_API_OVERHEAD_AEAD 65    /* MAGIC+VERSION+SALT+NONCE+TAG */
#define CAGOULE_API_OVERHEAD_RAW  53    /* MAGIC+VERSION+SALT+TAG (corrigé, roadmap §6.1) */

/* ── Handle de clé pré-dérivée (roadmap §3.3 — amortissement bulk) ──── */
typedef struct CagouleKeyHandle CagouleKeyHandle;

/**
 * Dérive une clé complète (Argon2id + matrix + sbox + round_keys +
 * z_offset + k_stream + poly_key) et retourne un handle opaque.
 * Coût : ~Argon2id(64MiB, t=3) — à amortir sur N messages via les
 * fonctions *_with_handle().
 *
 * @return handle alloué, ou NULL en cas d'échec (KDF ou paramètres invalides)
 */
CagouleKeyHandle* cagoule_derive_key(const uint8_t* password, size_t pwd_len,
                                      const uint8_t* salt, size_t salt_len);

/** Libère le handle — zéroïse k_master/k_stream/poly_key/round_keys/z_offset. */
void cagoule_key_handle_free(CagouleKeyHandle* handle);

/**
 * cagoule_key_handle_lock() / cagoule_key_handle_unlock() — roadmap Item 10.
 *
 * mlock()/munlock() the handle struct AND its heap-allocated
 * CagouleMatrix (params.matrix is a pointer -- see cagoule_params.h --
 * so it is NOT covered by locking sizeof(*handle) alone; this function
 * locks both). The other CagouleDerivedParams fields (k_master, k_stream,
 * round_keys, z_offset, sbox, salt) ARE embedded by value in the handle
 * struct and are covered by the handle mlock.
 * Prevents this memory from being swapped to disk for the handle's
 * lifetime, at the cost of pinning that (small, fixed-size) amount of
 * physical RAM.
 *
 * Linux-only. Returns CAGOULE_API_ERR_MLOCK on failure -- common causes:
 * RLIMIT_MEMLOCK too low (default 64KB on many systems; this handle is
 * far smaller than that, but a process that's already locked other
 * memory can still hit the limit), or missing CAP_IPC_LOCK for an
 * unprivileged process on some kernel configurations. A failure here
 * does NOT mean the handle is unusable -- encryption/decryption still
 * works without the lock, just without the swap-protection guarantee.
 *
 * NOTE on errno: the function returns CAGOULE_API_ERR_MLOCK, not errno.
 * The errno from the failing mlock() is preserved on the simple handle-
 * lock path but may be overwritten by the cleanup munlock() in the
 * matrix-lock path — callers who need the exact errno should save it
 * immediately after the call, or call mlock() directly.
 * Callers that treat mlock() failure as fatal should decide that policy
 * themselves; this function reports the failure, it doesn't judge it.
 *
 * NOTE: mlock() operates on whole pages. A plain heap-allocated handle
 * is not guaranteed page-aligned, so locking it may also lock (harmless,
 * unrelated) neighboring heap data that happens to share a page -- this
 * is standard mlock() behavior, not a bug specific to this API.
 *
 * cagoule_key_handle_free() does NOT automatically unlock a locked
 * handle before freeing it -- call cagoule_key_handle_unlock() first if
 * you called cagoule_key_handle_lock(). (munlock() on already-freed
 * memory is undefined behavior; this ordering requirement is the
 * caller's responsibility, matching mlock()/munlock()'s own contract.)
 */
int cagoule_key_handle_lock(CagouleKeyHandle* handle);
int cagoule_key_handle_unlock(CagouleKeyHandle* handle);

/**
 * cagoule_decrypt_into() — roadmap Item 10.
 *
 * Same contract as cagoule_decrypt_with_handle() (caller-owned output
 * buffer -- that function already never heap-allocates final plaintext,
 * see its own comment) PLUS one additional hardening property: for
 * messages up to CAGOULE_DECRYPT_INTO_STACK_THRESHOLD bytes, the
 * intermediate (post-ChaCha20, pre-algebraic-CTR) ciphertext buffer that
 * cagoule_decrypt_with_handle() heap-allocates and cleanses is instead
 * stack-allocated here, avoiding a heap allocation of ANY
 * cryptographically sensitive intermediate value, not just the final
 * plaintext. The stack buffer is zeroized after use (same discipline as
 * the heap path's OPENSSL_cleanse — the caller-visible `out` is the only
 * buffer that survives the call). Larger messages fall back to the same
 * heap-allocate-and-
 * cleanse behavior as cagoule_decrypt_with_handle(), for the same reason
 * that function does it that way: unbounded stack allocation for
 * arbitrary-sized input is its own risk (stack overflow), not a smaller
 * one than a cleansed heap allocation.
 *
 * Use this over cagoule_decrypt_with_handle() when messages are
 * typically small (well under the threshold) and you want to minimize
 * the number of places sensitive intermediate data ever touches the
 * heap allocator at all, even briefly and even when correctly cleansed.
 * For messages routinely larger than the threshold, this function
 * provides no benefit over cagoule_decrypt_with_handle() and exists
 * mainly for a uniform call site that automatically gets the stack-path
 * benefit when the size happens to qualify.
 */
#define CAGOULE_DECRYPT_INTO_STACK_THRESHOLD 8192

int cagoule_decrypt_into(CagouleKeyHandle* handle,
                          const uint8_t* ct, size_t ct_len,
                          uint8_t* out, size_t* out_len);

/**
 * cagoule_wrap_key() / cagoule_unwrap_key() — roadmap Item 11.
 * Spec: docs/item11_keywrap_spec.md (reviewed and approved, with one
 * correction made during implementation — see that file and the header
 * comment above these functions' definitions in cagoule_api.c for what
 * changed and why: the wire format transmits the synthetic nonce,
 * despite the originally-approved spec text saying it wouldn't need to).
 *
 * Wraps (encrypts+authenticates) a small, fixed-purpose symmetric key
 * under a key derived from master_key. Deterministic: wrapping the same
 * key_to_wrap value twice under the same (master_key, key_id) produces
 * identical output — intentional (RFC 5297 SIV precedent), and it means
 * this construction leaks equality of wrapped values under a fixed
 * wrapping context. This is NOT a general-purpose encrypt() replacement
 * — max 64 bytes of key material, enforced.
 *
 * @param key_to_wrap   Key material to wrap, 1-64 bytes.
 * @param master_key    64 bytes (CAGOULE_K_MASTER_LEN) -- NOT tied to a
 *                       CagouleKeyHandle; caller supplies raw k_master.
 * @param key_id        Optional purpose/context string, 0-32 bytes.
 *                       Pass NULL/0 for none. Affects nonce derivation
 *                       only -- not authenticated as AEAD associated
 *                       data (no AAD support in this version).
 * @param out            Buffer, >= key_len + 65 bytes
 *                       (MAGIC+VERSION+NONCE+TAG overhead = 33 bytes,
 *                       so out must be >= key_len + 33).
 *
 * cagoule_unwrap_key() requires the SAME key_id used to wrap -- a
 * mismatched key_id will fail with CAGOULE_API_ERR_AUTH (the nonce
 * consistency check fails), not a more specific error, matching AEAD's
 * usual "don't distinguish failure reasons" discipline.
 */
#define CAGOULE_WRAP_KEY_MAX_LEN     64
#define CAGOULE_WRAP_KEY_ID_MAX_LEN  32
#define CAGOULE_WRAP_OVERHEAD        33  /* MAGIC(4)+VERSION(1)+NONCE(12)+TAG(16) */

int cagoule_wrap_key(const uint8_t *key_to_wrap, size_t key_len,
                      const uint8_t *master_key,
                      const uint8_t *key_id, size_t key_id_len,
                      uint8_t *out, size_t *out_len);

int cagoule_unwrap_key(const uint8_t *wrapped, size_t wrapped_len,
                        const uint8_t *master_key,
                        const uint8_t *key_id, size_t key_id_len,
                        uint8_t *out, size_t *out_len);

/* ── Tailles de buffer requises (à appeler avant d'allouer `out`) ───── */
static inline size_t cagoule_api_encrypt_out_len(size_t pt_len) { return pt_len + CAGOULE_API_OVERHEAD_AEAD; }
static inline size_t cagoule_api_encrypt_raw_out_len(size_t pt_len) { return pt_len + CAGOULE_API_OVERHEAD_RAW; }
static inline size_t cagoule_api_decrypt_out_len(size_t ct_len) {
    return (ct_len >= CAGOULE_API_OVERHEAD_AEAD) ? (ct_len - CAGOULE_API_OVERHEAD_AEAD) : 0;
}
static inline size_t cagoule_api_decrypt_raw_out_len(size_t ct_len) {
    return (ct_len >= CAGOULE_API_OVERHEAD_RAW) ? (ct_len - CAGOULE_API_OVERHEAD_RAW) : 0;
}

/* ── Chemin bulk (handle partagé) — VERSION 0x02 (défaut, ChaCha20) ── */

/**
 * @param out      Buffer appelant, taille >= cagoule_api_encrypt_out_len(pt_len)
 * @param out_len  IN: capacité de out. OUT: octets effectivement écrits.
 */
int cagoule_encrypt_with_handle(CagouleKeyHandle* handle,
                                 const uint8_t* pt, size_t pt_len,
                                 uint8_t* out, size_t* out_len);

int cagoule_decrypt_with_handle(CagouleKeyHandle* handle,
                                 const uint8_t* ct, size_t ct_len,
                                 uint8_t* out, size_t* out_len);

/* ── Chemin bulk — VERSION 0x03 — RETIRÉ v3.2.0 ──────────────────────
 * Ces deux fonctions retournent CAGOULE_API_ERR_RETIRED sans exception,
 * quels que soient allow_experimental et CAGOULE_EXPERIMENTAL_NO_AEAD.
 * Signature conservée pour compatibilité ABI/appelants existants -- ne
 * pas retirer les paramètres, seul le comportement a changé.
 * Voir docs/item1_indcpa_proof_attempt_v1.md pour le raisonnement complet. */
int cagoule_encrypt_with_handle_raw(CagouleKeyHandle* handle, int allow_experimental,
                                     const uint8_t* pt, size_t pt_len,
                                     uint8_t* out, size_t* out_len);

int cagoule_decrypt_with_handle_raw(CagouleKeyHandle* handle, int allow_experimental,
                                     const uint8_t* ct, size_t ct_len,
                                     uint8_t* out, size_t* out_len);

/* ── Chemin mono-message (derive + crypt + free en un appel) ─────────
 * VERSION 0x02 — compatible bit-à-bit avec encrypt_ctr()/decrypt_ctr()
 * Python (même formule IV, pas de salt bulk-safe nécessaire ici car
 * k_master est toujours unique par appel). */
int cagoule_encrypt_v3(const uint8_t* password, size_t pwd_len,
                        const uint8_t* pt, size_t pt_len,
                        uint8_t* out, size_t* out_len);

int cagoule_decrypt_v3(const uint8_t* password, size_t pwd_len,
                        const uint8_t* ct, size_t ct_len,
                        uint8_t* out, size_t* out_len);

#endif /* CAGOULE_API_H */
