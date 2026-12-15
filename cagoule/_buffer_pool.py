"""
_buffer_pool.py — Thread-local buffer pool — CAGOULE v2.5.0 P4

Réduit l'overhead d'allocation ctypes pour les petits messages (~10-15% gain).
Chaque thread possède ses propres buffers, redimensionnés à la demande.
Zéroisation automatique après chaque utilisation pour éviter les fuites de données.
"""

from __future__ import annotations

import ctypes
import threading

# ── Thread-local storage ────────────────────────────────────────────

_tls = threading.local()

def _get_padded_buf(size: int) -> ctypes.Array:
    if not hasattr(_tls, 'padded_buf') or len(_tls.padded_buf) < size:
        if hasattr(_tls, 'padded_buf'):
            ctypes.memset(_tls.padded_buf, 0, ctypes.sizeof(_tls.padded_buf))
        _tls.padded_buf = (ctypes.c_uint8 * size)()
    else:
        ctypes.memset(_tls.padded_buf, 0, ctypes.sizeof(_tls.padded_buf))
    return _tls.padded_buf


def _acquire_padded_buf(size: int) -> ctypes.Array:
    """Depth-counter re-entrancy guard (Tier 1 finding 5). Mirrors
    _acquire_out_buf. Callers must pair with _release_padded_buf()."""
    depth = getattr(_tls, '_padded_buf_depth', 0)
    if depth > 0:
        _tls._padded_buf_depth = depth + 1
        return (ctypes.c_uint8 * size)()
    buf = _get_padded_buf(size)
    _tls._padded_buf_depth = 1
    return buf


def _release_padded_buf() -> None:
    depth = getattr(_tls, '_padded_buf_depth', 0)
    if depth > 0:
        _tls._padded_buf_depth = depth - 1

def _get_out_buf(size: int) -> ctypes.Array:
    """Buffer thread-local pour la sortie (ciphertext ou plaintext).

    CORRECTIF v3.1.0 (Finding 4) : protection re-entrance. Si un appel encrypt
    imbrique un autre appel encrypt (ex: handler de log qui chiffre), le buffer
    interne serait corrompu. On détecte et on alloue un buffer frais.

    CORRECTIF v3.1.0 (Finding 1) : zéroisation sur le chemin de RÉUTILISATION
    (pas seulement redimensionnement). Sans ça, un buffer réutilisé pour une
    requête plus petite contient des données résiduelles de l'appel précédent
    dans sa queue — plaintext ou ciphertext d'un appel antérieur potentiellement
    différent. Le coût est un memset(size) par appel, acceptable vu le gain de
    sécurité. La queue (bytes size..len) est aussi zérorisée pour la même raison.
    """
    # Re-entrancy guard: si le buffer est déjà en cours d'utilisation
    # (appel imbriqué depuis le même thread), allouer un buffer frais indépendant
    if getattr(_tls, '_out_buf_in_use', False):
        return (ctypes.c_uint8 * size)()

    if not hasattr(_tls, 'out_buf') or len(_tls.out_buf) < size:
        if hasattr(_tls, 'out_buf'):
            ctypes.memset(_tls.out_buf, 0, ctypes.sizeof(_tls.out_buf))
        _tls.out_buf = (ctypes.c_uint8 * size)()
    else:
        ctypes.memset(_tls.out_buf, 0, ctypes.sizeof(_tls.out_buf))
    return _tls.out_buf


def _acquire_out_buf(size: int) -> ctypes.Array:
    """Acquiert le buffer de sortie (depth-counter re-entrancy guard).

    CORRECTIF (audit round 2, M4) : la version précédente utilisait un
    booléen _out_buf_in_use posé True par _acquire_out_buf et False par
    _release_out_buf. Ce guard détecte correctement la re-entrance côté
    acquire (le second appel voit le flag True et alloue un buffer frais),
    mais pas côté release : le _release_out_buf de l'appel imbriqué remet
    le flag à False, alors que l'appel externe tient toujours le buffer
    partagé. Un troisième appel (non imbriqué) verrait alors le flag à
    False et réutiliserait le buffer partagé pendant que l'appel externe
    l'utilise encore -- corruption silencieuse.

    CORRECTIF (Tier 1 finding 4) : compteur de profondeur. _acquire
    incrémente, _release décrémente. Le buffer partagé n'est utilisé que
    quand la profondeur passe de 0 à 1 (appel externe) ; les appels
    imbriqués (profondeur > 0) reçoivent toujours un buffer frais.
    """
    depth = getattr(_tls, '_out_buf_depth', 0)
    if depth > 0:
        # Reentrant: fresh buffer, do not touch the shared one
        _tls._out_buf_depth = depth + 1
        return (ctypes.c_uint8 * size)()
    buf = _get_out_buf(size)
    _tls._out_buf_depth = 1
    return buf


def _release_out_buf() -> None:
    """Décrémente le compteur de profondeur."""
    depth = getattr(_tls, '_out_buf_depth', 0)
    if depth > 0:
        _tls._out_buf_depth = depth - 1


def _get_rk_arr(num_keys: int) -> ctypes.Array:
    if not hasattr(_tls, 'rk_arr') or len(_tls.rk_arr) < num_keys:
        if hasattr(_tls, 'rk_arr'):
            ctypes.memset(_tls.rk_arr, 0, ctypes.sizeof(_tls.rk_arr))
        _tls.rk_arr = (ctypes.c_uint64 * num_keys)()
    else:
        ctypes.memset(_tls.rk_arr, 0, ctypes.sizeof(_tls.rk_arr))
    return _tls.rk_arr


def _get_input_buf(size: int) -> ctypes.Array:
    """Buffer thread-local pour l'entrée déchiffrement (ciphertext bytes).

    CORRECTIF v3.1.0 (Finding 1) : même correction que _get_out_buf.
    """
    if not hasattr(_tls, 'input_buf') or len(_tls.input_buf) < size:
        if hasattr(_tls, 'input_buf'):
            ctypes.memset(_tls.input_buf, 0, ctypes.sizeof(_tls.input_buf))
        _tls.input_buf = (ctypes.c_uint8 * size)()
    else:
        ctypes.memset(_tls.input_buf, 0, ctypes.sizeof(_tls.input_buf))
    return _tls.input_buf


def _acquire_input_buf(size: int) -> ctypes.Array:
    """Depth-counter re-entrancy guard (Tier 1 finding 5). Mirrors
    _acquire_out_buf: shared TLS buffer only at depth 0->1, fresh
    buffer at depth > 0. Callers must pair with _release_input_buf()."""
    depth = getattr(_tls, '_input_buf_depth', 0)
    if depth > 0:
        _tls._input_buf_depth = depth + 1
        return (ctypes.c_uint8 * size)()
    buf = _get_input_buf(size)
    _tls._input_buf_depth = 1
    return buf


def _release_input_buf() -> None:
    depth = getattr(_tls, '_input_buf_depth', 0)
    if depth > 0:
        _tls._input_buf_depth = depth - 1


# ── Zeroization helpers ──────────────────────────────────────────────

def _zeroize_buf(buf: ctypes.Array, size: int) -> None:
    """Zéroise un buffer ctypes après utilisation.

    CORRECTIF v3.1.0 (Finding 3) : ne plus avaler toutes les exceptions.
    Un échec de zéroisation est un problème de sécurité réel — il doit être
    au moins loggué. Seules les exceptions bénignes sont ignorées.

    Note : ctypes.memset(None, ...) segfaulte au niveau C avant que Python
    puisse l'attraper. On vérifie buf is not None explicitement.
    """
    if buf is None:
        import logging
        logging.getLogger(__name__).warning(
            "_zeroize_buf: buf=None — matériel de clé potentiellement non effacé"
        )
        return
    if size <= 0:
        return
    try:
        ctypes.memset(buf, 0, size)
    except (TypeError, ValueError, ctypes.ArgumentError) as e:
        import logging
        logging.getLogger(__name__).debug(
            "_zeroize_buf: échec zéroisation (%s: %s) — matériel de clé "
            "potentiellement non effacé", type(e).__name__, e
        )
    # Les autres exceptions (MemoryError, etc.) se propagent normalement


def _pool_stats() -> dict:
    """Statistiques d'utilisation du pool (debug)."""
    stats = {}
    for name in ('padded_buf', 'out_buf', 'rk_arr', 'input_buf'):
        if hasattr(_tls, name):
            buf = getattr(_tls, name)
            stats[name] = {'size': len(buf), 'id': id(buf)}
        else:
            stats[name] = None
    return stats