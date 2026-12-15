"""
test_ctr_raw_api.py — Tests pytest pour VERSION 0x03 (Poly1305 seul, sans
ChaCha20) — CAGOULE v3.1.0 Feature 1.

RETIRED v3.2.0, Item 1b : le kill criterion de l'Item 1 du roadmap s'est
déclenché (voir docs/item1_indcpa_proof_attempt_v1.md). VERSION 0x03 n'a
plus de chemin d'activation, quels que soient allow_experimental et
CAGOULE_EXPERIMENTAL_NO_AEAD. Ce fichier a été réécrit EN PLACE plutôt que
supprimé, sur recommandation explicite : ce ne sont plus des tests
FONCTIONNELS de 0x03 (il n'y a plus de fonction à tester), ce sont des
tests de RÉGRESSION sur le retrait lui-même. S'ils échouent un jour,
c'est que 0x03 a été rouvert par accident.

Couvre désormais :
  - Refus systématique, toutes combinaisons de allow_experimental /
    variable d'environnement (y compris la combinaison qui réussissait
    auparavant -- c'est le cas le plus important)
  - Le refus arrive AVANT toute validation de type (isinstance) -- même
    un appel avec des arguments de type invalide est refusé pour la
    même raison (retrait), pas une TypeError
  - encrypt ET decrypt, y compris sur un ciphertext qui n'est structurellement
    pas un CGL1 v0x03 valide -- le refus ne dépend pas du contenu
  - Non-régression : 0x02 (CTR par défaut) reste inchangé, retirer 0x03
    ne casse rien côté 0x02
"""
import os
import pytest

from cagoule.cipher_ctr import VERSION_CTR, encrypt_ctr
from cagoule.decipher_ctr import decrypt_ctr
from cagoule.cipher_ctr_raw import (
    encrypt_ctr_raw, decrypt_ctr_raw,
    ExperimentalModeError, Version0x03RetiredError,
    ENV_GATE_VAR,
)
from cagoule.cipher import MAGIC

PASSWORD = b"test_password_v310"
MESSAGE  = b"CAGOULE v3.1.0 raw CTR test message"
FAST_KW  = {"fast_mode": True}


@pytest.fixture(autouse=True)
def _clean_env():
    """S'assure que la variable d'env du gate ne fuite pas entre tests."""
    saved = os.environ.pop(ENV_GATE_VAR, None)
    yield
    if saved is None:
        os.environ.pop(ENV_GATE_VAR, None)
    else:
        os.environ[ENV_GATE_VAR] = saved


# ── VERSION 0x03 refusé, toutes combinaisons ───────────────────────────────
class TestVersion0x03Retired:
    def test_refused_without_any_flag(self):
        with pytest.raises(Version0x03RetiredError):
            encrypt_ctr_raw(MESSAGE, PASSWORD, **FAST_KW)

    def test_refused_with_only_python_flag(self):
        with pytest.raises(Version0x03RetiredError):
            encrypt_ctr_raw(MESSAGE, PASSWORD, allow_experimental=True, **FAST_KW)

    def test_refused_with_only_env_flag(self):
        os.environ[ENV_GATE_VAR] = "1"
        with pytest.raises(Version0x03RetiredError):
            encrypt_ctr_raw(MESSAGE, PASSWORD, **FAST_KW)

    def test_refused_with_both_flags(self):
        """
        Le cas le plus important de cette classe : avant le retrait, ces
        deux flags ensemble suffisaient à faire fonctionner 0x03. Ce test
        prouve que ce n'est plus vrai -- ce n'est plus un gate
        conditionnel, c'est un refus inconditionnel.
        """
        os.environ[ENV_GATE_VAR] = "1"
        with pytest.raises(Version0x03RetiredError):
            encrypt_ctr_raw(MESSAGE, PASSWORD, allow_experimental=True, **FAST_KW)

    def test_decrypt_also_refused(self):
        os.environ[ENV_GATE_VAR] = "1"
        with pytest.raises(Version0x03RetiredError):
            decrypt_ctr_raw(b"\x00" * 64, PASSWORD, allow_experimental=True, **FAST_KW)

    def test_refused_is_still_an_experimental_mode_error(self):
        """
        Version0x03RetiredError hérite de ExperimentalModeError -- du code
        appelant existant qui catch ExperimentalModeError continue de
        fonctionner sans modification après le retrait.
        """
        assert issubclass(Version0x03RetiredError, ExperimentalModeError)
        with pytest.raises(ExperimentalModeError):
            encrypt_ctr_raw(MESSAGE, PASSWORD, **FAST_KW)

    def test_wrong_env_value_still_refused(self):
        os.environ[ENV_GATE_VAR] = "true"   # jamais valide, avant ou après retrait
        with pytest.raises(Version0x03RetiredError):
            encrypt_ctr_raw(MESSAGE, PASSWORD, allow_experimental=True, **FAST_KW)

    def test_refusal_precedes_type_validation(self):
        """
        Avant le retrait, encrypt_ctr_raw() validait allow_experimental
        AVANT de valider les types de message/password -- ordre inchangé,
        donc un appel avec des types invalides est refusé pour cause de
        retrait, pas de TypeError. Documente ce comportement plutôt que
        de le laisser implicite.
        """
        with pytest.raises(Version0x03RetiredError):
            encrypt_ctr_raw("not bytes", PASSWORD, allow_experimental=True, **FAST_KW)

    def test_refused_on_structurally_invalid_ciphertext(self):
        """Le refus ne dépend pas du contenu -- pas de parsing avant le refus."""
        os.environ[ENV_GATE_VAR] = "1"
        with pytest.raises(Version0x03RetiredError):
            decrypt_ctr_raw(b"\xDE\xAD\xBE\xEF", PASSWORD, allow_experimental=True, **FAST_KW)

    def test_refused_on_empty_ciphertext(self):
        os.environ[ENV_GATE_VAR] = "1"
        with pytest.raises(Version0x03RetiredError):
            decrypt_ctr_raw(b"", PASSWORD, allow_experimental=True, **FAST_KW)


# ── 0x02 reste inchangé (non-régression) ────────────────────────────────
def test_v02_unaffected_by_v03_retirement():
    """Retirer 0x03 ne doit rien changer au pipeline 0x02 (CTR, défaut)."""
    ct = encrypt_ctr(MESSAGE, PASSWORD, fast_mode=True)
    assert ct[:4] == MAGIC
    assert ct[4:5] == VERSION_CTR
    assert decrypt_ctr(ct, PASSWORD, fast_mode=True) == MESSAGE


# NOTE (retrait v3.2.0, Item 1b) : TestParityWithV02::test_same_ct_alg_for_same_params
# et les tests de roundtrip par taille (test_raw_ctr_roundtrip_all_sizes)
# sont supprimés plutôt que convertis -- ils testaient des propriétés du
# ciphertext 0x03 (parité algébrique avec 0x02, tailles limites) qui
# n'existent plus puisque 0x03 ne produit plus jamais de ciphertext.
# Convertir chaque cas en "encrypt_ctr_raw(taille=N) lève
# Version0x03RetiredError" n'aurait ajouté aucune couverture au-delà de
# TestVersion0x03Retired ci-dessus -- la taille du message n'a plus aucune
# influence sur le comportement (le refus arrive avant tout traitement).
