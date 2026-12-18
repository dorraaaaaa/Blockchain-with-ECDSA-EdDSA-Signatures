"""
F7 : validation de eddsa.py / ed25519.py contre les vecteurs officiels
RFC 8032 section 7.1 (Ed25519).

Les vecteurs sont dans tests/vectors_rfc8032/ed25519.json (copiés depuis la RFC,
puis re-vérifiés avec l'algorithme de référence de la section 6 de la RFC).
Ed25519ctx et Ed25519ph (sections 7.2 et 7.3) ne font pas partie du projet.
"""

import json
from pathlib import Path

import pytest

from src.curves import ed25519
from src.signatures import eddsa

VECTORS_FILE = Path(__file__).parent / "vectors_rfc8032" / "ed25519.json"
VECTORS = json.loads(VECTORS_FILE.read_text())["vectors"]
IDS = [v["name"] for v in VECTORS]


def _flip_bit(data: bytes, index: int) -> bytes:
    """Renvoie une copie de data avec un bit modifié à l'octet `index`."""
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


@pytest.mark.parametrize("v", VECTORS, ids=IDS)
class TestRfc8032Ed25519:
    """Chaque test s'exécute sur les 5 vecteurs : TEST 1, 2, 3, 1024, SHA(abc)."""

    def test_vector_is_well_formed(self, v):
        # Garde-fou contre une faute de recopie dans le fichier JSON.
        assert len(bytes.fromhex(v["secret_key"])) == 32
        assert len(bytes.fromhex(v["public_key"])) == 32
        assert len(bytes.fromhex(v["signature"])) == 64
        assert len(bytes.fromhex(v["message"])) == v["message_length"]

    def test_public_key_from_seed(self, v):
        seed = bytes.fromhex(v["secret_key"])
        assert eddsa.public_key_from_seed(seed).hex() == v["public_key"]

    def test_sign_matches_rfc(self, v):
        seed = bytes.fromhex(v["secret_key"])
        msg = bytes.fromhex(v["message"])
        assert eddsa.sign(seed, msg).hex() == v["signature"]

    def test_verify_accepts_rfc_signature(self, v):
        pub = bytes.fromhex(v["public_key"])
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        assert eddsa.verify(pub, msg, sig)
        assert eddsa.verify_cofactored(pub, msg, sig)
        assert eddsa.verify_strict(pub, msg, sig)

    def test_public_key_and_R_encoding_round_trip(self, v):
        pub = bytes.fromhex(v["public_key"])
        sig = bytes.fromhex(v["signature"])
        assert ed25519.encode(ed25519.decode(pub)) == pub
        assert ed25519.encode(ed25519.decode(sig[:32])) == sig[:32]

    def test_modified_message_rejected(self, v):
        pub = bytes.fromhex(v["public_key"])
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        bad_msg = _flip_bit(msg, 0) if msg else b"x"
        assert not eddsa.verify(pub, bad_msg, sig)

    def test_modified_signature_rejected(self, v):
        pub = bytes.fromhex(v["public_key"])
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        for index in (0, 20, 32, 40):  # octets de R puis de S
            assert not eddsa.verify(pub, msg, _flip_bit(sig, index))

    def test_malleable_S_plus_N_rejected(self, v):
        # (R, S + N) vérifierait l'équation de groupe sans le contrôle S < N.
        pub = bytes.fromhex(v["public_key"])
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        s = int.from_bytes(sig[32:], "little")
        malleated = sig[:32] + (s + ed25519.N).to_bytes(32, "little")
        assert not eddsa.verify(pub, msg, malleated)
        assert not eddsa.verify_cofactored(pub, msg, malleated)

    def test_wrong_public_key_rejected(self, v):
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        other = next(w for w in VECTORS if w["public_key"] != v["public_key"])
        assert not eddsa.verify(bytes.fromhex(other["public_key"]), msg, sig)


def test_base_point_encoding():
    # Encodage bien connu du point de base : y = 4/5, x pair.
    assert ed25519.encode(ed25519.B).hex() == "58" + "66" * 31


def test_all_vectors_present():
    assert len(VECTORS) == 5
