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
from src.signatures import rfc8032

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


# =============================================================================
# Tests des helpers RFC 8032 (src/signatures/rfc8032.py)
# =============================================================================


def test_expand_seed_returns_clamped_scalar_and_prefix():
    """
    Vérifier que expand_seed retourne un scalaire clamped et un prefix de 32 octets.
    
    Le scalaire clamped doit avoir :
    - Bits 0-2 cleared (multiple de 8)
    - Bit 254 set
    - Bit 255 cleared
    """
    seed = bytes.fromhex("0" * 64)  # Seed de test
    s, prefix = rfc8032.expand_seed(seed)
    
    # Vérifier que le prefix fait 32 octets
    assert len(prefix) == 32
    
    # Vérifier le clamping du scalaire s
    # Bits 0-2 cleared : s doit être multiple de 8
    assert s % 8 == 0
    
    # Bit 254 set : s >= 2^254
    assert s >= 2**254
    
    # Bit 255 cleared : s < 2^255
    assert s < 2**255


def test_encode_decode_scalar_round_trip():
    """Vérifier que encode_scalar(decode_scalar(x)) = x pour des scalaires valides."""
    test_values = [
        0,
        1,
        ed25519.N - 1,
        12345678901234567890,
        2**252,
    ]
    
    for value in test_values:
        encoded = rfc8032.encode_scalar(value)
        assert len(encoded) == 32
        decoded = rfc8032.decode_scalar(encoded)
        assert decoded == value


def test_is_canonical_scalar_boundary_cases():
    """Vérifier is_canonical_scalar pour les cas limites."""
    # S = N doit être rejeté (non-canonique)
    assert not rfc8032.is_canonical_scalar(ed25519.N)
    
    # S = N - 1 doit être accepté (canonique)
    assert rfc8032.is_canonical_scalar(ed25519.N - 1)
    
    # S = 0 doit être accepté
    assert rfc8032.is_canonical_scalar(0)
    
    # S > N doit être rejeté
    assert not rfc8032.is_canonical_scalar(ed25519.N + 1)
    assert not rfc8032.is_canonical_scalar(2**256 - 1)


def test_hash_to_scalar_in_range():
    """Vérifier que hash_to_scalar retourne toujours un scalaire dans [0, N)."""
    test_inputs = [
        (b"",),
        (b"test",),
        (b"a" * 100,),
        (b"part1", b"part2", b"part3"),
    ]
    
    for parts in test_inputs:
        result = rfc8032.hash_to_scalar(*parts)
        assert 0 <= result < ed25519.N


@pytest.mark.parametrize("v", VECTORS, ids=IDS)
def test_helpers_match_rfc_vectors(v):
    """
    Vérifier que les helpers produisent les mêmes résultats que les vecteurs RFC.
    
    Pour chaque vecteur :
    1. expand_seed produit un scalaire s tel que encode([s]B) = public_key du vecteur
    2. eddsa.sign construit avec les helpers produit la signature du vecteur
    """
    seed = bytes.fromhex(v["secret_key"])
    msg = bytes.fromhex(v["message"])
    expected_pubkey = bytes.fromhex(v["public_key"])
    expected_sig = bytes.fromhex(v["signature"])
    
    # Test 1 : expand_seed + scalar_mult + encode = public_key
    s, prefix = rfc8032.expand_seed(seed)
    A_point = ed25519.scalar_mult(s, ed25519.B)
    A_encoded = ed25519.encode(A_point)
    assert A_encoded == expected_pubkey
    
    # Test 2 : Construction manuelle de la signature avec les helpers
    # r = deterministic_nonce(prefix, msg)
    r = rfc8032.deterministic_nonce(prefix, msg)
    
    # R = encode([r]B)
    R_point = ed25519.scalar_mult(r, ed25519.B)
    R = ed25519.encode(R_point)
    
    # k = challenge(R, A_encoded, msg)
    k = rfc8032.challenge(R, A_encoded, msg)
    
    # S = (r + k*s) mod N
    S = (r + k * s) % ed25519.N
    
    # Encoder S
    S_bytes = rfc8032.encode_scalar(S)
    
    # Signature complète
    signature_built = R + S_bytes
    assert signature_built == expected_sig
