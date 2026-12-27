"""
Tests pour EdDSA (Ed25519) signature scheme (src/signatures/eddsa.py).
"""

import pytest
import sys
import secrets
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.signatures import eddsa
from src.curves import ed25519


def test_generate_keypair():
    """Vérifier que generate_keypair génère une paire valide."""
    private_key, public_key = eddsa.generate_keypair()
    
    # Vérifier les longueurs
    assert len(private_key) == 32
    assert len(public_key) == 32
    
    # Vérifier que la clé publique peut être décodée
    A = ed25519.decode(public_key)
    assert ed25519.is_on_curve(A)


def test_public_key_from_seed_deterministic():
    """Vérifier que public_key_from_seed est déterministe."""
    seed = secrets.token_bytes(32)
    
    pubkey1 = eddsa.public_key_from_seed(seed)
    pubkey2 = eddsa.public_key_from_seed(seed)
    
    assert pubkey1 == pubkey2


def test_sign_verify_roundtrip():
    """Test sign/verify sur plusieurs messages."""
    # Générer une clé
    private_key, public_key = eddsa.generate_keypair()
    
    # Test sur différents messages
    messages = [
        b"",                                    # Message vide
        b"Hello, Ed25519!",                    # Message court
        b"x" * 1000,                           # Message long
        secrets.token_bytes(500),              # Message aléatoire
    ]
    
    for message in messages:
        signature = eddsa.sign(private_key, message)
        assert len(signature) == 64
        assert eddsa.verify(public_key, message, signature)


def test_sign_deterministic():
    """Vérifier que sign est déterministe (même seed + message = même signature)."""
    private_key, public_key = eddsa.generate_keypair()
    message = b"Test message"
    
    sig1 = eddsa.sign(private_key, message)
    sig2 = eddsa.sign(private_key, message)
    
    assert sig1 == sig2


def test_verify_rejects_modified_message():
    """Vérifier que verify rejette un message modifié."""
    private_key, public_key = eddsa.generate_keypair()
    message = b"Original message"
    signature = eddsa.sign(private_key, message)
    
    # Message modifié
    modified_message = b"Modified message"
    assert not eddsa.verify(public_key, modified_message, signature)


def test_verify_rejects_modified_signature_r():
    """Vérifier que verify rejette une signature avec R modifié."""
    private_key, public_key = eddsa.generate_keypair()
    message = b"Test message"
    signature = eddsa.sign(private_key, message)
    
    # Modifier le premier octet de R
    modified_sig = bytearray(signature)
    modified_sig[0] ^= 0x01
    
    assert not eddsa.verify(public_key, message, bytes(modified_sig))


def test_verify_rejects_modified_signature_s():
    """Vérifier que verify rejette une signature avec S modifié."""
    private_key, public_key = eddsa.generate_keypair()
    message = b"Test message"
    signature = eddsa.sign(private_key, message)
    
    # Modifier le premier octet de S (octet 32)
    modified_sig = bytearray(signature)
    modified_sig[32] ^= 0x01
    
    assert not eddsa.verify(public_key, message, bytes(modified_sig))


def test_verify_rejects_wrong_public_key():
    """Vérifier que verify rejette avec une mauvaise clé publique."""
    private_key1, public_key1 = eddsa.generate_keypair()
    private_key2, public_key2 = eddsa.generate_keypair()
    
    message = b"Test message"
    signature = eddsa.sign(private_key1, message)
    
    # Vérifier avec la mauvaise clé publique
    assert not eddsa.verify(public_key2, message, signature)


def test_verify_rejects_wrong_lengths():
    """Vérifier que verify rejette les mauvaises longueurs."""
    private_key, public_key = eddsa.generate_keypair()
    message = b"Test message"
    signature = eddsa.sign(private_key, message)
    
    # Clé publique trop courte
    assert not eddsa.verify(public_key[:31], message, signature)
    
    # Clé publique trop longue
    assert not eddsa.verify(public_key + b"\x00", message, signature)
    
    # Signature trop courte
    assert not eddsa.verify(public_key, message, signature[:63])
    
    # Signature trop longue
    assert not eddsa.verify(public_key, message, signature + b"\x00")


def test_verify_rejects_s_plus_n():
    """Vérifier que verify rejette S + N (attaque de malléabilité)."""
    private_key, public_key = eddsa.generate_keypair()
    message = b"Test message"
    signature = eddsa.sign(private_key, message)
    
    # Extraire S
    R = signature[:32]
    S = int.from_bytes(signature[32:], 'little')
    
    # Créer S' = S + N
    S_malleated = (S + ed25519.N) % (2**256)
    S_malleated_bytes = S_malleated.to_bytes(32, 'little')
    
    malleated_signature = R + S_malleated_bytes
    
    # Doit être rejeté (S >= N)
    assert not eddsa.verify(public_key, message, malleated_signature)


def test_verify_rejects_invalid_r():
    """Vérifier que verify rejette quand R ne se décode pas."""
    private_key, public_key = eddsa.generate_keypair()
    message = b"Test message"
    
    # Créer une "signature" avec un R invalide (y >= P)
    invalid_R = ed25519.P.to_bytes(32, 'little')
    S = (12345).to_bytes(32, 'little')
    invalid_signature = invalid_R + S
    
    assert not eddsa.verify(public_key, message, invalid_signature)


def test_verify_rejects_invalid_public_key():
    """Vérifier que verify rejette une clé publique qui ne se décode pas."""
    private_key, _ = eddsa.generate_keypair()
    message = b"Test message"
    signature = eddsa.sign(private_key, message)
    
    # Clé publique invalide (y >= P)
    invalid_pubkey = ed25519.P.to_bytes(32, 'little')
    
    assert not eddsa.verify(invalid_pubkey, message, signature)


def test_verify_cofactored_agrees_on_honest_signatures():
    """Vérifier que verify et verify_cofactored sont d'accord sur les signatures honnêtes."""
    private_key, public_key = eddsa.generate_keypair()
    
    messages = [b"", b"Hello", b"x" * 100]
    
    for message in messages:
        signature = eddsa.sign(private_key, message)
        
        result1 = eddsa.verify(public_key, message, signature)
        result2 = eddsa.verify_cofactored(public_key, message, signature)
        
        assert result1 == result2
        assert result1 is True


def test_sign_different_keys_different_signatures():
    """Vérifier que des clés différentes donnent des signatures différentes."""
    private_key1, _ = eddsa.generate_keypair()
    private_key2, _ = eddsa.generate_keypair()
    message = b"Same message"
    
    sig1 = eddsa.sign(private_key1, message)
    sig2 = eddsa.sign(private_key2, message)
    
    assert sig1 != sig2


def test_sign_different_messages_different_signatures():
    """Vérifier que des messages différents donnent des signatures différentes."""
    private_key, _ = eddsa.generate_keypair()
    
    sig1 = eddsa.sign(private_key, b"Message 1")
    sig2 = eddsa.sign(private_key, b"Message 2")
    
    assert sig1 != sig2


# Cross-check optionnel avec une bibliothèque de référence
def test_cross_check_with_nacl():
    """
    Vérification croisée optionnelle avec PyNaCl.
    
    Ce test est sauté si PyNaCl n'est pas installé.
    """
    nacl_signing = pytest.importorskip("nacl.signing")
    nacl_encoding = pytest.importorskip("nacl.encoding")
    
    # Générer une clé avec notre implémentation
    our_private_key, our_public_key = eddsa.generate_keypair()
    
    # Signer avec notre implémentation
    message = b"Cross-check test message"
    our_signature = eddsa.sign(our_private_key, message)
    
    # Vérifier avec PyNaCl
    verify_key = nacl_signing.VerifyKey(our_public_key, encoder=nacl_encoding.RawEncoder)
    try:
        verify_key.verify(message, our_signature)
        nacl_verified = True
    except Exception:
        nacl_verified = False
    
    assert nacl_verified, "PyNaCl failed to verify our signature"
    
    # Test inverse : signer avec PyNaCl, vérifier avec nous
    nacl_signing_key = nacl_signing.SigningKey(our_private_key, encoder=nacl_encoding.RawEncoder)
    nacl_signature = nacl_signing_key.sign(message).signature
    
    our_verified = eddsa.verify(our_public_key, message, nacl_signature)
    assert our_verified, "We failed to verify PyNaCl's signature"


def test_cross_check_with_cryptography():
    """
    Vérification croisée optionnelle avec la bibliothèque cryptography.
    
    Ce test est sauté si cryptography n'est pas installé.
    """
    ed25519_crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    
    # Générer une clé avec notre implémentation
    our_private_key, our_public_key = eddsa.generate_keypair()
    
    # Créer l'objet clé de cryptography
    crypto_private_key = ed25519_crypto.Ed25519PrivateKey.from_private_bytes(our_private_key)
    crypto_public_key = crypto_private_key.public_key()
    
    # Vérifier que les clés publiques correspondent
    crypto_public_bytes = crypto_public_key.public_bytes_raw()
    assert crypto_public_bytes == our_public_key
    
    # Test : signer avec nous, vérifier avec cryptography
    message = b"Cross-check with cryptography"
    our_signature = eddsa.sign(our_private_key, message)
    
    try:
        crypto_public_key.verify(our_signature, message)
        crypto_verified = True
    except Exception:
        crypto_verified = False
    
    assert crypto_verified, "cryptography library failed to verify our signature"
    
    # Test inverse : signer avec cryptography, vérifier avec nous
    crypto_signature = crypto_private_key.sign(message)
    our_verified = eddsa.verify(our_public_key, message, crypto_signature)
    assert our_verified, "We failed to verify cryptography's signature"


def test_verify_strict_rejects_small_order_public_key():
    """
    Vérifier que verify_strict rejette une clé publique de petit ordre.
    
    Le point neutre (identité) est de petit ordre (ordre 1).
    Test du cas de forgery : A = NEUTRAL, R = NEUTRAL, S = 0 vérifie pour
    tout message car [0]B == NEUTRAL + [k]NEUTRAL devient NEUTRAL == NEUTRAL.
    verify() devrait accepter (l'équation est mathématiquement correcte),
    mais verify_strict() doit rejeter (A est de petit ordre).
    """
    message = b"Test message"
    
    # Clé publique = point neutre (ordre 1)
    A_small_order = ed25519.encode(ed25519.NEUTRAL)
    
    # Créer une signature "valide" avec R = NEUTRAL et S = 0
    # L'équation [0]B == NEUTRAL + [k]NEUTRAL devient NEUTRAL == NEUTRAL (toujours vrai)
    R_small_order = ed25519.encode(ed25519.NEUTRAL)
    S_zero = (0).to_bytes(32, 'little')
    signature = R_small_order + S_zero
    
    # verify() devrait accepter cette forgery (l'équation est valide)
    result_verify = eddsa.verify(A_small_order, message, signature)
    assert result_verify, "verify should accept neutral-key forgery (equation holds)"
    
    # verify_strict() doit le rejeter (A de petit ordre)
    result_strict = eddsa.verify_strict(A_small_order, message, signature)
    assert not result_strict, "verify_strict should reject small-order public key"


def test_verify_strict_rejects_small_order_r():
    """
    Vérifier que verify_strict rejette un R de petit ordre.
    
    Utiliser une clé publique normale mais R = NEUTRAL.
    """
    # Générer une clé normale
    private_key, public_key = eddsa.generate_keypair()
    message = b"Test message"
    
    # Créer une signature avec R = point neutre (petit ordre)
    R_small_order = ed25519.encode(ed25519.NEUTRAL)
    
    # Calculer S pour que l'équation soit valide
    # [S]B == NEUTRAL + [k]A
    # On va utiliser S = 0 pour simplifier (ne sera pas accepté par verify car équation fausse)
    # Mais le test principal est le rejet par is_small_order(R)
    S = (0).to_bytes(32, 'little')
    signature = R_small_order + S
    
    # verify_strict() doit rejeter à cause de R de petit ordre
    result_strict = eddsa.verify_strict(public_key, message, signature)
    assert not result_strict, "verify_strict should reject small-order R"


def test_verify_strict_accepts_honest_signatures():
    """
    Vérifier que verify_strict accepte les signatures honnêtes.
    """
    private_key, public_key = eddsa.generate_keypair()
    
    messages = [b"", b"Hello", b"Test message"]
    
    for message in messages:
        signature = eddsa.sign(private_key, message)
        
        # Les deux doivent accepter
        assert eddsa.verify(public_key, message, signature)
        assert eddsa.verify_strict(public_key, message, signature)

