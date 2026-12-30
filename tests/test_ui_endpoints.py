"""
Tests for Web UI endpoints and security demonstrations.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import pytest
from security import nonce_reuse, malleability


def test_nonce_reuse_demonstration():
    """Test that nonce reuse attack demonstration runs and returns formatted output."""
    result = nonce_reuse.demonstrate_attack()
    
    assert isinstance(result, str)
    assert len(result) > 0
    assert "DEMONSTRATION" in result or "ATTAQUE" in result
    assert "cle privee" in result.lower() or "private key" in result.lower()
    assert "Match:" in result or "reussie" in result


def test_malleability_demonstration():
    """Test that signature malleability demonstration runs and returns formatted output."""
    result = malleability.demonstrate_attack()
    
    assert isinstance(result, str)
    assert len(result) > 0
    assert "DEMONSTRATION" in result or "MALLEABILITE" in result
    assert "signature" in result.lower()
    # Check that it shows verification with and without low_s
    assert "low_s=False" in result or "SANS contre-mesure" in result
    assert "low_s=True" in result or "AVEC contre-mesure" in result


def test_nonce_reuse_attack_correctness():
    """Verify that the nonce reuse attack actually recovers the private key."""
    from signatures import ecdsa
    
    # Generate a key
    d, Q = ecdsa.generate_keypair()
    
    # Create two signatures with the same nonce
    k_fixed = 0xDEADBEEF123456789ABCDEF
    m1 = b"Message one"
    m2 = b"Message two"
    
    sig1 = nonce_reuse.sign_with_chosen_k(d, m1, k_fixed)
    sig2 = nonce_reuse.sign_with_chosen_k(d, m2, k_fixed)
    
    # Verify signatures have same r
    assert sig1[0] == sig2[0], "Same nonce should produce same r"
    
    # Recover private key
    d_recovered = nonce_reuse.recover_private_key(m1, sig1, m2, sig2)
    
    # Check it matches
    assert d == d_recovered, "Attack should recover the original private key"


def test_malleability_attack_correctness():
    """Verify that signature malleability produces a second valid signature."""
    from signatures import ecdsa
    
    # Generate a key and sign a message
    d, Q = ecdsa.generate_keypair()
    msg = b"Test message for malleability"
    
    # Sign with low_s (default)
    sig = ecdsa.sign(d, msg)
    
    # Create malleable signature
    sig_mall = malleability.malleate(sig)
    
    # Verify they have same r but different s
    assert sig[0] == sig_mall[0], "Malleable signature should have same r"
    assert sig[1] != sig_mall[1], "Malleable signature should have different s"
    
    # Both should verify without low_s enforcement
    assert ecdsa.verify(Q, msg, sig, low_s=False), "Original signature should verify"
    assert ecdsa.verify(Q, msg, sig_mall, low_s=False), "Malleable signature should verify without low_s"
    
    # With low_s, only one should pass
    original_ok = ecdsa.verify(Q, msg, sig, low_s=True)
    malleable_ok = ecdsa.verify(Q, msg, sig_mall, low_s=True)
    
    # Exactly one should pass (original is signed with low_s=True by default)
    assert original_ok and not malleable_ok, "Only low-s signature should verify with low_s=True"
