import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.security import malleability
from src.signatures import ecdsa


def test_signature_malleee_a_le_meme_r():
    d, Q = ecdsa.generate_keypair()
    sig = ecdsa.sign(d, b"test")
    sig_mall = malleability.malleate(sig)
    assert sig_mall[0] == sig[0]
    assert sig_mall != sig


def test_les_deux_signatures_verifient_sans_contremesure():
    d, Q = ecdsa.generate_keypair()
    msg = b"transaction test"
    sig = ecdsa.sign(d, msg)
    sig_mall = malleability.malleate(sig)
    assert ecdsa.verify(Q, msg, sig, low_s=False)
    assert ecdsa.verify(Q, msg, sig_mall, low_s=False)


def test_la_contremesure_low_s_rejette_la_version_malleee():
    d, Q = ecdsa.generate_keypair()
    msg = b"transaction test"
    sig = ecdsa.sign(d, msg)  # low_s=True par defaut : forme canonique
    sig_mall = malleability.malleate(sig)
    assert ecdsa.verify(Q, msg, sig, low_s=True)
    assert not ecdsa.verify(Q, msg, sig_mall, low_s=True)


def test_malleate_rejette_une_signature_hors_intervalle():
    with pytest.raises(ValueError):
        malleability.malleate((0, 5))
