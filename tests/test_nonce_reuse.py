import pytest

from security import nonce_reuse
from signatures import ecdsa


def test_recuperation_cle_privee_si_nonce_reutilise():
    d, Q = ecdsa.generate_keypair()
    k = 0xC0FFEE123456789ABCDEF

    m1 = b"Alice envoie 10 coins a Bob"
    m2 = b"Alice envoie 50 coins a Charlie"
    sig1 = nonce_reuse.sign_with_chosen_k(d, m1, k)
    sig2 = nonce_reuse.sign_with_chosen_k(d, m2, k)

    assert sig1[0] == sig2[0]  # meme r : signature du meme k reutilise

    d_recovered = nonce_reuse.recover_private_key(m1, sig1, m2, sig2)
    assert d_recovered == d


def test_recuperation_echoue_si_r_different():
    d, Q = ecdsa.generate_keypair()
    m1, m2 = b"message 1", b"message 2"
    sig1 = nonce_reuse.sign_with_chosen_k(d, m1, 111)
    sig2 = nonce_reuse.sign_with_chosen_k(d, m2, 222)  # k different cette fois

    with pytest.raises(ValueError):
        nonce_reuse.recover_private_key(m1, sig1, m2, sig2)