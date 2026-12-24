import hashlib
import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

# Note: 'ecdsa' library must be installed (pip install ecdsa) for reference validation
try:
    import ecdsa as reflib  # bibliotheque de reference (F8-like, pour la validation croisee)
    HAS_REFLIB = True
except ImportError:
    HAS_REFLIB = False

from src.signatures import ecdsa
from src.curves import secp256k1 as curve

N = curve.N


def test_sign_verify_roundtrip():
    d, Q = ecdsa.generate_keypair()
    msg = b"Alice envoie 10 coins a Bob"
    sig = ecdsa.sign(d, msg)
    assert ecdsa.verify(Q, msg, sig)


def test_signature_invalide_sur_message_modifie():
    d, Q = ecdsa.generate_keypair()
    sig = ecdsa.sign(d, b"message original")
    assert not ecdsa.verify(Q, b"message modifie", sig)


def test_determinisme_rfc6979():
    d, Q = ecdsa.generate_keypair()
    msg = b"meme message signe deux fois"
    assert ecdsa.sign(d, msg) == ecdsa.sign(d, msg)


def test_cas_limites_cles_et_messages():
    for d in (1, N - 1, 0x1234):
        Q = curve.scalar_mult(d, curve.G)
        for msg in (b"", b"x", b"a" * 1000):
            sig = ecdsa.sign(d, msg)
            assert ecdsa.verify(Q, msg, sig)


def test_contremesure_low_s_sec2():
    d, Q = ecdsa.generate_keypair()
    msg = b"transaction test"
    r, s = ecdsa.sign(d, msg, low_s=True)
    assert s <= N // 2
    s_haut = N - s
    assert ecdsa.verify(Q, msg, (r, s_haut), low_s=False)       # mathematiquement valide...
    assert not ecdsa.verify(Q, msg, (r, s_haut), low_s=True)    # ...mais rejete par la contre-mesure


def test_cross_check_avec_bibliotheque_de_reference():
    """
    Validation la plus forte pour F4/F6 : on compare directement la
    signature deterministe produite par python-ecdsa (qui implemente
    aussi RFC 6979) a celle produite par notre implementation, sur la
    meme cle et le meme message. Un (r, s) identique prouve que notre
    ECDSA + RFC 6979 est conforme, sans avoir besoin de vecteurs de
    test officiels specifiques a secp256k1 (qui n'existent pas dans le RFC).
    """
    if not HAS_REFLIB:
        pytest.skip("python-ecdsa library not installed")
    
    d, Q = ecdsa.generate_keypair()
    msg = b"cross-check F4/F6/F8"

    sk = reflib.SigningKey.from_secret_exponent(d, curve=reflib.SECP256k1, hashfunc=hashlib.sha256)
    sig_ref = sk.sign_deterministic(msg, hashfunc=hashlib.sha256, sigencode=reflib.util.sigencode_string)
    r_ref = int.from_bytes(sig_ref[:32], "big")
    s_ref = int.from_bytes(sig_ref[32:], "big")

    # python-ecdsa ne canonicalise pas en low-s (ce n'est pas exige par RFC 6979
    # lui-meme, c'est notre choix SEC2). On compare donc contre notre sortie
    # "brute" (low_s=False) : c'est la seule comparaison apples-to-apples pour
    # valider la conformite RFC 6979, independamment de la canonicalisation.
    sig_mine_brut = ecdsa.sign(d, msg, low_s=False)
    assert (r_ref, s_ref) == sig_mine_brut

    # et verification croisee dans les deux sens (low_s=False : on verifie la
    # signature brute, pas la version canonicalisee)
    assert ecdsa.verify(Q, msg, (r_ref, s_ref), low_s=False)
    vk = sk.verifying_key
    sig_bytes = sig_mine_brut[0].to_bytes(32, "big") + sig_mine_brut[1].to_bytes(32, "big")
    assert vk.verify_digest(sig_bytes, hashlib.sha256(msg).digest(), sigdecode=reflib.util.sigdecode_string)
