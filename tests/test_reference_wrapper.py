import pytest

from signatures import ecdsa as scratch
from signatures.reference_wrapper import ReferenceECDSA, ReferenceEdDSA


@pytest.mark.parametrize("signer", [ReferenceECDSA(), ReferenceEdDSA()])
def test_sign_verify(signer):
    private, public = signer.generate_keypair()
    sig = signer.sign(private, b"hello")
    assert signer.verify(public, b"hello", sig)
    assert not signer.verify(public, b"hellO", sig)


def test_cross_check_with_scratch_ecdsa():
    ref = ReferenceECDSA()
    private, public = ref.generate_keypair()
    assert ref.verify(public, b"m", scratch.sign(private, b"m"))
    assert scratch.verify(public, b"m", ref.sign(private, b"m"))
