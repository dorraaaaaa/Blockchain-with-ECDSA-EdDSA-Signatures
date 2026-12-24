import pytest

import chain
from helpers_s4 import make_tx
from signatures.reference_wrapper import ReferenceEdDSA

eddsa = pytest.importorskip("src.signatures.eddsa")


def test_cross_check_eddsa():
    ref = ReferenceEdDSA()
    private, public = ref.generate_keypair()
    assert eddsa.sign(private, b"m") == ref.sign(private, b"m")
    assert eddsa.verify(public, b"m", ref.sign(private, b"m"))


@pytest.mark.parametrize("scheme", [chain.SCHEME_ECDSA, chain.SCHEME_EDDSA])
def test_chain_with_scratch(scheme, monkeypatch):
    monkeypatch.setattr(chain, "signers", dict(chain.signers))
    chain.use_scratch()
    tx = make_tx(scheme)
    assert chain.verify_transaction(tx)
    tx.amount += 1
    assert not chain.verify_transaction(tx)
