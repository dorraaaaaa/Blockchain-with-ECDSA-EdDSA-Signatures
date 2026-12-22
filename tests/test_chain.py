import pytest

import chain
from helpers_s4 import make_tx


@pytest.mark.parametrize("scheme", [chain.SCHEME_ECDSA, chain.SCHEME_EDDSA])
def test_dispatch(scheme):
    tx = make_tx(scheme)
    assert chain.verify_transaction(tx)
    tx.amount += 1
    assert not chain.verify_transaction(tx)


def test_wrong_sender():
    tx = make_tx(chain.SCHEME_EDDSA)
    tx.sender = b"\x00" * 20
    assert not chain.verify_transaction(tx)
