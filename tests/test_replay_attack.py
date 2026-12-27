import chain
from helpers_s4 import make_tx
from replay_attack import NonceRegistry


def test_replay_rejected():
    tx = make_tx(chain.SCHEME_ECDSA)
    registry = NonceRegistry()
    assert chain.verify_transaction(tx) and registry.accept(tx)
    assert chain.verify_transaction(tx)       # la signature reste valide...
    assert not registry.accept(tx)            # ...mais le rejeu est refuse
