import pytest

import chain
from blockchain.block import Block
from blockchain.transaction import SCHEME_EDDSA, Transaction
from replay_attack import NonceRegistry
from security.cofactor_attack import forge_neutral_key_signature
from signatures import ecdsa
from signatures.reference_wrapper import ReferenceEdDSA
from src.curves import ed25519
from src.signatures import eddsa


def test_invalid_ecdsa_inputs_are_rejected():
    with pytest.raises(ValueError):
        ecdsa.sign(0, b"message")
    with pytest.raises(TypeError):
        ecdsa.sign(1, "message")
    with pytest.raises(TypeError):
        ecdsa.sign(1, b"message", low_s="yes")


def test_invalid_eddsa_inputs_are_rejected():
    with pytest.raises(ValueError):
        eddsa.public_key_from_seed(b"short")
    with pytest.raises(ValueError):
        eddsa.sign(b"short", b"message")
    with pytest.raises(TypeError):
        eddsa.sign(b"x" * 32, "message")


def test_eddsa_strict_rejects_small_order_key():
    small_order = ed25519.encode(ed25519.NEUTRAL)
    assert not eddsa.verify_strict(small_order, b"message", b"\x00" * 64)


def test_default_chain_verifier_rejects_small_order_forgery(monkeypatch):
    monkeypatch.setattr(chain, "signers", dict(chain.signers))
    chain.signers[SCHEME_EDDSA] = ReferenceEdDSA()
    message = b"small-order-forgery"
    public_key, _, signature = forge_neutral_key_signature(message)
    tx = Transaction(chain.address(public_key), public_key, b"\x11" * 20,
                     1, 0, SCHEME_EDDSA, signature)
    assert not chain.verify_transaction(tx)


def test_block_rejects_out_of_range_fields():
    with pytest.raises(ValueError):
        Block(-1, b"\x00" * 32, [], 0)
    with pytest.raises(ValueError):
        Block(1, b"\x00" * 32, [], 0, difficulty=257)
    with pytest.raises(ValueError):
        Block(1, b"\x00" * 32, [], 0, nonce=2**64)


def test_transaction_rejects_invalid_runtime_types():
    tx = Transaction(b"a" * 20, b"e" * 32, b"b" * 20, 1, 0, SCHEME_EDDSA)
    tx.signature = b"x" * 64
    assert not tx.verify(lambda _pk, _msg, _sig: (_ for _ in ()).throw(TypeError()))


def test_replay_registry_accepts_expected_nonce_once():
    registry = NonceRegistry()
    tx = Transaction(b"a" * 20, b"e" * 32, b"b" * 20, 1, 0, SCHEME_EDDSA)
    assert registry.accept(tx)
    assert not registry.accept(tx)
