"""Cree des transactions signees pour les tests."""
import chain
from blockchain.transaction import Transaction


def make_account(scheme):
    private, public = chain.signers[scheme].generate_keypair()
    return private, chain.encode_public_key(public, scheme)


def make_tx(scheme, nonce=0, account=None):
    private, public = account or make_account(scheme)
    tx = Transaction(chain.address(public), public, b"\x11" * 20, 10, nonce, scheme)
    return tx.sign(private, chain.signers[scheme].sign)
