import chain
import pow as p
from blockchain.block import Block, Blockchain
from helpers_s4 import make_tx

D = 8


def build(txs_per_block):
    bc = Blockchain()
    for txs in txs_per_block:
        block = Block(len(bc.chain), bc.tip().header_hash(), txs, 1000, D)
        bc.append(p.mine(block))
    return bc


def valid(bc):
    return p.validate_chain(bc, D, chain.verify_transaction)


def test_mixed_chain():
    assert valid(build([[make_tx(0)], [make_tx(1)]]))


def test_tampering_detected():
    bc = build([[make_tx(0)], [make_tx(1)]])
    bc.chain[1].transactions[0].amount = 999
    assert not valid(bc)


def test_replay_in_chain_detected():
    tx = make_tx(1)
    assert not valid(build([[tx], [tx]]))


def test_low_difficulty_rejected():
    bc = build([[make_tx(0)]])
    assert not p.validate_chain(bc, D + 1, chain.verify_transaction)
