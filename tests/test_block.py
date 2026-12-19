import pytest

from blockchain.block import (Block, Blockchain, merkle_proof, merkle_root,
                              verify_merkle_proof)
from blockchain.transaction import SCHEME_EDDSA, Transaction


def mk(nonce=0, amount=5):
    pk = b"e" * 32
    return Transaction(b"a" * 20, pk, b"b" * 20, amount, nonce, SCHEME_EDDSA,
                       bytes([nonce + 1]) * 64)


def build():
    bc = Blockchain()
    for i in range(3):
        bc.append(Block(i + 1, bc.tip().header_hash(), [mk(2 * i), mk(2 * i + 1)], 2000 + i))
    return bc


def test_preuves_merkle_toutes_tailles():
    for n in range(1, 18):
        leaves = [bytes([i]) * 3 for i in range(n)]
        root = merkle_root(leaves)
        for i in range(n):
            assert verify_merkle_proof(leaves[i], merkle_proof(leaves, i), root)
        assert not verify_merkle_proof(b"x", merkle_proof(leaves, 0), root)


def test_pas_de_collision_feuille_dupliquee():          # CVE-2012-2459
    a, b, c = b"a", b"b", b"c"
    assert merkle_root([a, b, c]) != merkle_root([a, b, c, c])


def test_ordre_des_feuilles_compte():
    assert merkle_root([b"a", b"b"]) != merkle_root([b"b", b"a"])


def test_merkle_proof_index_invalide():
    with pytest.raises(IndexError):
        merkle_proof([b"a"], 1)


def test_chaine_valide():
    assert build().validate_links()


def test_modifier_une_transaction_casse_la_chaine():
    bc = build()
    bc.chain[1].transactions[0].amount = 999
    assert not bc.validate_links()


def test_modifier_et_recalculer_casse_le_lien_suivant():
    bc = build()
    b = bc.chain[1]
    b.transactions[0].amount = 999
    b.merkle = b.compute_merkle()
    assert not bc.validate_links()


def test_append_refuse_un_bloc_non_chainable():
    bc = build()
    with pytest.raises(ValueError):
        bc.append(Block(9, b"\x00" * 32, [], 0))


def test_prev_hash_de_mauvaise_taille():
    with pytest.raises(ValueError):
        Block(1, b"\x00" * 31, [], 0)


def test_le_nonce_de_minage_change_le_hash():
    b = Block(1, b"\x00" * 32, [mk()], 5)
    h = b.header_hash()
    b.nonce = 1
    assert b.header_hash() != h
