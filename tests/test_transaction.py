import hashlib

import pytest

from blockchain.transaction import (SCHEME_ECDSA, SCHEME_EDDSA, Transaction,
                                    signature_to_bytes)


def _raw(key, msg):
    return (hashlib.sha256(key + msg).digest()
            + hashlib.sha256(key + msg + b"x").digest())


def fake_sign(key, msg):
    raw = _raw(key, msg)
    if len(key) == 33:                       # "ECDSA" factice : renvoie (r, s)
        return int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    return raw                               # "EdDSA" factice : 64 octets


def fake_verify(pk, msg, sig):
    if isinstance(sig, tuple):
        sig = signature_to_bytes(sig)
    return sig == _raw(pk, msg)


def make(scheme, amount=5, nonce=0):
    pk = (b"\x02" + b"k" * 32) if scheme == SCHEME_ECDSA else b"e" * 32
    tx = Transaction(b"a" * 20, pk, b"b" * 20, amount, nonce, scheme)
    return tx.sign(pk, fake_sign)            # la "cle privee" factice = la cle publique


@pytest.mark.parametrize("scheme,size", [(SCHEME_ECDSA, 154), (SCHEME_EDDSA, 153)])
def test_roundtrip_et_taille(scheme, size):
    tx = make(scheme)
    data = tx.serialize()
    assert len(data) == size
    assert Transaction.deserialize(data) == tx
    assert tx.verify(fake_verify)


@pytest.mark.parametrize("scheme", [SCHEME_ECDSA, SCHEME_EDDSA])
def test_champ_modifie_invalide_la_signature(scheme):
    for champ, val in (("amount", 6), ("tx_nonce", 1), ("recipient", b"c" * 20)):
        tx = make(scheme)
        setattr(tx, champ, val)
        assert not tx.verify(fake_verify)


def test_schema_signe_et_incoherent_refuse():
    tx = make(SCHEME_EDDSA)
    tx.scheme = SCHEME_ECDSA                 # cle de 32 octets sous un schema a 33 octets
    assert not tx.verify(fake_verify)


def test_deserialize_entrees_invalides():
    data = make(SCHEME_EDDSA).serialize()
    for bad in (b"", b"junk", data[:-1], data + b"\x00"):
        with pytest.raises(ValueError):
            Transaction.deserialize(bad)
    bad_scheme = bytearray(make(SCHEME_ECDSA).serialize())
    bad_scheme[20 + 33 + 20 + 16] = SCHEME_EDDSA     # octet de schema falsifie
    with pytest.raises(ValueError):
        Transaction.deserialize(bytes(bad_scheme))


def test_bornes_et_longueurs():
    pk = b"e" * 32
    for amount in (-1, 2**64):
        with pytest.raises(ValueError):
            Transaction(b"a" * 20, pk, b"b" * 20, amount, 0, SCHEME_EDDSA).signing_payload()
    with pytest.raises(ValueError):
        Transaction(b"a" * 19, pk, b"b" * 20, 1, 0, SCHEME_EDDSA).signing_payload()
    with pytest.raises(ValueError):
        Transaction(b"a" * 20, pk, b"b" * 20, 1, 0, 7).signing_payload()


def test_txid_depend_de_la_signature():
    a, b = make(SCHEME_EDDSA), make(SCHEME_EDDSA)
    assert a.txid() == b.txid()
    b.signature = b"\x00" * 64
    assert a.txid() != b.txid()
