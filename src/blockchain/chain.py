"""B4 : dispatch ECDSA/EdDSA selon tx.scheme, et derivation d'adresse.

Utilise la bibliotheque de reference (F8). Pour passer a F4/F5, fournir
d'autres objets dans `signers`.
"""
import hashlib

from curves import secp256k1 as curve
from blockchain.transaction import SCHEME_ECDSA, SCHEME_EDDSA, Transaction
from signatures.reference_wrapper import ReferenceECDSA, ReferenceEdDSA

signers = {SCHEME_ECDSA: ReferenceECDSA(), SCHEME_EDDSA: ReferenceEdDSA()}


def use_scratch():
    """Remplace la bibliotheque par nos implementations F4 (ECDSA) et F5 (EdDSA)."""
    from signatures import ecdsa
    from src.signatures import eddsa
    signers[SCHEME_ECDSA] = ecdsa
    signers[SCHEME_EDDSA] = eddsa


def encode_public_key(public_key, scheme: int) -> bytes:
    return public_key.to_compressed() if scheme == SCHEME_ECDSA else public_key


def address(public_key: bytes) -> bytes:
    """20 premiers octets de SHA-256(cle publique encodee)."""
    return hashlib.sha256(public_key).digest()[:20]


def verify_transaction(tx: Transaction) -> bool:
    signer = signers.get(tx.scheme)
    if signer is None or tx.sender != address(tx.public_key):
        return False

    def verify_fn(public_key, message, signature):
        if tx.scheme == SCHEME_ECDSA:
            public_key = curve.Point.from_compressed(public_key)
        return signer.verify(public_key, message, signature)

    return tx.verify(verify_fn)
