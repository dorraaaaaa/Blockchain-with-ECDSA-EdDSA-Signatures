"""F8 : interface Signer/Verifier sur la bibliotheque `cryptography`.

Memes noms et memes types que ecdsa.py (F4), pour pouvoir echanger les deux.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

try:
    from curves import secp256k1 as curve
except ImportError:
    from src.curves import secp256k1 as curve

N = curve.N


class ReferenceECDSA:
    """cle privee : int ; cle publique : Point ; signature : (r, s)."""
    algo = "ECDSA"

    def generate_keypair(self):
        key = ec.generate_private_key(ec.SECP256K1())
        pub = key.public_key().public_numbers()
        return key.private_numbers().private_value, curve.Point(pub.x, pub.y)

    def sign(self, private_key, message: bytes):
        key = ec.derive_private_key(private_key, ec.SECP256K1())
        r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
        if s > N // 2:          # forme low-s (SEC2)
            s = N - s
        return r, s

    def verify(self, public_key, message: bytes, signature) -> bool:
        try:
            r, s = signature
            if not (1 <= r < N and 1 <= s <= N // 2):
                return False
            key = ec.EllipticCurvePublicNumbers(
                public_key.x, public_key.y, ec.SECP256K1()).public_key()
            key.verify(encode_dss_signature(r, s), message,
                       ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False


class ReferenceEdDSA:
    """cle privee : 32 octets ; cle publique : 32 octets ; signature : 64 octets."""
    algo = "EdDSA"

    def generate_keypair(self):
        key = ed25519.Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return key.private_bytes_raw(), public

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        return ed25519.Ed25519PrivateKey.from_private_bytes(private_key).sign(message)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            key = ed25519.Ed25519PublicKey.from_public_bytes(public_key)
            key.verify(signature, message)
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False
