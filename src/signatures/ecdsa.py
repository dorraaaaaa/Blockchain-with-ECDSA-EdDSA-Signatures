"""
ECDSA from scratch sur secp256k1 (F4), nonce deterministe RFC 6979 (F6),
contre-mesure de malleabilite low-s (SEC2).

Interface alignee sur celle demandee pour tout le projet :
    generate_keypair(), sign(private_key, message), verify(public_key, message, signature)
"""

import hashlib
import secrets

try:
    from curves import secp256k1 as curve
    from fp import inverse
    from signatures.rfc6979 import generate_k
except ImportError:
    from src.curves import secp256k1 as curve
    from src.fp import inverse
    from src.signatures.rfc6979 import generate_k

N = curve.N
HASH = hashlib.sha256


def generate_keypair():
    d = secrets.randbelow(N - 1) + 1          # d dans [1, n-1]
    Q = curve.scalar_mult(d, curve.G)
    return d, Q


def _hash_message(message: bytes):
    h = HASH(message).digest()
    e = int.from_bytes(h, "big") % N
    return e, h


def sign(private_key: int, message: bytes, low_s: bool = True) -> tuple[int, int]:
    if not isinstance(private_key, int) or isinstance(private_key, bool) or not 1 <= private_key < N:
        raise ValueError("cle privee ECDSA hors limites")
    if not isinstance(message, bytes):
        raise TypeError("message doit etre des octets")
    if not isinstance(low_s, bool):
        raise TypeError("low_s doit etre un booleen")
    e, h_bytes = _hash_message(message)
    # generate_k est deterministe (meme cle + meme message -> toujours le meme k).
    # Si jamais r=0 ou s=0 (probabilite ~1/n, jamais observable en pratique),
    # rappeler generate_k a l'identique redonnerait exactement le meme k et
    # boucherait indefiniment. Garde-fou explicite plutot qu'un `while True`.
    for _ in range(10):
        k = generate_k(N, private_key, h_bytes, HASH)
        R = curve.scalar_mult(k, curve.G)
        r = R.x % N
        if r == 0:
            continue
        s = (inverse(k, N) * (e + r * private_key)) % N
        if s == 0:
            continue
        if low_s and s > N // 2:      # SEC2 : on force la racine "basse"
            s = N - s
        return r, s
    raise RuntimeError("r=0 ou s=0 de maniere repetee : evenement de probabilite negligeable")


def verify(public_key: curve.Point, message: bytes, signature: tuple[int, int], low_s: bool = True) -> bool:
    try:
        if not isinstance(message, bytes) or not isinstance(low_s, bool):
            return False
        if not isinstance(public_key, curve.Point):
            return False
        if public_key.is_infinity() or not curve.is_on_curve(public_key):
            return False
        if not isinstance(signature, tuple) or len(signature) != 2:
            return False
        r, s = signature
        if (not isinstance(r, int) or isinstance(r, bool)
                or not isinstance(s, int) or isinstance(s, bool)):
            return False
        if not (1 <= r <= N - 1 and 1 <= s <= N - 1):
            return False
        if low_s and s > N // 2:          # rejet des signatures "high-s" (SEC2)
            return False
        e, _ = _hash_message(message)
        w = inverse(s, N)
        u1 = (e * w) % N
        u2 = (r * w) % N
        X = curve.point_add(curve.scalar_mult(u1, curve.G),
                            curve.scalar_mult(u2, public_key))
        if X.is_infinity():
            return False
        return X.x % N == r
    except (AttributeError, TypeError, ValueError, OverflowError):
        return False
