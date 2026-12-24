"""
Arithmetique dans F_p, pour le corps premier sous-jacent a secp256k1.

p = 2^256 - 2^32 - 977, le nombre premier officiel de secp256k1.
Toutes les fonctions acceptent un module p different (par defaut celui
de secp256k1) pour pouvoir etre reutilisees ailleurs (ex. calculs
modulo l'ordre du groupe n, qui n'est pas premier au meme sens mais
reste un module valide pour ces operations).
"""

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def add(a: int, b: int, p: int = P) -> int:
    return (a + b) % p


def sub(a: int, b: int, p: int = P) -> int:
    return (a - b) % p


def mul(a: int, b: int, p: int = P) -> int:
    return (a * b) % p


def square_and_multiply(base: int, exp: int, p: int = P) -> int:
    """Exponentiation modulaire par carre-multiplication (sans pow() natif)."""
    if exp < 0:
        raise ValueError("exposant negatif non supporte ici")
    result = 1
    base %= p
    while exp > 0:
        if exp & 1:
            result = (result * base) % p
        base = (base * base) % p
        exp >>= 1
    return result


def egcd(a: int, b: int):
    """Euclide etendu : renvoie (pgcd, u, v) tel que a*u + b*v = pgcd(a, b)."""
    old_r, r = a, b
    old_u, u = 1, 0
    old_v, v = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_u, u = u, old_u - q * u
        old_v, v = v, old_v - q * v
    return old_r, old_u, old_v


def inverse(a: int, p: int = P) -> int:
    """Inverse modulaire de a mod p, via Euclide etendu."""
    a %= p
    if a == 0:
        raise ZeroDivisionError("0 n'a pas d'inverse modulo p")
    g, u, _ = egcd(a, p)
    if g != 1:
        raise ValueError(f"pgcd(a, p) = {g} != 1 : a n'est pas inversible")
    return u % p


def inverse_fermat(a: int, p: int = P) -> int:
    """Inverse modulaire par le petit theoreme de Fermat (p premier) : a^(p-2) mod p."""
    a %= p
    if a == 0:
        raise ZeroDivisionError("0 n'a pas d'inverse modulo p")
    return square_and_multiply(a, p - 2, p)
