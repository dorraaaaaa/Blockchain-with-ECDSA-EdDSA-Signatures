"""
Arithmetique des points sur secp256k1 : courbe de Weierstrass
    y^2 = x^3 + a*x + b  (mod p),  avec a = 0, b = 7.

Parametres officiels (SEC 2 / Certicom) : p, l'ordre n du sous-groupe
engendre par G, et les coordonnees du point generateur G.
"""

try:
    from fp import add, sub, mul, inverse
except ImportError:
    from src.fp import add, sub, mul, inverse

P = 2**256 - 2**32 - 977  # = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

A = 0
B = 7

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


class Point:
    __slots__ = ("x", "y")

    def __init__(self, x, y):
        self.x = x
        self.y = y

    def is_infinity(self) -> bool:
        return self.x is None and self.y is None

    def __eq__(self, other):
        return isinstance(other, Point) and self.x == other.x and self.y == other.y

    def __neg__(self):
        if self.is_infinity():
            return self
        return Point(self.x, (-self.y) % P)

    def __repr__(self):
        if self.is_infinity():
            return "Point(infini)"
        return f"Point(0x{self.x:x}, 0x{self.y:x})"

    def to_compressed(self) -> bytes:
        """
        Forme compressee (convention PUBLIC_KEY du projet) : 1 octet de
        parite (0x02 si y pair, 0x03 si y impair) + x sur 32 octets big-endian.
        """
        if self.is_infinity():
            raise ValueError("le point a l'infini n'a pas de forme compressee")
        prefix = b"\x02" if self.y % 2 == 0 else b"\x03"
        return prefix + self.x.to_bytes(32, "big")

    @staticmethod
    def from_compressed(data: bytes) -> "Point":
        """Reconstruit un Point a partir de sa forme compressee (33 octets)."""
        if len(data) != 33:
            raise ValueError("forme compressee attendue sur 33 octets")
        prefix, x_bytes = data[0], data[1:]
        if prefix not in (2, 3):
            raise ValueError("prefixe invalide : attendu 0x02 ou 0x03")
        x = int.from_bytes(x_bytes, "big")
        if not (0 <= x < P):
            # x tient sur 32 octets mais doit rester un element canonique de F_p
            # (x < P) : sinon deux encodages differents (x et x+P) decriraient
            # le meme point sans etre consideres egaux par Point.__eq__.
            raise ValueError("x n'est pas un element canonique de F_p (x >= p)")
        rhs = (x**3 + A * x + B) % P
        # P % 4 == 3 pour secp256k1 : racine carree directe, pas besoin de Tonelli-Shanks
        y = pow(rhs, (P + 1) // 4, P)
        if (y * y) % P != rhs:
            raise ValueError("x ne correspond a aucun point de la courbe")
        if (y % 2 == 0) != (prefix == 2):
            y = P - y
        return Point(x, y)


INFINITY = Point(None, None)
G = Point(GX, GY)


def is_on_curve(pt: Point) -> bool:
    if pt.is_infinity():
        return True
    return (pt.y * pt.y - (pt.x**3 + A * pt.x + B)) % P == 0


def point_double(pt: Point) -> Point:
    if pt.is_infinity() or pt.y == 0:
        return INFINITY
    # lambda = (3x^2 + a) / (2y), ici a = 0
    lam = mul(mul(3, mul(pt.x, pt.x, P), P), inverse(mul(2, pt.y, P), P), P)
    x3 = sub(mul(lam, lam, P), mul(2, pt.x, P), P)
    y3 = sub(mul(lam, sub(pt.x, x3, P), P), pt.y, P)
    return Point(x3, y3)


def point_add(p1: Point, p2: Point) -> Point:
    if p1.is_infinity():
        return p2
    if p2.is_infinity():
        return p1
    if p1.x == p2.x:
        if (p1.y + p2.y) % P == 0:
            return INFINITY          # P + (-P) = point a l'infini
        return point_double(p1)      # p1 == p2
    lam = mul(sub(p2.y, p1.y, P), inverse(sub(p2.x, p1.x, P), P), P)
    x3 = sub(sub(mul(lam, lam, P), p1.x, P), p2.x, P)
    y3 = sub(mul(lam, sub(p1.x, x3, P), P), p1.y, P)
    return Point(x3, y3)


def scalar_mult(k: int, pt: Point) -> Point:
    """Multiplication scalaire k*pt par double-and-add (ecart binaire de k)."""
    k %= N
    if k == 0 or pt.is_infinity():
        return INFINITY
    result = INFINITY
    addend = pt
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        k >>= 1
    return result
