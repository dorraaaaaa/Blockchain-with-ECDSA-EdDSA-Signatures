"""
Arithmetique des points sur secp256k1 : courbe de Weierstrass
    y^2 = x^3 + a*x + b  (mod p),  avec a = 0, b = 7.

Parametres officiels (SEC 2 / Certicom) : p, l'ordre n du sous-groupe
engendre par G, et les coordonnees du point generateur G.
"""

from fp import P, add, sub, mul, inverse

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
    lam = mul(mul(3, mul(pt.x, pt.x)), inverse(mul(2, pt.y)))
    x3 = sub(mul(lam, lam), mul(2, pt.x))
    y3 = sub(mul(lam, sub(pt.x, x3)), pt.y)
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
    lam = mul(sub(p2.y, p1.y), inverse(sub(p2.x, p1.x)))
    x3 = sub(sub(mul(lam, lam), p1.x), p2.x)
    y3 = sub(mul(lam, sub(p1.x, x3)), p1.y)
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
