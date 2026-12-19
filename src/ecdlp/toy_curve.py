"""Courbe elliptique jouet commune H1/H2."""
from dataclasses import dataclass

TOY_P = 1000003
TOY_A = 0
TOY_B = 7
TOY_N = 999007
TOY_GX = 2
TOY_GY = 579196
TOY_G = (TOY_GX, TOY_GY)
TOY_Q_X = 564371
TOY_Q_Y = 979953
TOY_Q = (TOY_Q_X, TOY_Q_Y)


@dataclass
class Curve:
    p: int
    a: int
    b: int
    G: tuple
    n: int

    def is_on_curve(self, P):
        if P is None:
            return True
        x, y = P
        return (y * y - (x**3 + self.a*x + self.b)) % self.p == 0

    def neg(self, P):
        return None if P is None else (P[0], (-P[1]) % self.p)

    def add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P

        x1, y1 = P
        x2, y2 = Q

        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None

        if P == Q:
            lam = (3*x1*x1 + self.a) * pow(2*y1, -1, self.p)
        else:
            lam = (y2-y1) * pow(x2-x1, -1, self.p)

        lam %= self.p
        x3 = (lam*lam - x1 - x2) % self.p
        y3 = (lam*(x1-x3) - y1) % self.p
        return x3, y3

    def mul(self, k, P):
        if k < 0:
            return self.mul(-k, self.neg(P))
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R


def make_toy_curve():
    return Curve(TOY_P, TOY_A, TOY_B, TOY_G, TOY_N)

