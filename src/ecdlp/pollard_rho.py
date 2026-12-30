"""H1 - Pollard Rho pour résoudre le problème du logarithme discret elliptique."""
import random


def rho(C, G, Q, seed=None):
    """
    Retrouve k tel que Q = k*G.

    Utilise trois partitions et la détection de cycle de Floyd.
    Retourne (k, steps).
    """
    n = C.n
    rng = random.Random(seed)

    def step(R, a, b):
        partition = R[0] % 3 if R is not None else 0

        if partition == 0:
            return C.add(R, G), (a + 1) % n, b
        elif partition == 1:
            return C.add(R, R), (2 * a) % n, (2 * b) % n
        else:
            return C.add(R, Q), a, (b + 1) % n

    steps = 0

    while True:
        a0 = rng.randrange(n)
        b0 = rng.randrange(n)

        X = C.add(C.mul(a0, G), C.mul(b0, Q))
        Y = X
        aX, bX = a0, b0
        aY, bY = a0, b0

        while True:
            X, aX, bX = step(X, aX, bX)
            Y, aY, bY = step(Y, aY, bY)
            Y, aY, bY = step(Y, aY, bY)
            steps += 3

            if X == Y:
                break

        db = (bX - bY) % n

        if db == 0:
            continue

        k = (aY - aX) * pow(db, -1, n) % n

        if C.mul(k, G) == Q:
            return k, steps


if __name__ == "__main__":
    from ecdlp.toy_curve import make_toy_curve, TOY_Q

    curve = make_toy_curve()
    k, steps = rho(curve, curve.G, TOY_Q, seed=1)

    print("Clé retrouvée :", k)
    print("Nombre de pas :", steps)
    print("Vérification :", curve.mul(k, curve.G) == TOY_Q)
