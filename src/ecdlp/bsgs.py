"""H2 : Baby-Step Giant-Step. Temps O(sqrt(n)), memoire O(sqrt(n)).

On ecrit k = i*m + j avec m = ceil(sqrt(n)), donc Q - i*(mG) = jG.
Le point a l'infini est represente par None, un point par (x, y).
"""
from math import isqrt

# Courbe jouet commune avec Pollard rho (H1)
from ecdlp.toy_curve import TOY_P, TOY_N, TOY_G, TOY_Q


def add(P, Q, p=TOY_P):
    """Addition de points (coefficient a = 0)."""
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0]:
        if (P[1] + Q[1]) % p == 0:
            return None
        lam = 3 * P[0] * P[0] * pow(2 * P[1], -1, p) % p
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (lam * lam - P[0] - Q[0]) % p
    return x, (lam * (P[0] - x) - P[1]) % p


def mul(k, P, p=TOY_P):
    R = None
    while k:
        if k & 1:
            R = add(R, P, p)
        P = add(P, P, p)
        k >>= 1
    return R


def bsgs(G=TOY_G, Q=TOY_Q, n=TOY_N, p=TOY_P):
    """Retourne k dans [0, n) tel que kG = Q, ou None."""
    m = isqrt(n - 1) + 1
    table = {}
    R = None
    for j in range(m):                  # baby steps : jG
        table.setdefault(R, j)
        R = add(R, G, p)
    step = None if R is None else (R[0], -R[1] % p)   # -mG
    R = Q
    for i in range(m):                  # giant steps : Q - i*mG
        if R in table:
            return (i * m + table[R]) % n
        R = add(R, step, p)
    return None


if __name__ == "__main__":
    import time
    start = time.perf_counter()
    k = bsgs()
    print(f"k = {k}, temps = {time.perf_counter() - start:.4f} s")
    assert mul(k, TOY_G) == TOY_Q
