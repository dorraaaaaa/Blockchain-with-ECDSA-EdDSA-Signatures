"""H3 : BSGS (H2) contre Pollard rho (H1) sur des courbes y^2 = x^3 + 7 d'ordre premier."""
import csv, statistics, sys, time, tracemalloc
from math import isqrt
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ecdlp.bsgs import bsgs
from ecdlp.pollard_rho import rho
from ecdlp.toy_curve import Curve


def is_prime(n):
    return n > 1 and all(n % d for d in range(2, isqrt(n) + 1))


def find_curve(start):
    """Premier p >= start tel que la courbe ait un ordre premier n != p."""
    p = start
    while True:
        p += 1
        if p % 3 != 1 or not is_prime(p):
            continue
        for x in range(1, 100):
            rhs = (x**3 + 7) % p
            y = next((v for v in _sqrt(rhs, p)), None)
            if y is not None:
                break
        C = Curve(p, 0, 7, (x, y), 0)
        lo, hi = p + 1 - 2 * isqrt(p) - 2, p + 1 + 2 * isqrt(p) + 2
        # p = a^2 + 3 b^2 donne les six ordres possibles
        for b in range(1, isqrt(p // 3) + 1):
            a = isqrt(p - 3 * b * b)
            if a * a + 3 * b * b == p:
                break
        for t in (2*a, -2*a, a+3*b, -(a+3*b), a-3*b, -(a-3*b)):
            n = p + 1 - t
            if lo <= n <= hi and n != p and is_prime(n) and C.mul(n, C.G) is None:
                C.n = n
                return C


def _sqrt(a, p):
    """Racine carree modulo p (Tonelli-Shanks)."""
    if pow(a, (p - 1) // 2, p) != 1:
        return
    q, s = p - 1, 0
    while q % 2 == 0:
        q, s = q // 2, s + 1
    z = next(z for z in range(2, p) if pow(z, (p - 1) // 2, p) == p - 1)
    m, c, t, r = s, pow(z, q, p), pow(a, q, p), pow(a, (q + 1) // 2, p)
    while t != 1:
        i, u = 0, t
        while u != 1:
            u, i = u * u % p, i + 1
        g = pow(c, 1 << (m - i - 1), p)
        m, c, t, r = i, g * g % p, t * g * g % p, r * g % p
    yield r


def measure(fn):
    t0 = time.perf_counter()
    out = fn()
    elapsed = time.perf_counter() - t0
    tracemalloc.start()
    fn()
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return out, elapsed, peak


rows = []
for size in (10**4, 10**5, 10**6, 10**7, 10**8):
    C = find_curve(size)
    res = {"bsgs": [], "rho": []}
    for i in range(1, 8):
        k = (i * 2654435761) % (C.n - 1) + 1
        Q = C.mul(k, C.G)
        got, t, mem = measure(lambda: bsgs(C.G, Q, C.n, C.p))
        assert got == k
        res["bsgs"].append((t, mem))
        got, t, mem = measure(lambda: rho(C, C.G, Q, seed=i)[0])
        assert got == k
        res["rho"].append((t, mem))
    for algo, v in res.items():
        rows.append((C.p, C.n, algo, round(statistics.median(x[0] for x in v) * 1000, 2),
                     round(statistics.median(x[1] for x in v) / 1024, 1)))
with open(ROOT / "benchmarks/results/h3.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["p", "n", "algorithme", "temps_median_ms", "memoire_max_Kio"])
    w.writerows(rows)
for r in rows:
    print(*r, sep=" | ")
