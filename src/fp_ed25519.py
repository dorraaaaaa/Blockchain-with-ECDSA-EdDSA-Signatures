#=== when student 1 finishes i am gonna merge it in fp.py and delete this ====#

"""
Arithmétique dans F_p, pour le corps premier sous-jacent à Ed25519.

p = 2^255 - 19, le nombre premier officiel de Ed25519.
Toutes les fonctions acceptent un module p différent (par défaut celui
d'Ed25519) pour pouvoir être réutilisées ailleurs.
"""

P = 2**255 - 19


def add(a: int, b: int, p: int = P) -> int:
    """Addition modulaire : (a + b) mod p."""
    return (a + b) % p


def sub(a: int, b: int, p: int = P) -> int:
    """Soustraction modulaire : (a - b) mod p."""
    return (a - b) % p


def mul(a: int, b: int, p: int = P) -> int:
    """Multiplication modulaire : (a * b) mod p."""
    return (a * b) % p


def neg(a: int, p: int = P) -> int:
    """Négation modulaire : -a mod p."""
    return (-a) % p


def div(a: int, b: int, p: int = P) -> int:
    """Division modulaire : a / b = a * b^(-1) mod p."""
    return mul(a, inverse(b, p), p)


def square_and_multiply(base: int, exp: int, p: int = P) -> int:
    """
    Exponentiation modulaire par carré-multiplication (sans pow() natif).
    
    Algorithme : pour calculer base^exp mod p
    - Représenter exp en binaire
    - Pour chaque bit de exp (du moins significatif au plus significatif, droite à gauche) :
      * Si le bit est 1, multiplier le résultat par base
      * Carrer base pour passer au bit suivant
    
    Complexité : O(log exp) multiplications modulaires.
    """
    if exp < 0:
        raise ValueError("exposant négatif non supporté ici")
    result = 1
    base %= p
    while exp > 0:
        if exp & 1:  # Si le bit de poids faible est 1
            result = (result * base) % p
        base = (base * base) % p
        exp >>= 1  # Décalage à droite (division par 2)
    return result


def egcd(a: int, b: int):
    """
    Algorithme d'Euclide étendu.
    
    Renvoie (pgcd, u, v) tel que a*u + b*v = pgcd(a, b).
    
    Principe : on maintient l'invariant à chaque étape :
    - old_r = a * old_u + b * old_v
    - r = a * u + b * v
    
    À la fin, r = 0 donc old_r = pgcd(a, b) et on a la relation de Bézout.
    """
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
    """
    Inverse modulaire de a mod p, via l'algorithme d'Euclide étendu.
    
    Si pgcd(a, p) = 1, alors il existe u tel que a*u ≡ 1 (mod p).
    Euclide étendu nous donne a*u + p*v = 1, donc a*u ≡ 1 (mod p).
    
    Lève ZeroDivisionError si a ≡ 0 (mod p).
    Lève ValueError si pgcd(a, p) != 1 (a non inversible).
    """
    a %= p
    if a == 0:
        raise ZeroDivisionError("0 n'a pas d'inverse modulo p")
    g, u, _ = egcd(a, p)
    if g != 1:
        raise ValueError(f"pgcd(a, p) = {g} != 1 : a n'est pas inversible")
    return u % p


def inverse_fermat(a: int, p: int = P) -> int:
    """
    Inverse modulaire par le petit théorème de Fermat.
    
    Si p est premier et a non divisible par p, alors a^(p-1) ≡ 1 (mod p).
    Donc a^(p-2) ≡ a^(-1) (mod p).
    
    Lève ZeroDivisionError si a ≡ 0 (mod p).
    """
    a %= p
    if a == 0:
        raise ZeroDivisionError("0 n'a pas d'inverse modulo p")
    return square_and_multiply(a, p - 2, p)


def legendre(a: int, p: int = P) -> int:
    """
    Symbole de Legendre (a/p) via le critère d'Euler.
    
    Pour p premier impair :
    - (a/p) = a^((p-1)/2) mod p
    - Renvoie 1 si a est un carré modulo p (résidu quadratique)
    - Renvoie -1 (ou p-1 en mod p) si a n'est pas un carré
    - Renvoie 0 si a ≡ 0 (mod p)
    """
    a %= p
    if a == 0:
        return 0
    result = square_and_multiply(a, (p - 1) // 2, p)
    # Normaliser -1 en tant que p-1
    return result if result == 1 else -1


def sqrt(a: int, p: int = P) -> int:
    """
    Racine carrée modulaire de a mod p.
    
    Cas p ≡ 3 (mod 4) : formule directe r = a^((p+1)/4) mod p.
    Vérification : r^2 = a^((p+1)/2) = a * a^((p-1)/2) = a * 1 = a (si a est un carré).
    
    Cas p ≡ 1 (mod 4) : algorithme de Tonelli-Shanks.
    - On écrit p - 1 = Q * 2^S avec Q impair
    - On trouve un non-résidu quadratique z
    - On itère pour calculer la racine
    
    Note : retourne l'une des deux racines (r ou p-r). Les appelants nécessitant
    une parité spécifique doivent ajuster le résultat.
    
    Lève ValueError si a n'est pas un carré modulo p.
    """
    a %= p
    if a == 0:
        return 0
    
    # Vérifier que a est un carré
    if legendre(a, p) != 1:
        raise ValueError(f"{a} n'est pas un carré modulo {p}")
    
    # Cas p ≡ 3 (mod 4) : formule directe
    if p % 4 == 3:
        r = square_and_multiply(a, (p + 1) // 4, p)
        return r
    
    # Cas général : algorithme de Tonelli-Shanks pour p ≡ 1 (mod 4)
    # Écrire p - 1 = Q * 2^S avec Q impair
    Q = p - 1
    S = 0
    while Q % 2 == 0:
        Q //= 2
        S += 1
    
    # Trouver un non-résidu quadratique z
    z = 2
    while legendre(z, p) != -1:
        z += 1
    
    # Initialisation
    M = S
    c = square_and_multiply(z, Q, p)
    t = square_and_multiply(a, Q, p)
    R = square_and_multiply(a, (Q + 1) // 2, p)
    
    while True:
        if t == 0:
            return 0
        if t == 1:
            return R
        
        # Trouver le plus petit i tel que t^(2^i) = 1
        i = 1
        temp = (t * t) % p
        while temp != 1 and i < M:
            temp = (temp * temp) % p
            i += 1
        
        # Mise à jour
        b = square_and_multiply(c, 1 << (M - i - 1), p)  # c^(2^(M-i-1))
        M = i
        c = (b * b) % p
        t = (t * c) % p
        R = (R * b) % p


def sqrt_ratio(u: int, v: int, p: int = P) -> int:
    """
    Calcul de sqrt(u/v) mod p pour Ed25519 selon RFC 8032 section 5.1.3.
    
    Ed25519 utilise p = 2^255 - 19 ≡ 5 (mod 8).
    Pour ce cas spécial, on peut calculer sqrt(u/v) sans inversion explicite :
    
    Algorithme :
    1. Calculer x = u * v^3 * (u * v^7)^((p-5)/8) mod p
    2. Vérifier v * x^2 mod p :
       - Si v * x^2 ≡ u (mod p), retourner x
       - Si v * x^2 ≡ -u (mod p), retourner x * 2^((p-1)/4) mod p
       - Sinon, u/v n'est pas un carré, lever ValueError
    
    Note : 2^((p-1)/4) mod p est sqrt(-1) pour p ≡ 5 (mod 8).
    
    Lève ValueError si p ≢ 5 (mod 8) ou si u/v n'est pas un carré modulo p.
    """
    if p % 8 != 5:
        raise ValueError("sqrt_ratio requiert p ≡ 5 (mod 8)")
    
    u %= p
    v %= p
    
    # Cas particuliers
    if v == 0:
        raise ValueError("v ne peut pas être 0")
    if u == 0:
        return 0
    
    # Calculer x = u * v^3 * (u * v^7)^((p-5)/8) mod p
    v3 = mul(mul(v, v, p), v, p)  # v^3
    v7 = mul(mul(v3, v3, p), v, p)  # v^7
    uv7 = mul(u, v7, p)  # u * v^7
    
    exp = (p - 5) // 8
    power = square_and_multiply(uv7, exp, p)  # (u * v^7)^((p-5)/8)
    x = mul(mul(u, v3, p), power, p)  # u * v^3 * (u * v^7)^((p-5)/8)
    
    # Vérifier v * x^2
    vx2 = mul(v, mul(x, x, p), p)
    
    if vx2 == u % p:
        return x
    
    neg_u = neg(u, p)
    if vx2 == neg_u:
        # Retourner x * sqrt(-1) où sqrt(-1) = 2^((p-1)/4)
        sqrt_minus_one = square_and_multiply(2, (p - 1) // 4, p)
        return mul(x, sqrt_minus_one, p)
    
    raise ValueError(f"u/v n'est pas un carré modulo p")
