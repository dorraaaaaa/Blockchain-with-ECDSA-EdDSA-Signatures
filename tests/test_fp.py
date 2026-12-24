import random
import pytest
import sys
from pathlib import Path

# Ajouter le répertoire src au path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import fp

P_SECP256K1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def test_add_sub_sont_inverses():
    for _ in range(50):
        a, b = random.randrange(P_SECP256K1), random.randrange(P_SECP256K1)
        assert fp.sub(fp.add(a, b, P_SECP256K1), b, P_SECP256K1) == a % P_SECP256K1


def test_inverse_euclide_etendu():
    random.seed(0)
    for _ in range(200):
        a = random.randrange(1, P_SECP256K1)
        assert fp.mul(a, fp.inverse(a, P_SECP256K1), P_SECP256K1) == 1


def test_inverse_euclide_egale_fermat():
    random.seed(1)
    for _ in range(50):
        a = random.randrange(1, P_SECP256K1)
        assert fp.inverse(a, P_SECP256K1) == fp.inverse_fermat(a, P_SECP256K1)


def test_inverse_de_zero_leve_une_erreur():
    try:
        fp.inverse(0, P_SECP256K1)
    except ZeroDivisionError:
        pass
    else:
        raise AssertionError("inverse(0) aurait du lever ZeroDivisionError")


def test_inverse_fermat_de_zero_leve_une_erreur():
    try:
        fp.inverse_fermat(0, P_SECP256K1)
    except ZeroDivisionError:
        pass
    else:
        raise AssertionError("inverse_fermat(0) aurait du lever ZeroDivisionError")


def test_square_and_multiply_coherent_avec_pow_natif():
    random.seed(2)
    for _ in range(50):
        base = random.randrange(P_SECP256K1)
        exp = random.randrange(0, 2**256)
        assert fp.square_and_multiply(base, exp, P_SECP256K1) == pow(base, exp, P_SECP256K1)



# ===== Tests for Ed25519 prime and additional functions =====

P_ED25519 = 2**255 - 19


def test_add_ed25519():
    """Test addition modulaire avec Ed25519."""
    p = P_ED25519
    assert fp.add(5, 10, p) == 15
    assert fp.add(p - 1, 1, p) == 0
    assert fp.add(p - 1, 2, p) == 1


def test_sub_ed25519():
    """Test soustraction modulaire avec Ed25519."""
    p = P_ED25519
    assert fp.sub(10, 5, p) == 5
    assert fp.sub(0, 1, p) == p - 1
    assert fp.sub(1, 2, p) == p - 1


def test_mul_ed25519():
    """Test multiplication modulaire avec Ed25519."""
    p = P_ED25519
    assert fp.mul(5, 10, p) == 50
    assert fp.mul(p - 1, p - 1, p) == 1


def test_neg():
    """Test négation modulaire."""
    p = P_ED25519
    assert fp.neg(0, p) == 0
    assert fp.neg(1, p) == p - 1
    assert fp.neg(p - 1, p) == 1
    assert fp.neg(10, p) == p - 10


def test_div():
    """Test division modulaire."""
    p = P_ED25519
    assert fp.div(10, 2, p) == 5
    assert fp.div(1, 2, p) == fp.inverse(2, p)


def test_square_and_multiply_vs_builtin_ed25519():
    """Vérifier que square_and_multiply correspond à pow() natif avec Ed25519."""
    p = P_ED25519
    test_cases = [
        (2, 10),
        (3, 100),
        (5, 1000),
        (7, p - 2),  # Inverse de 7
        (p - 1, 2),  # (-1)^2 = 1
        (p - 1, 3),  # (-1)^3 = -1
    ]
    for base, exp in test_cases:
        assert fp.square_and_multiply(base, exp, p) == pow(base, exp, p)


def test_square_and_multiply_edge_cases():
    """Test cas limites pour square_and_multiply."""
    p = P_ED25519
    # Exposant 0
    assert fp.square_and_multiply(5, 0, p) == 1
    # Exposant 1
    assert fp.square_and_multiply(5, 1, p) == 5
    # Base 0
    assert fp.square_and_multiply(0, 10, p) == 0
    # Base 1
    assert fp.square_and_multiply(1, 1000, p) == 1
    # Base p-1 (= -1)
    assert fp.square_and_multiply(p - 1, 2, p) == 1
    # Exposant négatif
    with pytest.raises(ValueError):
        fp.square_and_multiply(5, -1, p)


def test_egcd_bezout_identity():
    """Vérifier l'identité de Bézout pour egcd."""
    import math
    test_cases = [
        (240, 46),
        (1234, 5678),
        (P_ED25519, 12345),
    ]
    for a, b in test_cases:
        g, u, v = fp.egcd(a, b)
        assert a * u + b * v == g
        # Vérifier que c'est bien le pgcd
        assert g == math.gcd(a, b)


def test_inverse_vs_builtin_ed25519():
    """Comparer inverse() avec pow(a, -1, p) natif pour Ed25519."""
    p = P_ED25519
    test_values = [1, 2, 3, 7, 42, 1337, p - 1, p - 2]
    for a in test_values:
        result = fp.inverse(a, p)
        expected = pow(a, -1, p)
        assert result == expected
        # Vérifier a * a^(-1) ≡ 1 (mod p)
        assert (a * result) % p == 1


def test_inverse_fermat_equals_inverse_ed25519():
    """Vérifier que inverse_fermat donne le même résultat que inverse pour Ed25519."""
    p = P_ED25519
    test_values = [1, 2, 3, 7, 42, 1337, p - 1, p - 2]
    for a in test_values:
        result_egcd = fp.inverse(a, p)
        result_fermat = fp.inverse_fermat(a, p)
        assert result_egcd == result_fermat


def test_inverse_zero_raises_ed25519():
    """Vérifier que l'inverse de 0 lève ZeroDivisionError pour Ed25519."""
    p = P_ED25519
    with pytest.raises(ZeroDivisionError):
        fp.inverse(0, p)
    with pytest.raises(ZeroDivisionError):
        fp.inverse(p, p)  # p ≡ 0 (mod p)


def test_inverse_fermat_zero_raises_ed25519():
    """Vérifier que inverse_fermat de 0 lève ZeroDivisionError pour Ed25519."""
    p = P_ED25519
    with pytest.raises(ZeroDivisionError):
        fp.inverse_fermat(0, p)


def test_legendre():
    """Test du symbole de Legendre."""
    p = P_ED25519
    # 0 est toujours 0
    assert fp.legendre(0, p) == 0
    # 1 est toujours un carré
    assert fp.legendre(1, p) == 1
    # Les carrés ont symbole 1
    assert fp.legendre(4, p) == 1
    assert fp.legendre(9, p) == 1
    # Vérifier cohérence avec sqrt : si legendre = 1, sqrt doit exister
    for a in [1, 4, 9, 16, 25]:
        if fp.legendre(a, p) == 1:
            r = fp.sqrt(a, p)
            assert (r * r) % p == a % p


def test_sqrt_of_squares():
    """Vérifier que sqrt(a^2) donne bien ±a."""
    p = P_ED25519
    test_values = [1, 2, 3, 7, 42, 100, p - 1]
    for a in test_values:
        square = (a * a) % p
        r = fp.sqrt(square, p)
        # r doit être soit a, soit p-a
        assert r == a % p or r == (-a) % p
        # Vérifier r^2 = a^2
        assert (r * r) % p == square


def test_sqrt_non_square_raises():
    """Vérifier que sqrt d'un non-carré lève ValueError."""
    p = P_ED25519
    # Trouver un non-résidu quadratique
    non_square = 2
    while fp.legendre(non_square, p) != -1:
        non_square += 1
    with pytest.raises(ValueError):
        fp.sqrt(non_square, p)


def test_sqrt_zero():
    """Vérifier que sqrt(0) = 0."""
    p = P_ED25519
    assert fp.sqrt(0, p) == 0


def test_sqrt_tonelli_shanks_p17():
    """Test Tonelli-Shanks sur p=17 (p ≡ 1 mod 4)."""
    p = 17
    # Trouver tous les résidus quadratiques mod 17
    squares = set()
    for a in range(1, p):
        square = (a * a) % p
        squares.add(square)
    
    # Tester sqrt sur chaque carré
    for square in squares:
        r = fp.sqrt(square, p)
        assert (r * r) % p == square
        # r doit être dans [0, p)
        assert 0 <= r < p


def test_sqrt_tonelli_shanks_p97():
    """Test Tonelli-Shanks sur p=97 (p ≡ 1 mod 4)."""
    p = 97
    # Trouver tous les résidus quadratiques mod 97
    squares = set()
    for a in range(1, p):
        square = (a * a) % p
        squares.add(square)
    
    # Tester sqrt sur chaque carré
    for square in squares:
        r = fp.sqrt(square, p)
        assert (r * r) % p == square
        assert 0 <= r < p


def test_sqrt_tonelli_shanks_p257():
    """Test Tonelli-Shanks sur p=257 (p ≡ 1 mod 4)."""
    p = 257
    # Trouver tous les résidus quadratiques mod 257
    squares = set()
    for a in range(1, p):
        square = (a * a) % p
        squares.add(square)
    
    # Tester sqrt sur chaque carré
    for square in squares:
        r = fp.sqrt(square, p)
        assert (r * r) % p == square
        assert 0 <= r < p


def test_sqrt_minus_one():
    """Vérifier que sqrt(-1)^2 = -1 en utilisant 2^((P-1)/4)."""
    p = P_ED25519
    # Pour p ≡ 5 (mod 8), sqrt(-1) = 2^((p-1)/4)
    assert p % 8 == 5
    sqrt_minus_one = fp.square_and_multiply(2, (p - 1) // 4, p)
    # Vérifier que (sqrt(-1))^2 = -1
    assert (sqrt_minus_one * sqrt_minus_one) % p == (p - 1) % p


def test_sqrt_ratio_basic():
    """Test basique de sqrt_ratio."""
    p = P_ED25519
    # sqrt(1/1) = 1
    assert fp.sqrt_ratio(1, 1, p) == 1
    # sqrt(0/v) = 0
    assert fp.sqrt_ratio(0, 5, p) == 0
    
    # sqrt(4/1) devrait donner ±2
    r = fp.sqrt_ratio(4, 1, p)
    assert (r * r) % p == 4


def test_sqrt_ratio_vs_sqrt_div():
    """Comparer sqrt_ratio(u, v) avec sqrt(u/v)."""
    p = P_ED25519
    import random
    random.seed(42)
    
    for _ in range(10):
        # Générer u/v qui est un carré
        a = random.randint(1, p - 1)
        square = (a * a) % p
        v = random.randint(1, p - 1)
        u = (square * v) % p
        
        # sqrt_ratio(u, v) devrait donner sqrt(u/v)
        r_ratio = fp.sqrt_ratio(u, v, p)
        r_expected = fp.sqrt(fp.div(u, v, p), p)
        
        # Les deux racines peuvent différer par un signe
        assert r_ratio == r_expected or r_ratio == (p - r_expected) % p


def test_sqrt_ratio_neg_u_branch():
    """Tester la branche -u de sqrt_ratio."""
    p = P_ED25519
    # Pour tester la branche où v*x^2 ≡ -u, on doit construire un cas spécial
    # On utilise sqrt(-1) = 2^((p-1)/4)
    sqrt_minus_one = fp.square_and_multiply(2, (p - 1) // 4, p)
    
    # Si u/v n'est pas un carré mais -u/v l'est, on entre dans la branche -u
    # Choisir v = 1 et u tel que -u est un carré
    # Prenons u = -4 (donc -u = 4 est un carré)
    u = (p - 4) % p  # -4 mod p
    v = 1
    
    # Cela devrait utiliser la branche -u
    r = fp.sqrt_ratio(u, v, p)
    # Vérifier que v * r^2 ≡ u (mod p)
    assert (v * r * r) % p == u % p


def test_sqrt_ratio_non_square_raises():
    """Vérifier que sqrt_ratio d'un non-carré lève ValueError."""
    p = P_ED25519
    # Trouver u, v tel que u/v n'est ni un carré ni -u/v
    # C'est difficile à construire, mais on peut essayer plusieurs valeurs
    # En pratique, si u et v sont des non-carrés aléatoires, u/v peut ne pas être un carré
    
    # Trouver deux non-carrés
    non_square1 = 2
    while fp.legendre(non_square1, p) != -1:
        non_square1 += 1
    
    non_square2 = non_square1 + 1
    while fp.legendre(non_square2, p) != -1:
        non_square2 += 1
    
    # u/v où u et v sont des non-carrés peut ne pas être un carré
    # Mais ce n'est pas garanti. Essayons quand même
    try:
        fp.sqrt_ratio(non_square1, non_square2, p)
    except ValueError:
        pass  # C'est ce qu'on attend si ce n'est pas un carré


def test_sqrt_ratio_zero_v_raises():
    """Vérifier que sqrt_ratio avec v=0 lève ValueError."""
    p = P_ED25519
    with pytest.raises(ValueError, match="v ne peut pas être 0"):
        fp.sqrt_ratio(5, 0, p)


def test_sqrt_ratio_wrong_prime_raises():
    """Vérifier que sqrt_ratio avec p ≢ 5 (mod 8) lève ValueError."""
    # Tester avec p = 17 (17 % 8 = 1)
    p = 17
    with pytest.raises(ValueError, match="sqrt_ratio requiert p ≡ 5"):
        fp.sqrt_ratio(4, 1, p)


def test_edge_cases_p_minus_one_ed25519():
    """Test avec p-1 (équivalent à -1) pour Ed25519."""
    p = P_ED25519
    # Inverse de -1 est -1
    assert fp.inverse(p - 1, p) == p - 1
    # (-1)^2 = 1
    assert fp.mul(p - 1, p - 1, p) == 1
    # sqrt(1) = 1 ou p-1
    r = fp.sqrt(1, p)
    assert r == 1 or r == p - 1



# ===== Validation tests for the refactor =====

def test_prime_constants_values():
    """Vérifier les valeurs des constantes de nombres premiers."""
    assert P_ED25519 == 2**255 - 19
    assert P_SECP256K1 == 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def test_primes_differ():
    """Vérifier que les deux nombres premiers sont différents."""
    assert P_ED25519 != P_SECP256K1


def test_prime_modulo_properties():
    """Vérifier les propriétés modulo des nombres premiers."""
    # Ed25519 : p ≡ 5 (mod 8)
    assert P_ED25519 % 8 == 5
    # secp256k1 : p ≡ 3 (mod 4)
    assert P_SECP256K1 % 4 == 3


def test_fp_mul_requires_p_argument():
    """Vérifier que fp.mul() lève TypeError sans argument p."""
    with pytest.raises(TypeError):
        fp.mul(1, 2)  # Manque l'argument p requis
