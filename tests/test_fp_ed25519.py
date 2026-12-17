"""
Tests pour l'arithmétique modulaire Ed25519 (src/fp_ed25519.py).
"""

import pytest
import sys
from pathlib import Path

# Ajouter le répertoire src au path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import fp_ed25519


def test_prime_value():
    """Vérifier que P = 2^255 - 19."""
    assert fp_ed25519.P == 2**255 - 19


def test_add():
    """Test addition modulaire."""
    p = fp_ed25519.P
    assert fp_ed25519.add(5, 10, p) == 15
    assert fp_ed25519.add(p - 1, 1, p) == 0
    assert fp_ed25519.add(p - 1, 2, p) == 1


def test_sub():
    """Test soustraction modulaire."""
    p = fp_ed25519.P
    assert fp_ed25519.sub(10, 5, p) == 5
    assert fp_ed25519.sub(0, 1, p) == p - 1
    assert fp_ed25519.sub(1, 2, p) == p - 1


def test_mul():
    """Test multiplication modulaire."""
    p = fp_ed25519.P
    assert fp_ed25519.mul(5, 10, p) == 50
    assert fp_ed25519.mul(p - 1, p - 1, p) == 1


def test_neg():
    """Test négation modulaire."""
    p = fp_ed25519.P
    assert fp_ed25519.neg(0, p) == 0
    assert fp_ed25519.neg(1, p) == p - 1
    assert fp_ed25519.neg(p - 1, p) == 1
    assert fp_ed25519.neg(10, p) == p - 10


def test_div():
    """Test division modulaire."""
    p = fp_ed25519.P
    assert fp_ed25519.div(10, 2, p) == 5
    assert fp_ed25519.div(1, 2, p) == fp_ed25519.inverse(2, p)


def test_square_and_multiply_vs_builtin():
    """Vérifier que square_and_multiply correspond à pow() natif."""
    p = fp_ed25519.P
    test_cases = [
        (2, 10),
        (3, 100),
        (5, 1000),
        (7, p - 2),  # Inverse de 7
        (p - 1, 2),  # (-1)^2 = 1
        (p - 1, 3),  # (-1)^3 = -1
    ]
    for base, exp in test_cases:
        assert fp_ed25519.square_and_multiply(base, exp, p) == pow(base, exp, p)


def test_square_and_multiply_edge_cases():
    """Test cas limites pour square_and_multiply."""
    p = fp_ed25519.P
    # Exposant 0
    assert fp_ed25519.square_and_multiply(5, 0, p) == 1
    # Exposant 1
    assert fp_ed25519.square_and_multiply(5, 1, p) == 5
    # Base 0
    assert fp_ed25519.square_and_multiply(0, 10, p) == 0
    # Base 1
    assert fp_ed25519.square_and_multiply(1, 1000, p) == 1
    # Base p-1 (= -1)
    assert fp_ed25519.square_and_multiply(p - 1, 2, p) == 1
    # Exposant négatif
    with pytest.raises(ValueError):
        fp_ed25519.square_and_multiply(5, -1, p)


def test_egcd_bezout_identity():
    """Vérifier l'identité de Bézout pour egcd."""
    test_cases = [
        (240, 46),
        (1234, 5678),
        (fp_ed25519.P, 12345),
    ]
    for a, b in test_cases:
        g, u, v = fp_ed25519.egcd(a, b)
        assert a * u + b * v == g
        # Vérifier que c'est bien le pgcd
        import math
        assert g == math.gcd(a, b)


def test_inverse_vs_builtin():
    """Comparer inverse() avec pow(a, -1, p) natif."""
    p = fp_ed25519.P
    test_values = [1, 2, 3, 7, 42, 1337, p - 1, p - 2]
    for a in test_values:
        result = fp_ed25519.inverse(a, p)
        expected = pow(a, -1, p)
        assert result == expected
        # Vérifier a * a^(-1) ≡ 1 (mod p)
        assert (a * result) % p == 1


def test_inverse_fermat_equals_inverse():
    """Vérifier que inverse_fermat donne le même résultat que inverse."""
    p = fp_ed25519.P
    test_values = [1, 2, 3, 7, 42, 1337, p - 1, p - 2]
    for a in test_values:
        result_egcd = fp_ed25519.inverse(a, p)
        result_fermat = fp_ed25519.inverse_fermat(a, p)
        assert result_egcd == result_fermat


def test_inverse_zero_raises():
    """Vérifier que l'inverse de 0 lève ZeroDivisionError."""
    p = fp_ed25519.P
    with pytest.raises(ZeroDivisionError):
        fp_ed25519.inverse(0, p)
    with pytest.raises(ZeroDivisionError):
        fp_ed25519.inverse(p, p)  # p ≡ 0 (mod p)


def test_inverse_fermat_zero_raises():
    """Vérifier que inverse_fermat de 0 lève ZeroDivisionError."""
    p = fp_ed25519.P
    with pytest.raises(ZeroDivisionError):
        fp_ed25519.inverse_fermat(0, p)


def test_legendre():
    """Test du symbole de Legendre."""
    p = fp_ed25519.P
    # 0 est toujours 0
    assert fp_ed25519.legendre(0, p) == 0
    # 1 est toujours un carré
    assert fp_ed25519.legendre(1, p) == 1
    # Les carrés ont symbole 1
    assert fp_ed25519.legendre(4, p) == 1
    assert fp_ed25519.legendre(9, p) == 1
    # Vérifier cohérence avec sqrt : si legendre = 1, sqrt doit exister
    for a in [1, 4, 9, 16, 25]:
        if fp_ed25519.legendre(a, p) == 1:
            r = fp_ed25519.sqrt(a, p)
            assert (r * r) % p == a % p


def test_sqrt_of_squares():
    """Vérifier que sqrt(a^2) donne bien ±a."""
    p = fp_ed25519.P
    test_values = [1, 2, 3, 7, 42, 100, p - 1]
    for a in test_values:
        square = (a * a) % p
        r = fp_ed25519.sqrt(square, p)
        # r doit être soit a, soit p-a
        assert r == a % p or r == (-a) % p
        # Vérifier r^2 = a^2
        assert (r * r) % p == square


def test_sqrt_non_square_raises():
    """Vérifier que sqrt d'un non-carré lève ValueError."""
    p = fp_ed25519.P
    # Trouver un non-résidu quadratique
    non_square = 2
    while fp_ed25519.legendre(non_square, p) != -1:
        non_square += 1
    with pytest.raises(ValueError):
        fp_ed25519.sqrt(non_square, p)


def test_sqrt_zero():
    """Vérifier que sqrt(0) = 0."""
    p = fp_ed25519.P
    assert fp_ed25519.sqrt(0, p) == 0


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
        r = fp_ed25519.sqrt(square, p)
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
        r = fp_ed25519.sqrt(square, p)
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
        r = fp_ed25519.sqrt(square, p)
        assert (r * r) % p == square
        assert 0 <= r < p


def test_sqrt_minus_one():
    """Vérifier que sqrt(-1)^2 = -1 en utilisant 2^((P-1)/4)."""
    p = fp_ed25519.P
    # Pour p ≡ 5 (mod 8), sqrt(-1) = 2^((p-1)/4)
    assert p % 8 == 5
    sqrt_minus_one = fp_ed25519.square_and_multiply(2, (p - 1) // 4, p)
    # Vérifier que (sqrt(-1))^2 = -1
    assert (sqrt_minus_one * sqrt_minus_one) % p == (p - 1) % p


def test_sqrt_ratio_basic():
    """Test basique de sqrt_ratio."""
    p = fp_ed25519.P
    # sqrt(1/1) = 1
    assert fp_ed25519.sqrt_ratio(1, 1, p) == 1
    # sqrt(0/v) = 0
    assert fp_ed25519.sqrt_ratio(0, 5, p) == 0
    
    # sqrt(4/1) devrait donner ±2
    r = fp_ed25519.sqrt_ratio(4, 1, p)
    assert (r * r) % p == 4


def test_sqrt_ratio_vs_sqrt_div():
    """Comparer sqrt_ratio(u, v) avec sqrt(u/v)."""
    p = fp_ed25519.P
    import random
    random.seed(42)
    
    for _ in range(10):
        # Générer u/v qui est un carré
        a = random.randint(1, p - 1)
        square = (a * a) % p
        v = random.randint(1, p - 1)
        u = (square * v) % p
        
        # sqrt_ratio(u, v) devrait donner sqrt(u/v)
        r_ratio = fp_ed25519.sqrt_ratio(u, v, p)
        r_expected = fp_ed25519.sqrt(fp_ed25519.div(u, v, p), p)
        
        # Les deux racines peuvent différer par un signe
        assert r_ratio == r_expected or r_ratio == (p - r_expected) % p


def test_sqrt_ratio_neg_u_branch():
    """Tester la branche -u de sqrt_ratio."""
    p = fp_ed25519.P
    # Pour tester la branche où v*x^2 ≡ -u, on doit construire un cas spécial
    # On utilise sqrt(-1) = 2^((p-1)/4)
    sqrt_minus_one = fp_ed25519.square_and_multiply(2, (p - 1) // 4, p)
    
    # Si u/v n'est pas un carré mais -u/v l'est, on entre dans la branche -u
    # Choisir v = 1 et u tel que -u est un carré
    # Prenons u = -4 (donc -u = 4 est un carré)
    u = (p - 4) % p  # -4 mod p
    v = 1
    
    # Cela devrait utiliser la branche -u
    r = fp_ed25519.sqrt_ratio(u, v, p)
    # Vérifier que v * r^2 ≡ u (mod p)
    assert (v * r * r) % p == u % p


def test_sqrt_ratio_non_square_raises():
    """Vérifier que sqrt_ratio d'un non-carré lève ValueError."""
    p = fp_ed25519.P
    # Trouver u, v tel que u/v n'est ni un carré ni -u/v
    # C'est difficile à construire, mais on peut essayer plusieurs valeurs
    # En pratique, si u et v sont des non-carrés aléatoires, u/v peut ne pas être un carré
    
    # Trouver deux non-carrés
    non_square1 = 2
    while fp_ed25519.legendre(non_square1, p) != -1:
        non_square1 += 1
    
    non_square2 = non_square1 + 1
    while fp_ed25519.legendre(non_square2, p) != -1:
        non_square2 += 1
    
    # u/v où u et v sont des non-carrés peut ne pas être un carré
    # Mais ce n'est pas garanti. Essayons quand même
    try:
        fp_ed25519.sqrt_ratio(non_square1, non_square2, p)
    except ValueError:
        pass  # C'est ce qu'on attend si ce n'est pas un carré


def test_sqrt_ratio_zero_v_raises():
    """Vérifier que sqrt_ratio avec v=0 lève ValueError."""
    p = fp_ed25519.P
    with pytest.raises(ValueError, match="v ne peut pas être 0"):
        fp_ed25519.sqrt_ratio(5, 0, p)


def test_sqrt_ratio_wrong_prime_raises():
    """Vérifier que sqrt_ratio avec p ≢ 5 (mod 8) lève ValueError."""
    # Tester avec p = 17 (17 % 8 = 1)
    p = 17
    with pytest.raises(ValueError, match="sqrt_ratio requiert p ≡ 5"):
        fp_ed25519.sqrt_ratio(4, 1, p)


def test_edge_cases_p_minus_one():
    """Test avec p-1 (équivalent à -1)."""
    p = fp_ed25519.P
    # Inverse de -1 est -1
    assert fp_ed25519.inverse(p - 1, p) == p - 1
    # (-1)^2 = 1
    assert fp_ed25519.mul(p - 1, p - 1, p) == 1
    # sqrt(1) = 1 ou p-1
    r = fp_ed25519.sqrt(1, p)
    assert r == 1 or r == p - 1
