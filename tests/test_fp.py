import random

from fp import P, add, sub, mul, inverse, inverse_fermat, square_and_multiply


def test_add_sub_sont_inverses():
    for _ in range(50):
        a, b = random.randrange(P), random.randrange(P)
        assert sub(add(a, b), b) == a % P


def test_inverse_euclide_etendu():
    random.seed(0)
    for _ in range(200):
        a = random.randrange(1, P)
        assert mul(a, inverse(a)) == 1


def test_inverse_euclide_egale_fermat():
    random.seed(1)
    for _ in range(50):
        a = random.randrange(1, P)
        assert inverse(a) == inverse_fermat(a)


def test_inverse_de_zero_leve_une_erreur():
    try:
        inverse(0)
    except ZeroDivisionError:
        pass
    else:
        raise AssertionError("inverse(0) aurait du lever ZeroDivisionError")


def test_inverse_fermat_de_zero_leve_une_erreur():
    try:
        inverse_fermat(0)
    except ZeroDivisionError:
        pass
    else:
        raise AssertionError("inverse_fermat(0) aurait du lever ZeroDivisionError")


def test_square_and_multiply_coherent_avec_pow_natif():
    random.seed(2)
    for _ in range(50):
        base = random.randrange(P)
        exp = random.randrange(0, 2**256)
        assert square_and_multiply(base, exp) == pow(base, exp, P)
