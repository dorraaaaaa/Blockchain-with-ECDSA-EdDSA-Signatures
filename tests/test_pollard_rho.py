from ecdlp.toy_curve import make_toy_curve, TOY_Q
from ecdlp.pollard_rho import rho


def test_rho_retrouve_k_sur_la_courbe_commune():
    C = make_toy_curve()
    k, steps = rho(C, C.G, TOY_Q, seed=1)
    assert C.mul(k, C.G) == TOY_Q
    assert 0 < k < C.n
    assert steps > 0


def test_rho_independant_de_la_graine():
    C = make_toy_curve()
    ks = {rho(C, C.G, TOY_Q, seed=s)[0] for s in (1, 2, 3)}
    assert len(ks) == 1


def test_parametres_courbe_commune():
    C = make_toy_curve()
    assert C.is_on_curve(C.G)
    assert C.is_on_curve(TOY_Q)
    assert C.mul(C.n, C.G) is None
