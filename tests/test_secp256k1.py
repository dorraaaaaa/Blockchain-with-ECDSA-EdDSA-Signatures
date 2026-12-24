import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.curves import secp256k1 as curve


def test_generateur_sur_la_courbe():
    assert curve.is_on_curve(curve.G)


def test_ordre_du_generateur():
    assert curve.scalar_mult(curve.N, curve.G).is_infinity()


def test_point_a_linfini_est_neutre():
    assert curve.point_add(curve.G, curve.INFINITY) == curve.G
    assert curve.point_add(curve.INFINITY, curve.G) == curve.G


def test_addition_coherente_avec_doublement():
    deux_g = curve.point_double(curve.G)
    assert deux_g == curve.scalar_mult(2, curve.G)
    trois_g = curve.point_add(deux_g, curve.G)
    assert trois_g == curve.scalar_mult(3, curve.G)


def test_point_plus_son_oppose_est_infini():
    assert curve.point_add(curve.G, -curve.G).is_infinity()


def test_valeurs_connues_2g_3g():
    # Valeurs de reference publiques pour secp256k1 (2G et 3G).
    deux_g = curve.scalar_mult(2, curve.G)
    trois_g = curve.scalar_mult(3, curve.G)
    assert deux_g.x == 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5
    assert trois_g.x == 0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9


def test_compression_roundtrip_sur_plusieurs_points():
    for k in (1, 2, 3, 12345, curve.N - 1):
        pt = curve.scalar_mult(k, curve.G)
        comp = pt.to_compressed()
        assert len(comp) == 33
        assert comp[0] in (2, 3)
        assert curve.Point.from_compressed(comp) == pt


def test_compression_couvre_les_deux_parites():
    parites = {pt.y % 2 for pt in (curve.scalar_mult(k, curve.G) for k in range(1, 30))}
    assert parites == {0, 1}  # confirme qu'on rencontre bien y pair ET y impair


def test_decompression_rejette_prefixe_invalide():
    import pytest
    with pytest.raises(ValueError):
        curve.Point.from_compressed(b"\x04" + curve.G.x.to_bytes(32, "big"))


def test_decompression_rejette_x_hors_courbe():
    import pytest
    with pytest.raises(ValueError):
        curve.Point.from_compressed(b"\x02" + (0).to_bytes(32, "big"))


def test_compression_rejette_le_point_a_linfini():
    import pytest
    with pytest.raises(ValueError):
        curve.INFINITY.to_compressed()
