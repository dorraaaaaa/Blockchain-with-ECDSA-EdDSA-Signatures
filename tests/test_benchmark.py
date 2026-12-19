import csv
import json

import pytest

from benchmark.harness import Result, bench, save, to_table


def test_bench_compte_les_appels_et_calcule_des_stats():
    calls = {"fn": 0, "setup": 0}

    def fn():
        calls["fn"] += 1

    def setup():
        calls["setup"] += 1

    r = bench("x", fn, repeat=4, number=5, warmup=2, setup=setup)
    assert calls["fn"] == 2 + 4 * 5
    assert calls["setup"] == 2 + 4
    assert isinstance(r, Result)
    assert r.min_us <= r.median_us
    assert r.repeat == 4 and r.number == 5 and r.ops_per_s > 0


def test_une_seule_repetition_donne_un_ecart_type_nul():
    assert bench("x", lambda: None, repeat=1, number=1, warmup=0).stdev_us == 0.0


@pytest.mark.parametrize("kw", [{"repeat": 0}, {"number": 0}, {"warmup": -1}])
def test_parametres_invalides(kw):
    with pytest.raises(ValueError):
        bench("x", lambda: None, **kw)


def test_to_table_liste_vide_et_non_vide():
    assert to_table([]) == "(aucun resultat)"
    r = bench("sha", lambda: None, repeat=2, number=2, warmup=0)
    assert "sha" in to_table([r])


def test_save_ecrit_json_et_csv_meme_vide(tmp_path):
    r = bench("sha", lambda: None, repeat=2, number=2, warmup=0)
    save([r], str(tmp_path / "res"))
    assert json.load(open(tmp_path / "res.json"))[0]["name"] == "sha"
    assert list(csv.DictReader(open(tmp_path / "res.csv")))[0]["name"] == "sha"
    save([], str(tmp_path / "vide"))
    assert json.load(open(tmp_path / "vide.json")) == []
    assert open(tmp_path / "vide.csv").readline().startswith("name,")
