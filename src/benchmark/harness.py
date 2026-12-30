"""E1 - Harnais de benchmark reutilisable (l'Etudiant 4 s'en sert pour E2).

Usage : r = bench("ed25519 sign", fn, setup=prepare, repeat=15, number=20)
 - warm-up, plusieurs repetitions, time.perf_counter_ns, stats (mediane, moyenne, ecart-type, min).
 - la mediane est la valeur de reference (robuste aux pics de l'OS).
 - setup() (optionnel) est appele avant chaque repetition, HORS mesure : utile pour
   preparer un etat neuf (avec number=1 pour mesurer une operation qui consomme cet etat).
"""
import csv
import gc
import json
import statistics
import time
from dataclasses import asdict, dataclass, fields
from typing import Callable, List, Optional


@dataclass
class Result:
    name: str
    median_us: float
    mean_us: float
    stdev_us: float
    min_us: float
    ops_per_s: float
    repeat: int
    number: int


def bench(name: str, fn: Callable[[], object], repeat: int = 15, number: int = 20,
          warmup: int = 3, setup: Optional[Callable[[], object]] = None) -> Result:
    if repeat < 1 or number < 1 or warmup < 0:
        raise ValueError("repeat >= 1, number >= 1, warmup >= 0 attendus")
    for _ in range(warmup):
        if setup: setup()
        fn()
    samples = []
    gc_was = gc.isenabled()
    gc.disable()                                    # evite les pauses du GC dans la mesure
    try:
        for _ in range(repeat):
            if setup: setup()
            t0 = time.perf_counter_ns()
            for _ in range(number):
                fn()
            samples.append((time.perf_counter_ns() - t0) / number / 1e3)   # us / appel
    finally:
        if gc_was:
            gc.enable()
    med = statistics.median(samples)
    ops = 1e6 / med if med > 0 else float("inf")
    return Result(name, med, statistics.fmean(samples),
                  statistics.stdev(samples) if len(samples) > 1 else 0.0,
                  min(samples), ops, repeat, number)


def to_table(results: List[Result]) -> str:
    if not results:
        return "(aucun resultat)"
    w = max(len(r.name) for r in results)
    lines = [f"{'test'.ljust(w)} | mediane us | ecart-type |    ops/s"]
    lines += [f"{r.name.ljust(w)} | {r.median_us:10.1f} | {r.stdev_us:10.1f} | {r.ops_per_s:9.0f}"
              for r in results]
    return "\n".join(lines)


def save(results: List[Result], path_prefix: str) -> None:
    """Ecrit path_prefix.json et path_prefix.csv (valable meme pour une liste vide)."""
    with open(path_prefix + ".json", "w", encoding="utf-8") as f:
        json.dump([asdict(r) for r in results], f, indent=2)
    with open(path_prefix + ".csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=[x.name for x in fields(Result)])
        w.writeheader()
        for r in results:
            w.writerow(asdict(r))


if __name__ == "__main__":
    import hashlib
    try:
        from src.blockchain.block import merkle_root
    except ImportError:
        from blockchain.block import merkle_root
    data = b"m" * 100
    leaves = [bytes([i % 256]) * 100 for i in range(500)]
    print(to_table([
        bench("sha256 (100 o)", lambda: hashlib.sha256(data).digest()),
        bench("merkle_root (500 feuilles)", lambda: merkle_root(leaves), repeat=5, number=2),
    ]))
