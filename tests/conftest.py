import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
# Ne pas ajouter src/signatures : cela masquerait la bibliotheque "ecdsa"
for p in (ROOT, SRC, SRC / "blockchain", SRC / "security", SRC / "ecdlp"):
    sys.path.insert(0, str(p))
