import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
for d in ("", "curves", "signatures", "security", "blockchain", "ecdlp", "benchmark"):
    sys.path.insert(0, str(SRC / d))
