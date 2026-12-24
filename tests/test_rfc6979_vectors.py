"""
F6 - Validation contre les vecteurs officiels.

RFC 6979 ne publie pas de vecteurs pour secp256k1 (seulement pour les
courbes NIST). On valide donc le moteur de generation de k (generate_k,
qui ne depend que de l'ordre du groupe, de la cle et du hash -- pas de
la courbe) contre les vecteurs officiels NIST P-256/SHA-256 de
l'annexe A.2.5 du RFC. La conformite sur secp256k1 est ensuite prouvee
dans test_ecdsa.py par comparaison directe avec python-ecdsa.
"""

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.signatures.rfc6979 import generate_k

Q_P256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
X_P256 = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721


def test_vecteur_officiel_sample():
    h1 = hashlib.sha256(b"sample").digest()
    k = generate_k(Q_P256, X_P256, h1, hashlib.sha256)
    assert k == 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60


def test_vecteur_officiel_test():
    h1 = hashlib.sha256(b"test").digest()
    k = generate_k(Q_P256, X_P256, h1, hashlib.sha256)
    assert k == 0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0
