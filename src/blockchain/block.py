"""B2 - Arbre de Merkle, blocs, chainage par hachage.

Le minage (PoW) et la validation complete (signatures) sont en B3/B4 (Etudiant 4) ;
header_hash() et Blockchain.validate_links() sont les points d'accroche.
Format d'en-tete (big-endian) :
  index(8) | prev_hash(32) | merkle(32) | timestamp(8) | difficulty(2) | nonce(8)
Le hash d'un bloc est SHA-256(SHA-256(en-tete)). `nonce` ici est le nonce de minage,
different de tx_nonce (transactions) et du k des signatures.
"""
import hashlib
from dataclasses import dataclass, field
from typing import List

try:
    from blockchain.transaction import BYTE_ORDER, Transaction
except ImportError:
    from src.blockchain.transaction import BYTE_ORDER, Transaction


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


# Separation de domaine : feuille = 0x00, noeud interne = 0x01 (evite la confusion feuille/noeud).
# Nombre impair : le dernier noeud est promu tel quel, PAS duplique -> [a,b,c] et [a,b,c,c]
# ont des racines differentes (evite la collision de Bitcoin, CVE-2012-2459).
def _next_level(level: List[bytes]) -> List[bytes]:
    nxt = [sha256(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level) - 1, 2)]
    if len(level) % 2:
        nxt.append(level[-1])
    return nxt


def merkle_root(leaves: List[bytes]) -> bytes:
    if not leaves:
        return sha256(b"")
    level = [sha256(b"\x00" + x) for x in leaves]
    while len(level) > 1:
        level = _next_level(level)
    return level[0]


def merkle_proof(leaves: List[bytes], index: int):
    """Preuve d'appartenance : liste de (hash_frere, frere_est_a_droite)."""
    if not 0 <= index < len(leaves):
        raise IndexError("feuille inexistante")
    level = [sha256(b"\x00" + x) for x in leaves]
    proof = []
    while len(level) > 1:
        if index % 2 == 0:
            if index + 1 < len(level):
                proof.append((level[index + 1], True))
        else:
            proof.append((level[index - 1], False))
        level, index = _next_level(level), index // 2
    return proof


def verify_merkle_proof(leaf: bytes, proof, root: bytes) -> bool:
    h = sha256(b"\x00" + leaf)
    for sib, right in proof:
        h = sha256(b"\x01" + h + sib) if right else sha256(b"\x01" + sib + h)
    return h == root


@dataclass
class Block:
    index: int
    prev_hash: bytes
    transactions: List[Transaction]
    timestamp: int
    difficulty: int = 0        # bits a zero en tete (utilise par B3)
    nonce: int = 0             # nonce de minage
    merkle: bytes = field(init=False)

    def __post_init__(self):
        if not isinstance(self.index, int) or isinstance(self.index, bool) or not 0 <= self.index < 2**64:
            raise ValueError("index hors limites")
        if not isinstance(self.timestamp, int) or isinstance(self.timestamp, bool) or not 0 <= self.timestamp < 2**64:
            raise ValueError("timestamp hors limites")
        if not isinstance(self.difficulty, int) or isinstance(self.difficulty, bool) or not 0 <= self.difficulty <= 256:
            raise ValueError("difficulte hors limites")
        if not isinstance(self.nonce, int) or isinstance(self.nonce, bool) or not 0 <= self.nonce < 2**64:
            raise ValueError("nonce hors limites")
        if not isinstance(self.prev_hash, bytes):
            raise TypeError("prev_hash doit etre des octets")
        if len(self.prev_hash) != 32:
            raise ValueError("prev_hash de 32 octets attendu")
        self.merkle = self.compute_merkle()

    def compute_merkle(self) -> bytes:
        return merkle_root([t.serialize() for t in self.transactions])

    def header_bytes(self) -> bytes:
        return (self.index.to_bytes(8, BYTE_ORDER) + self.prev_hash + self.merkle
                + self.timestamp.to_bytes(8, BYTE_ORDER)
                + self.difficulty.to_bytes(2, BYTE_ORDER)
                + self.nonce.to_bytes(8, BYTE_ORDER))

    def header_hash(self) -> bytes:
        return sha256(sha256(self.header_bytes()))


class Blockchain:
    def __init__(self, timestamp: int = 0):
        self.chain: List[Block] = [Block(0, b"\x00" * 32, [], timestamp)]   # genese

    def tip(self) -> Block:
        return self.chain[-1]

    def append(self, block: Block) -> None:
        if block.index != self.tip().index + 1 or block.prev_hash != self.tip().header_hash():
            raise ValueError("bloc non chainable")
        self.chain.append(block)

    def validate_links(self) -> bool:
        """Chainage + coherence de la racine de Merkle (PoW et signatures : B3/B4)."""
        for i, b in enumerate(self.chain):
            if b.merkle != b.compute_merkle():
                return False
            if i and (b.prev_hash != self.chain[i - 1].header_hash() or b.index != i):
                return False
        return True
