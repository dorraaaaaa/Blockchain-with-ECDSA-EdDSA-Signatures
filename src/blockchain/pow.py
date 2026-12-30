"""B3 : Proof of Work et validation complete de la chaine (sur block.py, B2).

La difficulte (block.difficulty) est un nombre de BITS a zero en tete du hash.
"""
try:
    from blockchain.block import Block, Blockchain
    from replay_attack import NonceRegistry
except ImportError:
    from src.blockchain.block import Block, Blockchain
    from src.security.replay_attack import NonceRegistry


def meets_target(block: Block) -> bool:
    if not isinstance(block.difficulty, int) or not 0 <= block.difficulty <= 256:
        raise ValueError("difficulte hors limites")
    return int.from_bytes(block.header_hash(), "big") < (1 << (256 - block.difficulty))

def mine(block: Block) -> Block:
    block.nonce = 0
    while block.nonce < 2**64 and not meets_target(block):
        block.nonce += 1
    if block.nonce >= 2**64:
        raise RuntimeError("espace de nonce de minage epuise")
    return block


def validate_chain(bc: Blockchain, min_difficulty: int, verify_tx) -> bool:
    """Chainage, Merkle, PoW, signatures et anti-rejeu (la genese est exemptee du PoW)."""
    genesis = bc.chain[0]
    if genesis.index != 0 or genesis.prev_hash != b"\x00" * 32 or genesis.transactions:
        return False
    try:
        if not bc.validate_links():
            return False
        registry = NonceRegistry()
        for block in bc.chain[1:]:
            if block.difficulty < min_difficulty or not meets_target(block):
                return False
            for tx in block.transactions:
                if not verify_tx(tx) or not registry.accept(tx):
                    return False
    except (ValueError, OverflowError):   # champs mal formes
        return False
    return True
