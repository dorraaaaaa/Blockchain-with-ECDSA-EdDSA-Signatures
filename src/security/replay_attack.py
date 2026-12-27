"""SEC7 : attaque par rejeu et protection par nonce sequentiel par compte."""


class NonceRegistry:
    def __init__(self):
        self._next = {}

    def expected(self, sender: bytes) -> int:
        return self._next.get(sender, 0)

    def accept(self, tx) -> bool:
        """Accepte la transaction seulement si son nonce est celui attendu.

        A appeler APRES la verification de la signature.
        """
        if tx.tx_nonce != self.expected(tx.sender):
            return False
        self._next[tx.sender] = tx.tx_nonce + 1
        return True


def demo():
    """Demonstration : la meme transaction signee est envoyee deux fois."""
    import chain
    from blockchain.transaction import SCHEME_EDDSA, Transaction

    signer = chain.signers[SCHEME_EDDSA]
    private, public = signer.generate_keypair()
    tx = Transaction(chain.address(public), public, b"\x11" * 20, 10, 0, SCHEME_EDDSA)
    tx.sign(private, signer.sign)

    print("Sans protection (signature seule) :")
    for essai in (1, 2):
        print(f"  envoi {essai} : acceptee = {chain.verify_transaction(tx)}")

    print("Avec le nonce par compte :")
    registry = NonceRegistry()
    for essai in (1, 2):
        ok = chain.verify_transaction(tx) and registry.accept(tx)
        print(f"  envoi {essai} : acceptee = {ok}")


if __name__ == "__main__":
    import sys
    from pathlib import Path

    src = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(src), str(src / "blockchain")]
    demo()
