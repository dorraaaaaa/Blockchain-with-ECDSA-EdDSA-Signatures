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
