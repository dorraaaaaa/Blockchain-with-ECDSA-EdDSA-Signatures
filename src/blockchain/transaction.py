"""B1 - Transaction : structure et serialisation canonique (contrat d'equipe, section 3).

Format (big-endian, tailles fixes) :
  sender(20) | public_key(33 ECDSA / 32 EdDSA) | recipient(20)
  | amount(8) | tx_nonce(8) | scheme(1) | signature(64)

Le message signe est tout sauf la signature (donc scheme et public_key sont signes).
tx_nonce = compteur anti-rejeu du compte (SEC7) ; ce n'est PAS le nonce k d'ECDSA/EdDSA.
La derivation d'adresse (hash de la cle publique) est faite en B4 : ici on controle seulement 20 octets.
"""
import hashlib
from dataclasses import dataclass

SCHEME_ECDSA = 0x00
SCHEME_EDDSA = 0x01
BYTE_ORDER = "big"

ADDRESS_LEN = 20
SIGNATURE_LEN = 64
PUBLIC_KEY_LEN = {SCHEME_ECDSA: 33, SCHEME_EDDSA: 32}


def signature_to_bytes(sig) -> bytes:
    """(r, s) -> r||s sur 64 octets (ECDSA) ; bytes de 64 octets inchange (EdDSA)."""
    if isinstance(sig, tuple):
        r, s = sig
        return r.to_bytes(32, BYTE_ORDER) + s.to_bytes(32, BYTE_ORDER)
    return bytes(sig)


@dataclass
class Transaction:
    sender: bytes
    public_key: bytes
    recipient: bytes
    amount: int
    tx_nonce: int
    scheme: int
    signature: bytes = b""

    def _check(self):
        if not isinstance(self.scheme, int) or isinstance(self.scheme, bool):
            raise ValueError("schema doit etre un entier")
        if self.scheme not in PUBLIC_KEY_LEN:
            raise ValueError("schema inconnu")
        if not isinstance(self.sender, bytes) or not isinstance(self.recipient, bytes):
            raise TypeError("les adresses doivent etre des octets")
        if not isinstance(self.public_key, bytes):
            raise TypeError("la cle publique doit etre des octets")
        if len(self.sender) != ADDRESS_LEN or len(self.recipient) != ADDRESS_LEN:
            raise ValueError("adresse de 20 octets attendue")
        if len(self.public_key) != PUBLIC_KEY_LEN[self.scheme]:
            raise ValueError("longueur de cle publique incompatible avec le schema")
        for v in (self.amount, self.tx_nonce):
            if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v < 2**64:
                raise ValueError("entier hors limites (0 <= x < 2^64)")

    def signing_payload(self) -> bytes:
        self._check()
        return (self.sender + self.public_key + self.recipient
                + self.amount.to_bytes(8, BYTE_ORDER)
                + self.tx_nonce.to_bytes(8, BYTE_ORDER)
                + bytes([self.scheme]))

    def serialize(self) -> bytes:
        if len(self.signature) != SIGNATURE_LEN:
            raise ValueError("signature de 64 octets attendue")
        return self.signing_payload() + self.signature

    @classmethod
    def deserialize(cls, data: bytes) -> "Transaction":
        # Le schema est lu apres la cle publique : on le deduit de la taille totale.
        totals = {20 + pk + 20 + 8 + 8 + 1 + SIGNATURE_LEN: s for s, pk in PUBLIC_KEY_LEN.items()}
        if len(data) not in totals:
            raise ValueError("taille de transaction invalide")
        scheme = totals[len(data)]
        pk_len = PUBLIC_KEY_LEN[scheme]
        i = 0
        def take(n):
            nonlocal i
            chunk = data[i:i + n]; i += n
            return chunk
        sender = take(ADDRESS_LEN)
        public_key = take(pk_len)
        recipient = take(ADDRESS_LEN)
        amount = int.from_bytes(take(8), BYTE_ORDER)
        tx_nonce = int.from_bytes(take(8), BYTE_ORDER)
        if take(1)[0] != scheme:
            raise ValueError("octet de schema incoherent avec la taille")
        return cls(sender, public_key, recipient, amount, tx_nonce, scheme, take(SIGNATURE_LEN))

    def sign(self, private_key, sign_fn) -> "Transaction":
        """sign_fn(private_key, message) -> (r, s) pour ECDSA ou bytes pour EdDSA (contrat, section 1)."""
        self.signature = signature_to_bytes(sign_fn(private_key, self.signing_payload()))
        return self

    def verify(self, verify_fn) -> bool:
        """verify_fn(public_key, message, signature) -> bool.

        ECDSA recoit (r, s), EdDSA recoit des bytes.
        """
        try:
            payload = self.signing_payload()
            if len(self.signature) != SIGNATURE_LEN:
                return False
            sig = self.signature
            if self.scheme == SCHEME_ECDSA:
                sig = (int.from_bytes(sig[:32], BYTE_ORDER), int.from_bytes(sig[32:], BYTE_ORDER))
            return bool(verify_fn(self.public_key, payload, sig))
        except (TypeError, ValueError, OverflowError):
            return False

    def txid(self) -> bytes:
        return hashlib.sha256(self.serialize()).digest()
