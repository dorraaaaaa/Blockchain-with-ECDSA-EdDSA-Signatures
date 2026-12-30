"""
SEC1 : si le meme nonce k est reutilise pour deux messages signes avec
la meme cle privee, la cle privee peut etre retrouvee a partir des deux
signatures (r, s1) et (r, s2). C'est exactement ce que RFC 6979 (nonce
deterministe et unique par message) empeche.

Derivation :
    s1 = k^-1 (e1 + r*d) mod n
    s2 = k^-1 (e2 + r*d) mod n
    => s1 - s2 = k^-1 (e1 - e2) mod n
    => k = (e1 - e2) / (s1 - s2) mod n
    => d = (s1*k - e1) / r mod n
"""

from curves import secp256k1 as curve
from signatures import ecdsa 
from fp import inverse

N = curve.N


def sign_with_chosen_k(private_key: int, message: bytes, k: int) -> tuple[int, int]:
    """Signature ECDSA avec un k impose (pour simuler la faille, jamais a faire en pratique)."""
    e, _ = ecdsa._hash_message(message)
    R = curve.scalar_mult(k, curve.G)
    r = R.x % N
    s = (inverse(k, N) * (e + r * private_key)) % N
    return r, s


def recover_private_key(m1: bytes, sig1: tuple[int, int], m2: bytes, sig2: tuple[int, int]) -> int:
    r1, s1 = sig1
    r2, s2 = sig2
    if r1 != r2:
        raise ValueError("les deux signatures n'utilisent pas le meme r -> k n'a pas ete reutilise")
    e1, _ = ecdsa._hash_message(m1)
    e2, _ = ecdsa._hash_message(m2)
    k = ((e1 - e2) * inverse((s1 - s2) % N, N)) % N
    d = ((s1 * k - e1) * inverse(r1, N)) % N
    return d


def demonstrate_attack() -> str:
    """Demonstration de l'attaque par réutilisation de nonce pour l'interface web."""
    d, Q = ecdsa.generate_keypair()

    k_reutilise = 0xC0FFEE123456789ABCDEF  # nonce fige par erreur (simulation de la faille)
    m1 = b"Alice envoie 10 coins a Bob"
    m2 = b"Alice envoie 50 coins a Charlie"

    sig1 = sign_with_chosen_k(d, m1, k_reutilise)
    sig2 = sign_with_chosen_k(d, m2, k_reutilise)

    d_recovered = recover_private_key(m1, sig1, m2, sig2)

    output = []
    output.append("=== DEMONSTRATION: ATTAQUE PAR REUTILISATION DE NONCE ===\n")
    output.append(f"Message 1: {m1.decode('utf-8')}")
    output.append(f"Signature 1: (r={hex(sig1[0])[:16]}..., s={hex(sig1[1])[:16]}...)\n")
    output.append(f"Message 2: {m2.decode('utf-8')}")
    output.append(f"Signature 2: (r={hex(sig2[0])[:16]}..., s={hex(sig2[1])[:16]}...)\n")
    output.append(f"Les deux signatures ont le meme r -> meme nonce k reutilise!\n")
    output.append("ATTAQUE:")
    output.append(f"  k = (e1 - e2) / (s1 - s2) mod n")
    output.append(f"  d = (s1*k - e1) / r mod n\n")
    output.append(f"Cle privee originale : {hex(d)}")
    output.append(f"Cle privee recuperee : {hex(d_recovered)}")
    output.append(f"Match: {d == d_recovered}\n")
    if d == d_recovered:
        output.append("RESULTAT: Attaque reussie! La cle privee a ete retrouvee.")
        output.append("LECON: Ne JAMAIS reutiliser un nonce en ECDSA. RFC 6979 resout ce probleme.")
    else:
        output.append("RESULTAT: Attaque echouee (ne devrait pas arriver).")
    
    return "\n".join(output)


if __name__ == "__main__":
    print(demonstrate_attack())
