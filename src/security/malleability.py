"""
SEC2 : malleabilite de signature ECDSA et contre-mesure "low-s".

Pour toute signature valide (r, s) d'un message m sous une cle publique Q,
le couple (r, n-s) est AUSSI une signature valide du meme message, sous la
meme cle -- et n'importe qui peut le calculer a partir de (r, s) seul,
sans connaitre la cle privee d. C'est la malleabilite : deux signatures
differentes pour le meme (message, cle), ce qui casse tout systeme qui
suppose qu'une signature identifie une transaction de maniere unique
(par exemple un ID de transaction derive du hash de la signature).

Preuve courte (voir aussi TH1_preuve_correction_ECDSA.md, section 4) :
    Si R = k*G a pour abscisse r (R.x mod n = r), alors (n-k)*G = -R =
    (R.x, -R.y) a la MEME abscisse r (l'oppose d'un point ne change pas
    son abscisse). Le nonce "oppose" n-k produit donc une signature de
    meme r mais de s different :
        s' = (n-k)^-1 * (e + r*d) mod n = -(k^-1 * (e+r*d)) mod n = n-s
    (n-k)^-1 = -(k^-1) mod n, d'ou le signe oppose sur s'.

Contre-mesure (deja implementee dans signatures/ecdsa.py via le parametre
low_s) : ne jamais accepter que la racine "basse" s <= n/2, ce qui rend la
signature canonique et unique pour un (message, cle) donne.
"""

from curves import secp256k1 as curve
from signatures import ecdsa

N = curve.N


def malleate(signature: tuple[int, int]) -> tuple[int, int]:
    """
    A partir d'une signature valide (r, s), calcule l'AUTRE signature
    valide (r, n-s) pour le meme message -- sans la cle privee.
    """
    r, s = signature
    if not (1 <= r <= N - 1 and 1 <= s <= N - 1):
        raise ValueError("signature hors de l'intervalle [1, n-1] attendu")
    return r, (N - s) % N


def demonstrate_attack() -> str:
    """Demonstration de la malleabilite de signature pour l'interface web."""
    d, Q = ecdsa.generate_keypair()
    msg = b"Alice envoie 10 coins a Bob"

    sig = ecdsa.sign(d, msg)  # canonique (low_s=True) par defaut
    r, s = sig
    sig_mall = malleate(sig)

    output = []
    output.append("=== DEMONSTRATION: MALLEABILITE DE SIGNATURE ECDSA ===\n")
    output.append(f"Message: {msg.decode('utf-8')}\n")
    output.append(f"Signature originale (low-s):")
    output.append(f"  r = {hex(r)[:16]}...")
    output.append(f"  s = {hex(s)[:16]}...\n")
    output.append(f"Signature malleee (meme r, s' = n-s):")
    output.append(f"  r = {hex(sig_mall[0])[:16]}...")
    output.append(f"  s = {hex(sig_mall[1])[:16]}...\n")
    
    # Test sans contre-mesure
    ok_original_brut = ecdsa.verify(Q, msg, sig, low_s=False)
    ok_malleee_brut = ecdsa.verify(Q, msg, sig_mall, low_s=False)
    output.append("VERIFICATION SANS contre-mesure (low_s=False):")
    output.append(f"  Signature originale acceptee: {ok_original_brut}")
    output.append(f"  Signature malleee acceptee: {ok_malleee_brut}")
    
    if ok_original_brut and ok_malleee_brut:
        output.append("  -> Les DEUX signatures verifient! C'est la malleabilite.\n")
    
    # Test avec contre-mesure
    ok_original_strict = ecdsa.verify(Q, msg, sig, low_s=True)
    ok_malleee_strict = ecdsa.verify(Q, msg, sig_mall, low_s=True)
    output.append("VERIFICATION AVEC contre-mesure (low_s=True):")
    output.append(f"  Signature originale acceptee: {ok_original_strict}")
    output.append(f"  Signature malleee acceptee: {ok_malleee_strict}")
    
    if ok_original_strict and not ok_malleee_strict:
        output.append("  -> Seule la signature low-s est acceptee. Contre-mesure efficace!\n")
    elif not ok_malleee_strict:
        output.append("  -> La signature malleee est rejetee par la regle low-s.\n")
    
    output.append("RESULTAT: La contre-mesure low-s (BIP-62) empeche la malleabilite")
    output.append("en imposant une forme canonique unique pour chaque signature.")
    
    return "\n".join(output)


if __name__ == "__main__":
    print(demonstrate_attack())