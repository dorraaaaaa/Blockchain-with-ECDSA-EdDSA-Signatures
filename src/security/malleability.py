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

from src.curves import secp256k1 as curve
from src.signatures import ecdsa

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


if __name__ == "__main__":
    d, Q = ecdsa.generate_keypair()
    msg = b"Alice envoie 10 coins a Bob"

    sig = ecdsa.sign(d, msg)  # canonique (low_s=True) par defaut
    r, s = sig
    sig_mall = malleate(sig)

    print(f"signature originale (low-s) : r={hex(r)}, s={hex(s)}")
    print(f"signature malleee           : r={hex(sig_mall[0])}, s={hex(sig_mall[1])}")
    assert sig_mall[0] == r and sig_mall != sig

    # Sans la contre-mesure (low_s=False) : les DEUX signatures verifient
    # pour le meme message -- la malleabilite est bien reelle.
    ok_original_brut = ecdsa.verify(Q, msg, sig, low_s=False)
    ok_malleee_brut = ecdsa.verify(Q, msg, sig_mall, low_s=False)
    print(f"sans contre-mesure : originale acceptee={ok_original_brut}, malleee acceptee={ok_malleee_brut}")
    assert ok_original_brut and ok_malleee_brut

    # Avec la contre-mesure low-s : une seule des deux doit passer.
    ok_original_strict = ecdsa.verify(Q, msg, sig, low_s=True)
    ok_malleee_strict = ecdsa.verify(Q, msg, sig_mall, low_s=True)
    print(f"avec contre-mesure  : originale acceptee={ok_original_strict}, malleee acceptee={ok_malleee_strict}")
    assert ok_original_strict and not ok_malleee_strict

    print("SEC2 valide : malleabilite demontree, contre-mesure low-s confirmee efficace.")
