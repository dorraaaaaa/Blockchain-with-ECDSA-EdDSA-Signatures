"""
Attaques de cofacteur sur Ed25519 (SEC3).

Ed25519 a un cofacteur h = 8, ce qui signifie que l'ordre total du groupe
est 8 * ℓ où ℓ est un grand premier. Le sous-groupe de torsion contient
8 points (dont le point neutre) qui ne sont pas dans le sous-groupe premier.

Ces attaques exploitent la présence de points de petit ordre pour :
1. Créer des signatures forgées acceptées par des vérifications laxistes
2. Démontrer des désaccords entre implémentations (risque de consensus)

RFC 8032 autorise deux modes de vérification :
- Cofactorless : [S]B == R + [k]A (peut accepter des points de petit ordre)
- Cofactored : [8][S]B == [8]R + [8][k]A (élimine la torsion)

La vérification stricte (verify_strict) rejette explicitement les points
de petit ordre pour éviter les forgeries et garantir la cohérence.
"""

import hashlib
from src import fp_ed25519 as fp
from src.curves import ed25519
from src.signatures import eddsa


def forge_neutral_key_signature(message: bytes) -> tuple[bytes, bytes, bytes]:
    """
    Forge une signature avec une clé publique de petit ordre (point neutre).
    
    Cette attaque démontre qu'avec A = point neutre (ordre 1), on peut créer
    une "signature" (R=NEUTRAL, S=0) qui vérifie l'équation [S]B == R + [k]A
    pour TOUT message :
    
    [0]B == NEUTRAL + [k]NEUTRAL
    NEUTRAL == NEUTRAL (toujours vrai)
    
    Paramètres :
    - message : message arbitraire
    
    Retourne : (public_key, message, signature) où :
    - public_key : encodage du point neutre (clé "malveillante")
    - message : le message d'entrée (inchangé)
    - signature : R || S avec R=NEUTRAL et S=0
    
    Propriétés de cette forgery :
    - verify() accepte (l'équation est mathématiquement correcte)
    - verify_cofactored() accepte aussi car [8]NEUTRAL = NEUTRAL
    - verify_strict() rejette (car A est de petit ordre)
    """
    # Clé publique malveillante : point neutre (ordre 1)
    malicious_pubkey = ed25519.encode(ed25519.NEUTRAL)
    
    # Signature forgée : R = NEUTRAL, S = 0
    # L'équation [0]B == NEUTRAL + [k]NEUTRAL est toujours vraie
    R_forged = ed25519.encode(ed25519.NEUTRAL)
    S_forged = (0).to_bytes(32, 'little')
    forged_signature = R_forged + S_forged
    
    return (malicious_pubkey, message, forged_signature)


def find_torsion_point_order_2() -> ed25519.Point:
    """
    Trouve un point de torsion d'ordre 2 sur Ed25519.
    
    Un point P d'ordre 2 satisfait [2]P = NEUTRAL.
    Sur la courbe d'Edwards -x² + y² = 1 + dx²y², les points d'ordre 2
    ont la forme (0, y) où y² = 1, donc y = ±1.
    
    Les points d'ordre 2 sont :
    - (0, 1) : point neutre (ordre 1, pas ordre 2)
    - (0, -1 mod p) : vrai point d'ordre 2
    
    Retourne : Point(0, P-1, 1, 0) représentant (0, -1) en coordonnées étendues
    """
    # Point (0, -1) en coordonnées affines
    y = ed25519.P - 1  # -1 mod p
    
    # Convertir en coordonnées étendues (X, Y, Z, T) avec Z=1
    # x = X/Z, y = Y/Z, x*y = T/Z
    return ed25519.Point(
        X=0,
        Y=y,
        Z=1,
        T=0  # car x * y = 0 * y = 0
    )


def find_torsion_point_order_4() -> ed25519.Point:
    """
    Trouve un point de torsion d'ordre 4 sur Ed25519.
    
    Un point d'ordre 4 satisfait [4]P = NEUTRAL mais [2]P ≠ NEUTRAL.
    Sur Ed25519, les points d'ordre 4 ont la forme (±√(-1), 0).
    
    Pour Ed25519, on a d = -121665/121666 et l'équation -x² + y² = 1 + dx²y².
    Avec y = 0 : -x² = 1, donc x² = -1 mod p.
    
    On calcule √(-1) mod p où p = 2^255 - 19 (p ≡ 5 mod 8).
    
    Retourne : Point d'ordre 4 en coordonnées étendues
    """
    # Calculer √(-1) mod p
    # Pour p ≡ 5 mod 8, on utilise : √(-1) = 2^((p-1)/4) mod p
    minus_one = fp.P - 1
    sqrt_minus_one = fp.square_and_multiply(2, (fp.P - 1) // 4, fp.P)
    
    # Vérifier que c'est bien une racine carrée de -1
    assert fp.mul(sqrt_minus_one, sqrt_minus_one, fp.P) == minus_one
    
    # Point (√(-1), 0) en coordonnées affines
    x = sqrt_minus_one
    y = 0
    
    # Convertir en coordonnées étendues
    return ed25519.Point(
        X=x,
        Y=0,
        Z=1,
        T=0  # car x * y = x * 0 = 0
    )


def find_torsion_point_order_8() -> ed25519.Point:
    """
    Trouve un point de torsion d'ordre 8 sur Ed25519.
    
    Un point d'ordre 8 satisfait [8]P = NEUTRAL mais [4]P ≠ NEUTRAL.
    
    Stratégie : Pour y = 2, 3, 4, ... encoder y en little-endian et essayer
    de décoder avec ed25519.decode (qui peut échouer avec ValueError).
    Pour chaque point Q décodé, calculer T = [ℓ]Q (multiplication par l'ordre
    du sous-groupe premier). Comme ℓ ≡ 5 mod 8, cela préserve l'ordre de torsion.
    Retourner le premier T avec [4]T ≠ NEUTRAL (donc T d'ordre 8).
    
    Retourne : Point d'ordre 8 en coordonnées étendues
    """
    # Essayer différentes valeurs de y
    for y in range(2, 1000):  # Limite raisonnable
        # Encoder y en little-endian (32 octets)
        y_bytes = y.to_bytes(32, 'little')
        
        try:
            # Essayer de décoder ce point
            Q = ed25519.decode(y_bytes)
            
            # Multiplier par l'ordre du sous-groupe premier pour obtenir un point de torsion
            T = ed25519.scalar_mult(ed25519.N, Q)
            
            # Vérifier si T a l'ordre 8 : [8]T = NEUTRAL mais [4]T ≠ NEUTRAL
            if T != ed25519.NEUTRAL:
                quad_T = ed25519.scalar_mult(4, T)
                if quad_T != ed25519.NEUTRAL:
                    # Vérifier que [8]T = NEUTRAL
                    eight_T = ed25519.scalar_mult(8, T)
                    if eight_T == ed25519.NEUTRAL:
                        return T
        except ValueError:
            # Ce y ne donne pas un point valide, essayer le suivant
            continue
    
    # Si aucun point trouvé, lever une erreur
    raise RuntimeError("Aucun point d'ordre 8 trouvé dans la plage testée")


def forge_torsion_signature(private_key: bytes, message: bytes, T: ed25519.Point) -> tuple[bytes, bytes, bytes]:
    """
    Forge une signature en ajoutant un point de torsion T à R.
    
    Cette attaque démontre un split de consensus : verify() et verify_strict()
    rejettent (R contient de la torsion), mais verify_cofactored() accepte
    (car [8]T = NEUTRAL, la composante de torsion est éliminée).
    
    Algorithme :
    1. Dériver s et prefix de la clé privée (comme dans eddsa.sign)
    2. Calculer r = H(prefix || M) mod N
    3. Créer R' = [r]B + T (ajouter le point de torsion)
    4. Calculer k = H(R' || A || M) mod N
    5. Calculer S = (r + k*s) mod N
    
    Paramètres :
    - private_key : 32 octets (seed)
    - message : octets arbitraires
    - T : point de torsion à ajouter à R
    
    Retourne : (public_key, message, signature) où :
    - public_key : clé publique honnête
    - message : le message d'entrée (inchangé)
    - signature : R' || S avec R' contenant de la torsion
    
    Propriétés attendues :
    - verify() : False (R contient de la torsion, n'est pas [r]B pur)
    - verify_cofactored() : True ([8]R' = [8][r]B car [8]T = NEUTRAL)
    - verify_strict() : False (R de petit ordre)
    """
    if len(private_key) != 32:
        raise ValueError("private_key doit faire 32 octets")
    
    # Étape 1 : Expansion de la clé (comme dans eddsa.sign)
    h = hashlib.sha512(private_key).digest()
    s = ed25519.clamp(h[:32])  # Scalaire secret clamped
    prefix = h[32:]             # Prefix pour le nonce déterministe
    
    # Calculer la clé publique A = [s]B
    A_point = ed25519.scalar_mult(s, ed25519.B)
    A = ed25519.encode(A_point)
    
    # Étape 2 : Calcul du nonce déterministe
    r_hash = hashlib.sha512(prefix + message).digest()
    r = int.from_bytes(r_hash, 'little') % ed25519.N
    
    # Étape 3 : Calculer R' = [r]B + T (ajouter le point de torsion)
    R_honest = ed25519.scalar_mult(r, ed25519.B)
    R_torsion = ed25519.point_add(R_honest, T)
    R = ed25519.encode(R_torsion)
    
    # Étape 4 : Calculer le challenge k = H(R' || A || M) mod N
    k_hash = hashlib.sha512(R + A + message).digest()
    k = int.from_bytes(k_hash, 'little') % ed25519.N
    
    # Étape 5 : Calculer la réponse S = (r + k*s) mod N
    S = (r + k * s) % ed25519.N
    S_bytes = S.to_bytes(32, 'little')
    
    # Signature complète : R' || S
    return (A, message, R + S_bytes)


def demonstrate_cofactor_vulnerability():
    """
    Démontre les vulnérabilités liées au cofacteur Ed25519.
    
    Affiche :
    1. Une forgery avec clé neutre acceptée par verify() et verify_cofactored(), rejetée par verify_strict()
    2. Un exemple de point de torsion d'ordre 2
    3. Un exemple de point de torsion d'ordre 4
    4. Un exemple de point de torsion d'ordre 8
    5. Une signature avec torsion créant un split de consensus
    6. Une signature malléable (R, S+N) rejetée par tous les modes
    7. Comment verify_strict() protège contre ces attaques
    
    Retourne : dict avec les résultats des tests
    """
    print("=" * 70)
    print("DÉMONSTRATION : Attaques de Cofacteur sur Ed25519")
    print("=" * 70)
    
    results = {}
    
    # Test 1 : Forgery avec clé neutre
    print("\n[Test 1] Forgery avec clé publique = point neutre")
    print("-" * 70)
    
    message = b"Transaction malveillante"
    malicious_pubkey, msg, forged_sig = forge_neutral_key_signature(message)
    
    # Vérifications
    verify_result = eddsa.verify(malicious_pubkey, msg, forged_sig)
    verify_strict_result = eddsa.verify_strict(malicious_pubkey, msg, forged_sig)
    verify_cofactored_result = eddsa.verify_cofactored(malicious_pubkey, msg, forged_sig)
    
    print(f"Message : {message.decode()}")
    print(f"Clé publique : {malicious_pubkey.hex()[:32]}... (point neutre)")
    print(f"Signature : {forged_sig.hex()[:32]}... (R=NEUTRAL, S=0)")
    print(f"\nRésultats de vérification :")
    print(f"  verify()            : {verify_result} (accepte la forgery!)")
    print(f"  verify_cofactored() : {verify_cofactored_result} (accepte aussi: [8]NEUTRAL = NEUTRAL)")
    print(f"  verify_strict()     : {verify_strict_result} (rejette, sécurisé)")
    
    results['neutral_forgery'] = {
        'verify': verify_result,
        'verify_strict': verify_strict_result,
        'verify_cofactored': verify_cofactored_result
    }
    
    # Test 2 : Point de torsion d'ordre 2
    print("\n[Test 2] Point de torsion d'ordre 2")
    print("-" * 70)
    
    P2 = find_torsion_point_order_2()
    print(f"Point d'ordre 2 : (0, -1) en affine")
    print(f"Vérification : [2]P = NEUTRAL ? {ed25519.scalar_mult(2, P2) == ed25519.NEUTRAL}")
    print(f"Point de petit ordre ? {ed25519.is_small_order(P2)}")
    
    results['order_2_point'] = {
        'point': P2,
        'is_small_order': ed25519.is_small_order(P2),
        'double_is_neutral': ed25519.scalar_mult(2, P2) == ed25519.NEUTRAL
    }
    
    # Test 3 : Point de torsion d'ordre 4
    print("\n[Test 3] Point de torsion d'ordre 4")
    print("-" * 70)
    
    P4 = find_torsion_point_order_4()
    print(f"Point d'ordre 4 : (√(-1), 0) en affine")
    print(f"Vérification : [4]P = NEUTRAL ? {ed25519.scalar_mult(4, P4) == ed25519.NEUTRAL}")
    print(f"Vérification : [2]P ≠ NEUTRAL ? {ed25519.scalar_mult(2, P4) != ed25519.NEUTRAL}")
    print(f"Point de petit ordre ? {ed25519.is_small_order(P4)}")
    
    results['order_4_point'] = {
        'point': P4,
        'is_small_order': ed25519.is_small_order(P4),
        'quadruple_is_neutral': ed25519.scalar_mult(4, P4) == ed25519.NEUTRAL,
        'double_not_neutral': ed25519.scalar_mult(2, P4) != ed25519.NEUTRAL
    }
    
    # Test 4 : Point de torsion d'ordre 8
    print("\n[Test 4] Point de torsion d'ordre 8")
    print("-" * 70)
    
    P8 = find_torsion_point_order_8()
    print(f"Point d'ordre 8 trouvé")
    print(f"Vérification : [8]P = NEUTRAL ? {ed25519.scalar_mult(8, P8) == ed25519.NEUTRAL}")
    print(f"Vérification : [4]P ≠ NEUTRAL ? {ed25519.scalar_mult(4, P8) != ed25519.NEUTRAL}")
    print(f"Point de petit ordre ? {ed25519.is_small_order(P8)}")
    
    results['order_8_point'] = {
        'point': P8,
        'is_small_order': ed25519.is_small_order(P8),
        'octuple_is_neutral': ed25519.scalar_mult(8, P8) == ed25519.NEUTRAL,
        'quadruple_not_neutral': ed25519.scalar_mult(4, P8) != ed25519.NEUTRAL
    }
    
    # Test 5 : Signature avec torsion (split de consensus)
    print("\n[Test 5] Signature avec torsion ajoutée (split de consensus)")
    print("-" * 70)
    
    private_key, public_key = eddsa.generate_keypair()
    torsion_message = b"Transaction avec torsion"
    torsion_pubkey, torsion_msg, torsion_sig = forge_torsion_signature(private_key, torsion_message, P8)
    
    torsion_verify = eddsa.verify(torsion_pubkey, torsion_msg, torsion_sig)
    torsion_strict = eddsa.verify_strict(torsion_pubkey, torsion_msg, torsion_sig)
    torsion_cofactored = eddsa.verify_cofactored(torsion_pubkey, torsion_msg, torsion_sig)
    
    print(f"Message : {torsion_message.decode()}")
    print(f"R contient un point de torsion d'ordre 8")
    print(f"\nRésultats de vérification (split de consensus!) :")
    print(f"  verify()            : {torsion_verify} (rejette)")
    print(f"  verify_cofactored() : {torsion_cofactored} (accepte: [8]T = NEUTRAL)")
    print(f"  verify_strict()     : {torsion_strict} (rejette)")
    
    results['torsion_signature'] = {
        'verify': torsion_verify,
        'verify_strict': torsion_strict,
        'verify_cofactored': torsion_cofactored
    }
    
    # Test 6 : Malléabilité (S + N)
    print("\n[Test 6] Attaque de malléabilité (S + N)")
    print("-" * 70)
    
    honest_message = b"Transaction originale"
    honest_signature = eddsa.sign(private_key, honest_message)
    
    # Créer une signature malléable avec S' = S + N
    R = honest_signature[:32]
    S = int.from_bytes(honest_signature[32:], 'little')
    S_malleated = (S + ed25519.N) % (2**256)
    S_malleated_bytes = S_malleated.to_bytes(32, 'little')
    malleated_sig = R + S_malleated_bytes
    
    mall_verify = eddsa.verify(public_key, honest_message, malleated_sig)
    mall_strict = eddsa.verify_strict(public_key, honest_message, malleated_sig)
    mall_cofactored = eddsa.verify_cofactored(public_key, honest_message, malleated_sig)
    
    print(f"Signature originale : S = {S}")
    print(f"Signature malléable : S' = S + N (S >= N)")
    print(f"\nRésultats de vérification (tous rejettent) :")
    print(f"  verify()            : {mall_verify}")
    print(f"  verify_cofactored() : {mall_cofactored}")
    print(f"  verify_strict()     : {mall_strict}")
    
    results['malleability'] = {
        'verify': mall_verify,
        'verify_strict': mall_strict,
        'verify_cofactored': mall_cofactored
    }
    
    # Test 7 : Signature honnête sur tous les modes
    print("\n[Test 7] Signature honnête (pour comparaison)")
    print("-" * 70)
    
    honest_verify = eddsa.verify(public_key, honest_message, honest_signature)
    honest_strict = eddsa.verify_strict(public_key, honest_message, honest_signature)
    honest_cofactored = eddsa.verify_cofactored(public_key, honest_message, honest_signature)
    
    print(f"Tous les modes acceptent : {honest_verify and honest_strict and honest_cofactored}")
    
    results['honest_signature'] = {
        'verify': honest_verify,
        'verify_strict': honest_strict,
        'verify_cofactored': honest_cofactored
    }
    
    # Résumé
    print("\n" + "=" * 70)
    print("RÉSUMÉ")
    print("=" * 70)
    print("\nRisques du cofacteur Ed25519 :")
    print("1. Forgeries possibles avec clés de petit ordre")
    print("2. Split de consensus : verify_cofactored() accepte des signatures avec torsion")
    print("3. Désaccords entre implémentations (risque critique en blockchain)")
    print("\nContre-mesures :")
    print("- Choisir UN SEUL mode de vérification pour tout le réseau")
    print("- verify_strict() : rejette les points de petit ordre (recommandé)")
    print("- Rejeter les encodages non-canoniques lors du décodage")
    print("- Vérifier que A ∈ sous-groupe premier lors de la réception de clés")
    print("\nNote : verify_cofactored() ne rejette PAS les clés de petit ordre,")
    print("       il élimine seulement la composante de torsion de R.")
    print("=" * 70)
    
    return results


if __name__ == "__main__":
    # Exécuter la démonstration
    results = demonstrate_cofactor_vulnerability()
