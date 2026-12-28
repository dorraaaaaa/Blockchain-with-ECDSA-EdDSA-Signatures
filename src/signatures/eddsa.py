"""
EdDSA (Ed25519) signature scheme according to RFC 8032 section 5.1.

EdDSA est une signature déterministe sur courbe d'Edwards tordue.
Contrairement à ECDSA, le nonce est dérivé de manière déterministe du message,
éliminant ainsi les risques liés à la réutilisation ou la mauvaise génération du nonce.
"""

import os
from src.curves import ed25519
from src.signatures import rfc8032


def generate_keypair() -> tuple[bytes, bytes]:
    """
    Génère une paire de clés EdDSA.
    
    Retourne (private_key, public_key) où :
    - private_key : 32 octets aléatoires (seed)
    - public_key : 32 octets (point encodé A = [s]B)
    
    La clé privée est un seed aléatoire qui sera expansé lors de la signature.
    """
    seed = os.urandom(32)
    public_key = public_key_from_seed(seed)
    return seed, public_key


def public_key_from_seed(seed: bytes) -> bytes:
    """
    Dérive la clé publique depuis un seed.
    
    Algorithme (RFC 8032 section 5.1.5) :
    1. h = SHA-512(seed) : expansion du seed en 64 octets
    2. s = clamp(h[0:32]) : scalaire clamped pour le secret
    3. A = [s]B : point public = s fois le point de base
    4. Retourner encode(A) : encodage du point en 32 octets
    
    Le clamping effectue trois opérations :
    - Clear bits 0-2 : rend s multiple de 8, ce qui annule le cofacteur h=8
      lors de la multiplication scalaire. Pour EdDSA, B est déjà dans le sous-groupe
      premier donc cette opération est surtout pertinente pour les usages type X25519
      (Diffie-Hellman) où les points reçus peuvent contenir de la torsion.
    - Clear bit 255, set bit 254 : fixe la longueur de bit à [2^254, 2^255),
      ce qui permet une multiplication scalaire à temps constant en évitant
      les branchements conditionnels sur la longueur
    """
    if not isinstance(seed, bytes) or len(seed) != 32:
        raise ValueError("seed doit faire 32 octets")
    
    # Expansion du seed via helper RFC 8032
    s, _ = rfc8032.expand_seed(seed)
    
    # Calculer le point public : A = [s]B
    A = ed25519.scalar_mult(s, ed25519.B)
    
    # Encoder le point en 32 octets
    return ed25519.encode(A)


def sign(private_key: bytes, message: bytes) -> bytes:
    """
    Signe un message avec EdDSA (déterministe).
    
    Paramètres :
    - private_key : 32 octets (seed)
    - message : octets arbitraires
    
    Retourne : signature de 64 octets (R || S)
    
    Note : Cette implémentation utilise scalar_mult qui n'est pas à temps constant.
    Elle ne résiste donc pas aux attaques temporelles (timing attacks). Une
    implémentation production nécessiterait une multiplication scalaire
    à temps constant et une protection contre les canaux auxiliaires.
    
    Algorithme (RFC 8032 section 5.1.6) :
    
    1. Expansion de la clé :
       h = SHA-512(seed)
       s = clamp(h[0:32])    # scalaire secret
       prefix = h[32:64]      # prefix pour le nonce
       A = encode([s]B)       # clé publique
    
    2. Calcul du nonce déterministe :
       r = H(prefix || M) mod N
       Pourquoi déterministe ? Pour éviter les attaques par réutilisation de nonce
       comme dans ECDSA. Le prefix dépend du seed, donc r est unique par message.
    
    3. Calcul de R (engagement) :
       R = [r]B
       Encoder R en 32 octets
    
    4. Calcul du challenge :
       k = H(R || A || M) mod N
       C'est un hash Fiat-Shamir qui lie R, A et M
    
    5. Calcul de la réponse :
       S = (r + k*s) mod N
       
       Vérification de la correction :
       [S]B = [(r + k*s)]B = [r]B + [k*s]B = R + [k]A
       
       C'est l'équation de vérification : on peut calculer [S]B et R + [k]A
       indépendamment et vérifier qu'ils sont égaux, sans connaître s.
    
    6. Retourner R || S (64 octets)
    """
    if not isinstance(private_key, bytes) or len(private_key) != 32:
        raise ValueError("private_key doit faire 32 octets")
    if not isinstance(message, bytes):
        raise TypeError("message doit etre des octets")
    
    # Étape 1 : Expansion de la clé via helper RFC 8032
    s, prefix = rfc8032.expand_seed(private_key)
    
    # Calculer la clé publique A = [s]B
    A_point = ed25519.scalar_mult(s, ed25519.B)
    A = ed25519.encode(A_point)
    
    # Étape 2 : Calcul du nonce déterministe via helper RFC 8032
    r = rfc8032.deterministic_nonce(prefix, message)
    
    # Étape 3 : Calculer R = [r]B (engagement)
    R_point = ed25519.scalar_mult(r, ed25519.B)
    R = ed25519.encode(R_point)
    
    # Étape 4 : Calculer le challenge k via helper RFC 8032
    k = rfc8032.challenge(R, A, message)
    
    # Étape 5 : Calculer la réponse S = (r + k*s) mod N
    # Mathématiquement : [S]B = [r + k*s]B = [r]B + [k][s]B = R + [k]A
    S = (r + k * s) % ed25519.N
    
    # Étape 6 : Encoder S via helper RFC 8032
    S_bytes = rfc8032.encode_scalar(S)
    
    # Signature complète : R || S (64 octets)
    return R + S_bytes


def _parse_and_challenge(public_key: bytes, message: bytes, signature: bytes) -> tuple[ed25519.Point, ed25519.Point, int, int] | None:
    """
    Parse et valide les entrées d'une vérification de signature EdDSA.
    
    Paramètres :
    - public_key : 32 octets (point encodé A)
    - message : octets arbitraires
    - signature : 64 octets (R || S)
    
    Retourne : (A, R, S, k) où :
    - A : point décodé de public_key
    - R : point décodé de signature[0:32]
    - S : entier décodé de signature[32:64]
    - k : challenge H(R || A || M) mod N
    
    Retourne None si un décodage échoue ou si S >= N.
    """
    # Vérification des longueurs
    if len(public_key) != 32 or len(signature) != 64:
        return None
    
    # Décoder la clé publique A
    try:
        A = ed25519.decode(public_key)
    except ValueError:
        return None
    
    # Extraire R et S
    R_bytes = signature[:32]
    S_bytes = signature[32:]
    
    try:
        R = ed25519.decode(R_bytes)
    except ValueError:
        return None
    
    # Décoder S via helper RFC 8032
    try:
        S = rfc8032.decode_scalar(S_bytes)
    except ValueError:
        return None
    
    # Vérifier S < N (non-malléabilité) via helper RFC 8032
    if not rfc8032.is_canonical_scalar(S):
        return None
    
    # Calculer le challenge k via helper RFC 8032
    k = rfc8032.challenge(R_bytes, public_key, message)
    
    return (A, R, S, k)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """
    Vérifie une signature EdDSA (sans cofacteur).
    
    Paramètres :
    - public_key : 32 octets (point encodé A)
    - message : octets arbitraires
    - signature : 64 octets (R || S)
    
    Retourne : True si valide, False sinon
    
    Algorithme (RFC 8032 section 5.1.7) :
    
    1. Vérifications de format et parsing :
       - len(public_key) == 32, len(signature) == 64
       - Décoder A depuis public_key
       - Extraire R et S depuis signature
       - Vérifier S < N (non-malléabilité)
       - Calculer challenge k = H(R || A || M) mod N
    
    2. Vérification de l'équation :
       [S]B == R + [k]A
       
       Pourquoi cela fonctionne ?
       Lors de la signature, on a calculé S = r + k*s mod N
       Donc [S]B = [(r + k*s)]B = [r]B + [k*s]B = R + [k]A
       
       Si la signature est valide, les deux côtés sont égaux.
       Si la signature est forgée sans connaître s, il est
       computationnellement impossible de trouver S tel que l'équation tienne
       (problème du logarithme discret).
    """
    if (not isinstance(public_key, bytes) or not isinstance(message, bytes)
            or not isinstance(signature, bytes)):
        return False

    # Parse et calcule le challenge
    parsed = _parse_and_challenge(public_key, message, signature)
    if parsed is None:
        return False
    
    A, R, S, k = parsed
    
    # Vérifier l'équation [S]B == R + [k]A
    # Côté gauche : [S]B
    lhs = ed25519.scalar_mult(S, ed25519.B)
    
    # Côté droit : R + [k]A
    kA = ed25519.scalar_mult(k, A)
    rhs = ed25519.point_add(R, kA)
    
    return lhs == rhs


def verify_cofactored(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """
    Vérifie une signature EdDSA avec l'équation cofactorisée.
    
    Équation cofactorisée : [8][S]B == [8]R + [8][k]A
    
    Cette vérification multiplie les deux côtés par le cofacteur 8.
    Cela élimine les composantes de torsion mais peut accepter des signatures
    avec des points de petit ordre, ce qui peut être exploité dans certaines attaques
    (voir src/security/cofactor_attack.py).
    
    Utilisé principalement pour démontrer les vulnérabilités liées au cofacteur.
    """
    if (not isinstance(public_key, bytes) or not isinstance(message, bytes)
            or not isinstance(signature, bytes)):
        return False

    # Parse et calcule le challenge
    parsed = _parse_and_challenge(public_key, message, signature)
    if parsed is None:
        return False
    
    A, R, S, k = parsed
    
    # Équation cofactorisée : [8][S]B == [8]R + [8][k]A
    # Côté gauche : [8*S]B
    lhs = ed25519.scalar_mult(8 * S, ed25519.B)
    
    # Côté droit : [8]R + [8*k]A
    eight_R = ed25519.scalar_mult(8, R)
    eight_k_A = ed25519.scalar_mult(8 * k, A)
    rhs = ed25519.point_add(eight_R, eight_k_A)
    
    return lhs == rhs



def verify_strict(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """
    Vérifie une signature EdDSA avec rejet strict des points de petit ordre.
    
    Paramètres :
    - public_key : 32 octets (point encodé A)
    - message : octets arbitraires
    - signature : 64 octets (R || S)
    
    Retourne : True si valide, False sinon
    
    Contrairement à verify(), cette fonction rejette explicitement les signatures
    où A ou R sont des points de petit ordre (torsion).
    
    RFC 8032 autorise à la fois la vérification cofactorisée et sans cofacteur,
    mais ne prescrit pas le rejet strict. Le rejet des points de petit ordre suit
    libsodium et ed25519-dalek. Les risques réels sont :
    - Forgeries avec clé de petit ordre : par exemple, A = point neutre, R = point
      neutre, S = 0 vérifie pour tout message (car [0]B == NEUTRAL + [k]NEUTRAL)
    - Désaccords entre implémentations sur quelles signatures sont valides,
      créant un risque de consensus dans une blockchain où différentes implémentations
      pourraient accepter ou rejeter les mêmes transactions
    
    Algorithme :
    1. Parse et valide les entrées (via _parse_and_challenge)
    2. Rejeter si A a un ordre petit (A ∈ groupe de torsion)
    3. Rejeter si R a un ordre petit (R ∈ groupe de torsion)
    4. Vérifier l'équation [S]B == R + [k]A
    """
    if (not isinstance(public_key, bytes) or not isinstance(message, bytes)
            or not isinstance(signature, bytes)):
        return False

    # Parse et calcule le challenge
    parsed = _parse_and_challenge(public_key, message, signature)
    if parsed is None:
        return False
    
    A, R, S, k = parsed
    
    # Rejet strict : vérifier que A n'est pas de petit ordre
    # Un point de petit ordre pourrait permettre des attaques de cofacteur
    if ed25519.is_small_order(A):
        return False
    
    # Rejet strict : vérifier que R n'est pas de petit ordre
    # Un R de petit ordre pourrait créer des signatures malléables
    if ed25519.is_small_order(R):
        return False
    
    # Vérifier l'équation [S]B == R + [k]A
    lhs = ed25519.scalar_mult(S, ed25519.B)
    kA = ed25519.scalar_mult(k, A)
    rhs = ed25519.point_add(R, kA)
    
    return lhs == rhs
