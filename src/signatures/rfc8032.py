"""
Primitives RFC 8032 section 5.1 pour EdDSA/Ed25519.

Ce module est volontairement interne (comme rfc6979.py pour ECDSA) : il contient
les helpers cryptographiques dérivés du RFC 8032, réutilisables par eddsa.py.
Aucune dépendance circulaire : on importe uniquement hashlib et src.curves.ed25519.

Les fonctions implémentent les opérations de bas niveau décrites dans le RFC :
- Expansion de seed (clamp + prefix)
- Hachage vers scalaire (SHA-512 → little-endian → mod N)
- Encodage/décodage de scalaires
- Vérification de canonicité (S < N)
"""

import hashlib
from src.curves import ed25519


def expand_seed(seed: bytes) -> tuple[int, bytes]:
    """
    Expansion du seed selon RFC 8032 section 5.1.5 et 5.1.6.
    
    Paramètres :
    - seed : 32 octets (clé privée EdDSA)
    
    Retourne : (s, prefix) où :
    - s : scalaire secret clamped (entier dans [2^254, 2^255) et multiple de 8)
    - prefix : 32 octets utilisés pour dériver le nonce déterministe
    
    Algorithme :
    1. h = SHA-512(seed) : expansion en 64 octets
    2. s = clamp(h[0:32]) : scalaire secret avec bits 0-2 cleared, bit 254 set, bit 255 cleared
    3. prefix = h[32:64] : partie utilisée pour la génération déterministe du nonce
    
    Le clamping garantit que s est multiple de 8 (annule le cofacteur) et dans
    l'intervalle [2^254, 2^255) pour une multiplication scalaire à temps constant.
    """
    if len(seed) != 32:
        raise ValueError("seed doit faire exactement 32 octets")
    
    # Expansion : h = SHA-512(seed)
    h = hashlib.sha512(seed).digest()
    
    # Partie secrète clampée : s = clamp(h[0:32])
    s = ed25519.clamp(h[:32])
    
    # Prefix pour le nonce déterministe
    prefix = h[32:]
    
    return (s, prefix)


def hash_to_scalar(*parts: bytes) -> int:
    """
    Hache plusieurs parties et réduit le résultat modulo N.
    
    Paramètres :
    - parts : un ou plusieurs bytes à concaténer avant hachage
    
    Retourne : entier dans [0, N) où N est l'ordre du sous-groupe premier d'Ed25519
    
    Algorithme (RFC 8032 section 5.1.6 et 5.1.7) :
    1. Concaténer toutes les parties
    2. h = SHA-512(concat)
    3. Interpréter h en little-endian comme un entier
    4. Réduire modulo N
    
    Cette fonction est utilisée pour :
    - Calcul du nonce r = H(prefix || M) mod N
    - Calcul du challenge k = H(R || A || M) mod N
    """
    concatenated = b"".join(parts)
    h = hashlib.sha512(concatenated).digest()
    return int.from_bytes(h, 'little') % ed25519.N


def deterministic_nonce(prefix: bytes, message: bytes) -> int:
    """
    Génère le nonce déterministe r selon RFC 8032 section 5.1.6.
    
    Paramètres :
    - prefix : 32 octets issus de l'expansion du seed (h[32:64])
    - message : octets arbitraires du message à signer
    
    Retourne : r dans [0, N) où N est l'ordre du sous-groupe premier
    
    Algorithme :
    r = H(prefix || M) mod N
    
    Le nonce est déterministe (dépend uniquement du seed et du message), ce qui
    élimine les risques de réutilisation de nonce présents dans ECDSA.
    """
    return hash_to_scalar(prefix, message)


def challenge(R_bytes: bytes, A_bytes: bytes, message: bytes) -> int:
    """
    Calcule le challenge Fiat-Shamir k selon RFC 8032 section 5.1.6 et 5.1.7.
    
    Paramètres :
    - R_bytes : 32 octets (point R encodé, première partie de la signature)
    - A_bytes : 32 octets (clé publique A encodée)
    - message : octets arbitraires du message
    
    Retourne : k dans [0, N) où N est l'ordre du sous-groupe premier
    
    Algorithme :
    k = H(R || A || M) mod N
    
    Le challenge lie cryptographiquement R, A et M. C'est la transformation de
    Fiat-Shamir qui rend le protocole non-interactif et résistant aux attaques
    par rejeu ou substitution.
    """
    return hash_to_scalar(R_bytes, A_bytes, message)


def encode_scalar(S: int) -> bytes:
    """
    Encode un scalaire en 32 octets little-endian.
    
    Paramètres :
    - S : entier (typiquement dans [0, N))
    
    Retourne : 32 octets représentation little-endian de S
    
    Utilisé pour encoder la partie S de la signature (R, S).
    """
    return S.to_bytes(32, 'little')


def decode_scalar(data: bytes) -> int:
    """
    Décode un scalaire depuis 32 octets little-endian.
    
    Paramètres :
    - data : 32 octets
    
    Retourne : entier représenté par data en little-endian
    
    Note : cette fonction ne vérifie PAS que S < N. Utiliser is_canonical_scalar
    pour la vérification de canonicité.
    """
    if len(data) != 32:
        raise ValueError("data doit faire exactement 32 octets")
    return int.from_bytes(data, 'little')


def is_canonical_scalar(S: int) -> bool:
    """
    Vérifie si un scalaire est canonique (S < N).
    
    Paramètres :
    - S : entier à vérifier
    
    Retourne : True si S < N, False sinon
    
    Cette vérification est essentielle pour la non-malléabilité des signatures :
    si S >= N, alors (R, S) et (R, S mod N) vérifieraient tous deux l'équation
    de signature, permettant une attaque de malléabilité.
    
    RFC 8032 section 5.1.7 exige explicitement le rejet de S >= N.
    """
    return S < ed25519.N
