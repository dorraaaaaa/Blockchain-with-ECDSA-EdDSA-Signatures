"""
Courbe d'Edwards tordue Ed25519 en coordonnées étendues.

Équation : -x^2 + y^2 = 1 + d*x^2*y^2 avec d = -121665/121666 mod p.
Le cas a = -1 permet d'utiliser les formules unifiées complètes (pas de cas particuliers).

Coordonnées étendues (X, Y, Z, T) : x = X/Z, y = Y/Z, T = X*Y/Z.
L'avantage est d'éviter les inversions modulaires coûteuses dans les opérations de groupe.
"""

from src import fp_ed25519 as fp

# Constantes de la courbe Ed25519
P = fp.P  # 2^255 - 19
A = fp.neg(1, P)  # -1 mod P
D = fp.mul(fp.neg(121665, P), fp.inverse(121666, P), P)  # -121665/121666 mod P

# Paramètres du groupe
N = 2**252 + 27742317777372353535851937790883648493  # Ordre du sous-groupe premier
H = 8  # Cofacteur : l'ordre total du groupe est 8*N

# Point de base B : y = 4/5, x récupéré avec sqrt_ratio et parité paire
_BY = fp.div(4, 5, P)  # y = 4/5 mod P

# Récupérer x via la formule de décodage : x^2 = (y^2 - 1) / (d*y^2 + 1)
_y2 = fp.mul(_BY, _BY, P)
_u = fp.sub(_y2, 1, P)  # y^2 - 1
_v = fp.add(fp.mul(D, _y2, P), 1, P)  # d*y^2 + 1
_BX = fp.sqrt_ratio(_u, _v, P)

# Choisir la racine avec parité paire (bit de signe 0)
if _BX % 2 != 0:
    _BX = fp.neg(_BX, P)

# Point de base en coordonnées étendues
GX = _BX
GY = _BY

# Constante pré-calculée pour l'addition
_2D = fp.add(D, D, P)


class Point:
    """
    Point sur la courbe Ed25519 en coordonnées étendues (X, Y, Z, T).
    
    Invariant : T*Z = X*Y, x = X/Z, y = Y/Z.
    L'élément neutre est (0, 1, 1, 0).
    """
    
    def __init__(self, X: int, Y: int, Z: int, T: int):
        self.X = X % P
        self.Y = Y % P
        self.Z = Z % P
        self.T = T % P
    
    def __eq__(self, other) -> bool:
        """
        Égalité de points par multiplication croisée (évite l'inversion).
        
        Deux points (X1, Y1, Z1, T1) et (X2, Y2, Z2, T2) sont égaux
        si et seulement si X1/Z1 = X2/Z2 et Y1/Z1 = Y2/Z2.
        
        Équivalent à : X1*Z2 = X2*Z1 et Y1*Z2 = Y2*Z1.
        """
        if not isinstance(other, Point):
            return False
        return (fp.mul(self.X, other.Z, P) == fp.mul(other.X, self.Z, P) and
                fp.mul(self.Y, other.Z, P) == fp.mul(other.Y, self.Z, P))
    
    def __hash__(self) -> int:
        """
        Hash basé sur les coordonnées affines (x, y) pour cohérence avec __eq__.
        """
        # Convertir en affine pour éviter des collisions entre représentations équivalentes
        if self.Z == 0:
            # Cas pathologique (ne devrait pas arriver)
            return hash((0, 0))
        z_inv = fp.inverse(self.Z, P)
        x = fp.mul(self.X, z_inv, P)
        y = fp.mul(self.Y, z_inv, P)
        return hash((x, y))
    
    def __repr__(self) -> str:
        return f"Point(X={self.X}, Y={self.Y}, Z={self.Z}, T={self.T})"


# Élément neutre (point à l'infini en coordonnées étendues)
NEUTRAL = Point(0, 1, 1, 0)

# Point de base B
B = Point(GX, GY, 1, fp.mul(GX, GY, P))
G = B  # Alias pour compatibilité


def point_add(P1: Point, P2: Point) -> Point:
    """
    Addition unifiée et complète sur courbe d'Edwards tordue avec a = -1.
    
    Formules de RFC 8032 section 5.1.4 (extended coordinates, a = -1).
    Cette loi d'addition est COMPLÈTE : elle fonctionne pour tous les cas
    (P1 = P2, P1 = -P2, P1 ou P2 = neutre) sans traitement spécial.
    
    Pourquoi complète ? Pour les courbes d'Edwards tordues ax^2 + y^2 = 1 + dx^2y^2,
    la complétude nécessite que a soit un carré et d soit un non-carré modulo p.
    Pour Ed25519, a = -1 est un carré (car p ≡ 1 mod 4) et d est un non-carré,
    donc les dénominateurs dans les formules ne s'annulent jamais.
    
    Le cas a = -1 permet aussi d'utiliser des formules plus rapides : 9M
    (9 multiplications modulaires) au lieu de 10M pour a général.
    
    Algorithme :
    AA = (Y1 - X1) * (Y2 - X2)
    BB = (Y1 + X1) * (Y2 + X2)
    CC = T1 * 2d * T2
    DD = Z1 * 2 * Z2
    EE = BB - AA
    FF = DD - CC
    GG = DD + CC
    HH = BB + AA
    X3 = EE * FF
    Y3 = GG * HH
    Z3 = FF * GG
    T3 = EE * HH
    """
    X1, Y1, Z1, T1 = P1.X, P1.Y, P1.Z, P1.T
    X2, Y2, Z2, T2 = P2.X, P2.Y, P2.Z, P2.T
    
    AA = fp.mul(fp.sub(Y1, X1, P), fp.sub(Y2, X2, P), P)
    BB = fp.mul(fp.add(Y1, X1, P), fp.add(Y2, X2, P), P)
    CC = fp.mul(fp.mul(T1, _2D, P), T2, P)
    DD = fp.mul(fp.mul(Z1, 2, P), Z2, P)
    EE = fp.sub(BB, AA, P)
    FF = fp.sub(DD, CC, P)
    GG = fp.add(DD, CC, P)
    HH = fp.add(BB, AA, P)
    
    X3 = fp.mul(EE, FF, P)
    Y3 = fp.mul(GG, HH, P)
    Z3 = fp.mul(FF, GG, P)
    T3 = fp.mul(EE, HH, P)
    
    return Point(X3, Y3, Z3, T3)


def point_double(pt: Point) -> Point:
    """
    Doublement de point sur courbe d'Edwards tordue avec a = -1.
    
    Formules dédiées de RFC 8032 section 5.1.4 (plus rapides que l'addition).
    Le doublement nécessite seulement 4M + 4S au lieu de 9M pour l'addition.
    
    Algorithme :
    AA = X^2
    BB = Y^2
    CC = 2*Z^2
    HH = AA + BB
    EE = HH - (X + Y)^2
    GG = AA - BB  (car a = -1, donc a*AA = -AA)
    FF = CC + GG
    X3 = EE * FF
    Y3 = GG * HH
    Z3 = FF * GG
    T3 = EE * HH
    """
    X1, Y1, Z1 = pt.X, pt.Y, pt.Z
    
    AA = fp.mul(X1, X1, P)  # X^2
    BB = fp.mul(Y1, Y1, P)  # Y^2
    CC = fp.mul(2, fp.mul(Z1, Z1, P), P)  # 2*Z^2
    HH = fp.add(AA, BB, P)  # AA + BB
    
    # EE = HH - (X + Y)^2
    XpY = fp.add(X1, Y1, P)
    XpY_sq = fp.mul(XpY, XpY, P)
    EE = fp.sub(HH, XpY_sq, P)
    
    GG = fp.sub(AA, BB, P)  # AA - BB (car a = -1)
    FF = fp.add(CC, GG, P)  # CC + GG
    
    X3 = fp.mul(EE, FF, P)
    Y3 = fp.mul(GG, HH, P)
    Z3 = fp.mul(FF, GG, P)
    T3 = fp.mul(EE, HH, P)
    
    return Point(X3, Y3, Z3, T3)


def negate(pt: Point) -> Point:
    """
    Négation d'un point : -(x, y) = (-x, y).
    
    En coordonnées étendues (X, Y, Z, T) :
    - x devient -x donc X devient -X
    - y reste y donc Y reste Y
    - Z reste Z
    - T = X*Y/Z devient -T (car X change de signe)
    """
    return Point(fp.neg(pt.X, P), pt.Y, pt.Z, fp.neg(pt.T, P))


def scalar_mult(k: int, pt: Point) -> Point:
    """
    Multiplication scalaire par double-and-add.
    
    Ne réduit PAS k modulo N, donc N*B = neutre est un test valide.
    
    Pour k négatif : k*P = (-k)*(-P).
    Pour k = 0 : retourne l'élément neutre.
    
    Algorithme : parcours des bits de k de gauche à droite (MSB first).
    """
    if k == 0:
        return NEUTRAL
    
    if k < 0:
        return scalar_mult(-k, negate(pt))
    
    # Double-and-add : traiter les bits de k de gauche à droite
    result = NEUTRAL
    # Trouver le bit le plus significatif
    temp_k = k
    bits = []
    while temp_k > 0:
        bits.append(temp_k & 1)
        temp_k >>= 1
    
    # Parcourir de MSB à LSB
    for bit in reversed(bits):
        result = point_double(result)
        if bit == 1:
            result = point_add(result, pt)
    
    return result


def is_on_curve(pt: Point) -> bool:
    """
    Vérifie qu'un point est sur la courbe Ed25519.
    
    Conditions :
    1. L'invariant des coordonnées étendues : T*Z = X*Y
    2. L'équation de la courbe doit être satisfaite : -x^2 + y^2 = 1 + d*x^2*y^2
    
    Note : Le constructeur Point réduit déjà les coordonnées modulo P,
    donc pas besoin de vérifier 0 <= coord < P.
    """
    # Vérifier l'invariant T*Z = X*Y
    if fp.mul(pt.T, pt.Z, P) != fp.mul(pt.X, pt.Y, P):
        return False
    
    # Si Z = 0, cas invalide (sauf pour des représentations spéciales)
    if pt.Z == 0:
        return False
    
    # Convertir en coordonnées affines
    z_inv = fp.inverse(pt.Z, P)
    x = fp.mul(pt.X, z_inv, P)
    y = fp.mul(pt.Y, z_inv, P)
    
    # Vérifier l'équation de la courbe : -x^2 + y^2 = 1 + d*x^2*y^2
    x2 = fp.mul(x, x, P)
    y2 = fp.mul(y, y, P)
    
    lhs = fp.sub(y2, x2, P)  # -x^2 + y^2
    rhs = fp.add(1, fp.mul(D, fp.mul(x2, y2, P), P), P)  # 1 + d*x^2*y^2
    
    return lhs == rhs


def encode(pt: Point) -> bytes:
    """
    Encode un point en 32 octets selon RFC 8032.
    
    Format :
    - Coordonnée y en little-endian sur 32 octets
    - Bit de signe (bit 7 du dernier octet) = parité de x (bit de poids faible)
    
    Le bit de poids fort du dernier octet encode le signe de x pour permettre
    la récupération complète du point lors du décodage.
    """
    # Convertir en coordonnées affines
    if pt.Z == 0:
        # Cas pathologique
        y = 0
        x = 0
    else:
        z_inv = fp.inverse(pt.Z, P)
        x = fp.mul(pt.X, z_inv, P)
        y = fp.mul(pt.Y, z_inv, P)
    
    # Encoder y en little-endian
    y_bytes = y.to_bytes(32, 'little')
    
    # Extraire le dernier octet et ajouter le bit de signe
    y_bytes_list = list(y_bytes)
    # Bit de signe = parité de x (bit de poids faible)
    sign_bit = x & 1
    # Mettre le bit de signe dans le bit 7 du dernier octet
    y_bytes_list[31] = (y_bytes_list[31] & 0x7F) | (sign_bit << 7)
    
    return bytes(y_bytes_list)


def decode(data: bytes) -> Point:
    """
    Décode un point depuis 32 octets selon RFC 8032.
    
    Rejette :
    - Longueur incorrecte (!= 32)
    - y >= P
    - x non récupérable (u/v n'est pas un carré)
    - x = 0 avec bit de signe = 1
    
    Récupération de x : x^2 = (y^2 - 1) / (d*y^2 + 1) via sqrt_ratio.
    La parité de x est ajustée pour correspondre au bit de signe.
    """
    if len(data) != 32:
        raise ValueError("Les données doivent faire exactement 32 octets")
    
    # Extraire le bit de signe (bit 7 du dernier octet)
    sign_bit = (data[31] >> 7) & 1
    
    # Masquer le bit de signe pour obtenir y
    y_bytes = bytearray(data)
    y_bytes[31] &= 0x7F
    y = int.from_bytes(y_bytes, 'little')
    
    # Vérifier y < P
    if y >= P:
        raise ValueError(f"y doit être < P, mais y = {y}")
    
    # Récupérer x via sqrt_ratio : x^2 = (y^2 - 1) / (d*y^2 + 1)
    y2 = fp.mul(y, y, P)
    u = fp.sub(y2, 1, P)  # y^2 - 1
    v = fp.add(fp.mul(D, y2, P), 1, P)  # d*y^2 + 1
    
    try:
        x = fp.sqrt_ratio(u, v, P)
    except ValueError:
        raise ValueError("x n'est pas récupérable (u/v n'est pas un carré)")
    
    # Vérifier x = 0 avec sign_bit = 1 (interdit)
    if x == 0 and sign_bit == 1:
        raise ValueError("x = 0 avec bit de signe = 1 est invalide")
    
    # Ajuster la parité de x pour correspondre au bit de signe
    if (x & 1) != sign_bit:
        x = fp.neg(x, P)
    
    # Construire le point en coordonnées étendues
    T = fp.mul(x, y, P)
    return Point(x, y, 1, T)


def clamp(s_bytes: bytes) -> int:
    """
    Clamp un scalaire selon RFC 8032 pour EdDSA.
    
    Opérations sur la valeur little-endian de 32 octets :
    - Clear bits 0, 1, 2 (les 3 bits de poids faible)
    - Clear bit 255 (bit de poids fort)
    - Set bit 254
    
    Cela garantit que le scalaire est un multiple de 8 et dans [2^254, 2^255).
    """
    if len(s_bytes) != 32:
        raise ValueError("clamp nécessite exactement 32 octets")
    
    s_list = list(s_bytes)
    
    # Clear bits 0, 1, 2 (les 3 bits de poids faible du premier octet)
    s_list[0] &= 0xF8  # 0xF8 = 11111000
    
    # Clear bit 255 et set bit 254 (dernier octet)
    s_list[31] &= 0x7F  # Clear bit 7 (bit 255)
    s_list[31] |= 0x40  # Set bit 6 (bit 254)
    
    return int.from_bytes(s_list, 'little')


def is_small_order(pt: Point) -> bool:
    """
    Teste si un point est d'ordre petit (divisant le cofacteur 8).
    
    Un point est d'ordre petit si 8*pt = neutre.
    Ces points appartiennent au sous-groupe de torsion.
    """
    return scalar_mult(8, pt) == NEUTRAL


def is_in_prime_subgroup(pt: Point) -> bool:
    """
    Teste si un point est dans le sous-groupe premier d'ordre N.
    
    Un point est dans le sous-groupe premier si N*pt = neutre.
    Cela exclut les points de torsion pure.
    """
    return scalar_mult(N, pt) == NEUTRAL
