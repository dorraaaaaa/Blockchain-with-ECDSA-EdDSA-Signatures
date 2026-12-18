# TH2 — Structures algébriques et preuve de correction d'EdDSA

*Section théorique EdDSA / Ed25519*

## 1. Corps fini, courbes d'Edwards et groupes

**Corps fini F_p.** Pour p premier, l'ensemble {0, 1, ..., p-1} muni de
l'addition et de la multiplication modulo p forme un corps : tout
élément non nul y possède un inverse pour la multiplication (petit
théorème de Fermat : a^(p-1) ≡ 1 mod p pour a ≠ 0, d'où a^(p-2) ≡ a^-1 mod p).
Ed25519 travaille dans F_p avec p = 2^255 − 19.

**Courbe d'Edwards tordue.** Contrairement à la forme de Weierstrass
(y² = x³ + ax + b) utilisée par secp256k1, Ed25519 utilise une forme
d'Edwards tordue définie par l'équation :

    −x² + y² = 1 + d·x²·y²  (mod p)

avec d = −121665/121666 mod p. Cette forme offre plusieurs avantages :
- Loi d'addition **complète** (pas de cas particuliers pour P = Q ou P = O)
- Meilleure résistance aux attaques par canaux auxiliaires
- Addition plus rapide en pratique

**Coordonnées étendues.** Pour éviter les inversions modulaires
coûteuses, on représente un point (x, y) par quatre coordonnées (X, Y, Z, T)
telles que :

    x = X/Z,  y = Y/Z,  x·y = T/Z

Le point neutre est O = (0, 1) en affine, soit (0, 1, 1, 0) en coordonnées
étendues.

**Groupe des points.** L'ensemble des couples (x, y) de F_p × F_p
vérifiant −x² + y² = 1 + d·x²·y² (mod p), auquel on ajoute le point
neutre O, forme un groupe abélien pour l'opération d'addition de points :

- élément neutre : O = (0, 1) ;
- opposé de (x, y) : (−x, y) ;
- addition de deux points : donnée par les formules complètes d'Edwards.

**Loi d'addition complète** (en coordonnées affines) :

    (x₁, y₁) + (x₂, y₂) = ((x₁y₂ + y₁x₂)/(1 + dx₁x₂y₁y₂), (y₁y₂ − x₁x₂)/(1 − dx₁x₂y₁y₂))

Cette formule fonctionne pour **tous** les cas (doublement, addition,
élément neutre) sans branchement conditionnel, contrairement à Weierstrass.

**Cofacteur et sous-groupes.** Le groupe complet des points d'Ed25519 a un
ordre de 8·ℓ où ℓ est un grand premier (ℓ ≈ 2^252). Le cofacteur h = 8
signifie qu'il existe un sous-groupe de torsion de 8 points (incluant O)
qui ne sont pas dans le sous-groupe premier d'ordre ℓ.

Le point générateur B engendre le sous-groupe premier d'ordre ℓ. Les clés
EdDSA vivent dans ce sous-groupe : clé publique A = [s]B où s est dérivé
de la clé privée (seed).

## 2. Schéma de signature EdDSA

Soit H une fonction de hachage (SHA-512 pour Ed25519).

**Génération de clés** (à partir d'un seed de 32 octets) :

1. h = SHA-512(seed), donnant 64 octets ;
2. s = clamp(h[0:32]) où clamp :
   - met à 0 les bits 0, 1, 2 (rend s multiple de 8, annule le cofacteur) ;
   - met à 0 le bit 255 et à 1 le bit 254 (fixe s ∈ [2^254, 2^255)) ;
3. prefix = h[32:64] (utilisé pour le nonce déterministe) ;
4. A = [s]B (clé publique, encodée en 32 octets).

**Signature** (totalement déterministe, pas d'aléa) :

1. r = H(prefix ‖ M) mod ℓ (nonce déterministe dépendant du seed et du message) ;
2. R = [r]B (engagement) ;
3. k = H(R ‖ A ‖ M) mod ℓ (challenge Fiat-Shamir) ;
4. S = (r + k·s) mod ℓ (réponse) ;
5. signature = (R, S), encodée en 64 octets (32 octets pour R, 32 pour S).

**Vérification** (cofactorless, sans multiplication par le cofacteur) :

1. Décoder A (clé publique) et R depuis la signature ;
2. Vérifier que S < ℓ (non-malléabilité) ;
3. k = H(R ‖ A ‖ M) mod ℓ (recalculer le challenge) ;
4. Vérifier que [S]B = R + [k]A.

**Vérification stricte** (verify_strict, recommandée) :

Même procédure, mais rejeter explicitement si :
- A est de petit ordre (A ∈ sous-groupe de torsion) ;
- R est de petit ordre.

Cela protège contre les forgeries avec clés/nonces malveillants et garantit
la cohérence entre implémentations (crucial pour consensus blockchain).

## 3. Preuve de correction

On montre que pour une signature correctement produite, la vérification
réussit toujours.

Par construction de la signature, on a :

    S = r + k·s  (mod ℓ)

Donc, dans le groupe engendré par B (d'ordre ℓ, donc tout calcul
scalaire se fait modulo ℓ) :

    [S]B = [(r + k·s)]B
         = [r]B + [k·s]B    (linéarité de la multiplication scalaire)
         = [r]B + [k]([s]B)
         = R + [k]A         (car R = [r]B et A = [s]B par définition)

L'équation de vérification [S]B = R + [k]A est donc **toujours satisfaite**
pour une signature honnête : **EdDSA est correct**.

**Sécurité.** Ce calcul montre aussi où se situe la sécurité :
- Un attaquant ne connaissant pas s ne peut pas calculer S = r + k·s sans
  résoudre le problème du logarithme discret (retrouver s à partir de A = [s]B).
- Le challenge k = H(R ‖ A ‖ M) lie la signature au message (Fiat-Shamir),
  empêchant la forgerie ou la modification.
- Le nonce déterministe r = H(prefix ‖ M) élimine **complètement** le risque
  de réutilisation de nonce (contrairement à ECDSA où c'était la faille SEC1).

## 4. Comparaison ECDSA vs EdDSA

| Aspect | ECDSA (secp256k1) | EdDSA (Ed25519) |
|--------|-------------------|-----------------|
| **Courbe** | Weierstrass : y² = x³ + 7 | Edwards tordue : −x² + y² = 1 + dx²y² |
| **Corps** | F_p, p = 2^256 − 2^32 − 977 | F_p, p = 2^255 − 19 |
| **Ordre** | n ≈ 2^256 (cofacteur h = 1) | ℓ ≈ 2^252 (cofacteur h = 8) |
| **Nonce** | Aléatoire ou déterministe (RFC 6979) | **Strictement déterministe** |
| **Signature** | (r, s) où r = ([k]G)_x mod n | (R, S) où R = [r]B point complet |
| **Taille signature** | 64 octets (r, s encodés) | 64 octets (R point + S scalaire) |
| **Loi d'addition** | Cas particuliers (doublement ≠ addition) | **Complète** (pas de branchements) |
| **Malléabilité** | (r, s) et (r, −s) tous deux valides | S < ℓ élimine la malléabilité |
| **Canaux auxiliaires** | Vulnérable (branchements conditionnels) | Plus résistant (addition uniforme) |
| **Réutilisation nonce** | **Faille critique** (SEC1) | **Impossible** (nonce déterministe) |
| **Performance** | ~80k cycles (vérif) | ~60k cycles (vérif, plus rapide) |

**Avantages d'EdDSA** :
- Pas de réutilisation de nonce possible (sécurité prouvée) ;
- Meilleure résistance aux timing attacks ;
- Addition complète (implémentation plus simple et sûre) ;
- Légèrement plus rapide en pratique.

**Inconvénients d'EdDSA** :
- Cofacteur h = 8 crée des risques si mal géré (voir section 5) ;
- Moins de déploiement historique (Bitcoin utilise ECDSA).

## 5. Attaques de cofacteur (SEC3)

Le cofacteur h = 8 d'Ed25519 crée un sous-groupe de torsion de 8 points.
Si ces points sont acceptés comme clés publiques ou composantes de signature,
plusieurs attaques deviennent possibles.

### 5.1. Forgery avec clé de petit ordre

**Attaque** : Utiliser A = point neutre (ordre 1) comme clé publique.

Avec A = O et une signature (R = O, S = 0), l'équation de vérification devient :

    [0]B = O + [k]O
    O = O  (toujours vrai pour tout message !)

Cette "signature" est acceptée par verify() pour **n'importe quel message**.

**Résultats de vérification** :
- verify() : **True** (l'équation est satisfaite)
- verify_cofactored() : **True** ([8]O = O, équation encore vraie)
- verify_strict() : **False** (rejette A de petit ordre)

### 5.2. Signature avec torsion dans R (consensus split)

**Attaque** : Créer une signature où R = [r]B + T avec T un point de torsion
d'ordre 8.

L'équation cofactorisée [8][S]B = [8]R + [8][k]A élimine T (car [8]T = O),
mais l'équation cofactorless [S]B = R + [k]A ne tient plus.

**Résultats de vérification** :
- verify() : **False** (R contient de la torsion)
- verify_cofactored() : **True** ([8]T = O élimine la torsion)
- verify_strict() : **False** (R de petit ordre détecté)

**Risque critique** : Différentes implémentations acceptent/rejettent
différemment → **split de consensus** dans une blockchain où certains nœuds
utilisent verify_cofactored() et d'autres verify() ou verify_strict().

### 5.3. Points de torsion

Les 8 points du sous-groupe de torsion incluent :
- **Ordre 1** : O = (0, 1) (point neutre)
- **Ordre 2** : (0, −1) où [2]P = O mais P ≠ O
- **Ordre 4** : (√(−1), 0) et (−√(−1), 0) où [4]P = O mais [2]P ≠ O
- **Ordre 8** : 4 autres points

Tous vérifient [8]P = O.

### 5.4. Contre-mesures

**RFC 8032** autorise à la fois la vérification cofactorless et cofactored,
mais ne prescrit pas le rejet strict des points de petit ordre.

**Recommandations pour blockchain/applications critiques** :
1. **Choisir UN SEUL mode de vérification** pour tout le réseau ;
2. **verify_strict()** recommandé : rejette explicitement A et R de petit ordre ;
3. **Rejeter les encodages non-canoniques** lors du décodage ;
4. **Vérifier que A ∈ sous-groupe premier** lors de la réception de clés.

**Note importante** : verify_cofactored() **n'élimine PAS** les clés de
petit ordre, il élimine seulement la composante de torsion de R. La forgery
avec A = O est acceptée par verify_cofactored().

## 6. Clamping et multiplication scalaire

Le **clamping** de s dans Ed25519 effectue trois opérations :

1. **Clear bits 0-2** : s devient multiple de 8
   - Annule le cofacteur lors de [s]P pour tout point P
   - Si P contient de la torsion, [s]P est dans le sous-groupe premier
   - Pour EdDSA, B est déjà dans le sous-groupe premier, donc cette opération
     est surtout pertinente pour X25519 (Diffie-Hellman)

2. **Clear bit 255, set bit 254** : s ∈ [2^254, 2^255)
   - Fixe la longueur binaire du scalaire
   - Permet une multiplication scalaire à temps constant
   - Évite les branchements conditionnels sur la longueur

Le clamping assure que toutes les clés privées ont la même structure binaire,
éliminant les variations de timing qui pourraient révéler des bits du secret.

## 7. Encodage et compression de points

**Encodage Ed25519** (32 octets) :
- y encodé en little-endian sur 255 bits
- bit 255 (MSB) encode le signe de x
- x est reconstruit en résolvant l'équation de la courbe : x² = (y² − 1)/(dy² + 1)

**Avantage** : Compression automatique (seulement y + 1 bit pour x), pas besoin
de formats multiples comme dans secp256k1 (compressed/uncompressed).

**Décodage** :
1. Extraire y et le bit de signe de x
2. Calculer x² mod p
3. Si x² n'est pas un carré, rejeter (point invalide)
4. Calculer x = √(x²) via sqrt_ratio (RFC 8032, optimisé pour p ≡ 5 mod 8)
5. Ajuster le signe de x selon le bit 255

## 8. RFC 8032 et interopérabilité

Ed25519 suit strictement **RFC 8032 section 7.1** :
- Génération de clés déterministe à partir d'un seed
- Signature déterministe (pas d'aléa)
- Vérification cofactorless par défaut
- Encodage little-endian pour y et S
- Vecteurs de test officiels (TEST 1, TEST 2, TEST 3, TEST 1024, TEST SHA(abc))

**Interopérabilité vérifiée** avec :
- libsodium (C, via PyNaCl)
- cryptography (Python)
- ed25519-dalek (Rust)
- Autres implémentations RFC-compliant

## 9. Résumé des propriétés cryptographiques

**Sécurité** (niveau ~128 bits) :
- Basée sur le problème du logarithme discret sur courbe elliptique (ECDLP)
- Nonce déterministe élimine les attaques par réutilisation
- Pas de malléabilité grâce à S < ℓ

**Performance** :
- Génération de clé : ~100k cycles
- Signature : ~150k cycles
- Vérification : ~60k cycles (batch : ~25k cycles/signature)

**Résistance aux attaques** :
- Timing attacks : résistance accrue (addition complète)
- Fautes/canaux auxiliaires : meilleure qu'ECDSA
- Quantum : vulnérable comme tous les schémas ECC (Shor)

---

*Références* :
- RFC 8032 : Edwards-Curve Digital Signature Algorithm (EdDSA)
- D. J. Bernstein et al. : High-speed high-security signatures (2011)
- libsodium documentation : Signatures (Ed25519)
