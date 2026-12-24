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
- Addition plus rapide en pratique

**Coordonnées étendues.** Pour éviter les inversions modulaires
coûteuses, on représente un point (x, y) par quatre coordonnées (X, Y, Z, T)
telles que :

    x = X/Z,  y = Y/Z,  x·y = T/Z

Le point neutre est O = (0, 1) en affine, soit (0, 1, 1, 0) en coordonnées
étendues.

**Groupe des points.** L'ensemble des couples (x, y) de F_p × F_p
vérifiant −x² + y² = 1 + d·x²·y² (mod p) forme un groupe abélien pour
l'opération d'addition de points :

- élément neutre : O = (0, 1) ;
- opposé de (x, y) : (−x, y) ;
- addition de deux points : donnée par les formules complètes d'Edwards.

**Loi d'addition complète** (en coordonnées affines, pour a = −1) :

    (x₁, y₁) + (x₂, y₂) = ((x₁y₂ + y₁x₂)/(1 + dx₁x₂y₁y₂), (y₁y₂ + x₁x₂)/(1 − dx₁x₂y₁y₂))

Cette formule fonctionne pour **tous** les cas (doublement, addition,
élément neutre) sans branchement conditionnel, contrairement à Weierstrass.
On vérifie par exemple que P + (−P) = (x, y) + (−x, y) donne bien (0, 1) : le
numérateur de x₃ est xy + y(−x) = 0 ; le dénominateur de x₃ est 1 − dx²y² et
le dénominateur de y₃ est 1 + dx²y². Le numérateur de y₃ est y² + x(−x) = y² − x².
Par l'équation de la courbe −x² + y² = 1 + dx²y², on a y² − x² = 1 + dx²y²,
qui s'annule avec le dénominateur de y₃, donnant y₃ = 1. Ainsi P + (−P) = (0, 1) = O.

### 1.1. Dérivation de la loi d'addition et complétude

**TODO** : démonstration formelle de la loi d'addition à partir de l'intersection
courbe/droite et preuve que les dénominateurs ne s'annulent jamais (complétude).
Voir D. J. Bernstein, P. Birkner, M. Joye, T. Lange, C. Peters, "Twisted Edwards
Curves" (2008) : a carré et d non-carré impliquent l'addition complète.

**Cofacteur et sous-groupes.** Le groupe complet des points d'Ed25519 a un
ordre de 8·ℓ où ℓ est un grand premier (ℓ ≈ 2^252, noté N dans le code).
Le cofacteur h = 8 signifie qu'il existe un sous-groupe de torsion cyclique
d'ordre 8 (8 points incluant O). Seul O appartient à la fois au sous-groupe
de torsion et au sous-groupe premier d'ordre ℓ.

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

Cette vérification suit la pratique de libsodium et ed25519-dalek mais n'est
pas requise par RFC 8032. Elle protège contre les forgeries avec clés/nonces
malveillants et garantit la cohérence entre implémentations (crucial pour
consensus blockchain).

**Note** : verify_strict rejette les points de petit ordre (ordre 1, 2, 4, 8)
mais n'exclut pas les points d'ordre mixte (points contenant une composante
dans le sous-groupe premier). Le test plus strict pour vérifier que A appartient
au sous-groupe premier est scalar_mult(N, A) == NEUTRAL (vérifier [ℓ]A = O).

## 3. Preuve de correction

On montre que pour une signature correctement produite, la vérification
réussit toujours.

Par construction de la signature, on a :

    S = r + k·s  (mod ℓ)

Donc, dans le groupe engendré par B (d'ordre ℓ, donc [ℓ]B = O) :

    [S]B = [r + k·s]B    (S réduit mod ℓ car [ℓ]B = O)
         = [r]B + [k·s]B  (linéarité de la multiplication scalaire)
         = [r]B + [k]([s]B)
         = R + [k]A       (car R = [r]B et A = [s]B par définition)

L'équation de vérification [S]B = R + [k]A est donc **toujours satisfaite**
pour une signature honnête : **EdDSA est correct**.

**Vérification cofactorisée.** L'équation cofactorisée [8][S]B = [8]R + [8][k]A
(RFC 8032 section 5.1.7) s'obtient en multipliant les deux membres de l'équation
cofactorless par 8. Elle élimine la composante de torsion de R mais n'élimine
pas les clés de petit ordre.

**Sécurité.** Ce calcul montre aussi où se situe la sécurité :
- Un attaquant ne connaissant pas s ne peut pas calculer S = r + k·s sans
  résoudre le problème du logarithme discret (retrouver s à partir de A = [s]B).
- Le challenge k = H(R ‖ A ‖ M) lie la signature au message (Fiat-Shamir),
  empêchant la forgerie ou la modification.
- Le nonce déterministe r = H(prefix ‖ M) élimine le risque de défaillance du
  générateur aléatoire (contrairement à ECDSA où c'était la faille SEC1) mais
  ne protège pas contre les attaques par injection de fautes (Romailler & Pelissier, 2017).

Cet argument est **heuristique** ; la preuve formelle de sécurité repose sur le
modèle de l'oracle aléatoire (Bernstein et al., 2011).

## 4. Comparaison ECDSA vs EdDSA

| Aspect | ECDSA (secp256k1) | EdDSA (Ed25519) |
|--------|-------------------|-----------------|
| **Courbe** | Weierstrass : y² = x³ + 7 | Edwards tordue : −x² + y² = 1 + dx²y² |
| **Corps** | F_p, p = 2^256 − 2^32 − 977 | F_p, p = 2^255 − 19 |
| **Ordre** | n ≈ 2^256 (cofacteur h = 1) | ℓ ≈ 2^252 (cofacteur h = 8) |
| **Nonce** | Aléatoire ou déterministe (RFC 6979) | **Strictement déterministe** |
| **Signature** | (r, s) où r = ([k]G)_x mod n | (R, S) où R = [r]B point complet |
| **Taille signature** | 64 octets (r, s encodés) | 64 octets (R point + S scalaire) |
| **Loi d'addition** | Cas particuliers (doublement ≠ addition) | **Complète** (pas de branchements cas/cas) |
| **Malléabilité** | (r, s) et (r, −s) tous deux valides | S < ℓ exclut la forme (R, S+ℓ) ; encodages non canoniques et torsion traités par décodage strict et verify_strict |
| **Canaux auxiliaires** | Branchements cas/cas en addition peut réduire les risques de timing attacks | Addition complète retire les branches cas/cas ; implémentation complète en temps constant requiert aussi scalar_mult à temps constant |
| **Réutilisation nonce** | **Faille critique** (SEC1) | Nonce déterministe (élimine défaillance RNG) |
| **Performance** | À compléter après le benchmark E2 | À compléter après le benchmark E2 |

**Note implémentation** : Notre Ed25519 utilise des coordonnées étendues sans
inversions modulaires ; notre secp256k1 utilise des coordonnées affines avec
une inversion par addition. Les résultats de performance dépendent de ces choix.

**Avantages d'EdDSA** :
- Nonce déterministe élimine les défaillances RNG ;
- Addition complète (retire les branchements liés aux cas particuliers) ;
- Implémentation plus simple (pas de cas d'exception P = ±Q) ;
- Performance à compléter après le benchmark E2.

**Note** : L'addition complète retire les branchements sur cas particuliers mais
ne suffit pas à elle seule pour garantir un temps constant ; ECDSA peut aussi
être implémenté en temps constant avec des formules complètes. Notre implémentation
Python scalar_mult n'est pas à temps constant.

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

**Attaque** : Un signataire malveillant (possédant la clé secrète) crée une
signature où R = [r]B + T avec T un point de torsion d'ordre 8.

L'équation cofactorisée [8][S]B = [8]R + [8][k]A élimine T (car [8]T = O),
mais l'équation cofactorless [S]B = R + [k]A ne tient plus (R contient une
composante de torsion qui ne s'annule pas).

**Résultats de vérification** :
- verify() : **False** (équation cofactorless échoue)
- verify_cofactored() : **True** ([8]T = O élimine la torsion)
- verify_strict() : **False** (l'équation cofactorless échoue ; noter que
  verify_strict effectue les mêmes calculs que verify et rejette quand
  l'équation cofactorless échoue, même si R n'est pas de petit ordre pur
  car R = [r]B + T contient une composante d'ordre premier)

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
   - Fixe la longueur binaire du scalaire (cache la longueur en bits du secret)
   - Impose comme précondition un scalaire de taille fixe pour la multiplication
     scalaire à temps constant (ladder)

**EdDSA = clamping + déterminisme + hachage.** Le clamping seul ne garantit
pas un temps constant ; EdDSA combine clamping, nonce déterministe r = H(prefix ‖ M),
et hachage de la clé privée pour former le secret s.

## 7. Encodage et compression de points

**Encodage Ed25519** (32 octets) :
- y encodé en little-endian sur 255 bits
- bit 255 (MSB) encode le signe de x
- x est reconstruit en résolvant l'équation de la courbe : x² = (y² − 1)/(dy² + 1)

**Avantage** : Compression automatique (seulement y + 1 bit pour x), pas besoin
de formats multiples comme dans secp256k1 (compressed/uncompressed).

**Décodage** (avec règles de rejet strictes) :
1. Extraire y et le bit de signe de x
2. Rejeter si y ≥ p (encodage non-canonique)
3. Calculer x² mod p via l'équation de la courbe
4. Si x² n'est pas un carré, rejeter (point invalide)
5. Calculer x = √(x²) via sqrt_ratio (RFC 8032, optimisé pour p ≡ 5 mod 8)
6. Rejeter si x = 0 et le bit de signe vaut 1 (encodage non-canonique)
7. Ajuster le signe de x selon le bit 255

## 8. RFC 8032 et interopérabilité

Ed25519 suit **RFC 8032** :
- Algorithmes de signature/vérification : section 5.1
- Vecteurs de test officiels : section 7.1 (TEST 1, TEST 2, TEST 3, TEST 1024, TEST SHA(abc))
- Génération de clés déterministe à partir d'un seed
- Signature déterministe (pas d'aléa)
- Notre verify() utilise l'équation cofactorless [S]B = R + [k]A (autorisée par
  RFC 8032 section 5.1.7 comme alternative) ; l'équation cofactorisée
  [8][S]B = [8]R + [8][k]A est l'équation énoncée par défaut dans RFC 8032
  section 5.1.7
- Encodage little-endian pour y et S

**Interopérabilité vérifiée** avec :
- Tous les vecteurs de test RFC 8032 section 7.1
- PyNaCl (binding Python de libsodium)
- cryptography (bibliothèque Python)

## 9. Résumé des propriétés cryptographiques

**Sécurité** (niveau ~128 bits) :
- Basée sur le problème du logarithme discret sur courbe elliptique (ECDLP)
- Nonce déterministe élimine les défaillances du générateur aléatoire
- S < ℓ exclut la forme (R, S+ℓ) ; encodages non canoniques et torsion traités
  par décodage strict et verify_strict

**Performance** (à compléter après le benchmark E2) :
- Génération de clé : rapide
- Signature : à comparer avec ECDSA
- Vérification : à comparer avec ECDSA

**Résistance aux attaques** :
- Timing attacks : addition complète retire les branches cas/cas ; implémentation
  complète en temps constant requiert aussi scalar_mult à temps constant
- Fautes/canaux auxiliaires : nonce déterministe élimine RNG mais pas injection de fautes
- Quantum : vulnérable comme tous les schémas ECC (algorithme de Shor)

---

*Références* :
- RFC 8032 : Edwards-Curve Digital Signature Algorithm (EdDSA)
- D. J. Bernstein et al. : High-speed high-security signatures (2011)
- D. J. Bernstein, P. Birkner, M. Joye, T. Lange, C. Peters : Twisted Edwards
  Curves (AFRICACRYPT 2008)
- Y. Romailler & S. Pelissier : Practical fault attack against the Ed25519 and EdDSA
  signature schemes (FDTC 2017)
- libsodium documentation : Signatures (Ed25519)

