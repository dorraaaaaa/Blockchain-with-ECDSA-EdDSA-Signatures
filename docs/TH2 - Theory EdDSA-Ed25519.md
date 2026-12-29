# TH2 — Structures algébriques et preuve de correction d'EdDSA

*Section théorique EdDSA / Ed25519 (inclut SEC3 et SEC4)*

## 1. Corps fini, courbes d'Edwards et groupes

**Corps fini F_p.** Pour p premier, l'ensemble {0, 1, ..., p−1} muni de l'addition et de la multiplication modulo p forme un corps : tout élément non nul possède un inverse (petit théorème de Fermat : a^(p−1) ≡ 1 mod p pour a ≠ 0, d'où a^(p−2) ≡ a^(−1) mod p). Ed25519 travaille dans F_p avec p = 2^255 − 19.

**Courbe d'Edwards tordue.** Contrairement à la forme de Weierstrass (y² = x³ + ax + b) utilisée par secp256k1, Ed25519 utilise la courbe

    −x² + y² = 1 + d·x²·y²  (mod p),   avec d = −121665/121666 mod p.

Cette forme offre une loi d'addition **complète** (aucun cas particulier) et efficace en pratique.

**Coordonnées étendues.** Pour éviter les inversions modulaires, un point (x, y) est représenté par (X, Y, Z, T) avec x = X/Z, y = Y/Z et x·y = T/Z. Le point neutre O = (0, 1) s'écrit (0, 1, 1, 0).

**Groupe des points.** Les points de la courbe forment un groupe abélien :

- élément neutre : O = (0, 1) ;
- opposé de (x, y) : (−x, y) ;
- addition :

      x₃ = (x₁y₂ + y₁x₂) / (1 + d·x₁x₂y₁y₂)
      y₃ = (y₁y₂ + x₁x₂) / (1 − d·x₁x₂y₁y₂)

### 1.1. Dérivation de la loi d'addition

La courbe d'Edwards est de degré 4 : la construction « droite et troisième point » ne s'y applique pas directement. On passe par la courbe de Montgomery birationnellement équivalente (Curve25519, RFC 7748) :

    v² = u³ + A·u² + u,   A = 486662.

Le changement de variables, avec c² = −(A + 2) = −486664, est :

    u = (1 + y)/(1 − y),   v = c·u/x
    x = c·u/v,             y = (u − 1)/(u + 1)

Sur la courbe de Montgomery, la règle de la corde et de la tangente donne, pour P₃ = P₁ + P₂ :

    λ = (v₂ − v₁)/(u₂ − u₁)            si u₁ ≠ u₂
    λ = (3u₁² + 2A·u₁ + 1)/(2v₁)       si P₁ = P₂ (avec v₁ ≠ 0)
    u₃ = λ² − A − u₁ − u₂
    v₃ = λ(u₁ − u₃) − v₁

On remplace (uᵢ, vᵢ) par leurs expressions en (xᵢ, yᵢ), puis on revient à (x₃, y₃). Après simplification à l'aide des équations des deux points, on obtient les formules de la section 1. Ce calcul établit la loi pour les points où les expressions ci-dessus sont définies ; la section 1.2 montre que les formules obtenues restent définies pour tous les points.

**Doublement** (P₁ = P₂ = (x, y)) :

    x₃ = 2xy / (1 + d·x²y²),   y₃ = (y² + x²) / (1 − d·x²y²)

**Élément neutre** (P₁ = O) : x₃ = x₂ et y₃ = y₂, donc O + P₂ = P₂.

**Opposé** : pour (x, y) + (−x, y),

    x₃ = (xy − yx)/(1 − d·x²y²) = 0
    y₃ = (y² − x²)/(1 + d·x²y²) = 1

car l'équation de la courbe donne y² − x² = 1 + d·x²y². Donc P + (−P) = O.

### 1.2. Complétude (non-annulation des dénominateurs)

Pour une courbe ax² + y² = 1 + dx²y², il **suffit** que a soit un carré et d un non-carré dans F_p (Bernstein et al., 2008).

- p ≡ 1 (mod 4), donc a = −1 est un carré.
- d = −121665/121666 est un non-carré (vérifiable par le critère d'Euler : d^((p−1)/2) ≡ −1 mod p).

**Preuve.** Soit i² = −1, x′ⱼ = i·xⱼ et d′ = −d. Les points vérifient x′² + y² = 1 + d′x′²y², et d′ est un non-carré. Supposons ε = d′x′₁x′₂y₁y₂ = ±1 ; alors x′₁, x′₂, y₁, y₂ sont non nuls. On a :

    d′x′₁²y₁²(x′₂² + y₂²) = d′x′₁²y₁² + ε² = x′₁² + y₁²

On en déduit :

    (x′₁ + εy₁)² = d′x′₁²y₁²(x′₂ + y₂)²
    (x′₁ − εy₁)² = d′x′₁²y₁²(x′₂ − y₂)²

Au moins l'un de x′₂ + y₂ ou x′₂ − y₂ est non nul, donc d′ serait un carré : contradiction. Comme ε = d·x₁x₂y₁y₂, aucun des deux dénominateurs ne s'annule. ∎

**Conséquence.** La même formule traite l'addition, le doublement, l'élément neutre et l'opposé, sans branchement sur ces cas.

### 1.3. Cofacteur et sous-groupes

Le groupe des points d'Ed25519 a pour ordre 8·ℓ, où ℓ ≈ 2^252 est premier (noté N dans le code). Le cofacteur h = 8 correspond à un sous-groupe de torsion cyclique d'ordre 8. Seul O appartient à la fois à ce sous-groupe et au sous-groupe d'ordre ℓ. Le point de base B engendre ce dernier.

## 2. Schéma de signature EdDSA

H désigne SHA-512. Les chaînes de 32 octets et les sorties de hachage sont lues comme des entiers **little-endian**.

**Génération de clés** (à partir d'un seed de 32 octets) :

1. h = H(seed), soit 64 octets ;
2. s = clamp(h[0:32]) : bits 0, 1, 2 et 255 à 0, bit 254 à 1 ;
3. prefix = h[32:64] ;
4. clé publique A = [s]B, encodée sur 32 octets.

**Signature** (déterministe) :

1. r = H(prefix ‖ M) mod ℓ ;
2. R = [r]B ;
3. k = H(R ‖ A ‖ M) mod ℓ ;
4. S = (r + k·s) mod ℓ ;
5. signature = (R, S), sur 64 octets.

**Vérification** (cofactorless) :

1. décoder A et R ;
2. vérifier S < ℓ ;
3. recalculer k = H(R ‖ A ‖ M) mod ℓ ;
4. vérifier [S]B = R + [k]A.

**Vérification stricte** (verify_strict) : même procédure, en rejetant aussi A ou R de petit ordre. Cette pratique, issue de libsodium et ed25519-dalek, n'est pas exigée par RFC 8032. Elle n'exclut pas les points d'ordre mixte ; pour garantir que A appartient au sous-groupe premier, il faut vérifier [ℓ]A = O.

## 3. Preuve de correction

Pour une signature honnête, S ≡ r + k·s (mod ℓ). Comme [ℓ]B = O :

    [S]B = [r + k·s]B
         = [r]B + [k]([s]B)
         = R + [k]A

L'équation de vérification est donc toujours satisfaite. ∎

**Vérification cofactorisée.** En multipliant par 8, on obtient [8][S]B = [8]R + [8][k]A (RFC 8032, section 5.1.7). Une signature honnête la satisfait donc aussi. La multiplication par 8 élimine les composantes de torsion de **R et de A**, mais elle ne rejette pas les clés de petit ordre.

**Sécurité.** La correction ne prouve pas la sécurité. Intuitivement, forger une signature sans s est difficile à cause de l'ECDLP, et le challenge k lie la signature à R, A et M (Fiat-Shamir). La preuve formelle repose sur des hypothèses supplémentaires, notamment le modèle de l'oracle aléatoire.

## 4. Comparaison ECDSA / EdDSA

| Aspect | ECDSA (secp256k1) | EdDSA (Ed25519) |
|---|---|---|
| Courbe | y² = x³ + 7 | −x² + y² = 1 + dx²y² |
| Corps | p = 2^256 − 2^32 − 977 | p = 2^255 − 19 |
| Ordre | n ≈ 2^256, h = 1 | ℓ ≈ 2^252, h = 8 |
| Nonce | aléatoire ou déterministe (RFC 6979) | déterministe |
| Signature | (r, s), 64 octets | (R, S), 64 octets |
| Loi d'addition usuelle | cas particuliers | complète |
| Malléabilité | (r, s) et (r, n − s) valides | S < ℓ exclut (R, S + ℓ) |
| Performance | à compléter (E2) | à compléter (E2) |

Notre Ed25519 utilise des coordonnées étendues ; notre secp256k1 utilise des coordonnées affines avec une inversion par addition. Les mesures de performance dépendent de ces choix.

## 5. Attaques de cofacteur (SEC3)

### 5.1. Forge avec une clé de petit ordre

Avec A = O, la signature (R = O, S = 0) donne [0]B = O + [k]O, vrai pour **tout** message.

- verify() : accepte
- verify_cofactored() : accepte
- verify_strict() : rejette (A de petit ordre)

### 5.2. Torsion dans R (divergence de consensus)

Un signataire détenant la clé choisit R = [r]B + T, avec T un point de torsion non nul, et calcule k et S avec ce R.

- verify() : rejette (T subsiste dans l'équation)
- verify_cofactored() : accepte ([8]T = O)
- verify_strict() : rejette (même équation que verify)

Si des nœuds d'une blockchain utilisent des règles différentes, ils peuvent diverger sur la validité d'une transaction.

### 5.3. Points de torsion

- Ordre 1 : (0, 1)
- Ordre 2 : (0, −1)
- Ordre 4 : (±√(−1), 0)
- Ordre 8 : les 4 points restants

### 5.4. Contre-mesures

1. Imposer **une seule** règle de vérification à tout le réseau.
2. Utiliser verify_strict() pour rejeter A et R de petit ordre.
3. Rejeter les encodages non canoniques.
4. Si nécessaire, vérifier [ℓ]A = O à la réception des clés (une multiplication scalaire de plus).

## 6. Robustesse : aléa, fautes et canaux auxiliaires (SEC4)

**Défaillance du générateur aléatoire.** r = H(prefix ‖ M) ne demande aucun aléa à la signature, ce qui évite la réutilisation de nonce due à un mauvais générateur (SEC1). La génération de clés exige toujours 32 octets imprévisibles.

**Injection de fautes.** Le déterminisme ne protège pas contre les fautes : en perturbant le calcul lors de deux signatures du même message, un attaquant peut obtenir des informations sur la clé (Romailler et Pelissier, 2017). Vérifier la signature avant de l'émettre détecte certaines fautes, mais pas toutes.

**Canaux auxiliaires.** La formule complète et le scalaire de longueur fixe facilitent une implémentation à temps constant, sans la garantir. La multiplication scalaire et l'arithmétique sous-jacente doivent elles aussi être à temps constant. Notre implémentation Python ne l'est pas. ECDSA peut également être implémenté en temps constant.

## 7. Clamping

- **Bits 0 à 2 à zéro** : s est multiple de 8, donc [s]P élimine la torsion de P. Cela sert surtout à X25519, B étant déjà d'ordre premier.
- **Bit 255 à 0, bit 254 à 1** : s ∈ [2^254, 2^255), ce qui fixe la longueur binaire du scalaire.

## 8. Encodage des points

L'encodage tient sur 32 octets : y en little-endian sur 255 bits, et dans le bit 255 le bit de poids faible de x.

**Décodage :**

1. extraire y et le bit de signe ;
2. rejeter si y ≥ p ;
3. calculer x² = (y² − 1)/(dy² + 1) ;
4. rejeter si ce n'est pas un carré ;
5. calculer la racine (sqrt_ratio, p ≡ 5 mod 8) ;
6. rejeter si x = 0 et le bit de signe vaut 1 ;
7. choisir la racine dont le bit de poids faible correspond.

## 9. RFC 8032 et interopérabilité

- Algorithmes : section 5.1 ; vecteurs de test : section 7.1 (TEST 1, 2, 3, 1024, SHA(abc)).
- Notre verify() utilise l'équation cofactorless, admise par la section 5.1.7 à la place de l'équation cofactorisée.
- Interopérabilité vérifiée avec les vecteurs de la section 7.1, PyNaCl et cryptography.

## 10. Résumé

- Niveau de sécurité d'environ 128 bits, fondé sur l'ECDLP.
- Signature sans aléa, mais génération de clés dépendante d'un bon générateur.
- Le cofacteur impose une règle de vérification explicite.
- Le temps constant et la résistance aux fautes relèvent de l'implémentation.
- Comme les autres schémas sur courbes elliptiques, vulnérable à l'algorithme de Shor.

## Références

- RFC 8032 : Edwards-Curve Digital Signature Algorithm (EdDSA).
- RFC 7748 : Elliptic Curves for Security.
- D. J. Bernstein et al. : High-speed high-security signatures (2011).
- D. J. Bernstein, P. Birkner, M. Joye, T. Lange, C. Peters : Twisted Edwards Curves (AFRICACRYPT 2008).
- Y. Romailler, S. Pelissier : Practical fault attack against the Ed25519 and EdDSA signature schemes (FDTC 2017).
- Documentation libsodium : Signatures (Ed25519).