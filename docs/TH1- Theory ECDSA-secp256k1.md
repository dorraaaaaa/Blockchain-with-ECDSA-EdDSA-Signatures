# TH1 — Structures algébriques et preuve de correction d'ECDSA

*Section théorique ECDSA / secp256k1*

## 1.corps, groupes, courbe elliptique

**Corps fini F_p.** Pour p premier, l'ensemble {0, 1, ..., p-1} muni de
l'addition et de la multiplication modulo p forme un corps : tout
élément non nul y possède un inverse pour la multiplication (c'est le
petit théorème de Fermat, a^(p-1) ≡ 1 mod p pour a ≠ 0, d'où
a^(p-2) ≡ a^-1 mod p). secp256k1 travaille dans F_p avec
p = 2^256 − 2^32 − 977.

**Groupe cyclique.** Un groupe (G, +) est cyclique s'il existe un
élément G₀ (le générateur) tel que tout élément du groupe s'écrive
k·G₀ pour un entier k. L'ordre du groupe est le plus petit entier n > 0
tel que n·G₀ = élément neutre.

**Le groupe des points de la courbe.** L'ensemble des couples (x, y)
de F_p × F_p vérifiant y² = x³ + 7 (mod p), auquel on ajoute un point
particulier noté O (le « point à l'infini »), forme un groupe abélien
pour l'opération d'addition de points :

- élément neutre : O ;
- opposé de (x, y) : (x, −y mod p) ;
- addition de deux points distincts et doublement d'un point : donnés
  par les formules usuelles de la tangente/sécante sur la courbe.

Pour secp256k1, le point générateur G engendre un sous-groupe cyclique
d'ordre premier n (n ≈ 2^256). C'est dans ce groupe, et non directement
dans F_p, que vivent les clés publiques et les calculs de signature :
clé privée d ∈ [1, n−1], clé publique Q = d·G.

## 2. (schéma) signature ECDSA

Soit H une fonction de hachage (SHA-256) et e = H(m) mod n le hash du
message réduit modulo n.

**Signature** (avec un nonce k ∈ [1, n−1], choisi de façon déterministe
par RFC 6979 dans notre implémentation) :

1. R = k·G, r = R_x mod n (R_x étant l'abscisse de R) ;
2. s = k⁻¹ (e + r·d) mod n ;
3. signature = (r, s).

**Vérification**, à partir de la clé publique Q = d·G :

1. w = s⁻¹ mod n ;
2. u₁ = e·w mod n, u₂ = r·w mod n ;
3. X = u₁·G + u₂·Q ;
4. la signature est valide si et seulement si X ≠ O et X_x mod n = r.

## 3. Preuve de correction

On montre que pour une signature correctement produite, la
vérification réussit toujours.

Par construction, s = k⁻¹ (e + r·d) mod n, donc :

  k ≡ s⁻¹ (e + r·d)  (mod n)
  k ≡ e·s⁻¹ + r·d·s⁻¹  (mod n)
  k ≡ u₁ + r·d·w  (mod n), en posant w = s⁻¹ mod n et u₁ = e·w mod n.

Or u₂ = r·w mod n, donc r·d·w ≡ d·u₂ (mod n), d'où :

  k ≡ u₁ + d·u₂  (mod n).

On en déduit, dans le groupe engendré par G (d'ordre n, donc tout
calcul d'exposant/scalaire se fait modulo n) :

  k·G = (u₁ + d·u₂)·G = u₁·G + d·u₂·G = u₁·G + u₂·(d·G) = u₁·G + u₂·Q = X.

Donc X = R = k·G, et en particulier X_x = R_x, donc X_x mod n = r par
définition de r. La vérification réussit bien pour toute signature
honnête : **ECDSA est correct**.

Ce calcul montre aussi où se situe la sécurité du schéma : un
attaquant qui ne connaît pas d ne peut pas reconstruire u₁ + d·u₂ = k
sans résoudre le problème du logarithme discret (ECDLP, retrouver d à
partir de Q = d·G — voir H1/H2), ni falsifier une signature sans
connaître d. C'est aussi ce calcul qui explique directement la faille
SEC1 : si k est réutilisé pour deux messages, on dispose de deux
équations linéaires en (k, d) et le système devient résoluble sans
jamais passer par le logarithme discret.

## 4. Lien avec la malléabilité (SEC2)

Comme −R = (R_x, −R_y) est aussi un point de la courbe, le nonce −k
mod n produit un point de même abscisse : (n−k)·G a la même coordonnée
x que k·G. Le couple (r, n−s) vérifie donc exactement la même équation
de vérification que (r, s), pour le même message et la même clé —
d'où l'existence de deux signatures valides pour une seule paire
(message, clé), et la nécessité de la contre-mesure « low-s » (ne
retenir que s ≤ n/2) pour obtenir une signature canonique et unique.
