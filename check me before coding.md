# Blockchain avec signatures ECDSA/EdDSA — structure du dépôt

```
projet-blockchain-signatures/
├── src/
│   ├── fp.py                      # F1 (+F1′) — arithmetique F_p, fusion finale secp256k1/Ed25519 — Student 1 & 2
│   ├── curves/
│   │   ├── secp256k1.py           # F2 — points sur secp256k1 (Weierstrass) — Student 1
│   │   └── ed25519.py             # F3 — points sur Ed25519 (Edwards tordue) — Student 2
│   ├── signatures/
│   │   ├── ecdsa.py               # F4 — ECDSA from scratch — Student 1
│   │   ├── rfc6979.py             # F4 (interne) — nonce déterministe RFC 6979, utilisé par ecdsa.py — Student 1
│   │   ├── eddsa.py               # F5 — EdDSA from scratch — Student 2
│   │   ├── rfc8032.py             # F5 (interne) - Student 2
│   │   └── reference_wrapper.py   # F8 — wrapper Signer/Verifier sur une lib existante — Student 4
│   ├── ecdlp/
│   │   ├── pollard_rho.py         # H1 — Pollard's rho sur courbe jouet — Student 3
│   │   └── bsgs.py                # H2 — Baby-Step Giant-Step — Student 4
│   ├── blockchain/
│   │   ├── transaction.py         # B1 — structure + serialisation des transactions — Student 3
│   │   ├── block.py               # B2 — bloc, chainage par hash, Merkle tree — Student 3
│   │   ├── pow.py                 # B3 — Proof of Work + validation complete de la chaine — Student 4
│   │   └── chain.py               # B4 — dispatch ECDSA/EdDSA, derivation d'adresse — Student 4
│   ├── security/
│   │   ├── nonce_reuse.py         # SEC1 — vol de cle par reutilisation de nonce — Student 1
│   │   ├── malleability.py        # SEC2 — contre-mesure low-s — Student 1
│   │   ├── cofactor_attack.py     # SEC3 — attaques cofacteur / petit-sous-groupe (EdDSA) — Student 2
│   │   └── replay_attack.py       # SEC7 — attaque par rejeu + nonce par compte — Student 4
│   └── benchmark/
│       └── harness.py             # E1 — infrastructure de mesure de temps — Student 3
│
├── tests/                          # un fichier de test par module de src/ 
│   ├── test_fp.py
│   ├── test_secp256k1.py
│   ├── test_ed25519.py
│   ├── test_ecdsa.py
│   ├── test_eddsa.py
│   ├── test_reference_wrapper.py
│   ├── test_pollard_rho.py
│   ├── test_bsgs.py
│   ├── test_transaction.py
│   ├── test_block.py
│   ├── test_pow.py
│   ├── test_chain.py
│   ├── test_nonce_reuse.py
│   ├── test_malleability.py
│   ├── test_cofactor_attack.py
│   ├── test_replay_attack.py
│   ├── test_benchmark.py
│   ├── test_rfc6979_vectors.py    # F6 — vecteurs de test RFC 6979 — Student 1
│   └── test_rfc8032_vectors.py    # F7 — vecteurs de test RFC 8032 — Student 2
│
├── docs/
│   ├── theory.md                  # TH1+TH2+TH3+TH4 fusionnes — All of ussss
│   └── report/                    # brouillons du rapport R1 — partage
│
├── benchmarks/results/            # sorties E2 : tableaux et graphes — Student 3 & 4
├── .github/workflows/ci.yml       # G1 — CI (pytest a chaque push) — partage
├── requirements.txt
├── .gitignore
└── README.md

```





# Variables partagées — à valider 


## 1. Interface commune (ECDSA / EdDSA / référence)

Les trois implémentations (F4, F5, F8) doivent exposer exactement les
mêmes noms et les mêmes paramètres :

| Fonction | Signature proposée | Retour |
|---|---|---|
| Génération de clés | `generate_keypair()` | `(private_key, public_key)` |
| Signature | `sign(private_key, message: bytes)` | `(r, s)` pour ECDSA, `signature: bytes` pour EdDSA |
| Vérification | `verify(public_key, message: bytes, signature)` | `bool` |

## 2. Indicateur d'algorithme (ECDSA vs EdDSA)

Le fichier de cadrage demande explicitement de décider comment une
signature indique son algorithme. Proposition : un seul octet,
plus lisible qu'un booléen ou un texte libre.

| Variable | Valeur proposée |
|---|---|
| `SCHEME_ECDSA` | `0x00` |
| `SCHEME_EDDSA` | `0x01` |

## 3. Format et encodage d'une transaction

Ordre des champs repris du fichier de cadrage, avec un encodage
précis pour chacun (c'est le point le plus sensible : un désaccord
ici casse toutes les vérifications de signature entre les parties).

| Champ | Nom proposé | Encodage | Taille |
|---|---|---|---|
| Expéditeur | `SENDER_ADDRESS` | hash de la clé publique (voir note B4 ci-dessous) | 20 octets |
| Clé publique | `PUBLIC_KEY` | compressée pour ECDSA (0x02/0x03 + x), encodage natif pour EdDSA | 33 octets (ECDSA) / 32 octets (EdDSA) |
| Destinataire | `RECIPIENT_ADDRESS` | identique à `SENDER_ADDRESS` | 20 octets |
| Montant | `AMOUNT` | entier non signé, big-endian | 8 octets |
| Nonce de transaction | `TX_NONCE` | entier non signé, big-endian, incrémental par compte (anti-rejeu, SEC7) | 8 octets |
| Algorithme | `SCHEME` | voir section 2 | 1 octet |
| Signature | `SIGNATURE` | r \|\| s bruts pour ECDSA (pas de DER) ; encodage natif Ed25519 | 64 octets dans les deux cas |

Deux constantes globales à fixer une fois pour toutes, utilisées par
cet encodage :

| Variable | Valeur proposée |
|---|---|
| `BYTE_ORDER` | `"big"` (big-endian partout) |
| `STR_ENCODING` | `"utf-8"` (si un champ texte est ajouté plus tard) |

**Piège à éviter!!!!!!** : `TX_NONCE`
(anti-rejeu, champ de la transaction) et le nonce `k` d'ECDSA/EdDSA
(aléa de signature, jamais stocké dans la transaction) sont deux
choses totalement différentes qui portent le même mot — ne pas les
confondre dans le code ni dans le rapport.

**Note pour B4 (dispatch + dérivation d'adresse)** : comme la
signature fait 64 octets dans les deux cas, le code qui lit une
transaction n'a pas besoin de connaître l'algorithme pour savoir
combien d'octets lire pour `SIGNATURE` — un vrai gain de simplicité
qui vient du choix d'encodage brut (pas DER) pour ECDSA.

## 4. Paramètres de la courbe jouet pour l'ECDLP (H1 Pollard's rho / H2 BSGS)

Student 3 et Student 4 doivent utiliser exactement les mêmes valeurs
pour que leurs temps de calcul soient comparables (H3). Courbe
calculée et vérifiée (primalité de `p` et de l'ordre, point générateur
confirmé sur la courbe, ordre confirmé par calcul direct) :

| Variable | Valeur |
|---|---|
| `TOY_P` | `1000003` (premier) |
| `TOY_A` | `0` |
| `TOY_B` | `7` |
| `TOY_N` | `999007` (ordre du groupe, premier — donc tout point ≠ O est générateur) |
| `TOY_GX` | `2` |
| `TOY_GY` | `579196` |

Avec ces valeurs, `TOY_N * G` redonne bien le point à l'infini (vérifié
par calcul). Un défi tout prêt pour tester vos implémentations de H1
et H2 sans révéler la réponse à l'avance pendant que vous développez :

| Variable | Valeur |
|---|---|
| `TOY_Q_X` | `564371` |
| `TOY_Q_Y` | `979953` |

`TOY_Q` a été généré comme `k·G` pour un `k` secret (confirmé par
recherche exhaustive sur les ~10⁶ points, donc résoluble). Le but de
H1/H2 est de retrouver ce `k` — ne le cherchez pas en lisant le
fichier, codez l'algorithme. Avec `p ≈ 10⁶`, Pollard's rho et BSGS
doivent le trouver en environ `√n ≈ 1000` opérations, contre `n ≈ 10⁶`
pour une recherche exhaustive : c'est exactement l'écart que H3 doit
mesurer et expliquer.

## 5. Convention de nommage pour secp256k1 / Ed25519 (F2 / F3)

Ces valeurs sont des standards fixes (pas une décision d'équipe), mais
pour que le code reste lisible et cohérent entre les deux pistes,
même convention de noms dans chaque module (`curves/secp256k1.py` et
`curves/ed25519.py`), sans préfixe — le nom du module sert déjà de
namespace :

```
P    # nombre premier du corps
A, B # coefficients de la courbe (Weierstrass) — ou le coefficient d
     # de la forme d'Edwards pour Ed25519
N    # ordre du sous-groupe engendré par G
GX, GY  # coordonnées du point générateur


Ça permet d'écrire `secp256k1.N` et `ed25519.N` sans ambiguïté, et de
fusionner plus facilement `fp.py` (F1/F1′) en fin de projet puisque
les deux courbes exposent la même forme.

```





# Variables partagées — à valider 


## 1. Interface commune (ECDSA / EdDSA / référence)

Les trois implémentations (F4, F5, F8) doivent exposer exactement les
mêmes noms et les mêmes paramètres :

| Fonction | Signature proposée | Retour |
|---|---|---|
| Génération de clés | `generate_keypair()` | `(private_key, public_key)` |
| Signature | `sign(private_key, message: bytes)` | `(r, s)` pour ECDSA, `signature: bytes` pour EdDSA |
| Vérification | `verify(public_key, message: bytes, signature)` | `bool` |

## 2. Indicateur d'algorithme (ECDSA vs EdDSA)

Le fichier de cadrage demande explicitement de décider comment une
signature indique son algorithme. Proposition : un seul octet,
plus lisible qu'un booléen ou un texte libre.

| Variable | Valeur proposée |
|---|---|
| `SCHEME_ECDSA` | `0x00` |
| `SCHEME_EDDSA` | `0x01` |

## 3. Format et encodage d'une transaction

Ordre des champs repris du fichier de cadrage, avec un encodage
précis pour chacun (c'est le point le plus sensible : un désaccord
ici casse toutes les vérifications de signature entre les parties).

| Champ | Nom proposé | Encodage | Taille |
|---|---|---|---|
| Expéditeur | `SENDER_ADDRESS` | hash de la clé publique (voir note B4 ci-dessous) | 20 octets |
| Clé publique | `PUBLIC_KEY` | compressée pour ECDSA (0x02/0x03 + x), encodage natif pour EdDSA | 33 octets (ECDSA) / 32 octets (EdDSA) |
| Destinataire | `RECIPIENT_ADDRESS` | identique à `SENDER_ADDRESS` | 20 octets |
| Montant | `AMOUNT` | entier non signé, big-endian | 8 octets |
| Nonce de transaction | `TX_NONCE` | entier non signé, big-endian, incrémental par compte (anti-rejeu, SEC7) | 8 octets |
| Algorithme | `SCHEME` | voir section 2 | 1 octet |
| Signature | `SIGNATURE` | r \|\| s bruts pour ECDSA (pas de DER) ; encodage natif Ed25519 | 64 octets dans les deux cas |

Deux constantes globales à fixer une fois pour toutes, utilisées par
cet encodage :

| Variable | Valeur proposée |
|---|---|
| `BYTE_ORDER` | `"big"` (big-endian partout) |
| `STR_ENCODING` | `"utf-8"` (si un champ texte est ajouté plus tard) |

**Piège à éviter!!!!!!** : `TX_NONCE`
(anti-rejeu, champ de la transaction) et le nonce `k` d'ECDSA/EdDSA
(aléa de signature, jamais stocké dans la transaction) sont deux
choses totalement différentes qui portent le même mot — ne pas les
confondre dans le code ni dans le rapport.

**Note pour B4 (dispatch + dérivation d'adresse)** : comme la
signature fait 64 octets dans les deux cas, le code qui lit une
transaction n'a pas besoin de connaître l'algorithme pour savoir
combien d'octets lire pour `SIGNATURE` — un vrai gain de simplicité
qui vient du choix d'encodage brut (pas DER) pour ECDSA.

## 4. Paramètres de la courbe jouet pour l'ECDLP (H1 Pollard's rho / H2 BSGS)

Student 3 et Student 4 doivent utiliser exactement les mêmes valeurs
pour que leurs temps de calcul soient comparables (H3). Courbe
calculée et vérifiée (primalité de `p` et de l'ordre, point générateur
confirmé sur la courbe, ordre confirmé par calcul direct) :

| Variable | Valeur |
|---|---|
| `TOY_P` | `1000003` (premier) |
| `TOY_A` | `0` |
| `TOY_B` | `7` |
| `TOY_N` | `999007` (ordre du groupe, premier — donc tout point ≠ O est générateur) |
| `TOY_GX` | `2` |
| `TOY_GY` | `579196` |

Avec ces valeurs, `TOY_N * G` redonne bien le point à l'infini (vérifié
par calcul). Un défi tout prêt pour tester vos implémentations de H1
et H2 sans révéler la réponse à l'avance pendant que vous développez :

| Variable | Valeur |
|---|---|
| `TOY_Q_X` | `564371` |
| `TOY_Q_Y` | `979953` |

`TOY_Q` a été généré comme `k·G` pour un `k` secret (confirmé par
recherche exhaustive sur les ~10⁶ points, donc résoluble). Le but de
H1/H2 est de retrouver ce `k` — ne le cherchez pas en lisant le
fichier, codez l'algorithme. Avec `p ≈ 10⁶`, Pollard's rho et BSGS
doivent le trouver en environ `√n ≈ 1000` opérations, contre `n ≈ 10⁶`
pour une recherche exhaustive : c'est exactement l'écart que H3 doit
mesurer et expliquer.

## 5. Convention de nommage pour secp256k1 / Ed25519 (F2 / F3)

Ces valeurs sont des standards fixes (pas une décision d'équipe), mais
pour que le code reste lisible et cohérent entre les deux pistes,
même convention de noms dans chaque module (`curves/secp256k1.py` et
`curves/ed25519.py`), sans préfixe — le nom du module sert déjà de
namespace :

```
P    # nombre premier du corps
A, B # coefficients de la courbe (Weierstrass) — ou le coefficient d
     # de la forme d'Edwards pour Ed25519
N    # ordre du sous-groupe engendré par G
GX, GY  # coordonnées du point générateur


Ça permet d'écrire `secp256k1.N` et `ed25519.N` sans ambiguïté, et de
fusionner plus facilement `fp.py` (F1/F1′) en fin de projet puisque
les deux courbes exposent la même forme.
```
