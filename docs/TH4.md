# TH4 — Modèle d'intégrité de la blockchain

## 1. Objectif
Un registre partagé doit garantir qu'une transaction vient bien du propriétaire du compte (authenticité), qu'elle n'a pas été modifiée (intégrité), que l'historique ne peut pas être réécrit à moindre coût et qu'un paiement ne peut pas être rejoué. Aucune primitive ne suffit seule.

## 2. Hachage
SHA-256 produit une empreinte de 256 bits. On suppose qu'il résiste aux préimages, aux secondes préimages et aux collisions (environ 2^128 opérations pour une collision générique). Modifier les données change donc l'empreinte, sauf avec une probabilité négligeable. Le hachage seul ne prouve pas l'auteur : n'importe qui peut recalculer une empreinte.

## 3. Arbre de Merkle
Les transactions d'un bloc sont les feuilles H(0x00 || tx) ; un nœud interne vaut H(0x01 || gauche || droite). La séparation de domaine évite de confondre feuille et nœud. Un nœud isolé est promu tel quel, sans duplication. L'en-tête ne contient que la racine (32 octets), et l'appartenance d'une transaction se prouve avec environ log2(n) empreintes.

## 4. Chaînage et preuve de travail
Chaque en-tête contient le hash du précédent. Modifier le bloc i change sa racine, donc son hash, et casse le lien avec le bloc i+1. Un attaquant pourrait tout recalculer : la preuve de travail rend ce recalcul coûteux. Un hash doit commencer par d bits nuls, ce qui demande en moyenne 2^d essais par bloc, alors que la vérification demande un seul calcul. Notre validateur impose une difficulté minimale.

## 5. Signatures
La transaction signée couvre l'expéditeur, la clé publique, le destinataire, le montant, le nonce et le schéma (ECDSA ou Ed25519). L'adresse de l'expéditeur doit être égale aux 20 premiers octets de SHA-256(clé publique), sinon on pourrait signer avec sa propre clé pour le compte d'autrui. Même un mineur ne peut pas forger une transaction sans la clé privée.

## 6. Anti-rejeu
Une signature reste valide si l'on recopie la transaction. Chaque compte a donc un compteur : la chaîne n'accepte que le nonce attendu (0, 1, 2, ...).

## 7. Synthèse
| Menace | Protection |
|---|---|
| Modification d'une transaction | signature + arbre de Merkle |
| Usurpation d'un compte | signature + lien adresse/clé |
| Réécriture de l'historique | chaînage + preuve de travail |
| Rejeu | nonce par compte |

## 8. Limites
La mini-blockchain est locale : pas de réseau, pas de consensus entre nœuds, pas de soldes ni de protection contre un attaquant majoritaire.
