# 🔐 Cryptographie sur Courbes Elliptiques & Mini-Blockchain

> **De l'arithmétique modulaire $\mathbb{F}_p$ jusqu'au consensus Proof-of-Work :** implémentation *from scratch* des signatures **ECDSA** (`secp256k1`) et **EdDSA** (`Ed25519`), analyse des vulnérabilités cryptographiques et intégration dans une blockchain fonctionnelle.

---

## 🗺️ Vue d'ensemble de l'architecture

Ce projet est structuré en **6 couches progressives**. Chaque dossier de `src/` correspond à une brique technologique précise :

1. **Fondations Mathématiques (`src/fp.py`)** : Arithmétique dans les corps finis premiers.
2. **Courbes Elliptiques (`src/curves/`)** : Géométrie sur courbes de Weierstrass et d'Edwards tordues.
3. **Signatures Numériques (`src/signatures/`)** : Protocoles ECDSA et EdDSA + validation via vecteurs officiels (RFC).
4. **Cryptanalyse / ECDLP (`src/ecdlp/`)** : Résolution du logarithme discret sur courbes jouets (Pollard's Rho, BSGS).
5. **Sécurité & Attaques (`src/security/`)** : Exploitation et correction des failles réelles (nonces, malléabilité, cofacteur, rejeu).
6. **Cœur Blockchain & Benchmarks (`src/blockchain/`, `src/benchmark/`)** : Transactions, arbres de Merkle, minage PoW et mesures de performance.

---

## 📐 L'Essentiel des Règles & Définitions par Module

### 1. Corps Finis & Arithmétique Modulaire (`src/fp.py`)
Tout le projet repose sur le corps fini $\mathbb{F}_p = \mathbb{Z}/p\mathbb{Z}$ où $p$ est un grand nombre premier.
* **Règles de base** : Toutes les opérations (addition, soustraction, multiplication) se font modulo $p$.
* **Inversion modulaire ($a^{-1} \bmod p$)** : Indispensable pour la division sur courbe. Calculée via l'**algorithme d'Euclide étendu** ou le **petit théorème de Fermat** :
  $$a^{-1} \equiv a^{p-2} \pmod p$$
* **Exponentiation rapide (*Square-and-Multiply*)** : Permet de calculer $a^k \bmod p$ en $\mathcal{O}(\log_2 k)$ opérations.
* **Racine carrée modulaire** : Nécessaire pour décompresser les points d'une courbe (algorithme de Tonelli-Shanks ou formule directe si $p \equiv 3 \pmod 4$ : $r \equiv a^{(p+1)/4} \pmod p$).

---

### 2. Courbes Elliptiques (`src/curves/`)
Une courbe elliptique forme un groupe abélien additif muni d'un élément neutre $\mathcal{O}$ (point à l'infini). La multiplication scalaire $[k]P = P + P + \dots + P$ ($k$ fois) se fait par l'algorithme **Double-and-Add** (équivalent additif du *Square-and-Multiply*).

#### A. `secp256k1` — Forme de Weierstrass courte (`secp256k1.py`)
* **Équation** : $y^2 \equiv x^3 + 7 \pmod p$ avec $p = 2^{256} - 2^{32} - 977$.
* **Loi de groupe** :
  * Opposé d'un point : $-P = (x_P, -y_P \bmod p)$.
  * Addition $P + Q$ ($P \neq \pm Q$) : pente $\lambda = (y_Q - y_P)(x_Q - x_P)^{-1} \bmod p$.
  * Doublement $2P$ ($y_P \neq 0$) : pente $\lambda = (3x_P^2)(2y_P)^{-1} \bmod p$.
  * Coordonnées résultantes : $x_R = \lambda^2 - x_P - x_Q \bmod p$ et $y_R = \lambda(x_P - x_R) - y_P \bmod p$.
* **Ordres** : Le groupe a un ordre premier $n$ (cofacteur $h = 1$).

#### B. `Ed25519` — Courbe d'Edwards Tordue (`ed25519.py`)
* **Équation** : $-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$ avec $p = 2^{255} - 19$ et $d = -\frac{121665}{121666} \bmod p$.
* **Avantages** : La loi d'addition est **complète** (pas de cas particulier pour $P = Q$ ou le point à l'infini), ce qui protège naturellement contre certaines attaques par canaux auxiliaires.
* **Element neutre** : $\mathcal{O} = (0, 1)$, opposé $-P = (-x, y)$.
* **Cofacteur** : L'ordre total du groupe est $8 \cdot \ell$ où $\ell$ est un grand premier (cofacteur $h = 8$).

---

### 3. Signatures Numériques (`src/signatures/`)
Une signature prouve la possession de la clé privée $d$ associée à la clé publique $Q = [d]G$ sans révéler $d$.

| Caractéristique | **ECDSA** (`ecdsa.py` — RFC 6979) | **EdDSA / Ed25519** (`eddsa.py` — RFC 8032) |
| :--- | :--- | :--- |
| **Courbe** | `secp256k1` (ordre $n$) | `Ed25519` (ordre premier $\ell$, cofacteur $8$) |
| **Clé publique** | $Q = [d]G$ | $A = [s]B$ (issu du hash SHA-512 de la clé privée) |
| **Nonce $k$ / $r$** | Aléatoire ou déterministe (RFC 6979) | **Strictement déterministe** via SHA-512 |
| **Signature** | Couple $(r, s)$ avec $r = ([k]G)_x \bmod n$ | Couple $(R, S)$ avec $R = [r]B$ |
| **Équation de signature** | $s = k^{-1}(z + r \cdot d) \bmod n$ | $S = (r + H(R \parallel A \parallel M) \cdot s) \bmod \ell$ |
| **Équation de vérification** | $u_1 = z s^{-1}$, $u_2 = r s^{-1} \implies ([u_1]G + [u_2]Q)_x \stackrel{?}{=} r$ | $[S]B \stackrel{?}{=} R + [H(R \parallel A \parallel M)]A$ |

> *Note : $z$ est le hash du message tronqué à la taille de $n$.*

---

### 4. Difficulté du Logarithme Discret — ECDLP (`src/ecdlp/`)
La sécurité repose sur l'impossibilité de retrouver $k$ connaissant $P$ et $Q = [k]P$. Sur des **courbes jouets** (petit $p$), on peut le casser en $\mathcal{O}(\sqrt{n})$ :
* **Baby-Step Giant-Step (`bsgs.py`)** : Compromis temps/mémoire ($\mathcal{O}(\sqrt{n})$ en temps et en RAM). On écrit $k = i \cdot m + j$ avec $m = \lceil \sqrt{n} \rceil$, on stocke les $[j]P$ (*Baby Steps*) dans une table de hachage et on cherche une collision avec $Q - [i \cdot m]P$ (*Giant Steps*).
* **Pollard's Rho (`pollard_rho.py`)** : Même complexité temporelle $\mathcal{O}(\sqrt{n})$, mais **mémoire constante $\mathcal{O}(1)$** grâce à une marche pseudo-aléatoire et à la détection de cycle de Floyd (lièvre et tortue).

---

### 5. Failles Cryptographiques & Contre-mesures (`src/security/`)
Comprendre comment casser le système permet de le sécuriser :
1. **Réutilisation de nonce (`nonce_reuse.py`)** : Si deux messages $z_1, z_2$ sont signés avec le **même** nonce $k$ dans ECDSA, alors $r_1 = r_2 = r$. On retrouve la clé privée instantanément :
   $$k = \frac{z_1 - z_2}{s_1 - s_2} \bmod n \implies d = \frac{s_1 k - z_1}{r} \bmod n$$
2. **Malléabilité de signature (`malleability.py`)** : Dans ECDSA, si $(r, s)$ est valide, alors $(r, -s \bmod n)$ l'est aussi ! Cela permet de modifier l'identifiant (TXID) d'une transaction sans invalider la signature. **Contre-mesure (BIP-62)** : imposer $s \le \frac{n}{2}$ (*Low-S*).
3. **Attaque par petit sous-groupe / cofacteur (`cofactor_attack.py`)** : Sur Ed25519 ($h=8$), si un attaquant injecte un point d'ordre divisant $8$, la vérification $[S]B = R + [k]A$ peut être biaisée si l'on n'utilise pas la vérification cofacteur $[8S]B = [8]R + [8k]A$.
4. **Attaque par rejeu (`replay_attack.py`)** : Rejouer une transaction valide plusieurs fois pour vider un compte. **Contre-mesure** : ajouter un compteur séquentiel (`nonce`) propre à chaque compte émetteur, incrémenté à chaque transaction validée.

---

### 6. Architecture Blockchain (`src/blockchain/`)
* **Transaction (`transaction.py`)** : Contient `sender`, `recipient`, `amount`, `nonce`, `signature` et `algo` (`ECDSA` ou `EdDSA`). Doit être sérialisée de manière **déterministe** (ex: JSON canonique trié par clés) avant d'être hachée.
* **Arbre de Merkle & Bloc (`block.py`)** :
  * Les transactions d'un bloc sont hachées deux à deux jusqu'à obtenir une empreinte unique : la **Merkle Root**. Modifier une seule transaction modifie la racine.
  * Chaque bloc contient l'en-tête : `index`, `timestamp`, `prev_hash`, `merkle_root`, `nonce_pow`.
* **Proof of Work (`pow.py`)** : Trouver un entier `nonce_pow` tel que $\text{SHA256}(\text{Header}) < \text{Target}$ (ex: le hash commence par $D$ zéros).
* **Validation & Adresses (`chain.py`)** :
  * Dérivation d'adresse : $\text{Adresse} = \text{Prefixe} + \text{RIPEMD160}(\text{SHA256}(Q))$ (ou troncature de $\text{SHA256}(Q)$).
  * Dispatch automatique de la vérification vers `ecdsa.py` ou `eddsa.py` selon la clé publique.

---

## 🛠️ Commandes Utiles & Workflow

```bash
# 1. Installer les dépendances
pip install -r requirements.txt

# 2. Lancer toute la suite de tests (dont les vecteurs officiels RFC 6979 & RFC 8032)
pytest -v

# 3. Tester un module spécifique (ex: arithmétique modulaire ou attaque nonce)
pytest tests/test_fp.py tests/test_nonce_reuse.py

# 4. Exécuter les benchmarks de performance (ECDSA vs EdDSA)
python -m src.benchmark.harness
```

---

## ✅ Checklist de Progression

- [ ] **Phase 1 (Arithmétique)** : `fp.py`, `secp256k1.py` et `ed25519.py` passent tous les tests unitaires.
- [ ] **Phase 2 (Signatures)** : Validation à 100 % sur les vecteurs officiels `vectors_rfc6979/` et `vectors_rfc8032/`.
- [ ] **Phase 3 (Cryptanalyse)** : Extraction d'une clé privée sur courbe jouet avec `pollard_rho.py` et `bsgs.py`.
- [ ] **Phase 4 (Sécurité)** : Démonstration fonctionnelle des 4 failles (`SEC1`, `SEC2`, `SEC3`, `SEC7`) et de leurs correctifs.
<<<<<<< HEAD
- [ ] **Phase 5 (Blockchain)** : Minage d'une chaîne multi-blocs acceptant simultanément des transactions ECDSA et EdDSA.
=======
- [ ] **Phase 5 (Blockchain)** : Minage d'une chaîne multi-blocs acceptant simultanément des transactions ECDSA et EdDSA.
>>>>>>> 0bec5e2a1c02313860de4c83ca78bf42c4a4d04d
