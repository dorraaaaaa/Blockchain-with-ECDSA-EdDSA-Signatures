# Cryptographie sur Courbes Elliptiques & Mini-Blockchain (`ECDSA` vs `EdDSA`)

> Implémentation *from scratch* de deux standards de signatures numériques (**ECDSA** sur `secp256k1` et **EdDSA** sur `Ed25519`), analyse cryptographique (attaques ECDLP & failles réelles), validation croisée contre les vecteurs officiels (RFC 6979 / RFC 8032) et intégration dans une mini-blockchain à preuve de travail (Proof-of-Work).

---

## 🌐 Interface Web

**Pour tester l'interface web interactive :**

```bash
python run_ui.py
```

Puis ouvrir : **http://127.0.0.1:5000**

**Documentation complète :** Voir [`WEB_INTERFACE.md`](WEB_INTERFACE.md)

**Fonctionnalités :**
- Génération de clés ECDSA et EdDSA
- Signature et vérification interactives
- ⭐ **Nouveau :** Mining de blocs interactif
- ⭐ **Nouveau :** Démonstrations d'attaques cryptographiques (nonce reuse, malleability)
- Suite de tests complète

---

**Sommaire original** : Objectif · Équipe · Architecture du dépôt · Règles « from scratch » · Fondements mathématiques · Sécurité & contre-mesures · Performance · Installation & tests · Couverture du cahier des charges · Références

### Démo rapide

```python
from curves import secp256k1 as curve
from signatures import ecdsa

# Génération d'une paire de clés
private_key, public_key = ecdsa.generate_keypair()

# Signature d'une transaction (nonce déterministe RFC 6979, pas d'aléa système)
message = b"Alice envoie 10 coins a Bob"
signature = ecdsa.sign(private_key, message)

# Vérification — rejette aussi tout point hors-courbe ou toute signature "high-s"
assert ecdsa.verify(public_key, message, signature)
```

---

## Objectif & Fil Conducteur

L'objectif est de comprendre et de bâtir de bout en bout une chaîne de confiance cryptographique sans dépendre de boîtes noires mathématiques. Le flux d'exécution suit toujours la même logique :

$$\text{Transaction} \xrightarrow{\text{Sérialisation canonique}} \text{Hash (SHA-256/512)} \xrightarrow{\text{Signature}} \text{Vérification} \longrightarrow \text{Bloc} \longrightarrow \text{Merkle Tree} \xrightarrow{\text{PoW}} \text{Chaîne Validée}$$

---

## 👥 Répartition de l'Équipe & Rôles

Le projet est découpé en **4 pistes complémentaires** permettant de paralléliser le développement et de croiser les validations :

| Membre | Piste principale | Modules livrés | Tests & Sécurité | Documentation |
| :--- | :--- | :--- | :--- | :--- |
| **Student 1** | **ECDSA / Weierstrass** | `fp.py` (F1), `secp256k1.py` (F2), `ecdsa.py` + `rfc6979.py` (F4) | `test_rfc6979_vectors.py` (F6), `nonce_reuse.py` (SEC1), `malleability.py` (SEC2) | **TH1** (Structures algébriques & preuve de correction ECDSA) |
| **Student 2** | **EdDSA / Edwards** | `fp.py` (F1′), `ed25519.py` (F3), `eddsa.py` (F5) + `rfc8032.py` (F5) | `test_rfc8032_vectors.py` (F7), `cofactor_attack.py` (SEC3) | **TH2** (Courbes d'Edwards & preuve EdDSA) |
| **Student 3** | **ECDLP & Structures Blockchain** | `pollard_rho.py` (H1), `transaction.py` (B1), `block.py` (B2), `harness.py` (E1) | Tests unitaires H1/B1/B2/E1 | **TH3** & Benchmarks (E2) |
| **Student 4** | **Intégration, Référence & PoW** | `reference_wrapper.py` (F8), `bsgs.py` (H2), `pow.py` (B3), `chain.py` (B4) | `replay_attack.py` (SEC7) | **TH4** & Benchmarks (E2) |

> **Rôle transversal `G1` (Git/CI)** : Coordination du monorepo, gestion des Pull Requests et vérification automatique via GitHub Actions (`.github/workflows/ci.yml`).

---

## 🗺️ Architecture du Dépôt (Monorepo)

```text
projet-blockchain-signatures/
├── src/
│   ├── fp.py                      # F1 (+F1′) — Arithmétique F_p générique (fusion secp256k1/Ed25519)
│   ├── curves/
│   │   ├── secp256k1.py           # F2 — Courbe de Weierstrass courte (y² = x³ + 7)
│   │   └── ed25519.py             # F3 — Courbe d'Edwards tordue (-x² + y² = 1 + d·x²·y²)
│   ├── signatures/
│   │   ├── ecdsa.py               # F4 — ECDSA from scratch (nonce déterministe RFC 6979)
│   │   ├── rfc6979.py             # F4 (interne) — génération HMAC du nonce k, utilisée par ecdsa.py
│   │   ├── eddsa.py               # F5 — EdDSA / Ed25519 from scratch (RFC 8032)
│   │   ├── rfc8032.py             # F5 (interne)
│   │   └── reference_wrapper.py   # F8 — Interface commune Signer/Verifier sur lib de référence
│   ├── ecdlp/
│   │   ├── pollard_rho.py         # H1 — Pollard's rho sur courbe jouet (mémoire O(1))
│   │   └── bsgs.py                # H2 — Baby-Step Giant-Step (compromis temps/mémoire)
│   ├── blockchain/
│   │   ├── transaction.py         # B1 — Structure & sérialisation déterministe des transactions
│   │   ├── block.py               # B2 — En-tête de bloc, chaînage par hash & Merkle Tree
│   │   ├── pow.py                 # B3 — Proof of Work & validation intégrale de la chaîne
│   │   └── chain.py               # B4 — Dispatch automatique ECDSA/EdDSA & dérivation d'adresse
│   ├── security/
│   │   ├── nonce_reuse.py         # SEC1 — Vol de clé privée par réutilisation de nonce (ECDSA)
│   │   ├── malleability.py        # SEC2 — Contre-mesure low-s (BIP-62)
│   │   ├── cofactor_attack.py     # SEC3 — Attaques cofacteur / petit sous-groupe (EdDSA)
│   │   └── replay_attack.py       # SEC7 — Attaque par rejeu & nonce séquentiel par compte
│   └── benchmark/
│       └── harness.py             # E1 — Infrastructure de mesure des performances (temps/taille)
├── tests/                         # Suite pytest miroir (1 fichier de test par module de src/)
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
│   ├── test_rfc6979_vectors.py    # F6 — vecteurs officiels NIST P-256/SHA-256 en dur 
│   └── test_rfc8032_vectors.py    # F7
├── docs/
│   ├── TH1- Theory ECDSA-secp256k1.md
│   ├── TH2 - Theory EdDSA-Ed25519.md
│   ├── TH3
│   └── TH4.md
├── benchmarks/results/            # Sorties E2 (tableaux CSV et graphes comparatifs)
├── .github/workflows/ci.yml       # G1 — Intégration continue (pytest à chaque push/PR)
├── requirements.txt
├── .gitignore
└── README.md
```


### Flux de dépendances — piste ECDSA (`src/`)

```mermaid
flowchart TD
    A["fp.py — F1<br/>arithmétique F_p"] --> B["curves/secp256k1.py — F2<br/>points de la courbe"]
    B --> C["signatures/rfc6979.py<br/>nonce déterministe k"]
    B --> D["signatures/ecdsa.py — F4<br/>generate_keypair / sign / verify"]
    C --> D
    D --> E["security/nonce_reuse.py — SEC1<br/>vol de clé si k réutilisé"]
    D --> F["security/malleability.py — SEC2<br/>contre-mesure low-s"]
    D --> G["docs/TH1 — preuve de correction"]
    D --> H["blockchain/transaction.py — B1<br/>(Student 3)"]
```

---

## Contrats Techniques & Règles « From Scratch »

Avant tout développement, l'équipe s'est accordée sur **6 règles impératives** garantissant l'assemblage des modules :

1. **Définition de « *from scratch* »** : Les grands entiers natifs de Python et `hashlib` (SHA-256 / SHA-512) sont autorisés. **Aucune bibliothèque externe de courbes elliptiques ou de signatures** n'est autorisée dans `fp.py`, `curves/` ou `signatures/ecdsa.py` / `eddsa.py`. La bibliothèque de référence est strictement confinée dans `reference_wrapper.py` (F8) pour servir de doublure de test et de validation croisée.
2. **Interface commune `Signer/Verifier`** : Les modules `F4` (ECDSA), `F5` (EdDSA) et `F8` (Référence) exposent exactement la même API :
   * `generate_keypair() -> (private_key, public_key)`
   * `sign(private_key, message: bytes) -> signature`
   * `verify(public_key, message: bytes, signature) -> bool`
   * Un champ explicite `algo` (`"ECDSA"` ou `"EdDSA"`).

   > ⚠️ **À trancher en équipe avant l'intégration (B1/B4)** : une autre option envisagée était un champ `SCHEME` sur un seul octet (`0x00`/`0x01`) plutôt qu'une chaîne de caractères — plus compact, mais moins lisible en debug. Les deux fonctionnent, il faut juste que tout le monde utilise la même convention.
3. **Sérialisation déterministe des transactions** : Pour que la signature soit vérifiable indépendamment de l'implémentation, l'ordre des champs (`sender`, `public_key`, `recipient`, `amount`, `nonce`, `algo`, `signature`) et l'endianness des entiers sont strictement figés avant le hachage.
4. **Courbes jouets identiques (ECDLP)** : `pollard_rho.py` (H1) et `bsgs.py` (H2) partagent les mêmes paramètres $(p, G, n)$ afin que leurs courbes temps/mémoire soient scientifiquement comparables.
5. **Environnement unique** : Un seul `requirements.txt` et un seul lanceur de tests (`pytest`).
6. **Workflow Git strict** : Voir la section dédiée ci-dessous.

---

## 📐 Fondements Mathématiques & Cryptographiques

### 1. Corps Fini Premier $\mathbb{F}_p$ (`src/fp.py`)
Les ordinateurs ne pouvant manipuler des nombres infinis, tous les calculs sont effectués modulo un grand nombre premier $p$. Cela borne la taille des nombres et garantit que tout élément non nul possède un **inverse multiplicatif** :
* **Addition / Soustraction / Multiplication** : opérations modulaires classiques dans $\mathbb{Z}/p\mathbb{Z}$.
* **Inversion modulaire ($a^{-1} \bmod p$)** : calculée via l'**algorithme d'Euclide étendu** ou le **petit théorème de Fermat** :
  $$a^{-1} \equiv a^{p-2} \pmod p$$
* **Exponentiation modulaire rapide** : algorithme *Square-and-Multiply* en $\mathcal{O}(\log_2 k)$.

### 2. Courbes Elliptiques (`src/curves/`)
Les points d'une courbe elliptique forment un **groupe abélien additif** muni d'un élément neutre $\mathcal{O}$ (point à l'infini). La sécurité repose sur la dissymétrie : calculer $Q = [k]G$ (*Double-and-Add*) est rapide, tandis que retrouver $k$ connaissant $G$ et $Q$ (**problème ECDLP**) est calculatoirement infaisable pour de grands ordres.

| Paramètre | `secp256k1` (Weierstrass — `ecdsa.py`) | `Ed25519` (Edwards tordue — `eddsa.py`) |
| :--- | :--- | :--- |
| **Équation** | $y^2 \equiv x^3 + 7 \pmod p$ | $-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$ |
| **Nombre premier $p$** | $2^{256} - 2^{32} - 977$ | $2^{255} - 19$ |
| **Élément neutre $\mathcal{O}$** | Point à l'infini | $(0, 1)$ |
| **Opposé $-P$** | $(x_P, -y_P \bmod p)$ | $(-x_P \bmod p, y_P)$ |
| **Loi d'addition** | Pente $\lambda = \frac{y_Q - y_P}{x_Q - x_P}$ (cas distincts / tangente si $P = Q$) | Formule **complète** (pas de cas particulier, résistante aux canaux auxiliaires) |
| **Ordre & Cofacteur** | Ordre premier $n$ ($h = 1$) | Ordre $8 \cdot \ell$ ($h = 8$) |

### 3. Protocoles de Signature (`src/signatures/`)

| Propriété | **ECDSA** (`secp256k1` / RFC 6979) | **EdDSA / Ed25519** (RFC 8032) |
| :--- | :--- | :--- |
| **Clé privée / publique** | $d \in [1, n-1]$, $Q = [d]G$ | $s$ issu de SHA-512(clé), $A = [s]B$ |
| **Génération du nonce** | Déterministe via HMAC-SHA256 (**RFC 6979**) | Déterministe par construction via **SHA-512** |
| **Signature** | $(r, s)$ avec $r = ([k]G)_x \bmod n$ et $s = k^{-1}(z + r \cdot d) \bmod n$ | $(R, S)$ avec $R = [r]B$ et $S = (r + H(R \parallel A \parallel M) \cdot s) \bmod \ell$ |
| **Vérification** | $u_1 = z s^{-1}$, $u_2 = r s^{-1} \implies ([u_1]G + [u_2]Q)_x \stackrel{?}{=} r$ | $[S]B \stackrel{?}{=} R + [H(R \parallel A \parallel M)]A$ |

*Preuve rapide de correction ECDSA (TH1)* :  
$$[u_1]G + [u_2]Q = [z s^{-1}]G + [r s^{-1} d]G = [(z + r d) s^{-1}]G = [k]G = R \implies R_x \bmod n = r.$$

### 4. Cryptanalyse : Attaquer l'ECDLP (`src/ecdlp/`)
Sur des courbes jouets de petit ordre $n$, on illustre expérimentalement les deux algorithmes génériques en $\mathcal{O}(\sqrt{n})$ :
* **Baby-Step Giant-Step (`bsgs.py`)** : Compromis temps/mémoire — $\mathcal{O}(\sqrt{n})$ en temps et $\mathcal{O}(\sqrt{n})$ en RAM via une table de hachage.
* **Pollard's Rho (`pollard_rho.py`)** : Marche pseudo-aléatoire et détection de cycle de Floyd — $\mathcal{O}(\sqrt{n})$ en temps mais **mémoire constante $\mathcal{O}(1)$**.

---

## 🛡️ Sécurité, Attaques & Contre-Mesures (`src/security/`)

> ⚠️ **Attention au piège sémantique sur le mot *« nonce »*** :  
> * Dans **ECDSA** (`nonce_reuse.py`), le **nonce cryptographique $k$** est un aléa unique par signature. Sa réutilisation détruit la clé privée.  
> * Dans la **Blockchain** (`replay_attack.py`), le **nonce de transaction** est un simple compteur séquentiel par compte empêchant le rejeu.

1. **Réutilisation de nonce (`nonce_reuse.py` — SEC1)** : Si deux messages distincts ($z_1, z_2$) sont signés avec le même $k$, on observe $r_1 = r_2 = r$. Un attaquant retrouve immédiatement $k$ puis la clé privée $d$ :
   $$k = \frac{z_1 - z_2}{s_1 - s_2} \bmod n \implies d = \frac{s_1 k - z_1}{r} \bmod n$$
   *Contre-mesure* : Génération déterministe du nonce selon la **RFC 6979**.
2. **Malléabilité de signature (`malleability.py` — SEC2)** : Dans ECDSA, si $(r, s)$ est valide, alors $(r, -s \bmod n)$ l'est aussi. Un tiers peut donc altérer une signature (et donc le TXID) sans posséder la clé privée.  
   *Contre-mesure (BIP-62)* : Imposer la forme canonique **low-$s$** ($s \le n/2$).
3. **Attaque par petit sous-groupe / cofacteur (`cofactor_attack.py` — SEC3)** : Sur Ed25519 ($h = 8$), l'injection d'un point d'ordre divisant $8$ peut biaiser la vérification standard.  
   *Contre-mesure* : Utiliser l'équation de vérification cofacteur $[8S]B = [8]R + [8H(R \parallel A \parallel M)]A$.
4. **Attaque par rejeu (`replay_attack.py` — SEC7)** : Réémission d'une transaction valide pour vider un solde.  
   *Contre-mesure* : Validation stricte d'un `nonce` séquentiel propre à chaque émetteur.

---

## 📊 Performance (mesuré, pas estimé)

Chronométré sur la pile ECDSA (`src/signatures/ecdsa.py`, moyenne sur 200 opérations) et comparé à `python-ecdsa`, une bibliothèque de référence mature :

| Opération | From scratch (ce dépôt) | `python-ecdsa` (référence) | Écart |
| :--- | ---: | ---: | ---: |
| Génération de clé | 12.5 ms | — | — |
| Signature | 12.8 ms | 0.4 ms | ~33× |
| Vérification | 27.2 ms | 1.6 ms | ~17× |
| Taille signature | 64 octets (r‖s brut) | 64 octets | identique |
| Taille clé publique | 33 octets (compressée) | 33 octets | identique |

L'écart n'est pas une erreur d'implémentation : `python-ecdsa` s'appuie en interne sur des **coordonnées projectives** (Jacobiennes), qui reportent toutes les inversions modulaires à la toute fin d'une multiplication scalaire. Notre implémentation travaille en **coordonnées affines** et recalcule un inverse modulaire — l'opération la plus coûteuse de tout `fp.py` — à **chaque** addition et doublement de point, soit jusqu'à ~256 inversions par signature au lieu d'une seule. C'est exactement le genre de compromis (clarté du code vs. performance de production) que l'exercice "from scratch" est censé faire toucher du doigt ; `verify()` est plus lente que `sign()` pour la même raison, puisqu'elle effectue deux multiplications scalaires (`u1·G` et `u2·Q`) contre une seule pour signer.

---

## ⚙️ Installation, Tests & Benchmarks

```bash
# 1. Installer les dépendances du projet
python -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[test]"

# 2. Exécuter l'intégralité de la suite de tests (incluant RFC 6979 & RFC 8032)
.venv/bin/python -m pytest -v

# 3. Lancer uniquement les tests d'un module ou d'une attaque
.venv/bin/python -m pytest tests/test_fp.py tests/test_secp256k1.py tests/test_ecdsa.py
.venv/bin/python -m pytest tests/test_nonce_reuse.py tests/test_malleability.py

# 4. Exécuter les benchmarks comparatifs ECDSA vs EdDSA
.venv/bin/python -m src.benchmark.harness
```

---

## ✅ Couverture du cahier des charges

Correspondance directe avec les exigences du sujet, pour vérification rapide :

| Exigence du sujet | Couverte par |
| :--- | :--- |
| a. Étude théorique — structures algébriques, preuves de correction | TH1–TH4 |
| b. Couche cryptographique — F_p, opérations sur les courbes, ECDSA & EdDSA from scratch, puis vs. bibliothèque de référence | F1–F8 |
| c. Blockchain — transactions, blocs/hachage/Merkle tree, Proof of Work, validation de chaîne, support double-schéma | B1–B4 |
| d. Analyse de sécurité — attaque par nonce / biais & récupération, malléabilité (r,s) & low-s, rejeu & nonce de compte, robustesse d'EdDSA aux fautes de nonce/canaux auxiliaires | SEC1–SEC7 |
| e. Évaluation expérimentale — temps, taille des clés/signatures, débit de validation | E1–E2 |
| Livrable : code commenté + dépôt GitHub + tests unitaires RFC 6979/8032 | F6, F7, G1 |
| Livrable : rapport de 20 à 30 pages | R1 |

## 📚 Références

* **RFC 6979** — T. Pornin, *Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA)*, IETF, 2013.
* **RFC 8032** — S. Josefsson, I. Liusvaara, *Edwards-Curve Digital Signature Algorithm (EdDSA)*, IETF, 2017.
* **SEC 2: Recommended Elliptic Curve Domain Parameters**, Certicom Research — paramètres officiels de `secp256k1`.
* D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, B.-Y. Yang, *High-speed high-security signatures*, Journal of Cryptographic Engineering, 2012 (article original définissant Ed25519/EdDSA — cite lui-même l'incident de sécurité de la PS3 comme motivation des signatures déterministes, en lien direct avec SEC1/SEC5).
* **BIP-62** — *Dealing with Malleability*, Bitcoin Improvement Proposals (origine de la contre-mesure low-s utilisée dans SEC2).