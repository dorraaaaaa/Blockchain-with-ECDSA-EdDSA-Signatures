# 🔐 Blockchain Signatures — Projet d'Arithmétique Modulaire & Cryptographie

[![CI](https://github.com/<ORG>/<REPO>/actions/workflows/ci.yml/badge.svg)](https://github.com/<ORG>/<REPO>/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-pytest-yellow.svg)](tests/)

> **De `F_p` jusqu'à la blockchain : implémentation from scratch de ECDSA, EdDSA et d'une chaîne de blocs vérifiable.**

---

## 📖 Table des matières

- [Vision du projet](#-vision-du-projet)
- [Architecture & modules](#-architecture--modules)
- [Concepts clés (le essentiel)](#-concepts-clés-le-essentiel)
- [Règles d'or du projet](#-règles-dor-du-projet)
- [Workflow & collaboration](#-workflow--collaboration)
- [Tests & validation](#-tests--validation)
- [Sécurité : ce que l'on attaque](#-sécurité--ce-que-lon-attaque)
- [Benchmarks](#-benchmarks)
- [Checklist de progression](#-checklist-de-progression)
- [Installation rapide](#-installation-rapide)
- [Références essentielles](#-références-essentielles)

---

## 🎯 Vision du projet

Construire **une bibliothèque cryptographique complète et vérifiable** qui :

1. **Part du bas niveau** : arithmétique modulaire `F_p` → courbes elliptiques → signatures.
2. **Implémente deux familles** : **ECDSA** (secp256k1, Weierstrass) et **EdDSA** (Ed25519, Edwards tordue).
3. **Démontre les attaques classiques** (nonce réutilisé, malléabilité, cofacteur, rejeu) et leurs contre-mesures.
4. **Intègre ces signatures dans une blockchain jouet** : transactions → blocs → Merkle → PoW → validation.
5. **Compare** les implémentations from scratch à une lib de référence (wrapper).

> **Objectif pédagogique** : comprendre *pourquoi* ça marche, *pourquoi* ça casse, et *comment* on le mesure.

---

## 🏗 Architecture & modules

```text
src/
├── fp.py                    # F1  Arithmétique F_p (inverse, sqrt, fusion finale)
├── curves/
│   ├── secp256k1.py         # F2  Points Weierstrass (a=0, b=7, p=2^256-2^32-977)
│   └── ed25519.py           # F3  Points Edwards tordus (-x²+y²=1+dx²y²)
├── signatures/
│   ├── ecdsa.py             # F4  ECDSA from scratch (RFC 6979)
│   ├── eddsa.py             # F5  EdDSA from scratch (RFC 8032)
│   └── reference_wrapper.py # F8  Wrapper lib existante (Signer/Verifier)
├── ecdlp/
│   ├── pollard_rho.py       # H1  Pollard's rho (courbe jouet)
│   └── bsgs.py              # H2  Baby-Step Giant-Step
├── blockchain/
│   ├── transaction.py       # B1  Structure + sérialisation
│   ├── block.py             # B2  Bloc, chaînage hash, Merkle tree
│   ├── pow.py               # B3  PoW + validation complète
│   └── chain.py             # B4  Dispatch ECDSA/EdDSA, dérivation d'adresse
├── security/
│   ├── nonce_reuse.py       # SEC1  Vol de clé par réutilisation de nonce
│   ├── malleability.py      # SEC2  Contre-mesure low-s
│   ├── cofactor_attack.py   # SEC3  Attaques cofacteur / petit sous-groupe
│   └── replay_attack.py     # SEC7  Rejeu + nonce par compte
└── benchmark/
    └── harness.py           # E1  Infrastructure de mesure de temps
