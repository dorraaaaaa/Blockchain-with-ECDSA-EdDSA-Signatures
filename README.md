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
│   │   ├── eddsa.py               # F5 — EdDSA from scratch — Student 2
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
│   ├── vectors_rfc6979/           # F6 — vecteurs de test officiels RFC 6979 — Student 1
│   └── vectors_rfc8032/           # F7 — vecteurs de test officiels RFC 8032 — Student 2
│
├── docs/
│   ├── theory.md                  # TH1+TH2+TH3+TH4 fusionnes — All of us 
│   └── report/                    # brouillons du rapport R1 — partage
│
├── benchmarks/results/            # sorties E2 : tableaux et graphes — Student 3 & 4
├── .github/workflows/ci.yml       # G1 — CI (pytest a chaque push) — partage
├── requirements.txt
├── .gitignore
└── README.md
```
