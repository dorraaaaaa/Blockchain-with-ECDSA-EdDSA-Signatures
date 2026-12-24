"""E2 : ECDSA (from scratch et reference) contre Ed25519 (reference), avec le harnais E1."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for d in ("", "security", "blockchain"):
    sys.path.insert(0, str(ROOT / "src" / d))
import chain
from signatures import ecdsa as scratch
from benchmark.harness import bench, save, to_table
from blockchain.transaction import Transaction
from signatures.reference_wrapper import ReferenceECDSA, ReferenceEdDSA

sys.path.insert(0, str(ROOT))
from src.signatures import eddsa

MSG = b"x" * 100
results = []
for name, s in (("ECDSA scratch", scratch), ("ECDSA reference", ReferenceECDSA()),
                ("Ed25519 scratch", eddsa),
                ("Ed25519 reference", ReferenceEdDSA())):
    private, public = s.generate_keypair()
    sig = s.sign(private, MSG)
    assert s.verify(public, MSG, sig)
    results += [bench(f"{name} keygen", s.generate_keypair, number=5),
                bench(f"{name} sign", lambda: s.sign(private, MSG), number=5),
                bench(f"{name} verify", lambda: s.verify(public, MSG, sig), number=5)]

for scheme, name in ((0, "ECDSA"), (1, "Ed25519")):
    signer = chain.signers[scheme]
    private, public = signer.generate_keypair()
    public = chain.encode_public_key(public, scheme)
    tx = Transaction(chain.address(public), public, b"\x11" * 20, 10, 0, scheme)
    tx.sign(private, signer.sign)
    assert chain.verify_transaction(tx)
    results.append(bench(f"validation transaction {name} (reference)",
                         lambda: chain.verify_transaction(tx)))
    print(name, "taille transaction :", len(tx.serialize()), "octets")

# Debit de validation d'un bloc (exigence e) : chaine genese + 1 bloc de 10 transactions
import pow as p
from blockchain.block import Block, Blockchain

for scheme, name in ((0, "ECDSA"), (1, "Ed25519")):
    signer = chain.signers[scheme]
    private, public = signer.generate_keypair()
    public = chain.encode_public_key(public, scheme)
    txs = [Transaction(chain.address(public), public, b"\x11" * 20, 10, i, scheme).sign(private, signer.sign)
           for i in range(10)]
    bc = Blockchain()
    bc.append(p.mine(Block(1, bc.tip().header_hash(), txs, 1000, 8)))
    assert p.validate_chain(bc, 8, chain.verify_transaction)
    results.append(bench(f"validation bloc de 10 tx {name} (reference)",
                         lambda: p.validate_chain(bc, 8, chain.verify_transaction), number=20))

print(to_table(results))
save(results, str(ROOT / "benchmarks/results/e2"))
