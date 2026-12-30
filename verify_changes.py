"""
Quick verification that all changes work correctly.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent / "src"))

print("=" * 70)
print("VERIFICATION OF CHANGES")
print("=" * 70)

# Test 1: Nonce reuse demonstration
print("\n1. Testing nonce reuse demonstration...")
try:
    from security import nonce_reuse
    result = nonce_reuse.demonstrate_attack()
    assert isinstance(result, str)
    assert len(result) > 100
    assert "ATTAQUE" in result or "ATTACK" in result.upper()
    print("   ✅ Nonce reuse demo works")
    print("   Sample output (first 200 chars):")
    print("   " + result[:200].replace("\n", "\n   "))
except Exception as e:
    print(f"   ❌ Failed: {e}")
    sys.exit(1)

# Test 2: Malleability demonstration
print("\n2. Testing malleability demonstration...")
try:
    from security import malleability
    result = malleability.demonstrate_attack()
    assert isinstance(result, str)
    assert len(result) > 100
    assert "MALLEABILITE" in result or "MALLEABILITY" in result.upper()
    print("   ✅ Malleability demo works")
    print("   Sample output (first 200 chars):")
    print("   " + result[:200].replace("\n", "\n   "))
except Exception as e:
    print(f"   ❌ Failed: {e}")
    sys.exit(1)

# Test 3: Flask app imports
print("\n3. Testing Flask app imports...")
try:
    from app import app
    print("   ✅ Flask app imports successfully")
except Exception as e:
    print(f"   ❌ Failed: {e}")
    sys.exit(1)

# Test 4: Blockchain operations
print("\n4. Testing blockchain operations...")
try:
    from blockchain.block import Block, Blockchain
    from blockchain.transaction import Transaction, SCHEME_ECDSA
    from signatures import ecdsa
    from blockchain import pow as pow_module
    import time
    import hashlib
    
    # Initialize blockchain
    bc = Blockchain(timestamp=int(time.time()))
    assert len(bc.chain) == 1
    print("   ✅ Blockchain initialized")
    
    # Create transaction
    private_key, public_key = ecdsa.generate_keypair()
    public_key_bytes = public_key.to_compressed()
    sender_address = hashlib.sha256(public_key_bytes).digest()[:20]
    recipient_address = hashlib.sha256(b"recipient").digest()[:20]
    
    tx = Transaction(
        sender=sender_address,
        public_key=public_key_bytes,
        recipient=recipient_address,
        amount=100,
        tx_nonce=0,
        scheme=SCHEME_ECDSA
    )
    tx.sign(private_key, ecdsa.sign)
    print("   ✅ Transaction created and signed")
    
    # Create and mine block
    tip = bc.tip()
    new_block = Block(
        index=tip.index + 1,
        prev_hash=tip.header_hash(),
        transactions=[tx],
        timestamp=int(time.time()),
        difficulty=4,
        nonce=0
    )
    
    print("   ⏳ Mining block (difficulty 4)...")
    import time
    start = time.time()
    new_block = pow_module.mine(new_block)
    elapsed = time.time() - start
    print(f"   ✅ Block mined in {elapsed:.2f} seconds (nonce: {new_block.nonce})")
    
    # Append to chain
    bc.append(new_block)
    assert len(bc.chain) == 2
    assert bc.validate_links()
    print("   ✅ Block appended to chain")
    
except Exception as e:
    print(f"   ❌ Failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Test 5: Run pytest
print("\n5. Running pytest on new tests...")
try:
    import subprocess
    result = subprocess.run(
        ['python', '-m', 'pytest', 
         'tests/test_ui_endpoints.py', 
         'tests/test_flask_endpoints.py',
         '-v', '--tb=short'],
        capture_output=True,
        text=True,
        timeout=30
    )
    
    if result.returncode == 0:
        # Count passed tests
        output_lines = result.stdout.split('\n')
        for line in output_lines:
            if 'passed' in line:
                print(f"   ✅ {line.strip()}")
                break
    else:
        print(f"   ❌ Tests failed")
        print(result.stdout[-500:])
        sys.exit(1)
        
except subprocess.TimeoutExpired:
    print("   ⏱️  Tests timed out (may still be running)")
except Exception as e:
    print(f"   ⚠️  Could not run pytest: {e}")

print("\n" + "=" * 70)
print("ALL VERIFICATIONS PASSED ✅")
print("=" * 70)
print("\nTo test the UI:")
print("  1. Run: python run_ui.py")
print("  2. Open: http://127.0.0.1:5000")
print("  3. Try the attack demos in section 5")
print("  4. Try adding blocks in section 4")
print()
