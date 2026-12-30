"""
Simple Flask web UI for blockchain visualization and testing
"""
from flask import Flask, render_template, jsonify, request
import sys
import os
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent / "src"))

try:
    from signatures import ecdsa, eddsa
    from blockchain import transaction, chain, pow as pow_module
    from blockchain.block import Block, Blockchain
    from curves import secp256k1, ed25519
    from security import nonce_reuse, malleability, cofactor_attack, replay_attack
except ImportError:
    # Fallback for different import scenarios
    from src.signatures import ecdsa, eddsa
    from src.blockchain import transaction, chain, pow as pow_module
    from src.blockchain.block import Block, Blockchain
    from src.curves import secp256k1, ed25519
    from src.security import nonce_reuse, malleability, cofactor_attack, replay_attack
import time

app = Flask(__name__)

# Global blockchain instance
blockchain = None
blockchain_difficulty = 4

def init_blockchain():
    """Initialize a fresh blockchain"""
    global blockchain
    blockchain = Blockchain(timestamp=int(time.time()))
    return blockchain

@app.route('/')
def index():
    """Main dashboard"""
    return render_template('index.html')

@app.route('/api/keypair/<algo>')
def generate_keypair(algo):
    """Generate a new keypair for ECDSA or EdDSA"""
    try:
        if algo.upper() == 'ECDSA':
            private_key, public_key = ecdsa.generate_keypair()
            return jsonify({
                'success': True,
                'algo': 'ECDSA',
                'private_key': hex(private_key),
                'public_key': {
                    'x': hex(public_key.x),
                    'y': hex(public_key.y)
                } if hasattr(public_key, 'x') else str(public_key)
            })
        elif algo.upper() == 'EDDSA':
            private_key, public_key = eddsa.generate_keypair()
            return jsonify({
                'success': True,
                'algo': 'EdDSA',
                'private_key': private_key.hex() if isinstance(private_key, bytes) else str(private_key),
                'public_key': public_key.hex() if isinstance(public_key, bytes) else str(public_key)
            })
        else:
            return jsonify({'success': False, 'error': 'Invalid algorithm. Use ECDSA or EdDSA'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/sign', methods=['POST'])
def sign_message():
    """Sign a message with ECDSA or EdDSA"""
    try:
        data = request.json
        algo = data.get('algo', '').upper()
        message = data.get('message', '').encode('utf-8')
        private_key_hex = data.get('private_key', '')
        
        if algo == 'ECDSA':
            # Convert hex private key to int
            if private_key_hex.startswith('0x'):
                private_key = int(private_key_hex, 16)
            else:
                private_key = int(private_key_hex, 16)
            
            signature = ecdsa.sign(private_key, message)
            return jsonify({
                'success': True,
                'signature': {
                    'r': hex(signature[0]) if isinstance(signature, tuple) else str(signature),
                    's': hex(signature[1]) if isinstance(signature, tuple) and len(signature) > 1 else ''
                }
            })
        elif algo == 'EDDSA':
            # Convert hex private key to bytes
            if private_key_hex.startswith('0x'):
                private_key = bytes.fromhex(private_key_hex[2:])
            else:
                private_key = bytes.fromhex(private_key_hex)
            
            signature = eddsa.sign(private_key, message)
            return jsonify({
                'success': True,
                'signature': signature.hex() if isinstance(signature, bytes) else str(signature)
            })
        else:
            return jsonify({'success': False, 'error': 'Invalid algorithm'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/verify', methods=['POST'])
def verify_signature():
    """Verify a signature"""
    try:
        data = request.json
        algo = data.get('algo', '').upper()
        message = data.get('message', '').encode('utf-8')
        
        if algo == 'ECDSA':
            public_key_data = data.get('public_key', {})
            signature_data = data.get('signature', {})
            
            # Reconstruct public key (simplified - adjust based on actual implementation)
            x = int(public_key_data.get('x', '0x0'), 16)
            y = int(public_key_data.get('y', '0x0'), 16)
            public_key = secp256k1.Point(x, y)
            
            r = int(signature_data.get('r', '0x0'), 16)
            s = int(signature_data.get('s', '0x0'), 16)
            signature = (r, s)
            
            valid = ecdsa.verify(public_key, message, signature)
            return jsonify({'success': True, 'valid': valid})
        elif algo == 'EDDSA':
            public_key = bytes.fromhex(data.get('public_key', ''))
            signature = bytes.fromhex(data.get('signature', ''))
            
            valid = eddsa.verify(public_key, message, signature)
            return jsonify({'success': True, 'valid': valid})
        else:
            return jsonify({'success': False, 'error': 'Invalid algorithm'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/blockchain/init')
def blockchain_init():
    """Initialize a new blockchain"""
    try:
        init_blockchain()
        return jsonify({
            'success': True,
            'message': 'Blockchain initialized',
            'chain_length': len(blockchain.chain)
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/blockchain/status')
def blockchain_status():
    """Get blockchain status"""
    global blockchain
    if blockchain is None:
        return jsonify({'success': False, 'error': 'Blockchain not initialized'}), 400
    
    try:
        return jsonify({
            'success': True,
            'chain_length': len(blockchain.chain),
            'difficulty': blockchain_difficulty,
            'is_valid': blockchain.validate_links()
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/blockchain/chain')
def get_chain():
    """Get the full blockchain"""
    global blockchain
    if blockchain is None:
        return jsonify({'success': False, 'error': 'Blockchain not initialized'}), 400
    
    try:
        chain_data = []
        for blk in blockchain.chain:
            chain_data.append({
                'index': blk.index,
                'hash': blk.header_hash().hex(),
                'previous_hash': blk.prev_hash.hex(),
                'merkle_root': blk.merkle.hex(),
                'timestamp': blk.timestamp,
                'difficulty': blk.difficulty,
                'nonce': blk.nonce,
                'transactions': len(blk.transactions)
            })
        
        return jsonify({
            'success': True,
            'chain': chain_data
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/blockchain/add-block', methods=['POST'])
def add_block():
    """Create a signed transaction, mine a block, and append it to the chain"""
    global blockchain, blockchain_difficulty
    
    if blockchain is None:
        return jsonify({'success': False, 'error': 'Blockchain not initialized. Click "Initialize Chain" first.'}), 400
    
    try:
        # Generate a fresh keypair for this transaction
        private_key, public_key = ecdsa.generate_keypair()
        
        # Create a simple transaction
        # For address derivation, we need to encode the public key
        public_key_bytes = public_key.to_compressed()
        
        # Derive addresses from public key hash (simplified)
        import hashlib
        sender_address = hashlib.sha256(public_key_bytes).digest()[:20]
        recipient_address = hashlib.sha256(b"recipient").digest()[:20]
        
        # Create transaction
        tx = transaction.Transaction(
            sender=sender_address,
            public_key=public_key_bytes,
            recipient=recipient_address,
            amount=100,
            tx_nonce=0,
            scheme=transaction.SCHEME_ECDSA
        )
        
        # Sign transaction
        tx.sign(private_key, ecdsa.sign)
        
        # Create new block
        tip = blockchain.tip()
        new_block = Block(
            index=tip.index + 1,
            prev_hash=tip.header_hash(),
            transactions=[tx],
            timestamp=int(time.time()),
            difficulty=blockchain_difficulty,
            nonce=0
        )
        
        # Mine the block (Proof of Work)
        new_block = pow_module.mine(new_block)
        
        # Append to chain
        blockchain.append(new_block)
        
        return jsonify({
            'success': True,
            'message': 'Block mined and added successfully',
            'block': {
                'index': new_block.index,
                'hash': new_block.header_hash().hex(),
                'previous_hash': new_block.prev_hash.hex(),
                'merkle_root': new_block.merkle.hex(),
                'timestamp': new_block.timestamp,
                'difficulty': new_block.difficulty,
                'nonce': new_block.nonce,
                'transactions': len(new_block.transactions)
            },
            'chain_length': len(blockchain.chain)
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/security/nonce-reuse-demo', methods=['POST'])
def nonce_reuse_demo():
    """Demonstrate nonce reuse attack"""
    try:
        result = nonce_reuse.demonstrate_attack()
        return jsonify({
            'success': True,
            'demonstration': result
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/security/malleability-demo', methods=['POST'])
def malleability_demo():
    """Demonstrate signature malleability"""
    try:
        result = malleability.demonstrate_attack()
        return jsonify({
            'success': True,
            'demonstration': result
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/tests/run')
def run_tests():
    """Run pytest and return results"""
    import subprocess
    try:
        result = subprocess.run(
            ['python', '-m', 'pytest', '-v', '--tb=short'],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=os.path.dirname(__file__)
        )
        
        return jsonify({
            'success': result.returncode == 0,
            'output': result.stdout,
            'errors': result.stderr,
            'return_code': result.returncode
        })
    except subprocess.TimeoutExpired:
        return jsonify({'success': False, 'error': 'Tests timed out after 60 seconds'}), 500
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

if __name__ == '__main__':
    print("🚀 Starting Blockchain Visualization UI...")
    print("📡 Server running at http://127.0.0.1:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)
