"""
Integration tests for Flask API endpoints.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from app import app


@pytest.fixture
def client():
    """Create a test client for the Flask app."""
    app.config['TESTING'] = True
    with app.test_client() as client:
        # Reset blockchain before each test
        import app as app_module
        app_module.blockchain = None
        yield client


def test_nonce_reuse_demo_endpoint(client):
    """Test the nonce reuse demonstration endpoint."""
    response = client.post('/api/security/nonce-reuse-demo')
    assert response.status_code == 200
    
    data = response.get_json()
    assert data['success'] is True
    assert 'demonstration' in data
    assert len(data['demonstration']) > 0
    # Check that key elements are present
    demo = data['demonstration']
    assert 'ATTAQUE' in demo or 'ATTACK' in demo.upper()
    assert 'cle privee' in demo.lower() or 'private key' in demo.lower()


def test_malleability_demo_endpoint(client):
    """Test the signature malleability demonstration endpoint."""
    response = client.post('/api/security/malleability-demo')
    assert response.status_code == 200
    
    data = response.get_json()
    assert data['success'] is True
    assert 'demonstration' in data
    assert len(data['demonstration']) > 0
    # Check that key elements are present
    demo = data['demonstration']
    assert 'MALLEABILITE' in demo or 'MALLEABILITY' in demo.upper()
    assert 'low_s' in demo.lower() or 'low-s' in demo.lower()


def test_blockchain_init_endpoint(client):
    """Test blockchain initialization."""
    response = client.get('/api/blockchain/init')
    assert response.status_code == 200
    
    data = response.get_json()
    assert data['success'] is True
    assert data['chain_length'] == 1


def test_blockchain_status_endpoint(client):
    """Test blockchain status endpoint."""
    # Initialize first
    client.get('/api/blockchain/init')
    
    # Check status
    response = client.get('/api/blockchain/status')
    assert response.status_code == 200
    
    data = response.get_json()
    assert data['success'] is True
    assert data['chain_length'] >= 1
    assert 'difficulty' in data
    assert data['is_valid'] is True


def test_add_block_endpoint(client):
    """Test adding a block to the blockchain."""
    # Initialize chain first
    client.get('/api/blockchain/init')
    
    # Add a block
    response = client.post('/api/blockchain/add-block')
    assert response.status_code == 200
    
    data = response.get_json()
    assert data['success'] is True
    assert 'block' in data
    assert data['chain_length'] == 2  # Genesis + new block
    assert data['block']['index'] == 1
    assert data['block']['transactions'] == 1


def test_add_block_without_init(client):
    """Test that adding a block without initializing returns an error."""
    # Try to add block without initializing
    response = client.post('/api/blockchain/add-block')
    assert response.status_code == 400
    
    data = response.get_json()
    assert data['success'] is False
    assert 'not initialized' in data['error'].lower()


def test_view_chain_endpoint(client):
    """Test viewing the full blockchain."""
    # Initialize and add a block
    client.get('/api/blockchain/init')
    client.post('/api/blockchain/add-block')
    
    # View chain
    response = client.get('/api/blockchain/chain')
    assert response.status_code == 200
    
    data = response.get_json()
    assert data['success'] is True
    assert 'chain' in data
    assert len(data['chain']) == 2
    
    # Check block 0 (genesis)
    genesis = data['chain'][0]
    assert genesis['index'] == 0
    assert genesis['transactions'] == 0
    
    # Check block 1
    block1 = data['chain'][1]
    assert block1['index'] == 1
    assert block1['transactions'] == 1
