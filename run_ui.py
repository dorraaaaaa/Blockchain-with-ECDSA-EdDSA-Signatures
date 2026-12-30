"""
Launcher script for the Web UI
Tests imports and starts the Flask server
"""
import sys
from pathlib import Path

# Add src to path
src_path = Path(__file__).parent / "src"
sys.path.insert(0, str(src_path))

print("🔍 Checking imports...")
errors = []

# Test imports
try:
    from signatures import ecdsa
    print("  ✓ ECDSA module loaded")
except Exception as e:
    errors.append(f"  ✗ ECDSA: {e}")

try:
    from signatures import eddsa
    print("  ✓ EdDSA module loaded")
except Exception as e:
    errors.append(f"  ✗ EdDSA: {e}")

try:
    from curves import secp256k1
    print("  ✓ secp256k1 curve loaded")
except Exception as e:
    errors.append(f"  ✗ secp256k1: {e}")

try:
    from curves import ed25519
    print("  ✓ Ed25519 curve loaded")
except Exception as e:
    errors.append(f"  ✗ Ed25519: {e}")

try:
    import flask
    print("  ✓ Flask installed")
except Exception as e:
    errors.append(f"  ✗ Flask: {e}")

if errors:
    print("\n❌ Import errors detected:")
    for error in errors:
        print(error)
    print("\nPlease run: pip install -r requirements.txt")
    sys.exit(1)

print("\n✅ All imports successful!")
print("\n🚀 Starting Web UI...")
print("=" * 50)

# Import and run the app
try:
    from app import app
    print("\n📡 Server starting at http://127.0.0.1:5000")
    print("   Press Ctrl+C to stop\n")
    app.run(debug=True, host='127.0.0.1', port=5000)
except KeyboardInterrupt:
    print("\n\n👋 Server stopped")
except Exception as e:
    print(f"\n❌ Error starting server: {e}")
    sys.exit(1)
