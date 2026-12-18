"""
Tests pour les attaques de cofacteur sur Ed25519 (src/security/cofactor_attack.py).
"""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.security import cofactor_attack
from src.curves import ed25519
from src.signatures import eddsa


def test_forge_neutral_key_signature():
    """
    Vérifier que forge_neutral_key_signature crée une forgery valide.
    """
    message = b"Test message"
    pubkey, msg, signature = cofactor_attack.forge_neutral_key_signature(message)
    
    # Vérifier les longueurs
    assert len(pubkey) == 32
    assert len(signature) == 64
    assert msg == message
    
    # Vérifier que c'est bien le point neutre
    A = ed25519.decode(pubkey)
    assert A == ed25519.NEUTRAL
    
    # Extraire R et S
    R_bytes = signature[:32]
    S_bytes = signature[32:]
    R = ed25519.decode(R_bytes)
    S = int.from_bytes(S_bytes, 'little')
    
    # Vérifier que R = NEUTRAL et S = 0
    assert R == ed25519.NEUTRAL
    assert S == 0


def test_neutral_forgery_verify_accepts():
    """
    Vérifier que verify() accepte la forgery avec clé neutre.
    
    C'est le comportement attendu : l'équation [0]B == NEUTRAL + [k]NEUTRAL
    est mathématiquement correcte (NEUTRAL == NEUTRAL).
    """
    message = b"Any message"
    pubkey, msg, signature = cofactor_attack.forge_neutral_key_signature(message)
    
    # verify() devrait accepter (l'équation est valide)
    assert eddsa.verify(pubkey, msg, signature)


def test_neutral_forgery_verify_strict_rejects():
    """
    Vérifier que verify_strict() rejette la forgery avec clé neutre.
    
    C'est la contre-mesure : rejeter les clés de petit ordre.
    """
    message = b"Any message"
    pubkey, msg, signature = cofactor_attack.forge_neutral_key_signature(message)
    
    # verify_strict() devrait rejeter (A de petit ordre)
    assert not eddsa.verify_strict(pubkey, msg, signature)


def test_neutral_forgery_verify_cofactored_accepts():
    """
    Vérifier que verify_cofactored() accepte aussi la forgery avec clé neutre.
    
    L'équation cofactorisée [8*0]B == [8]NEUTRAL + [8*k]NEUTRAL devient
    NEUTRAL == NEUTRAL + NEUTRAL == NEUTRAL (toujours vrai).
    
    Comme [8]NEUTRAL = NEUTRAL, l'équation est encore satisfaite.
    """
    message = b"Any message"
    pubkey, msg, signature = cofactor_attack.forge_neutral_key_signature(message)
    
    # verify_cofactored() devrait ACCEPTER aussi (car [8]NEUTRAL = NEUTRAL)
    assert eddsa.verify_cofactored(pubkey, msg, signature)


def test_neutral_forgery_works_for_any_message():
    """
    Vérifier que la forgery avec clé neutre fonctionne pour N'IMPORTE QUEL message.
    """
    messages = [
        b"",
        b"Message 1",
        b"Message 2",
        b"x" * 1000,
    ]
    
    for message in messages:
        pubkey, msg, signature = cofactor_attack.forge_neutral_key_signature(message)
        
        # verify() accepte pour tous les messages
        assert eddsa.verify(pubkey, msg, signature)
        
        # verify_strict() rejette pour tous les messages
        assert not eddsa.verify_strict(pubkey, msg, signature)


def test_find_torsion_point_order_2():
    """
    Vérifier que find_torsion_point_order_2 retourne un point d'ordre 2.
    """
    P = cofactor_attack.find_torsion_point_order_2()
    
    # Vérifier que [2]P = NEUTRAL
    double_P = ed25519.scalar_mult(2, P)
    assert double_P == ed25519.NEUTRAL, "[2]P devrait être le point neutre"
    
    # Vérifier que P ≠ NEUTRAL (sinon c'est d'ordre 1, pas 2)
    assert P != ed25519.NEUTRAL, "P ne devrait pas être le point neutre"
    
    # Vérifier que c'est un point de petit ordre
    assert ed25519.is_small_order(P)


def test_find_torsion_point_order_4():
    """
    Vérifier que find_torsion_point_order_4 retourne un point d'ordre 4.
    """
    P = cofactor_attack.find_torsion_point_order_4()
    
    # Vérifier que [4]P = NEUTRAL
    quad_P = ed25519.scalar_mult(4, P)
    assert quad_P == ed25519.NEUTRAL, "[4]P devrait être le point neutre"
    
    # Vérifier que [2]P ≠ NEUTRAL (sinon c'est d'ordre ≤ 2, pas 4)
    double_P = ed25519.scalar_mult(2, P)
    assert double_P != ed25519.NEUTRAL, "[2]P ne devrait pas être le point neutre"
    
    # Vérifier que c'est un point de petit ordre
    assert ed25519.is_small_order(P)


def test_find_torsion_point_order_8():
    """
    Vérifier que find_torsion_point_order_8 retourne un point d'ordre 8.
    """
    P = cofactor_attack.find_torsion_point_order_8()
    
    # Vérifier que [8]P = NEUTRAL
    octuple_P = ed25519.scalar_mult(8, P)
    assert octuple_P == ed25519.NEUTRAL, "[8]P devrait être le point neutre"
    
    # Vérifier que [4]P ≠ NEUTRAL (sinon c'est d'ordre ≤ 4, pas 8)
    quad_P = ed25519.scalar_mult(4, P)
    assert quad_P != ed25519.NEUTRAL, "[4]P ne devrait pas être le point neutre"
    
    # Vérifier que c'est un point de petit ordre
    assert ed25519.is_small_order(P)


def test_torsion_points_on_curve():
    """
    Vérifier que les points de torsion sont bien sur la courbe.
    """
    P2 = cofactor_attack.find_torsion_point_order_2()
    P4 = cofactor_attack.find_torsion_point_order_4()
    P8 = cofactor_attack.find_torsion_point_order_8()
    
    assert ed25519.is_on_curve(P2)
    assert ed25519.is_on_curve(P4)
    assert ed25519.is_on_curve(P8)


def test_torsion_points_not_in_prime_subgroup():
    """
    Vérifier que les points de torsion ne sont PAS dans le sous-groupe premier.
    """
    P2 = cofactor_attack.find_torsion_point_order_2()
    P4 = cofactor_attack.find_torsion_point_order_4()
    P8 = cofactor_attack.find_torsion_point_order_8()
    
    # Ces points ne devraient pas être dans le sous-groupe premier
    assert not ed25519.is_in_prime_subgroup(P2)
    assert not ed25519.is_in_prime_subgroup(P4)
    assert not ed25519.is_in_prime_subgroup(P8)


def test_honest_signature_accepted_by_all_modes():
    """
    Vérifier qu'une signature honnête est acceptée par tous les modes.
    """
    private_key, public_key = eddsa.generate_keypair()
    message = b"Honest transaction"
    signature = eddsa.sign(private_key, message)
    
    # Tous les modes devraient accepter
    assert eddsa.verify(public_key, message, signature)
    assert eddsa.verify_strict(public_key, message, signature)
    assert eddsa.verify_cofactored(public_key, message, signature)


def test_honest_public_key_not_small_order():
    """
    Vérifier qu'une clé publique honnête n'est pas de petit ordre.
    """
    private_key, public_key = eddsa.generate_keypair()
    
    # Décoder et vérifier
    A = ed25519.decode(public_key)
    assert not ed25519.is_small_order(A)
    assert ed25519.is_in_prime_subgroup(A)


def test_signature_with_torsion_public_key_order_2():
    """
    Tester une signature avec une clé publique d'ordre 2.
    """
    # Créer une clé publique d'ordre 2
    P2 = cofactor_attack.find_torsion_point_order_2()
    pubkey_torsion = ed25519.encode(P2)
    
    message = b"Test"
    
    # Créer une signature "forgée" avec R = NEUTRAL, S = 0
    # L'équation [0]B == NEUTRAL + [k]P2 devient NEUTRAL == NEUTRAL + [k]P2
    # Comme [k]P2 a aussi un ordre divisant 8, cette équation peut être satisfaite
    R = ed25519.encode(ed25519.NEUTRAL)
    S = (0).to_bytes(32, 'little')
    signature = R + S
    
    # verify_strict devrait rejeter (A de petit ordre)
    assert not eddsa.verify_strict(pubkey_torsion, message, signature)


def test_signature_with_torsion_r_order_2():
    """
    Tester une signature avec R d'ordre 2.
    """
    # Générer une clé honnête
    private_key, public_key = eddsa.generate_keypair()
    message = b"Test"
    
    # Créer une signature avec R de petit ordre
    R_torsion = cofactor_attack.find_torsion_point_order_2()
    R_bytes = ed25519.encode(R_torsion)
    S = (0).to_bytes(32, 'little')
    malicious_signature = R_bytes + S
    
    # verify_strict devrait rejeter (R de petit ordre)
    assert not eddsa.verify_strict(public_key, message, malicious_signature)


def test_forge_torsion_signature_consensus_split():
    """
    Tester forge_torsion_signature : split de consensus entre modes de vérification.
    
    Résultats attendus :
    - verify() : False (R n'est pas [r]B pur, contient de la torsion)
    - verify_cofactored() : True ([8]R' = [8][r]B car [8]T = NEUTRAL)
    - verify_strict() : False (R de petit ordre)
    """
    private_key, _ = eddsa.generate_keypair()
    message = b"Test torsion"
    T = cofactor_attack.find_torsion_point_order_8()
    
    pubkey, msg, signature = cofactor_attack.forge_torsion_signature(private_key, message, T)
    
    # verify() devrait rejeter (R contient de la torsion)
    assert not eddsa.verify(pubkey, msg, signature), "verify should reject torsion in R"
    
    # verify_cofactored() devrait accepter ([8]T = NEUTRAL élimine la torsion)
    assert eddsa.verify_cofactored(pubkey, msg, signature), "verify_cofactored should accept (consensus split!)"
    
    # verify_strict() devrait rejeter (R de petit ordre)
    assert not eddsa.verify_strict(pubkey, msg, signature), "verify_strict should reject small-order R"


def test_malleability_s_plus_n_rejected():
    """
    Vérifier que la malléabilité (S + N) est rejetée par tous les modes.
    """
    private_key, public_key = eddsa.generate_keypair()
    message = b"Original message"
    signature = eddsa.sign(private_key, message)
    
    # Créer une signature malléable avec S' = S + N
    R = signature[:32]
    S = int.from_bytes(signature[32:], 'little')
    S_malleated = (S + ed25519.N) % (2**256)
    S_malleated_bytes = S_malleated.to_bytes(32, 'little')
    malleated_sig = R + S_malleated_bytes
    
    # Tous les modes devraient rejeter (S >= N)
    assert not eddsa.verify(public_key, message, malleated_sig)
    assert not eddsa.verify_cofactored(public_key, message, malleated_sig)
    assert not eddsa.verify_strict(public_key, message, malleated_sig)


def test_demonstrate_cofactor_vulnerability_runs():
    """
    Vérifier que demonstrate_cofactor_vulnerability() s'exécute sans erreur.
    """
    import io
    import sys
    
    # Capturer la sortie
    old_stdout = sys.stdout
    sys.stdout = io.StringIO()
    
    try:
        results = cofactor_attack.demonstrate_cofactor_vulnerability()
        
        # Vérifier que les résultats sont présents
        assert 'neutral_forgery' in results
        assert 'order_2_point' in results
        assert 'order_4_point' in results
        assert 'order_8_point' in results
        assert 'torsion_signature' in results
        assert 'malleability' in results
        assert 'honest_signature' in results
        
        # Vérifier les résultats de la forgery neutre
        assert results['neutral_forgery']['verify'] is True
        assert results['neutral_forgery']['verify_cofactored'] is True
        assert results['neutral_forgery']['verify_strict'] is False
        
        # Vérifier les points de torsion
        assert results['order_2_point']['is_small_order'] is True
        assert results['order_4_point']['is_small_order'] is True
        assert results['order_8_point']['is_small_order'] is True
        
        # Vérifier la signature avec torsion (split de consensus)
        assert results['torsion_signature']['verify'] is False
        assert results['torsion_signature']['verify_cofactored'] is True
        assert results['torsion_signature']['verify_strict'] is False
        
        # Vérifier la malléabilité (tous rejettent)
        assert results['malleability']['verify'] is False
        assert results['malleability']['verify_cofactored'] is False
        assert results['malleability']['verify_strict'] is False
        
        # Vérifier la signature honnête
        assert results['honest_signature']['verify'] is True
        assert results['honest_signature']['verify_strict'] is True
        
    finally:
        # Restaurer stdout
        sys.stdout = old_stdout


def test_multiple_torsion_points_distinct():
    """
    Vérifier que les points de torsion d'ordres différents sont distincts.
    """
    P2 = cofactor_attack.find_torsion_point_order_2()
    P4 = cofactor_attack.find_torsion_point_order_4()
    P8 = cofactor_attack.find_torsion_point_order_8()
    
    # Ils doivent être différents
    assert P2 != P4
    assert P2 != P8
    assert P4 != P8
    assert P2 != ed25519.NEUTRAL
    assert P4 != ed25519.NEUTRAL
    assert P8 != ed25519.NEUTRAL


def test_cofactor_clears_torsion():
    """
    Vérifier que multiplier par le cofacteur 8 élimine la torsion.
    """
    P2 = cofactor_attack.find_torsion_point_order_2()
    P4 = cofactor_attack.find_torsion_point_order_4()
    P8 = cofactor_attack.find_torsion_point_order_8()
    
    # [8]P2, [8]P4 et [8]P8 devraient être le point neutre
    assert ed25519.scalar_mult(8, P2) == ed25519.NEUTRAL
    assert ed25519.scalar_mult(8, P4) == ed25519.NEUTRAL
    assert ed25519.scalar_mult(8, P8) == ed25519.NEUTRAL
    
    # Un point honnête multiplié par 8 devrait toujours être dans le sous-groupe
    private_key, public_key = eddsa.generate_keypair()
    A = ed25519.decode(public_key)
    eight_A = ed25519.scalar_mult(8, A)
    
    # [8]A devrait être dans le sous-groupe premier (et non-neutre)
    assert eight_A != ed25519.NEUTRAL
    assert ed25519.is_in_prime_subgroup(eight_A)
