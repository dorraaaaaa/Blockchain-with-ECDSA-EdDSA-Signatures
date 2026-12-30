"""
F7 : validation de eddsa.py / ed25519.py contre les vecteurs officiels
RFC 8032 section 7.1 (Ed25519).

Les vecteurs sont copiés depuis la RFC 8032 section 7.1,
puis re-vérifiés avec l'algorithme de référence de la section 6 de la RFC.
Ed25519ctx et Ed25519ph (sections 7.2 et 7.3) ne font pas partie du projet.
"""

import pytest

from src.curves import ed25519
from src.signatures import eddsa
from src.signatures import rfc8032

# RFC 8032 section 7.1 test vectors (Ed25519)
VECTORS = [
    {
        "name": "TEST 1",
        "secret_key": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "public_key": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "message": "",
        "signature": "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        "message_length": 0
    },
    {
        "name": "TEST 2",
        "secret_key": "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "public_key": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "message": "72",
        "signature": "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        "message_length": 1
    },
    {
        "name": "TEST 3",
        "secret_key": "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "public_key": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "message": "af82",
        "signature": "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        "message_length": 2
    },
    {
        "name": "TEST 1024",
        "secret_key": "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
        "public_key": "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
        "message": "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f27088d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb751fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e488acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380db2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0",
        "signature": "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
        "message_length": 1023
    },
    {
        "name": "TEST SHA(abc)",
        "secret_key": "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "public_key": "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "message": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "signature": "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        "message_length": 64
    }
]
IDS = [v["name"] for v in VECTORS]


def _flip_bit(data: bytes, index: int) -> bytes:
    """Renvoie une copie de data avec un bit modifié à l'octet `index`."""
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


@pytest.mark.parametrize("v", VECTORS, ids=IDS)
class TestRfc8032Ed25519:
    """Chaque test s'exécute sur les 5 vecteurs : TEST 1, 2, 3, 1024, SHA(abc)."""

    def test_vector_is_well_formed(self, v):
        # Garde-fou contre une faute de recopie dans le fichier JSON.
        assert len(bytes.fromhex(v["secret_key"])) == 32
        assert len(bytes.fromhex(v["public_key"])) == 32
        assert len(bytes.fromhex(v["signature"])) == 64
        assert len(bytes.fromhex(v["message"])) == v["message_length"]

    def test_public_key_from_seed(self, v):
        seed = bytes.fromhex(v["secret_key"])
        assert eddsa.public_key_from_seed(seed).hex() == v["public_key"]

    def test_sign_matches_rfc(self, v):
        seed = bytes.fromhex(v["secret_key"])
        msg = bytes.fromhex(v["message"])
        assert eddsa.sign(seed, msg).hex() == v["signature"]

    def test_verify_accepts_rfc_signature(self, v):
        pub = bytes.fromhex(v["public_key"])
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        assert eddsa.verify(pub, msg, sig)
        assert eddsa.verify_cofactored(pub, msg, sig)
        assert eddsa.verify_strict(pub, msg, sig)

    def test_public_key_and_R_encoding_round_trip(self, v):
        pub = bytes.fromhex(v["public_key"])
        sig = bytes.fromhex(v["signature"])
        assert ed25519.encode(ed25519.decode(pub)) == pub
        assert ed25519.encode(ed25519.decode(sig[:32])) == sig[:32]

    def test_modified_message_rejected(self, v):
        pub = bytes.fromhex(v["public_key"])
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        bad_msg = _flip_bit(msg, 0) if msg else b"x"
        assert not eddsa.verify(pub, bad_msg, sig)

    def test_modified_signature_rejected(self, v):
        pub = bytes.fromhex(v["public_key"])
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        for index in (0, 20, 32, 40):  # octets de R puis de S
            assert not eddsa.verify(pub, msg, _flip_bit(sig, index))

    def test_malleable_S_plus_N_rejected(self, v):
        # (R, S + N) vérifierait l'équation de groupe sans le contrôle S < N.
        pub = bytes.fromhex(v["public_key"])
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        s = int.from_bytes(sig[32:], "little")
        malleated = sig[:32] + (s + ed25519.N).to_bytes(32, "little")
        assert not eddsa.verify(pub, msg, malleated)
        assert not eddsa.verify_cofactored(pub, msg, malleated)

    def test_wrong_public_key_rejected(self, v):
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        other = next(w for w in VECTORS if w["public_key"] != v["public_key"])
        assert not eddsa.verify(bytes.fromhex(other["public_key"]), msg, sig)


def test_base_point_encoding():
    # Encodage bien connu du point de base : y = 4/5, x pair.
    assert ed25519.encode(ed25519.B).hex() == "58" + "66" * 31


def test_all_vectors_present():
    assert len(VECTORS) == 5


# =============================================================================
# Tests des helpers RFC 8032 (src/signatures/rfc8032.py)
# =============================================================================


def test_expand_seed_returns_clamped_scalar_and_prefix():
    """
    Vérifier que expand_seed retourne un scalaire clamped et un prefix de 32 octets.
    
    Le scalaire clamped doit avoir :
    - Bits 0-2 cleared (multiple de 8)
    - Bit 254 set
    - Bit 255 cleared
    """
    seed = bytes.fromhex("0" * 64)  # Seed de test
    s, prefix = rfc8032.expand_seed(seed)
    
    # Vérifier que le prefix fait 32 octets
    assert len(prefix) == 32
    
    # Vérifier le clamping du scalaire s
    # Bits 0-2 cleared : s doit être multiple de 8
    assert s % 8 == 0
    
    # Bit 254 set : s >= 2^254
    assert s >= 2**254
    
    # Bit 255 cleared : s < 2^255
    assert s < 2**255


def test_encode_decode_scalar_round_trip():
    """Vérifier que encode_scalar(decode_scalar(x)) = x pour des scalaires valides."""
    test_values = [
        0,
        1,
        ed25519.N - 1,
        12345678901234567890,
        2**252,
    ]
    
    for value in test_values:
        encoded = rfc8032.encode_scalar(value)
        assert len(encoded) == 32
        decoded = rfc8032.decode_scalar(encoded)
        assert decoded == value


def test_is_canonical_scalar_boundary_cases():
    """Vérifier is_canonical_scalar pour les cas limites."""
    # S = N doit être rejeté (non-canonique)
    assert not rfc8032.is_canonical_scalar(ed25519.N)
    
    # S = N - 1 doit être accepté (canonique)
    assert rfc8032.is_canonical_scalar(ed25519.N - 1)
    
    # S = 0 doit être accepté
    assert rfc8032.is_canonical_scalar(0)
    
    # S > N doit être rejeté
    assert not rfc8032.is_canonical_scalar(ed25519.N + 1)
    assert not rfc8032.is_canonical_scalar(2**256 - 1)


def test_hash_to_scalar_in_range():
    """Vérifier que hash_to_scalar retourne toujours un scalaire dans [0, N)."""
    test_inputs = [
        (b"",),
        (b"test",),
        (b"a" * 100,),
        (b"part1", b"part2", b"part3"),
    ]
    
    for parts in test_inputs:
        result = rfc8032.hash_to_scalar(*parts)
        assert 0 <= result < ed25519.N


@pytest.mark.parametrize("v", VECTORS, ids=IDS)
def test_helpers_match_rfc_vectors(v):
    """
    Vérifier que les helpers produisent les mêmes résultats que les vecteurs RFC.
    
    Pour chaque vecteur :
    1. expand_seed produit un scalaire s tel que encode([s]B) = public_key du vecteur
    2. eddsa.sign construit avec les helpers produit la signature du vecteur
    """
    seed = bytes.fromhex(v["secret_key"])
    msg = bytes.fromhex(v["message"])
    expected_pubkey = bytes.fromhex(v["public_key"])
    expected_sig = bytes.fromhex(v["signature"])
    
    # Test 1 : expand_seed + scalar_mult + encode = public_key
    s, prefix = rfc8032.expand_seed(seed)
    A_point = ed25519.scalar_mult(s, ed25519.B)
    A_encoded = ed25519.encode(A_point)
    assert A_encoded == expected_pubkey
    
    # Test 2 : Construction manuelle de la signature avec les helpers
    # r = deterministic_nonce(prefix, msg)
    r = rfc8032.deterministic_nonce(prefix, msg)
    
    # R = encode([r]B)
    R_point = ed25519.scalar_mult(r, ed25519.B)
    R = ed25519.encode(R_point)
    
    # k = challenge(R, A_encoded, msg)
    k = rfc8032.challenge(R, A_encoded, msg)
    
    # S = (r + k*s) mod N
    S = (r + k * s) % ed25519.N
    
    # Encoder S
    S_bytes = rfc8032.encode_scalar(S)
    
    # Signature complète
    signature_built = R + S_bytes
    assert signature_built == expected_sig
