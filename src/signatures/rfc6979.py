"""
Generation deterministe du nonce k, RFC 6979 section 3.2.

Ce module est volontairement independant de la courbe : il ne depend
que de l'ordre du groupe q, de la cle privee et du hash du message.
C'est ce qui permet de le valider directement contre les vecteurs de
test officiels du RFC (donnes pour les courbes NIST), avant de
l'utiliser avec secp256k1 qui n'a pas de vecteurs publies dans le RFC
lui-meme.
"""

import hmac


def _bits2int(data: bytes, qlen: int) -> int:
    x = int.from_bytes(data, "big")
    blen = len(data) * 8
    if blen > qlen:
        x >>= (blen - qlen)
    return x


def _int2octets(x: int, rlen_bytes: int) -> bytes:
    return x.to_bytes(rlen_bytes, "big")


def _bits2octets(data: bytes, q: int, qlen: int, rlen_bytes: int) -> bytes:
    z1 = _bits2int(data, qlen)
    z2 = z1 - q if z1 >= q else z1
    return _int2octets(z2, rlen_bytes)


def generate_k(q: int, private_key: int, h1: bytes, hash_func) -> int:
    """
    q           : ordre du groupe (n pour secp256k1)
    private_key : cle privee x, avec 1 <= x <= q-1
    h1          : H(m), le hash brut du message (pas encore reduit mod q)
    hash_func   : constructeur de hash compatible hashlib (ex. hashlib.sha256)
    """
    qlen = q.bit_length()
    rlen = (qlen + 7) // 8
    hlen = hash_func().digest_size

    v = b"\x01" * hlen
    k = b"\x00" * hlen

    x_octets = _int2octets(private_key, rlen)
    h1_octets = _bits2octets(h1, q, qlen, rlen)

    k = hmac.new(k, v + b"\x00" + x_octets + h1_octets, hash_func).digest()
    v = hmac.new(k, v, hash_func).digest()
    k = hmac.new(k, v + b"\x01" + x_octets + h1_octets, hash_func).digest()
    v = hmac.new(k, v, hash_func).digest()

    while True:
        t = b""
        while len(t) * 8 < qlen:
            v = hmac.new(k, v, hash_func).digest()
            t += v
        candidate = _bits2int(t, qlen)
        if 1 <= candidate <= q - 1:
            return candidate
        k = hmac.new(k, v + b"\x00", hash_func).digest()
        v = hmac.new(k, v, hash_func).digest()
