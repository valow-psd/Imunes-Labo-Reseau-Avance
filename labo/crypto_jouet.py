"""Cryptographie du bac à sable, en Python pur (aucune bibliothèque à installer).

Vous n'avez pas besoin de lire ce fichier : utilisez les fonctions de outils.py.

- Signature : Ed25519, recopié de l'implémentation d'illustration de la RFC 8032 (§6).
- Échange de clés : X25519 (RFC 7748, §5).
- Chiffrement : un chiffrement « jouet » construit avec SHA-256 et HMAC.

C'est volontairement simple et lent : parfait pour comprendre, à ne jamais utiliser en vrai.
"""

import hashlib
import hmac
import os

# --- Ed25519 (RFC 8032, §6) ----------------------------------------------------

p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493


def _sha512(s):
    return hashlib.sha512(s).digest()


def _inv(x):
    return pow(x, p - 2, p)


d = -121665 * _inv(121666) % p
_sqrt_m1 = pow(2, (p - 1) // 4, p)


def _add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % p, (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C, D = 2 * P[3] * Q[3] * d % p, 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F, G * H, F * G, E * H)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _equal(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def _recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * _inv(d * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * _sqrt_m1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


_gy = 4 * _inv(5) % p
_gx = _recover_x(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % p)


def _compress(P):
    zinv = _inv(P[2])
    x, y = P[0] * zinv % p, P[1] * zinv % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % p)


def _expand(secret):
    h = _sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def _modq(s):
    return int.from_bytes(_sha512(s), "little") % q


def ed25519_publique(secret):
    a, _ = _expand(secret)
    return _compress(_mul(a, _G))


def ed25519_signer(secret, msg):
    a, prefix = _expand(secret)
    A = _compress(_mul(a, _G))
    r = _modq(prefix + msg)
    Rs = _compress(_mul(r, _G))
    s = (r + _modq(Rs + A + msg) * a) % q
    return Rs + int.to_bytes(s, 32, "little")


def ed25519_verifier(publique, msg, signature):
    if len(publique) != 32 or len(signature) != 64:
        return False
    A = _decompress(publique)
    R = _decompress(signature[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= q:
        return False
    h = _modq(signature[:32] + publique + msg)
    return _equal(_mul(s, _G), _add(R, _mul(h, A)))


# --- X25519 (RFC 7748, §5) -----------------------------------------------------

_BASE = (9).to_bytes(32, "little")


def x25519(k, u):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A, B = x2 + z2, x2 - z2
        AA, BB = A * A, B * B
        E = AA - BB
        C, D = x3 + z3, x3 - z3
        DA, CB = D * A, C * B
        x3 = (DA + CB) ** 2 % p
        z3 = x1 * (DA - CB) ** 2 % p
        x2 = AA * BB % p
        z2 = E * (AA + 121665 * E) % p
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def x25519_publique(secret):
    return x25519(secret, _BASE)


# --- Chiffrement jouet ---------------------------------------------------------
# Un secret éphémère est partagé avec le destinataire (X25519), puis on en tire une clé
# de chiffrement (flux SHA-256 combiné par XOR) et une clé d'intégrité (HMAC-SHA256).
# Format : clé éphémère (32 octets) | empreinte d'intégrité (16) | texte chiffré.

def _flux(cle, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(cle + i.to_bytes(8, "big")).digest()
        i += 1
    return out[:n]


def _cles(partage, eph, pub):
    base = partage + eph + pub
    return hashlib.sha256(b"chiffrement" + base).digest(), hashlib.sha256(b"integrite" + base).digest()


def chiffrer(publique, donnees):
    e = os.urandom(32)
    eph = x25519_publique(e)
    kc, ki = _cles(x25519(e, publique), eph, publique)
    ct = bytes(a ^ b for a, b in zip(donnees, _flux(kc, len(donnees))))
    return eph + hmac.new(ki, eph + ct, hashlib.sha256).digest()[:16] + ct


def dechiffrer(secret, blob):
    if len(blob) < 48:
        raise ValueError("données trop courtes")
    eph, tag, ct = blob[:32], blob[32:48], blob[48:]
    pub = x25519_publique(secret)
    kc, ki = _cles(x25519(secret, eph), eph, pub)
    if not hmac.compare_digest(tag, hmac.new(ki, eph + ct, hashlib.sha256).digest()[:16]):
        raise ValueError("mauvaise clé, ou message modifié")
    return bytes(a ^ b for a, b in zip(ct, _flux(kc, len(ct))))


if __name__ == "__main__":
    # Vecteurs de test : RFC 8032 §7.1 (TEST 1 et TEST 2) et RFC 7748 §5.2.
    h = bytes.fromhex
    sk = h("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    assert ed25519_publique(sk).hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig = ed25519_signer(sk, b"")
    assert sig.hex() == ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519_verifier(ed25519_publique(sk), b"", sig)
    assert not ed25519_verifier(ed25519_publique(sk), b"x", sig)
    sk2 = h("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    assert ed25519_signer(sk2, h("72")).hex() == (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    assert x25519(h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                  h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex() == \
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    s = os.urandom(32)
    assert dechiffrer(s, chiffrer(x25519_publique(s), "Bonjour é".encode())) == "Bonjour é".encode()
    print("ok : vecteurs RFC 8032 et RFC 7748, aller-retour de chiffrement")
