"""RSA en Python pur, pour le protocole LVN (thème E, chiffrement de bout en bout).

Les nœuds IMUNES n'ont aucune bibliothèque cryptographique : tout est écrit ici, sur le modèle
de crypto_jouet.py. C'est correct sur le principe, mais lent et non audité : jamais en vrai.

- Génération de clés : deux nombres premiers (test de Miller-Rabin), e = 65537.
- RSA-OAEP avec SHA-256 et MGF1-SHA-256 (RFC 8017, section 7.1).
- Chiffrement hybride : RSA ne chiffre qu'un bloc de (taille de clé - 66) octets, soit 190
  octets en 2048 bits. On chiffre donc avec RSA-OAEP une clé aléatoire de 32 octets, et c'est
  elle qui chiffre le texte (flux SHA-256) et le protège (HMAC-SHA-256).

Format d'un bloc hybride (octets) :
    version (1, = 0x01) | longueur L de la clé enveloppée (2, gros-boutiste)
    | clé enveloppée par RSA-OAEP (L) | HMAC-SHA-256 (32) | texte chiffré
"""

import hashlib
import hmac
import os

E = 65537
VERSION_BLOC = 1

_PETITS_PREMIERS = [p for p in range(3, 2000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


# --- Nombres premiers et clés ------------------------------------------------------

def _est_probablement_premier(n, tours=40):
    if n < 2:
        return False
    for p in _PETITS_PREMIERS:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(tours):
        a = int.from_bytes(os.urandom(len(bin(n)) // 8 + 1), "big") % (n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _premier(bits):
    while True:
        n = int.from_bytes(os.urandom(bits // 8), "big")
        n |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1      # bonne taille, et impair
        if n % E != 1 and _est_probablement_premier(n):
            return n


def generer(bits=2048):
    """Une paire de clés : un dict {n, e, d, p, q} (entiers)."""
    while True:
        p, q = _premier(bits // 2), _premier(bits // 2)
        n = p * q
        if p != q and n.bit_length() == bits:
            phi = (p - 1) * (q - 1)
            return {"n": n, "e": E, "d": pow(E, -1, phi), "p": p, "q": q}


def taille(n):
    return (n.bit_length() + 7) // 8


# --- RSA-OAEP (RFC 8017, 7.1) ------------------------------------------------------

def _mgf1(graine, longueur):
    sortie, i = b"", 0
    while len(sortie) < longueur:
        sortie += hashlib.sha256(graine + i.to_bytes(4, "big")).digest()
        i += 1
    return sortie[:longueur]


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


_LHASH = hashlib.sha256(b"").digest()


def oaep_chiffrer(n, e, message):
    k = taille(n)
    if len(message) > k - 2 * 32 - 2:
        raise ValueError("message trop long pour RSA-OAEP (%d octets, maximum %d)" % (len(message), k - 66))
    db = _LHASH + b"\x00" * (k - len(message) - 66) + b"\x01" + message
    graine = os.urandom(32)
    db_masque = _xor(db, _mgf1(graine, k - 33))
    graine_masquee = _xor(graine, _mgf1(db_masque, 32))
    em = b"\x00" + graine_masquee + db_masque
    return pow(int.from_bytes(em, "big"), e, n).to_bytes(k, "big")


def oaep_dechiffrer(cle, chiffre):
    n, d = cle["n"], cle["d"]
    k = taille(n)
    if len(chiffre) != k:
        raise ValueError("bloc RSA de mauvaise taille")
    em = pow(int.from_bytes(chiffre, "big"), d, n).to_bytes(k, "big")
    graine_masquee, db_masque = em[1:33], em[33:]
    graine = _xor(graine_masquee, _mgf1(db_masque, 32))
    db = _xor(db_masque, _mgf1(graine, k - 33))
    reste = db[32:].lstrip(b"\x00")
    if em[0] != 0 or not hmac.compare_digest(db[:32], _LHASH) or not reste.startswith(b"\x01"):
        raise ValueError("déchiffrement RSA impossible (mauvaise clé, ou bloc modifié)")
    return reste[1:]


# --- Chiffrement hybride -----------------------------------------------------------

def _cles_symetriques(k):
    return hashlib.sha256(b"LVN-chiffrement" + k).digest(), hashlib.sha256(b"LVN-integrite" + k).digest()


def _flux(cle, longueur):
    sortie, i = b"", 0
    while len(sortie) < longueur:
        sortie += hashlib.sha256(cle + i.to_bytes(8, "big")).digest()
        i += 1
    return sortie[:longueur]


def chiffrer(n, e, donnees):
    """Chiffre des octets pour le propriétaire de la clé publique (n, e). Renvoie des octets."""
    k = os.urandom(32)
    kc, ki = _cles_symetriques(k)
    enveloppe = oaep_chiffrer(n, e, k)
    chiffre = _xor(donnees, _flux(kc, len(donnees)))
    tete = bytes([VERSION_BLOC]) + len(enveloppe).to_bytes(2, "big") + enveloppe
    return tete + hmac.new(ki, tete + chiffre, hashlib.sha256).digest() + chiffre


def dechiffrer(cle, bloc):
    """Déchiffre un bloc produit par chiffrer(), avec la clé privée `cle`. Lève ValueError sinon."""
    if len(bloc) < 3 or bloc[0] != VERSION_BLOC:
        raise ValueError("bloc LVN inconnu (version)")
    longueur = int.from_bytes(bloc[1:3], "big")
    if len(bloc) < 3 + longueur + 32:
        raise ValueError("bloc LVN tronqué")
    tete = bloc[:3 + longueur]
    tag = bloc[3 + longueur:3 + longueur + 32]
    chiffre = bloc[3 + longueur + 32:]
    k = oaep_dechiffrer(cle, bloc[3:3 + longueur])
    kc, ki = _cles_symetriques(k)
    if not hmac.compare_digest(tag, hmac.new(ki, tete + chiffre, hashlib.sha256).digest()):
        raise ValueError("message modifié en route (intégrité HMAC fausse)")
    return _xor(chiffre, _flux(kc, len(chiffre)))


if __name__ == "__main__":
    import time
    for bits in (1024, 2048):
        t = time.time()
        cle = generer(bits)
        print("clé RSA-%d générée en %.2f s" % (bits, time.time() - t))
    texte = ("Mon mot de passe est hunter2. é" * 50).encode()
    t = time.time()
    bloc = chiffrer(cle["n"], cle["e"], texte)
    assert dechiffrer(cle, bloc) == texte
    print("aller-retour hybride RSA-2048 : %.3f s, %d -> %d octets" % (time.time() - t, len(texte), len(bloc)))
    abime = bytearray(bloc)
    abime[-1] ^= 1
    try:
        dechiffrer(cle, bytes(abime))
        raise SystemExit("✗ modification non détectée")
    except ValueError as e:
        print("modification détectée :", e)
    autre = generer(1024)
    try:
        dechiffrer(autre, bloc)
        raise SystemExit("✗ mauvaise clé acceptée")
    except ValueError as e:
        print("mauvaise clé refusée :", e)
    print("ok")
