#!/bin/sh
''''true; for p in python3 python3.13 python3.12 python3.11; do command -v $p >/dev/null 2>&1 && exec $p "$0" "$@"; done; echo "Python 3 introuvable"; exit 1 #'''
# (Les deux lignes ci-dessus lancent ce fichier avec Python 3 : ne pas y toucher.)

AIDE = """Fonctions d'aide du bac à sable, prêtes à l'emploi dans vos fichiers de thèmes.

Dans un fichier de thème, écrivez `import outils`, puis par exemple `outils.dns_txt("...")`.

DNS (le résolveur du bac à sable, 8.8.8.8) : chaque fonction renvoie une liste, vide si rien.
    dns_a(nom)          adresses IP d'un nom          dns_a("mta.bob.test") -> ["195.83.24.87"]
    dns_mx(domaine)     serveurs de réception (MX)    dns_mx("bob.test")    -> ["mta.bob.test"]
    dns_txt(nom)        textes publiés (TXT)          dns_txt("x.alice.test") -> ["bonjour"]
    dns_ptr(ip)         nom d'une adresse (PTR)       dns_ptr("129.88.46.30") -> ["mta.alice.test"]

Envoyer un mail (côté client) :
    recuperer_adresse(nom)       adresse IP d'un nom, ou None
    envoyer_au_serveur(...)      envoie un message à un serveur SMTP, étape par étape ;
                                 renvoie None si c'est accepté, sinon la raison du refus

Adresses :
    domaine_de("alice@alice.test")     -> "alice.test"
    utilisateur_de("alice@alice.test") -> "alice"

Message (un mail est un texte : des en-têtes, une ligne vide, le corps) :
    entete(message, "Subject")               valeur d'un en-tête, ou None s'il n'existe pas
    ajouter_entete(message, "X-Nom", "val")  renvoie le message avec un en-tête de plus, en haut
    corps(message)                           le corps du message (ce qui suit la ligne vide)
    remplacer_corps(message, nouveau)        renvoie le message avec un autre corps

Clés (rangées dans le dossier cles/) :
    cle_existe(nom)                                 True si `nom` a une clé de signature
    cle_publique(nom)                               la clé publique de signature de `nom`, ou None
    signer(texte, nom)                              signature du texte avec la clé privée de `nom`
    verifier_signature(texte, signature, cle_pub)   True si la signature est bonne
    chiffrer(texte, cle_pub)                        texte chiffré pour le propriétaire de cle_pub
    dechiffrer(texte, nom)                          texte déchiffré avec la clé privée de `nom`

En ligne de commande :
    ./outils.py nouvelle-cle-signature alice.test       crée une clé de signature
    ./outils.py nouvelle-cle-chiffrement bob@bob.test   crée une clé de chiffrement
"""

import base64
import os
import re
import sys

ICI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ICI, "lib"))          # les bibliothèques livrées avec le TP

import crypto_jouet                                   # noqa: E402

DOSSIER_CLES = os.path.join(ICI, "cles")              # clés, créées sur votre poste

# Ce que les serveurs écrivent (boîtes, registres) : dans le nœud, pas dans /tmp/5MMRAS,
# qui est en lecture seule. (LABO_DONNEES ne sert qu'aux tests de l'enseignant.)
DONNEES = os.environ.get("LABO_DONNEES", "/var/5MMRAS")

DNS_SERVEUR = "8.8.8.8"                               # le résolveur du bac à sable


# --- DNS ------------------------------------------------------------------------

def _resolveur():
    import dns.resolver
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [DNS_SERVEUR]
    r.lifetime = 3
    return r


def _nom(n):
    return str(n).rstrip(".").lower()


def dns_brut(nom, type_):
    """Réponses brutes du DNS (objets dnspython). Liste vide si le nom ou le type n'existe pas."""
    import dns.exception
    import dns.resolver
    try:
        return list(_resolveur().resolve(nom, type_))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        print("⚠ Le résolveur DNS (%s) ne répond pas : avez-vous lancé imunes/start.sh ?" % DNS_SERVEUR,
              file=sys.stderr)
        return []


def dns_a(nom):
    return [r.address for r in dns_brut(nom, "A")]


def dns_mx(domaine):
    return [_nom(r.exchange) for r in sorted(dns_brut(domaine, "MX"), key=lambda r: r.preference)]


def dns_txt(nom):
    return [b"".join(r.strings).decode("utf-8", "replace") for r in dns_brut(nom, "TXT")]


def dns_ptr(ip):
    import dns.reversename
    return [_nom(r.target) for r in dns_brut(dns.reversename.from_address(ip), "PTR")]


# --- Adresses --------------------------------------------------------------------

def domaine_de(adresse):
    return adresse.strip("<> ").rsplit("@", 1)[-1].lower()


def utilisateur_de(adresse):
    return adresse.strip("<> ").rsplit("@", 1)[0]


# --- Envoyer un mail à un serveur (côté client) ------------------------------------------

def recuperer_adresse(nom):
    """L'adresse IP d'un nom, d'après le DNS, ou None si le nom n'existe pas."""
    adresses = dns_a(nom)
    if not adresses:
        return None
    return adresses[0]


def envoyer_au_serveur(serveur, expediteur, destinataire, message, mon_nom,
                       mon_adresse=None, port=25, identification=None, nom_annonce=None):
    """Envoie le message au serveur SMTP `serveur` (un nom), étape par étape.

    C'est la même fonction pour le logiciel de messagerie (envoyer_mail.py, port 587) et pour
    un serveur qui transmet le mail au serveur suivant (port 25).
    On se présente (EHLO) sous le nom `mon_nom`, sauf si un autre `nom_annonce` est donné.
    Si `identification` est donnée (une ligne), on l'envoie juste après EHLO (partie B).
    Renvoie None si le serveur a accepté le mail, sinon la raison du refus.
    """
    import smtplib
    import ssl

    def journal(texte):
        print("[%s] %s" % (mon_nom, texte), flush=True)

    adresse = recuperer_adresse(serveur)
    if adresse is None:
        return "%s : nom inconnu dans le DNS" % serveur
    journal("connexion à %s (%s), port %d" % (serveur, adresse, port))
    depuis = (mon_adresse, 0) if mon_adresse else None
    try:
        smtp = smtplib.SMTP(adresse, port, local_hostname=nom_annonce or mon_nom,
                            source_address=depuis, timeout=30)
        smtp.ehlo()                                        # EHLO <mon_nom>
        if smtp.has_extn("starttls"):                      # le serveur sait chiffrer :
            contexte = ssl.create_default_context()
            contexte.check_hostname = False
            contexte.verify_mode = ssl.CERT_NONE           # (on accepte n'importe quel certificat)
            smtp.starttls(context=contexte)                # STARTTLS
            smtp.ehlo()
            journal("connexion chiffrée (STARTTLS)")
        if identification:
            code, reponse = smtp.docmd(identification)     # votre commande d'identification
            if code != 250:
                return "%s a refusé l'identification : %d %s" % (serveur, code, reponse.decode())
        code, reponse = smtp.mail(expediteur)              # MAIL FROM:<expediteur>
        if code != 250:
            return "%s a refusé l'expéditeur : %d %s" % (serveur, code, reponse.decode())
        code, reponse = smtp.rcpt(destinataire)            # RCPT TO:<destinataire>
        if code != 250:
            return "%s a refusé le destinataire : %d %s" % (serveur, code, reponse.decode())
        code, reponse = smtp.data(en_octets(message))      # DATA, le message, puis « . »
        if code != 250:
            return "%s a refusé le message : %d %s" % (serveur, code, reponse.decode())
        smtp.quit()                                        # QUIT
    except (OSError, smtplib.SMTPException) as e:
        return "%s injoignable ou connexion coupée (%s)" % (serveur, e)
    journal("%s a accepté le mail" % serveur)
    return None


# --- Message ---------------------------------------------------------------------

def en_texte(octets):
    """Octets reçus sur le réseau -> texte (lignes terminées par \\n)."""
    return octets.decode("utf-8", "replace").replace("\r\n", "\n")


def en_octets(texte):
    """Texte -> octets à envoyer sur le réseau (lignes terminées par \\r\\n, comme SMTP l'exige)."""
    return texte.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")



def _decouper(message):
    message = message.replace("\r\n", "\n")
    if "\n\n" in message:
        tete, corps_ = message.split("\n\n", 1)
    else:
        tete, corps_ = message, ""
    return tete, corps_


def entete(message, nom):
    tete, _ = _decouper(message)
    # Un en-tête peut continuer sur les lignes suivantes (qui commencent par un espace).
    m = re.search(r"^%s:[ \t]*(.*(?:\n[ \t].*)*)" % re.escape(nom), tete, re.IGNORECASE | re.MULTILINE)
    return re.sub(r"\n[ \t]+", " ", m.group(1)).strip() if m else None


def ajouter_entete(message, nom, valeur):
    return "%s: %s\n%s" % (nom, valeur, message.replace("\r\n", "\n"))


def corps(message):
    return _decouper(message)[1].rstrip("\n")


def remplacer_corps(message, nouveau):
    return _decouper(message)[0] + "\n\n" + nouveau.rstrip("\n") + "\n"


# --- Clés --------------------------------------------------------------------------

def _b64(octets):
    return base64.b64encode(octets).decode()


def _fichier_cle(nom, usage):
    return os.path.join(DOSSIER_CLES, "%s.%s" % (nom, usage))


def _lire_secret(nom, usage):
    chemin = _fichier_cle(nom, usage)
    if not os.path.exists(chemin):
        raise FileNotFoundError("pas de clé de %s pour %s (créez-la : ./outils.py nouvelle-cle-%s %s)"
                                % (usage, nom, usage, nom))
    with open(chemin) as f:
        return base64.b64decode(f.read().strip())


def _nouvelle_cle(nom, usage, publique_de):
    os.makedirs(DOSSIER_CLES, exist_ok=True)
    secret = os.urandom(32)
    with open(_fichier_cle(nom, usage), "w") as f:
        f.write(_b64(secret) + "\n")
    os.chmod(_fichier_cle(nom, usage), 0o600)
    return _b64(publique_de(secret))


def nouvelle_cle_signature(nom):
    """Crée une paire de clés de signature pour `nom` et renvoie la clé publique (texte)."""
    return _nouvelle_cle(nom, "signature", crypto_jouet.ed25519_publique)


def nouvelle_cle_chiffrement(nom):
    """Crée une paire de clés de chiffrement pour `nom` et renvoie la clé publique (texte)."""
    return _nouvelle_cle(nom, "chiffrement", crypto_jouet.x25519_publique)


def cle_existe(nom, usage="signature"):
    """True si une clé privée existe pour `nom` (usage : "signature" ou "chiffrement")."""
    return os.path.exists(_fichier_cle(nom, usage))


def cle_publique(nom, usage="signature"):
    """La clé publique de `nom` (texte), calculée à partir de sa clé du dossier cles/, ou None.

    Dans le bac à sable, tous les nœuds voient le dossier labo/ : le serveur de bob peut donc lire
    la clé d'alice. En vrai, il n'aurait pas accès aux fichiers d'alice : où publier la clé ?"""
    if not cle_existe(nom, usage):
        return None
    publique_de = crypto_jouet.ed25519_publique if usage == "signature" else crypto_jouet.x25519_publique
    return _b64(publique_de(_lire_secret(nom, usage)))


def signer(texte, nom):
    """Signe `texte` avec la clé privée de `nom` (fichier cles/<nom>.signature)."""
    return _b64(crypto_jouet.ed25519_signer(_lire_secret(nom, "signature"), texte.encode()))


def verifier_signature(texte, signature, cle_publique):
    """True si `signature` est une signature valide de `texte` pour cette clé publique."""
    try:
        return crypto_jouet.ed25519_verifier(base64.b64decode(cle_publique.strip()),
                                             texte.encode(), base64.b64decode(signature.strip()))
    except (ValueError, TypeError):
        return False


DEBUT_CHIFFRE = "----- MESSAGE CHIFFRE -----"


def chiffrer(texte, cle_publique):
    """Chiffre `texte` pour le propriétaire de `cle_publique`. Renvoie un texte (lignes base64)."""
    b = _b64(crypto_jouet.chiffrer(base64.b64decode(cle_publique.strip()), texte.encode()))
    return DEBUT_CHIFFRE + "\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64))


def est_chiffre(texte):
    return texte.strip().startswith(DEBUT_CHIFFRE)


def dechiffrer(texte, nom):
    """Déchiffre un texte produit par chiffrer(), avec la clé privée de `nom`."""
    if not est_chiffre(texte):
        raise ValueError("ce texte n'est pas chiffré")
    lignes = []
    for ligne in texte.strip().splitlines()[1:]:     # les lignes base64, jusqu'à la première autre
        if not re.fullmatch(r"[A-Za-z0-9+/=]+", ligne.strip()):
            break
        lignes.append(ligne.strip())
    b = "".join(lignes)
    return crypto_jouet.dechiffrer(_lire_secret(nom, "chiffrement"), base64.b64decode(b)).decode()


# --- Ligne de commande --------------------------------------------------------------

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("nouvelle-cle-signature", "nouvelle-cle-chiffrement"):
        usage = sys.argv[1].split("-")[-1]
        nom = sys.argv[2]
        if os.path.exists(_fichier_cle(nom, usage)):
            print("Attention : une clé de %s existe déjà pour %s, elle est remplacée." % (usage, nom))
        if usage == "signature":
            pub = nouvelle_cle_signature(nom)
        else:
            pub = nouvelle_cle_chiffrement(nom)
        print("Clé privée enregistrée dans : cles/%s.%s (elle ne quitte jamais cette machine)" % (nom, usage))
        print("Clé publique :")
        print(pub)
    else:
        print(AIDE)
