#!/bin/sh
''''true; for p in python3 python3.13 python3.12 python3.11; do command -v $p >/dev/null 2>&1 && exec $p "$0" "$@"; done; echo "Python 3 introuvable"; exit 1 #'''
# (Les deux lignes ci-dessus lancent ce fichier avec Python 3 : ne pas y toucher.)

AIDE = """LVN : chiffrement de bout en bout avec l'annuaire de clés « Charles Public Key » (thème E).

Sur votre poste (le PC, depuis imunes/), pour préparer les clés :
    ../labo/lvn.py nouvelle-cle ADRESSE          paire RSA-2048 de ADRESSE (cles/ADRESSE.rsa)
    ../labo/lvn.py nouvelle-cle-annuaire         clé de l'annuaire + liste de confiance (lvn_annuaires.json)
    ../labo/lvn.py zone-txt ZONE NOM [ADRESSE]   publie (ou retire, sans ADRESSE) la clé de ADRESSE
                                                 en TXT au nom NOM, dans le fichier de zone ZONE
    ../labo/lvn.py zone-valeur ZONE NOM [TEXTE]  publie (ou retire) un TXT quelconque (défi DNS, P4)

Sur un nœud (himage <nœud> /tmp/5MMRAS/labo/lvn.py ...) :
    chercher ADRESSE [MOI]           demande la clé de ADRESSE à l'annuaire (P3) ; MOI : l'adresse
                                     dont la clé sert de clé de retour (voir LVN_CLE_RETOUR)
    enregistrer ADRESSE [CLE]        demande l'enregistrement de la clé (P4, étape 1) ; CLE : nom
                                     du fichier de clé à utiliser (par défaut ADRESSE)
    confirmer ADRESSE DEMANDE CODE [CLE]   termine l'enregistrement avec le code reçu par mail
    annuaires                        la liste des annuaires de confiance de ce poste (P6)
    dechiffrer FICHIER.eml CLE       tente de déchiffrer un mail stocké avec la clé privée CLE
    cle-dns ADRESSE                  la clé publiée dans le DNS (mode naïf), si elle existe
    alterer FICHIER.eml              (tests) modifie un caractère du bloc chiffré d'un mail stocké

Variables d'environnement :
    LVN_ANNUAIRE=IP[:PORT]   force l'adresse de l'annuaire (simule une redirection par un attaquant)
    LVN_STRICT=1             annuaire injoignable : refuser d'envoyer au lieu d'envoyer en clair
    LVN_CLE_RETOUR=MODE      clé avec laquelle l'annuaire chiffre sa réponse (CHERCHER) :
                               personnelle : la clé de l'expéditeur, si elle existe (par défaut),
                                             sinon une clé jetable
                               jetable     : toujours une clé jetable, créée pour cette requête
"""

import base64
import hashlib
import json
import os
import re
import socket
import sys
import time

import outils
import rsa_jouet

ICI = os.path.dirname(os.path.abspath(__file__))

VERSION = 1
PORT = 7070
PREFIXE_ID = "lvn:"                    # les identifiants de l'annuaire : lvn:<adresse mail>
ENTETE = "X-LVN"                       # en-tête ajouté aux mails chiffrés
DEBUT = "-----BEGIN LVN MESSAGE-----"
FIN = "-----END LVN MESSAGE-----"
SOUS_DOMAINE_DNS = "_lvn"              # mode naïf : clé de bob@bob.test en TXT à bob._lvn.bob.test
TAILLE_MAX_LIGNE = 256 * 1024

CLES = os.environ.get("LVN_CLES", outils.DOSSIER_CLES)
ANNUAIRES_INITIAUX = os.environ.get("LVN_ANNUAIRES", os.path.join(ICI, "lvn_annuaires.json"))
ANNUAIRES_LOCAUX = os.path.join(outils.DONNEES, "lvn", "annuaires.json")   # mises à jour reçues (P6)


class AnnuaireInjoignable(Exception):
    """Aucun annuaire n'a pu être contacté (réseau)."""


class ReponseInvalide(Exception):
    """Un annuaire a répondu, mais la réponse n'est pas authentique : attaque possible."""


# --- Clés --------------------------------------------------------------------------

def _b64(o):
    return base64.b64encode(o).decode()


def _deb64(t):
    return base64.b64decode(t.strip(), validate=True)


def publique_texte(cle):
    """Clé publique -> texte : base64 du module n (e vaut toujours 65537)."""
    return _b64(cle["n"].to_bytes(rsa_jouet.taille(cle["n"]), "big"))


def publique_depuis_texte(texte):
    """Texte -> (n, e). Lève ValueError si le texte n'est pas une clé valable."""
    try:
        n = int.from_bytes(_deb64(texte), "big")
    except Exception:
        raise ValueError("clé publique illisible")
    if n.bit_length() < 1024:
        raise ValueError("clé publique trop courte")
    return n, rsa_jouet.E


def empreinte(texte_publique):
    """Empreinte courte d'une clé publique, pour l'afficher et la comparer à l'œil."""
    h = hashlib.sha256(_deb64(texte_publique)).hexdigest()[:16]
    return ":".join(h[i:i + 4] for i in range(0, 16, 4))


def fichier_cle(nom):
    return os.path.join(CLES, nom + ".rsa")


def nouvelle_cle(nom, bits=2048):
    os.makedirs(CLES, exist_ok=True)
    cle = rsa_jouet.generer(bits)
    with open(fichier_cle(nom), "w") as f:
        json.dump({k: hex(v) for k, v in cle.items()}, f)
        f.write("\n")
    os.chmod(fichier_cle(nom), 0o600)
    return cle


def cle_existe(nom):
    return os.path.exists(fichier_cle(nom))


def charger_cle(nom):
    with open(fichier_cle(nom)) as f:
        return {k: int(v, 16) for k, v in json.load(f).items()}


def chiffrer_pour(texte_publique, donnees):
    n, e = publique_depuis_texte(texte_publique)
    return rsa_jouet.chiffrer(n, e, donnees)


# --- Les annuaires de confiance (P2, P6) -----------------------------------------------

def _canonique(objet):
    return json.dumps(objet, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def empreinte_etat(etat):
    return hashlib.sha256(_canonique(etat)).hexdigest()


def charger_annuaires():
    """La liste de confiance : celle livrée avec le système, ou une mise à jour plus récente reçue."""
    with open(ANNUAIRES_INITIAUX) as f:
        etat = json.load(f)
    try:
        with open(ANNUAIRES_LOCAUX) as f:
            local = json.load(f)
        if local.get("version", 0) > etat.get("version", 0):
            etat = local
    except (OSError, ValueError):
        pass
    return etat


def _appliquer_mise_a_jour(etat_actuel, maj):
    """P6 : n'accepte qu'une version plus récente (pas de retour en arrière possible)."""
    if not isinstance(maj, dict) or not isinstance(maj.get("annuaires"), list):
        return False
    if maj.get("version", 0) <= etat_actuel.get("version", 0):
        return False
    for a in maj["annuaires"]:
        publique_depuis_texte(a["cle"])          # lève ValueError si une clé est invalide
        int(a.get("port", PORT))
    try:
        os.makedirs(os.path.dirname(ANNUAIRES_LOCAUX), exist_ok=True)
        with open(ANNUAIRES_LOCAUX, "w") as f:
            json.dump(maj, f, indent=2, ensure_ascii=False)
    except OSError as e:
        print("⚠ mise à jour des annuaires reçue mais non enregistrée (%s)" % e, file=sys.stderr)
    print("ⓘ mise à jour des annuaires de confiance : version %d -> %d"
          % (etat_actuel.get("version", 0), maj["version"]), file=sys.stderr)
    return True


def _adresse_annuaire(a):
    force = os.environ.get("LVN_ANNUAIRE")
    if force:
        ip, _, port = force.partition(":")
        return ip, int(port or a.get("port", PORT))
    adresses = outils.dns_a(a["nom"]) if a.get("nom") else []
    return (adresses[0] if adresses else a["ip"]), int(a.get("port", PORT))


# --- Le protocole avec l'annuaire (P3) ----------------------------------------------------

def _echanger(ip, port, ligne, delai=10):
    with socket.create_connection((ip, port), timeout=delai) as s:
        s.sendall(ligne.encode() + b"\n")
        f = s.makefile("rb")
        reponse = f.readline(TAILLE_MAX_LIGNE)
    return reponse.decode("ascii", "replace").strip()


def requete(op, champs, cle_retour=None):
    """Envoie une requête chiffrée et authentifiée par défi à un annuaire de confiance.

    `cle_retour` : la clé (privée) avec laquelle on lira la réponse. Par défaut, une clé jetable.
    Renvoie (réponse déchiffrée, nom de l'annuaire, durée en secondes).
    """
    debut = time.time()
    if cle_retour is None:
        cle_retour = rsa_jouet.generer(2048)
    etat = charger_annuaires()
    erreurs = []
    for a in etat["annuaires"]:
        if a.get("revoque"):
            continue
        defi = _b64(os.urandom(32))
        demande = dict(champs, v=VERSION, op=op, defi=defi, cle_retour=publique_texte(cle_retour),
                       etat=empreinte_etat(etat))
        ip, port = _adresse_annuaire(a)
        ligne = "LVN%d %s" % (VERSION, _b64(chiffrer_pour(a["cle"], _canonique(demande))))
        try:
            brut = _echanger(ip, port, ligne)
        except OSError as e:
            erreurs.append("%s (%s:%d) : %s" % (a["nom"], ip, port, e))
            continue
        # À partir d'ici, quelqu'un a répondu à l'adresse de l'annuaire : tout défaut est suspect.
        if not brut.startswith("LVN%d " % VERSION):
            raise ReponseInvalide("%s (%s:%d) : réponse non conforme « %s »" % (a["nom"], ip, port, brut[:80]))
        try:
            reponse = json.loads(rsa_jouet.dechiffrer(cle_retour, _deb64(brut.split(" ", 1)[1])))
        except (ValueError, TypeError) as e:
            raise ReponseInvalide("%s (%s:%d) : réponse indéchiffrable (%s)" % (a["nom"], ip, port, e))
        if not isinstance(reponse, dict) or reponse.get("defi") != defi:
            raise ReponseInvalide("%s (%s:%d) : défi non résolu, ce n'est pas l'annuaire qui répond"
                                  % (a["nom"], ip, port))
        if "maj" in reponse:
            _appliquer_mise_a_jour(etat, reponse["maj"])
        return reponse, a["nom"], time.time() - debut
    raise AnnuaireInjoignable("; ".join(erreurs) or "aucun annuaire de confiance")


def identifiant(adresse):
    return PREFIXE_ID + adresse.strip("<> ").lower()


def cle_de_retour(moi):
    """La clé de retour d'une requête CHERCHER, et sa description.

    Le protocole laisse le choix au client : sa propre clé publique (si elle existe), ou une clé
    jetable, créée pour cette seule requête (l'annuaire ne peut alors pas relier les requêtes
    à une personne, mais il faut générer une clé RSA à chaque fois)."""
    mode = os.environ.get("LVN_CLE_RETOUR", "personnelle").lower()
    if mode not in ("personnelle", "jetable"):
        raise SystemExit("✗ LVN_CLE_RETOUR doit valoir personnelle ou jetable")
    if mode == "personnelle" and moi and cle_existe(moi.strip("<> ").lower()):
        return charger_cle(moi.strip("<> ").lower()), "clé personnelle de %s" % moi
    raison = "demandée" if mode == "jetable" else "pas de clé personnelle"
    return rsa_jouet.generer(2048), "clé jetable (%s)" % raison


def chercher_cle(adresse, moi=None):
    """P3 : la clé publique de `adresse` selon l'annuaire, ou None si elle n'y est pas.
    `moi` : l'adresse de l'expéditeur, dont la clé personnelle peut servir de clé de retour."""
    cle_retour, quelle = cle_de_retour(moi)
    print("[LVN] clé de retour : %s" % quelle, file=sys.stderr, flush=True)
    reponse, _, _ = requete("CHERCHER", {"id": identifiant(adresse)}, cle_retour=cle_retour)
    if reponse.get("statut") == "TROUVE":
        publique_depuis_texte(reponse["cle"])
        return reponse["cle"]
    if reponse.get("statut") == "INCONNU":
        return None
    raise ReponseInvalide("statut inattendu : %s" % reponse.get("statut"))


# --- Le mode naïf : la clé dans le DNS (l'« avant ») ---------------------------------

def nom_dns(adresse):
    return "%s.%s.%s" % (outils.utilisateur_de(adresse).lower(), SOUS_DOMAINE_DNS, outils.domaine_de(adresse))


def cle_dans_le_dns(adresse):
    for txt in outils.dns_txt(nom_dns(adresse)):
        champs = dict(c.strip().split("=", 1) for c in txt.split(";") if "=" in c)
        if champs.get("v") == "LVN1" and champs.get("k") == "rsa" and champs.get("p"):
            return champs["p"].strip()
    return None


def ligne_txt(nom, texte_publique):
    """La ligne de zone qui publie une clé (le TXT est découpé en morceaux de 200 caractères)."""
    valeur = "v=LVN1; k=rsa; p=" + texte_publique
    morceaux = " ".join('"%s"' % valeur[i:i + 200] for i in range(0, len(valeur), 200))
    return "%s IN TXT ( %s )" % (nom, morceaux)


def modifier_zone(fichier, nom, texte_publique, ligne=None):
    """Remplace (ou retire) la clé publiée au nom `nom` dans le fichier de zone, et augmente le
    numéro de série. Les lignes ajoutées sont entre deux marqueurs, pour pouvoir les retrouver.
    `ligne` : une ligne de zone toute faite, à la place d'une clé."""
    with open(fichier) as f:
        zone = f.read()
    debut, fin = "; --- LVN %s (début) ---" % nom, "; --- LVN %s (fin) ---" % nom
    zone = re.sub(r"\n?%s.*?%s\n" % (re.escape(debut), re.escape(fin)), "\n", zone, flags=re.S)
    if texte_publique:
        ligne = ligne_txt(nom, texte_publique)
    if ligne:
        zone = zone.rstrip("\n") + "\n\n%s\n%s\n%s\n" % (debut, ligne, fin)
    zone, n = re.subn(r"(SOA[^(]*\(\s*)(\d+)", lambda m: m.group(1) + str(int(m.group(2)) + 1), zone, count=1)
    if n != 1:
        raise SystemExit("✗ numéro de série introuvable dans %s" % fichier)
    with open(fichier, "w") as f:
        f.write(zone)


# --- Le corps d'un mail chiffré ---------------------------------------------------------

def armure(bloc):
    b = _b64(bloc)
    return "\n".join([DEBUT] + [b[i:i + 64] for i in range(0, len(b), 64)] + [FIN])


def extraire_bloc(corps):
    """Découpe un corps en (texte avant, octets du bloc chiffré, texte après), ou None sans bloc.

    Le texte avant/après n'est pas protégé : un serveur a pu l'ajouter (pied de page...)."""
    lignes = corps.split("\n")
    try:
        i = next(k for k, l in enumerate(lignes) if l.strip() == DEBUT)
        j = next(k for k in range(i + 1, len(lignes)) if lignes[k].strip() == FIN)
    except StopIteration:
        return None
    try:
        bloc = _deb64("".join(l.strip() for l in lignes[i + 1:j]))
    except ValueError:
        bloc = b""
    return "\n".join(lignes[:i]).strip(), bloc, "\n".join(lignes[j + 1:]).strip()


def chiffrer_corps(corps, texte_publique):
    return armure(chiffrer_pour(texte_publique, corps.encode("utf-8")))


def valeur_entete(texte_publique):
    return "v=1; a=rsa2048-oaep-sha256+hmac-sha256; k=%s" % empreinte(texte_publique)


# --- Ligne de commande -------------------------------------------------------------------

def _ecrire_annuaires_initiaux(cle, nom="annuaire.thirdservices.test", ip="35.233.41.177"):
    etat = {"version": 1, "annuaires": [{"nom": nom, "ip": ip, "port": PORT, "cle": publique_texte(cle)}]}
    for chemin in (ANNUAIRES_INITIAUX, os.path.join(ICI, "annuaire_publie.json")):
        with open(chemin, "w") as f:
            json.dump(etat, f, indent=2)
            f.write("\n")
    return etat


def main(args):
    if not args or args[0] in ("-h", "--help", "aide"):
        print(AIDE)
        return 0
    cmd = args[0]

    if cmd == "nouvelle-cle" and len(args) == 2:
        cle = nouvelle_cle(args[1])
        pub = publique_texte(cle)
        print("Clé privée : cles/%s.rsa (elle ne quitte jamais le poste)" % args[1])
        print("Empreinte  : %s" % empreinte(pub))
        print("Clé publique :\n%s" % pub)
        return 0

    if cmd == "nouvelle-cle-annuaire" and len(args) == 1:
        cle = nouvelle_cle("annuaire.thirdservices.test")
        _ecrire_annuaires_initiaux(cle)
        print("Clé de l'annuaire : cles/annuaire.thirdservices.test.rsa (empreinte %s)"
              % empreinte(publique_texte(cle)))
        print("Liste de confiance « écrite en dur » : labo/lvn_annuaires.json")
        print("État publié par l'annuaire (P6)     : labo/annuaire_publie.json")
        return 0

    if cmd == "zone-txt" and len(args) in (3, 4):
        pub = publique_texte(charger_cle(args[3])) if len(args) == 4 else None
        modifier_zone(args[1], args[2], pub)
        print("✓ %s : %s %s" % (args[1], args[2], "-> clé de %s (%s)" % (args[3], empreinte(pub)) if pub
                                else "retiré"))
        return 0

    if cmd == "zone-valeur" and len(args) in (3, 4):
        ligne = '%s IN TXT "%s"' % (args[2], args[3]) if len(args) == 4 else None
        modifier_zone(args[1], args[2], None, ligne)
        print("✓ %s : %s" % (args[1], ligne or args[2] + " retiré"))
        return 0

    if cmd == "alterer" and len(args) == 2:
        # Pour les tests : change un caractère au milieu du bloc chiffré d'un mail stocké.
        with open(args[1], "rb") as f:
            lignes = f.read().split(b"\n")
        i = next(k for k, l in enumerate(lignes) if l.strip() == DEBUT.encode()) + 2
        lignes[i] = (b"B" if lignes[i][:1] == b"A" else b"A") + lignes[i][1:]
        with open(args[1], "wb") as f:
            f.write(b"\n".join(lignes))
        print("✓ un caractère du bloc chiffré modifié dans %s (ligne %d)" % (args[1], i + 1))
        return 0

    if cmd == "chercher" and len(args) in (2, 3):
        debut = time.time()
        cle_retour, quelle = cle_de_retour(args[2] if len(args) == 3 else None)
        print("clé de retour : %s (prête en %.0f ms)" % (quelle, (time.time() - debut) * 1000))
        try:
            reponse, nom, duree = requete("CHERCHER", {"id": identifiant(args[1])}, cle_retour=cle_retour)
        except AnnuaireInjoignable as e:
            print("✗ annuaire injoignable : %s" % e)
            return 2
        except ReponseInvalide as e:
            print("✗ RÉPONSE REJETÉE : %s" % e)
            return 3
        print("annuaire %s, réponse authentifiée en %.0f ms" % (nom, duree * 1000))
        print("statut : %s" % reponse.get("statut"))
        if reponse.get("cle"):
            print("clé de %s : empreinte %s" % (args[1], empreinte(reponse["cle"])))
        return 0

    if cmd == "enregistrer" and len(args) in (2, 3):
        nom = args[2] if len(args) == 3 and args[2] else args[1]       # nom vide = l'adresse
        cle = charger_cle(nom)
        try:
            # La réponse est chiffrée avec la clé à enregistrer : seul son détenteur peut la lire.
            reponse, annuaire, _ = requete("ENREGISTRER", {"id": identifiant(args[1]),
                                                           "cle": publique_texte(cle)}, cle_retour=cle)
        except (AnnuaireInjoignable, ReponseInvalide) as e:
            print("✗ %s" % e)
            return 2
        if reponse.get("statut") != "EN_ATTENTE":
            print("✗ refusé par %s : %s" % (annuaire, reponse.get("raison", reponse.get("statut"))))
            return 1
        print("demande n° %s enregistrée par %s (clé %s)" % (reponse["demande"], annuaire,
                                                              empreinte(publique_texte(cle))))
        print("un code a été envoyé par mail à %s" % args[1])
        if reponse.get("dns"):
            print("l'annuaire exige aussi, dans le DNS : %s IN TXT \"%s\"" % (reponse["dns"]["nom"],
                                                                               reponse["dns"]["valeur"]))
        print("pour terminer : lvn.py confirmer %s %s CODE%s" % (args[1], reponse["demande"],
                                                                 " " + nom if nom != args[1] else ""))
        return 0

    if cmd == "confirmer" and len(args) in (4, 5):
        nom = args[4] if len(args) == 5 and args[4] else args[1]       # nom vide = l'adresse
        cle = charger_cle(nom)
        try:
            reponse, annuaire, _ = requete("CONFIRMER", {"id": identifiant(args[1]), "demande": args[2],
                                                         "code": args[3]}, cle_retour=cle)
        except (AnnuaireInjoignable, ReponseInvalide) as e:
            print("✗ %s" % e)
            return 2
        if reponse.get("statut") != "ENREGISTRE":
            print("✗ refusé par %s : %s" % (annuaire, reponse.get("raison", reponse.get("statut"))))
            return 1
        print("✓ %s enregistrée dans %s (empreinte %s)" % (args[1], annuaire, empreinte(publique_texte(cle))))
        return 0

    if cmd == "annuaires" and len(args) == 1:
        etat = charger_annuaires()
        print("version %d (empreinte %s…)" % (etat.get("version", 0), empreinte_etat(etat)[:16]))
        for a in etat["annuaires"]:
            print("  %-32s %s:%s  clé %s%s" % (a["nom"], a["ip"], a.get("port", PORT), empreinte(a["cle"]),
                                               "  (RÉVOQUÉ)" if a.get("revoque") else ""))
        return 0

    if cmd == "dechiffrer" and len(args) == 3:
        with open(args[1], "rb") as f:
            message = outils.en_texte(f.read())
        morceaux = extraire_bloc(outils.corps(message))
        if morceaux is None:
            print("ce mail n'est pas chiffré : son corps se lit directement :\n%s" % outils.corps(message))
            return 0
        try:
            clair = rsa_jouet.dechiffrer(charger_cle(args[2]), morceaux[1]).decode("utf-8", "replace")
        except (ValueError, OSError) as e:
            print("✗ impossible de déchiffrer avec la clé de %s : %s" % (args[2], e))
            return 1
        print("✓ DÉCHIFFRÉ avec la clé de %s :\n%s" % (args[2], clair))
        return 0

    if cmd == "cle-dns" and len(args) == 2:
        pub = cle_dans_le_dns(args[1])
        print("%s : %s" % (nom_dns(args[1]), "clé %s" % empreinte(pub) if pub else "aucune clé"))
        return 0

    print(AIDE)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
