"""L'annuaire de clés « Charles Public Key » : annuaire.thirdservices.test (nœud thirdservice_host_4),
port TCP 7070. Thème E, protocole LVN (propositions P2, P3, P4, P6).

Une requête = une ligne « LVN1 <base64> », chiffrée pour la clé de l'annuaire, qui contient un JSON :
    {"v": 1, "op": ..., "defi": ..., "cle_retour": ..., "etat": ..., + champs de l'opération}
Une réponse = une ligne « LVN1 <base64> », chiffrée pour cle_retour, qui renvoie le même défi.

Opérations :
    CHERCHER    {id}                -> TROUVE {cle} | INCONNU
    ENREGISTRER {id, cle}           -> EN_ATTENTE {demande} (un code part par mail à l'adresse) | REFUSE
    CONFIRMER   {id, demande, code} -> ENREGISTRE | REFUSE

Fichiers :
    labo/cles/annuaire.thirdservices.test.rsa   clé privée de l'annuaire (créée sur le poste)
    labo/annuaire_publie.json                   liste des annuaires que l'on diffuse (P6)
    labo/annuaire_config.json                   options (exiger_dns), relues à chaque requête
    /var/5MMRAS/annuaire/cles.json              les clés enregistrées (dans le nœud)

Lancé sur le nœud thirdservice_host_4 par imunes/serveurs.sh.
"""

import base64
import hmac
import json
import os
import re
import socketserver
import sys
import threading
import time

import lvn
import outils
import rsa_jouet

MON_NOM = "annuaire.thirdservices.test"
MON_ADRESSE = "35.233.41.177"
EXPEDITEUR = "annuaire@thirdservices.test"
ECOUTE = os.environ.get("ANNUAIRE_ECOUTE", "0.0.0.0")
PORT = int(os.environ.get("ANNUAIRE_PORT", lvn.PORT))

ETAT_PUBLIE = os.environ.get("ANNUAIRE_PUBLIE", os.path.join(lvn.ICI, "annuaire_publie.json"))
CONFIG = os.environ.get("ANNUAIRE_CONFIG", os.path.join(lvn.ICI, "annuaire_config.json"))
STOCKAGE = os.path.join(outils.DONNEES, "annuaire", "cles.json")

DUREE_DEMANDE = 600          # secondes pour confirmer un enregistrement
ESSAIS_MAX = 3               # codes faux tolérés avant d'annuler la demande

ADRESSE_VALIDE = re.compile(r"^lvn:[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]+$")

_verrou = threading.Lock()
_demandes = {}               # numéro de demande -> {id, cle, code, expire, essais}


def journal(texte):
    print("[%s] %s" % (MON_NOM, texte), flush=True)


def config():
    try:
        with open(CONFIG) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def lire_stockage():
    try:
        with open(STOCKAGE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def ecrire_stockage(cles):
    os.makedirs(os.path.dirname(STOCKAGE), exist_ok=True)
    temporaire = STOCKAGE + ".tmp"
    with open(temporaire, "w") as f:
        json.dump(cles, f, indent=2)
    os.replace(temporaire, STOCKAGE)


def etat_publie():
    with open(ETAT_PUBLIE) as f:
        return json.load(f)


# --- Les opérations ------------------------------------------------------------------

def chercher(req):
    entree = lire_stockage().get(req["id"])
    if entree is None:
        journal("CHERCHER %s -> INCONNU" % req["id"])
        return {"statut": "INCONNU"}
    journal("CHERCHER %s -> TROUVE (clé %s)" % (req["id"], lvn.empreinte(entree["cle"])))
    return {"statut": "TROUVE", "cle": entree["cle"]}


def enregistrer(req):
    lvn.publique_depuis_texte(req["cle"])
    if req["cle"] != req["cle_retour"]:
        # La réponse (qui contient le numéro de demande) doit être lisible seulement par le
        # détenteur de la clé privée à enregistrer : c'est sa preuve de possession.
        return {"statut": "REFUSE", "raison": "cle_retour doit être la clé à enregistrer"}
    adresse = req["id"][len(lvn.PREFIXE_ID):]
    demande = base64.b32encode(os.urandom(10)).decode().lower()
    code = "%08d" % (int.from_bytes(os.urandom(8), "big") % 10 ** 8)
    with _verrou:
        _demandes[demande] = {"id": req["id"], "cle": req["cle"], "code": code,
                              "expire": time.time() + DUREE_DEMANDE, "essais": 0}
    erreur = envoyer_le_code(adresse, demande, code, req["cle"])
    if erreur:
        journal("ENREGISTRER %s : mail impossible (%s)" % (req["id"], erreur))
        return {"statut": "REFUSE", "raison": "impossible d'envoyer le code par mail : " + erreur}
    journal("ENREGISTRER %s : demande %s, clé %s, code envoyé par mail"
            % (req["id"], demande, lvn.empreinte(req["cle"])))
    reponse = {"statut": "EN_ATTENTE", "demande": demande}
    if config().get("exiger_dns"):
        reponse["dns"] = {"nom": nom_defi_dns(adresse), "valeur": demande}
    return reponse


def confirmer(req):
    with _verrou:
        d = _demandes.get(req.get("demande", ""))
        if d is None or d["id"] != req["id"] or d["expire"] < time.time():
            journal("CONFIRMER %s : demande inconnue ou expirée" % req["id"])
            return {"statut": "REFUSE", "raison": "demande inconnue ou expirée"}
        if req["cle_retour"] != d["cle"]:
            return {"statut": "REFUSE", "raison": "la confirmation doit venir du détenteur de la clé"}
        if not hmac.compare_digest(str(req.get("code", "")), d["code"]):
            d["essais"] += 1
            if d["essais"] >= ESSAIS_MAX:
                del _demandes[req["demande"]]
            journal("CONFIRMER %s : CODE FAUX (essai %d/%d)" % (req["id"], d["essais"], ESSAIS_MAX))
            return {"statut": "REFUSE", "raison": "code faux"}
        if config().get("exiger_dns"):
            adresse = req["id"][len(lvn.PREFIXE_ID):]
            publie = outils.dns_txt(nom_defi_dns(adresse))
            if req["demande"] not in publie:
                journal("CONFIRMER %s : défi DNS absent de %s" % (req["id"], nom_defi_dns(adresse)))
                return {"statut": "REFUSE", "raison": "défi DNS absent de %s" % nom_defi_dns(adresse)}
        del _demandes[req["demande"]]
    cles = lire_stockage()
    ancienne = cles.get(req["id"], {}).get("cle")
    cles[req["id"]] = {"cle": d["cle"], "depuis": int(time.time())}
    ecrire_stockage(cles)
    journal("CONFIRMER %s : ENREGISTRÉE (clé %s%s)" % (req["id"], lvn.empreinte(d["cle"]),
                                                       ", remplace %s" % lvn.empreinte(ancienne) if ancienne else ""))
    return {"statut": "ENREGISTRE"}


def nom_defi_dns(adresse):
    return "%s._lvn-defi.%s" % (outils.utilisateur_de(adresse).lower(), outils.domaine_de(adresse))


def envoyer_le_code(adresse, demande, code, cle):
    domaine = outils.domaine_de(adresse)
    mx = outils.dns_mx(domaine)
    if not mx:
        return "pas de MX pour " + domaine
    message = ("From: %s\nTo: %s\nSubject: [LVN] Code de confirmation de votre cle publique\n"
               "Content-Type: text/plain; charset=utf-8\n\n"
               "Quelqu'un (vous ?) demande a enregistrer une cle publique pour %s.\n"
               "Empreinte de la cle : %s\nDemande : %s\nCode LVN : %s\n\n"
               "Si ce n'est pas vous, ignorez ce message : sans ce code, la cle ne sera pas enregistree.\n"
               % (EXPEDITEUR, adresse, adresse, lvn.empreinte(cle), demande, code))
    return outils.envoyer_au_serveur(mx[0], EXPEDITEUR, adresse, message, mon_nom=MON_NOM,
                                     mon_adresse=os.environ.get("ANNUAIRE_SOURCE", MON_ADRESSE))


OPERATIONS = {"CHERCHER": chercher, "ENREGISTRER": enregistrer, "CONFIRMER": confirmer}


# --- Le traitement d'une requête -----------------------------------------------------

def traiter(ligne, cle_privee):
    """Une ligne reçue -> la ligne à renvoyer."""
    if not ligne.startswith("LVN1 "):
        return "LVN1-ERREUR format inconnu"
    try:
        req = json.loads(rsa_jouet.dechiffrer(cle_privee, base64.b64decode(ligne[5:], validate=True)))
        assert isinstance(req, dict) and req.get("v") == 1
        cle_retour = lvn.publique_depuis_texte(req["cle_retour"])
        assert isinstance(req["defi"], str) and len(req["defi"]) >= 16
    except Exception:
        journal("requête illisible (chiffrée pour une autre clé ?) : rejetée")
        return "LVN1-ERREUR requête illisible"
    op = OPERATIONS.get(req.get("op"))
    if op is None:
        reponse = {"statut": "REFUSE", "raison": "opération inconnue"}
    elif not ADRESSE_VALIDE.match(str(req.get("id", ""))):
        reponse = {"statut": "REFUSE", "raison": "identifiant invalide"}
    else:
        try:
            reponse = op(req)
        except (KeyError, ValueError, TypeError) as e:
            reponse = {"statut": "REFUSE", "raison": "requête incomplète (%s)" % e}
    reponse.update(v=1, defi=req["defi"])
    publie = etat_publie()
    if req.get("etat") != lvn.empreinte_etat(publie):           # P6 : le client n'est pas à jour
        reponse["maj"] = publie
        journal("le client n'a pas la dernière liste d'annuaires : version %d jointe à la réponse"
                % publie.get("version", 0))
    return "LVN1 " + base64.b64encode(rsa_jouet.chiffrer(*cle_retour, lvn._canonique(reponse))).decode()


def lancer(cle_privee, ecoute=ECOUTE, port=PORT):
    class Gestionnaire(socketserver.StreamRequestHandler):
        timeout = 15

        def handle(self):
            try:
                ligne = self.rfile.readline(lvn.TAILLE_MAX_LIGNE).decode("ascii", "replace").strip()
            except OSError:
                return
            if not ligne:
                return
            journal("<- requête de %s (%d octets, chiffrée)" % (self.client_address[0], len(ligne)))
            self.wfile.write((traiter(ligne, cle_privee) + "\n").encode())

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    serveur = socketserver.ThreadingTCPServer((ecoute, port), Gestionnaire)
    serveur.daemon_threads = True
    return serveur


if __name__ == "__main__":
    if not lvn.cle_existe(MON_NOM):
        sys.exit("✗ pas de clé pour l'annuaire : sur le poste, lancez ../labo/lvn.py nouvelle-cle-annuaire")
    cle = lvn.charger_cle(MON_NOM)
    journal("annuaire prêt sur le port %d (clé %s, %d clés enregistrées, exiger_dns=%s)"
            % (PORT, lvn.empreinte(lvn.publique_texte(cle)), len(lire_stockage()),
               bool(config().get("exiger_dns"))))
    lancer(cle).serve_forever()
