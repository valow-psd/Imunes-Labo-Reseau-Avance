"""Le faux annuaire de Malory (nœud malory_host, 6.6.66.6). Thème E, tests d'attaque sur P3.

Il simule un attaquant placé entre le client et l'annuaire (DNS détourné, route détournée…).
On y envoie un client avec LVN_ANNUAIRE=6.6.66.6:PORT. Trois comportements, un par port :

    7070  FORGER   : répond lui-même « TROUVE » avec la clé de Malory (il ne peut pas lire la requête)
    7071  ESPIONNER: relaie fidèlement vers le vrai annuaire et note ce qu'il voit passer
    7072  MODIFIER : relaie, mais modifie un octet de la réponse au passage

Lancé sur le nœud malory_host par imunes/serveurs.sh.
"""

import base64
import json
import os
import socket
import socketserver
import threading

import lvn
import rsa_jouet

MON_NOM = "faux-annuaire.malory.test"
VRAI_ANNUAIRE = (os.environ.get("PIRATE_CIBLE", "35.233.41.177"), lvn.PORT)
ECOUTE = os.environ.get("PIRATE_ECOUTE", "0.0.0.0")
PORT_BASE = int(os.environ.get("PIRATE_PORT", "7070"))
CLE_MALORY = "malory@malory.test"


def journal(texte):
    print("[%s] %s" % (MON_NOM, texte), flush=True)


def relayer(ligne):
    with socket.create_connection(VRAI_ANNUAIRE, timeout=10) as s:
        s.sendall(ligne.encode() + b"\n")
        return s.makefile("rb").readline(lvn.TAILLE_MAX_LIGNE).decode("ascii", "replace").strip()


def forger(ligne):
    # Malory ne peut pas déchiffrer la requête : elle ne connaît ni le défi, ni la clé de retour.
    try:
        rsa_jouet.dechiffrer(lvn.charger_cle(CLE_MALORY), base64.b64decode(ligne[5:]))
        journal("requête lue ?!")
    except Exception as e:
        journal("requête illisible pour Malory (%s)" % e)
    # Elle tente quand même : une réponse « TROUVE » avec sa clé, un défi inventé, chiffrée
    # pour… sa propre clé, faute de connaître celle du client.
    pub = lvn.publique_texte(lvn.charger_cle(CLE_MALORY))
    fausse = {"v": 1, "statut": "TROUVE", "cle": pub, "defi": base64.b64encode(os.urandom(32)).decode()}
    n, e = lvn.publique_depuis_texte(pub)
    journal("réponse forgée : TROUVE avec la clé de Malory (%s)" % lvn.empreinte(pub))
    return "LVN1 " + base64.b64encode(rsa_jouet.chiffrer(n, e, json.dumps(fausse).encode())).decode()


def espionner(ligne):
    journal("requête vue en transit : %s… (%d octets, rien de lisible)" % (ligne[:60], len(ligne)))
    reponse = relayer(ligne)
    journal("réponse vue en transit : %s… (%d octets, rien de lisible)" % (reponse[:60], len(reponse)))
    return reponse


def modifier(ligne):
    reponse = relayer(ligne)
    octets = bytearray(base64.b64decode(reponse[5:]))
    octets[-1] ^= 0x01
    journal("réponse modifiée au passage (dernier octet)")
    return "LVN1 " + base64.b64encode(bytes(octets)).decode()


def servir(port, comportement):
    class Gestionnaire(socketserver.StreamRequestHandler):
        timeout = 15

        def handle(self):
            ligne = self.rfile.readline(lvn.TAILLE_MAX_LIGNE).decode("ascii", "replace").strip()
            if ligne:
                journal("<- %s, port %d (%s)" % (self.client_address[0], port, comportement.__name__))
                try:
                    self.wfile.write((comportement(ligne) + "\n").encode())
                except OSError as e:
                    journal("échec : %s" % e)

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    serveur = socketserver.ThreadingTCPServer((ECOUTE, port), Gestionnaire)
    serveur.daemon_threads = True
    threading.Thread(target=serveur.serve_forever, daemon=True).start()
    return serveur


if __name__ == "__main__":
    for decalage, comportement in enumerate((forger, espionner, modifier)):
        servir(PORT_BASE + decalage, comportement)
        journal("port %d : %s" % (PORT_BASE + decalage, comportement.__name__))
    threading.Event().wait()
