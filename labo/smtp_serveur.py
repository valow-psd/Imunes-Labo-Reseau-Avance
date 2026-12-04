"""Les briques d'un serveur SMTP, utilisées par tous les serveurs du bac à sable.

Un serveur (bob_mta.py, alice_msa.py…) appelle ces fonctions dans l'ordre de la conversation :

    servir(mon_nom, mon_adresse, port, traiter_un_client)
            attend les clients, un par un, et appelle traiter_un_client(client) pour chacun

    attendre_helo(client, mon_nom)                -> le nom sous lequel le client se présente
    attendre_une_ligne(client)                    -> la prochaine commande, telle quelle
    attendre_mail_from(client)                    -> l'adresse de l'expéditeur
    attendre_rcpt_to(client)                      -> l'adresse du destinataire
    attendre_data(client)                         -> le message (un texte)

    accepter(client)            répond « 250 OK » à la dernière commande
    refuser(client, raison)     répond « 550 <raison> » à la dernière commande

    ajouter_received(message, client, mon_nom)    ajoute l'en-tête de trace Received:
    noter_dans_le_registre(mon_nom, client, expediteur, destinataire, message)

Chaque ligne reçue (<-) et chaque réponse (->) s'affichent dans le journal du serveur.
Vous n'avez pas besoin de lire la suite de ce fichier : lisez plutôt les serveurs.
"""

import email.utils
import os
import socket
import ssl
import time
import traceback

import outils

ICI = os.path.dirname(os.path.abspath(__file__))
CERTS = os.path.join(ICI, "certs")                      # certs/<nom>.pem et .key (STARTTLS)
JOURNAUX = os.path.join(outils.DONNEES, "journaux")     # journaux/<nom>.log (registres)


def journal(mon_nom, texte):
    """Affiche une ligne dans le journal du serveur : [mon_nom] texte."""
    print("[%s] %s" % (mon_nom, texte), flush=True)


class FinDeConnexion(Exception):
    """Le client a dit QUIT, ou a fermé la connexion."""


class Client:
    """La connexion avec un client : son adresse IP (client.ip), et de quoi lire et répondre."""

    def __init__(self, sock, ip, mon_nom):
        self.sock = sock
        self.ip = ip
        self.mon_nom = mon_nom
        self.lecture = sock.makefile("rb")
        self.chiffre = False          # True après STARTTLS
        self.extensions = []          # ce que le serveur a annoncé après EHLO
        self.salue = False            # True après le premier EHLO
        self.nom_annonce = ""         # le nom donné par le client dans EHLO
        self.pas_encore_note = None   # message d'accueil, noté au journal quand le client parle

    def repondre(self, ligne, discret=False):
        if discret:
            self.pas_encore_note = "-> " + ligne
        else:
            journal(self.mon_nom, "-> " + ligne)
        self.sock.sendall((ligne + "\r\n").encode("utf-8"))

    def lire_ligne(self):
        octets = self.lecture.readline()
        if not octets:
            raise FinDeConnexion()
        if self.pas_encore_note:
            journal(self.mon_nom, self.pas_encore_note)
            self.pas_encore_note = None
        return octets.decode("utf-8", "replace").rstrip("\r\n")

    def lire_commande(self):
        """La prochaine commande du client. QUIT, NOOP, RSET, STARTTLS et un second EHLO sont traités ici."""
        while True:
            ligne = self.lire_ligne()
            journal(self.mon_nom, "<- " + ligne)
            mot = ligne.split(" ")[0].upper()
            if mot == "QUIT":
                self.repondre("221 au revoir")
                raise FinDeConnexion()
            elif mot in ("NOOP", "RSET"):
                self.repondre("250 OK")
            elif mot == "STARTTLS" and "STARTTLS" in self.extensions and not self.chiffre:
                self.passer_en_tls()
            elif mot in ("EHLO", "HELO") and self.salue:
                self.repondre_ehlo()          # le client se présente à nouveau (après STARTTLS)
            else:
                return ligne

    def repondre_ehlo(self):
        extensions = [e for e in self.extensions if not (e == "STARTTLS" and self.chiffre)]
        lignes = [self.mon_nom + " bonjour"] + extensions
        for ligne in lignes[:-1]:
            self.repondre("250-" + ligne)
        self.repondre("250 " + lignes[-1])

    def passer_en_tls(self):
        self.repondre("220 prêt pour TLS")
        contexte = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        contexte.load_cert_chain(os.path.join(CERTS, self.mon_nom + ".pem"),
                                 os.path.join(CERTS, self.mon_nom + ".key"))
        self.sock = contexte.wrap_socket(self.sock, server_side=True)
        self.lecture = self.sock.makefile("rb")
        self.chiffre = True
        journal(self.mon_nom, "connexion chiffrée (STARTTLS)")

    def fermer(self):
        try:
            self.sock.close()
        except OSError:
            pass


def attendre(client, commande):
    """Attend une commande précise (EHLO, MAIL…) ; toute autre commande reçoit « 503 »."""
    while True:
        ligne = client.lire_commande()
        if ligne.split(" ")[0].split(":")[0].upper() in commande.split("/"):
            return ligne
        client.repondre("503 j'attends %s" % commande)


def adresse_entre_chevrons(ligne):
    """« MAIL FROM:<alice@alice.test> » -> « alice@alice.test »"""
    if "<" in ligne and ">" in ligne:
        return ligne[ligne.index("<") + 1:ligne.index(">")]
    return ligne.split(":", 1)[-1].strip()


# --- Les étapes de la conversation --------------------------------------------------------

def attendre_helo(client, mon_nom, tls=False):
    """Attend « EHLO <nom> », répond en annonçant ce que sait faire le serveur, et renvoie <nom>."""
    ligne = attendre(client, "EHLO/HELO")
    nom_annonce = ligne.split(" ", 1)[1].strip() if " " in ligne else ""
    journal(mon_nom, "connexion de %s, qui se présente comme « %s »" % (client.ip, nom_annonce))
    client.nom_annonce = nom_annonce
    client.extensions = ["8BITMIME"]
    if tls:
        if os.path.exists(os.path.join(CERTS, mon_nom + ".pem")):
            client.extensions.append("STARTTLS")
        else:
            journal(mon_nom, "✗ TLS demandé, mais il manque labo/certs/%s.pem et .key" % mon_nom)
    client.repondre_ehlo()
    client.salue = True
    return nom_annonce


def attendre_une_ligne(client):
    """Attend la prochaine commande du client, quelle qu'elle soit, et la renvoie telle quelle.
    (Pour une commande que vous inventez, par exemple pour s'identifier.)
    Répondez ensuite avec accepter ou refuser."""
    return client.lire_commande()


def attendre_mail_from(client):
    """Attend « MAIL FROM:<adresse> » et renvoie l'adresse. Répondez ensuite avec accepter ou refuser."""
    return adresse_entre_chevrons(attendre(client, "MAIL"))


def attendre_rcpt_to(client):
    """Attend « RCPT TO:<adresse> » et renvoie l'adresse. Répondez ensuite avec accepter ou refuser."""
    return adresse_entre_chevrons(attendre(client, "RCPT"))


def attendre_data(client):
    """Attend « DATA », reçoit le message jusqu'à la ligne « . », et le renvoie (un texte).
    Répondez ensuite avec accepter ou refuser."""
    attendre(client, "DATA")
    client.repondre("354 envoyez le message, terminé par une ligne contenant un seul point")
    lignes = []
    while True:
        ligne = client.lire_ligne()
        if ligne == ".":
            break
        if ligne.startswith(".."):         # RFC 5321, 4.5.2 : le point doublé en début de ligne
            ligne = ligne[1:]
        lignes.append(ligne)
    journal(client.mon_nom, "<- (le message : %d lignes, sujet : %s)"
            % (len(lignes), outils.entete("\n".join(lignes), "Subject")))
    return "\n".join(lignes) + "\n"


def accepter(client, texte="OK"):
    client.repondre("250 " + texte)


def refuser(client, raison):
    journal(client.mon_nom, "REFUSÉ : " + raison)
    client.repondre("550 " + raison)


# --- Ce que garde le serveur --------------------------------------------------------------

def ajouter_received(message, client, mon_nom):
    """Ajoute en haut du message l'en-tête de trace Received: (RFC 5321, 4.4)."""
    avec = "ESMTP" + ("S" if client.chiffre else "")
    trace = "from %s ([%s])\n\tby %s with %s;\n\t%s" % (
        client.nom_annonce, client.ip, mon_nom, avec,
        email.utils.formatdate(localtime=True))
    return outils.ajouter_entete(message, "Received", trace)


def noter_dans_le_registre(mon_nom, client, expediteur, destinataire, message):
    """Ce que le serveur garde de chaque mail, comme un vrai serveur : journaux/<mon_nom>.log."""
    os.makedirs(JOURNAUX, exist_ok=True)
    with open(os.path.join(JOURNAUX, mon_nom + ".log"), "a") as f:
        f.write("%s  de %s  MAIL FROM:<%s>  RCPT TO:<%s>  Sujet: %s  Taille: %d octets\n" % (
            time.strftime("%Y-%m-%d %H:%M:%S"), client.ip, expediteur, destinataire,
            outils.entete(message, "Subject"), len(message.encode("utf-8"))))


# --- La boucle du serveur -------------------------------------------------------------------

def servir(mon_nom, mon_adresse, port, traiter_un_client):
    """Écoute sur mon_adresse:port, et traite les clients un par un, pour toujours."""
    ecoute = socket.create_server((mon_adresse, port))
    journal(mon_nom, "démarré : j'écoute sur %s, port %d" % (mon_adresse, port))
    while True:
        sock, (ip, _) = ecoute.accept()
        sock.settimeout(60)
        client = Client(sock, ip, mon_nom)
        try:
            # Le message d'accueil n'est noté au journal que si le client parle ensuite : une
            # simple vérification (la page d'état, etat.py) ne laisse pas de trace.
            client.repondre("220 %s prêt" % mon_nom, discret=True)
            traiter_un_client(client)
            while True:                       # le mail est traité : on attend le QUIT du client
                client.lire_commande()
                client.repondre("503 un seul message par connexion")
        except (FinDeConnexion, OSError):
            pass
        except Exception:
            journal(mon_nom, "✗ erreur dans le code du serveur :\n" + traceback.format_exc())
            try:
                client.repondre("451 erreur dans le code du serveur (voir son journal)")
            except OSError:
                pass
        finally:
            client.fermer()
