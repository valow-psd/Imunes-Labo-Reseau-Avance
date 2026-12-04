"""Le serveur d'envoi d'alice : msa.alice.test (nœud alice_msa), port 587.

Le logiciel de messagerie d'alice lui soumet ses mails. Au départ, il accepte n'importe qui :
c'est la partie B qui lui ajoute une identification. Il complète le message, le signe
(partie C), puis le passe au MTA d'alice (mta.alice.test), qui le livrera au destinataire.

Lancé sur le nœud alice_msa par imunes/serveurs.sh. Après une modification de ce fichier ou
d'un fichier de thèmes, relancez les serveurs : ./serveurs.sh (dans imunes/).
"""

import email.utils

import outils
import smtp_serveur as smtp
from themes import identification, signature

MON_NOM = "msa.alice.test"
MON_ADRESSE = "129.88.46.14"
MON_DOMAINE = "alice.test"
MTA_D_ALICE = "mta.alice.test"              # le serveur qui livrera le mail
TLS = False                                 # partie A : True pour proposer STARTTLS


def traiter_un_client(client):
    # 1. Le logiciel de messagerie se présente : EHLO <nom>
    smtp.attendre_helo(client, MON_NOM, tls=TLS)

    # Partie B : le client s'identifie, avec la commande que vous avez inventée
    compte = None
    if identification.ACTIF:
        ligne = smtp.attendre_une_ligne(client)
        compte = identification.identifier_le_client(ligne)
        if compte is None:
            smtp.refuser(client, "identification refusée")
            return
        smtp.accepter(client)

    # 2. L'expéditeur. S'il s'est identifié, on n'envoie qu'avec l'adresse de son propre compte.
    expediteur = smtp.attendre_mail_from(client)
    if compte is not None and expediteur != compte:
        smtp.refuser(client, "vous êtes identifié comme %s : vous ne pouvez pas envoyer en tant que %s"
                     % (compte, expediteur))
        return
    smtp.accepter(client)

    # 3. Le destinataire
    destinataire = smtp.attendre_rcpt_to(client)
    smtp.accepter(client)

    # 4. Le message : on le complète, et on le signe (partie C)
    message = smtp.attendre_data(client)
    smtp.noter_dans_le_registre(MON_NOM, client, expediteur, destinataire, message)
    message = completer_le_message(message)
    message = smtp.ajouter_received(message, client, MON_NOM)
    if signature.ACTIF:
        message = signature.signer_le_message(message, MON_DOMAINE)

    # 5. On passe le message au MTA d'alice, qui le livrera
    erreur = outils.envoyer_au_serveur(MTA_D_ALICE, expediteur, destinataire, message,
                                       mon_nom=MON_NOM, mon_adresse=MON_ADRESSE)
    if erreur:
        smtp.refuser(client, erreur)
        return
    smtp.accepter(client)


def completer_le_message(message):
    """Ajoute les en-têtes Date et Message-ID s'ils manquent (RFC 6409, section 8)."""
    if outils.entete(message, "Message-ID") is None:
        message = outils.ajouter_entete(message, "Message-ID", email.utils.make_msgid(domain=MON_DOMAINE))
        smtp.journal(MON_NOM, "message incomplet : en-tête Message-ID ajouté")
    if outils.entete(message, "Date") is None:
        message = outils.ajouter_entete(message, "Date", email.utils.formatdate(localtime=True))
        smtp.journal(MON_NOM, "message incomplet : en-tête Date ajouté")
    return message


smtp.servir(MON_NOM, MON_ADRESSE, 587, traiter_un_client)
