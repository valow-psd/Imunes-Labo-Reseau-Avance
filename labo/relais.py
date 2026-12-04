"""Le service de filtrage de l'hébergeur : relais.thirdservices.test (nœud thirdservice_host_1), port 25.

Un domaine peut lui confier la réception de son courrier, en faisant pointer son MX vers lui.
Il reçoit alors ce courrier, le « filtre », ajoute une ligne en bas de chaque mail, et le
transmet au serveur de son client.

Lancé sur le nœud thirdservice_host_1 par imunes/serveurs.sh.
"""

import outils
import smtp_serveur as smtp

MON_NOM = "relais.thirdservices.test"
MON_ADRESSE = "35.233.41.8"
CLIENTS = {"bob.test": "mta.bob.test"}  # domaine de mon client -> serveur auquel je transmets


def traiter_un_client(client):
    # 1. Le client se présente
    smtp.attendre_helo(client, MON_NOM)

    # 2. L'expéditeur
    expediteur = smtp.attendre_mail_from(client)
    smtp.accepter(client)

    # 3. Le destinataire : je ne reçois que le courrier de mes clients
    destinataire = smtp.attendre_rcpt_to(client)
    domaine = outils.domaine_de(destinataire)
    if domaine not in CLIENTS:
        smtp.refuser(client, "je ne reçois pas le courrier de " + domaine)
        return
    smtp.accepter(client)

    # 4. Le message : on le « filtre », et on le signale en bas du message
    message = smtp.attendre_data(client)
    smtp.noter_dans_le_registre(MON_NOM, client, expediteur, destinataire, message)
    message = smtp.ajouter_received(message, client, MON_NOM)
    message = ajouter_pied_de_page(message)

    # 5. On le transmet au serveur de mon client
    erreur = outils.envoyer_au_serveur(CLIENTS[domaine], expediteur, destinataire, message,
                                       mon_nom=MON_NOM, mon_adresse=MON_ADRESSE)
    if erreur:
        smtp.refuser(client, erreur)
        return
    smtp.accepter(client)


def ajouter_pied_de_page(message):
    """Ajoute une ligne en bas du message, comme le font beaucoup de services de filtrage."""
    smtp.journal(MON_NOM, "pied de page ajouté au message")
    return outils.remplacer_corps(message, outils.corps(message)
                                  + "\n\n-- \nAnalysé par %s : aucun virus détecté." % MON_NOM)


smtp.servir(MON_NOM, MON_ADRESSE, 25, traiter_un_client)
