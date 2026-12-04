"""Le serveur des boîtes aux lettres de bob : mda.bob.test (nœud bob_mda), port 25.

Il reçoit le courrier que lui transmet mta.bob.test, et le range dans la boîte du destinataire :
un fichier par message, dans /var/5MMRAS/boites/bob.test/<utilisateur>/ (001.eml, 002.eml…).
Le poste de bob (bob_client) voit ces fichiers, et les lit avec lire_boite.py.

Lancé sur le nœud bob_mda par imunes/serveurs.sh.
"""

import os

import outils
import smtp_serveur as smtp

MON_NOM = "mda.bob.test"
MON_ADRESSE = "195.83.24.178"
MON_DOMAINE = "bob.test"
MTA_DE_BOB = "mta.bob.test"             # le seul serveur qui peut me transmettre du courrier


def traiter_un_client(client):
    # 1. Le client se présente
    smtp.attendre_helo(client, MON_NOM)

    # 2. L'expéditeur. Je n'accepte que le courrier qui arrive de mta.bob.test.
    expediteur = smtp.attendre_mail_from(client)
    if client.ip != outils.recuperer_adresse(MTA_DE_BOB):
        smtp.refuser(client, "je ne reçois que le courrier transmis par " + MTA_DE_BOB)
        return
    smtp.accepter(client)

    # 3. Le destinataire : une adresse de bob.test
    destinataire = smtp.attendre_rcpt_to(client)
    if outils.domaine_de(destinataire) != MON_DOMAINE:
        smtp.refuser(client, "je ne garde que les boîtes de " + MON_DOMAINE)
        return
    smtp.accepter(client)

    # 4. Le message, que l'on range dans la boîte du destinataire
    message = smtp.attendre_data(client)
    smtp.noter_dans_le_registre(MON_NOM, client, expediteur, destinataire, message)
    message = smtp.ajouter_received(message, client, MON_NOM)
    deposer_dans_la_boite(destinataire, message)
    smtp.accepter(client)


def deposer_dans_la_boite(destinataire, message):
    """Range le message dans la boîte du destinataire : un nouveau fichier NNN.eml."""
    dossier = os.path.join(outils.DONNEES, "boites", MON_DOMAINE, outils.utilisateur_de(destinataire))
    os.makedirs(dossier, exist_ok=True)
    numero = len(os.listdir(dossier)) + 1
    with open(os.path.join(dossier, "%03d.eml" % numero), "wb") as fichier:
        fichier.write(outils.en_octets(message))
    smtp.journal(MON_NOM, "déposé dans la boîte de %s (message n°%d)" % (destinataire, numero))


smtp.servir(MON_NOM, MON_ADRESSE, 25, traiter_un_client)
