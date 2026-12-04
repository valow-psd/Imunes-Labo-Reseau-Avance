"""Le serveur de réception de bob : mta.bob.test (nœud bob_mta), port 25.

C'est le MX du domaine bob.test : tout le courrier pour bob.test arrive ici. Il le vérifie avec
vos fichiers de thèmes (parties A, C et D), puis le transmet au serveur des boîtes de bob,
mda.bob.test, qui le range.

Lancé sur le nœud bob_mta par imunes/serveurs.sh. Après une modification de ce fichier ou
d'un fichier de thèmes, relancez les serveurs : ./serveurs.sh (dans imunes/).
"""

import outils
import smtp_serveur as smtp
from themes import connexion, delegation, signature

MON_NOM = "mta.bob.test"
MON_ADRESSE = "195.83.24.87"
MON_DOMAINE = "bob.test"
SERVEUR_DES_BOITES = "mda.bob.test"     # à qui transmettre le courrier une fois vérifié
TLS = False                             # partie A : True pour proposer STARTTLS


def traiter_un_client(client):
    # 1. Le client se présente : EHLO <nom>
    nom_annonce = smtp.attendre_helo(client, MON_NOM, tls=TLS)

    # 2. L'expéditeur : MAIL FROM:<adresse>
    expediteur = smtp.attendre_mail_from(client)
    if connexion.ACTIF:                                          # partie A
        raison = connexion.verifier_connexion(client.ip, nom_annonce)
        if raison:
            smtp.refuser(client, raison)
            return
    if delegation.ACTIF:                                         # partie D
        raison = delegation.verifier_expediteur(client.ip, expediteur)
        if raison:
            smtp.refuser(client, raison)
            return
    smtp.accepter(client)

    # 3. Le destinataire : RCPT TO:<adresse>. On ne reçoit que le courrier de bob.test.
    destinataire = smtp.attendre_rcpt_to(client)
    if outils.domaine_de(destinataire) != MON_DOMAINE:
        smtp.refuser(client, "je ne reçois pas le courrier de " + outils.domaine_de(destinataire))
        return
    smtp.accepter(client)

    # 4. Le message : DATA
    message = smtp.attendre_data(client)
    smtp.noter_dans_le_registre(MON_NOM, client, expediteur, destinataire, message)
    message = smtp.ajouter_received(message, client, MON_NOM)
    if signature.ACTIF:                                          # partie C
        raison = signature.verifier_le_message(message)
        if raison:
            smtp.refuser(client, raison)
            return

    # 5. On transmet le message au serveur des boîtes de bob
    erreur = outils.envoyer_au_serveur(SERVEUR_DES_BOITES, expediteur, destinataire, message,
                                       mon_nom=MON_NOM, mon_adresse=MON_ADRESSE)
    if erreur:
        smtp.refuser(client, erreur)
        return
    smtp.accepter(client)


smtp.servir(MON_NOM, MON_ADRESSE, 25, traiter_un_client)
