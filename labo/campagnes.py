"""Le prestataire d'envoi de newsletters : campagnes.thirdservices.test (nœud thirdservice_host_2), port 587.

Ses clients lui soumettent leurs mails (ici, alice.test, pour sa newsletter). Il les livre
lui-même au serveur de réception (MX) de chaque destinataire. Il ne demande aucune
identification : comme msa.alice.test au départ, il accepte n'importe qui.

Lancé sur le nœud thirdservice_host_2 par imunes/serveurs.sh.
"""

import outils
import smtp_serveur as smtp

MON_NOM = "campagnes.thirdservices.test"
MON_ADRESSE = "35.233.41.7"


def traiter_un_client(client):
    # 1. Le client se présente : EHLO <nom>
    smtp.attendre_helo(client, MON_NOM)

    # 2. L'expéditeur
    expediteur = smtp.attendre_mail_from(client)
    smtp.accepter(client)

    # 3. Le destinataire
    destinataire = smtp.attendre_rcpt_to(client)
    smtp.accepter(client)

    # 4. Le message
    message = smtp.attendre_data(client)
    smtp.noter_dans_le_registre(MON_NOM, client, expediteur, destinataire, message)
    message = smtp.ajouter_received(message, client, MON_NOM)

    # 5. On le livre au serveur de réception du destinataire
    erreur = livrer_au_destinataire(expediteur, destinataire, message)
    if erreur:
        smtp.refuser(client, erreur)
        return
    smtp.accepter(client)


def recuperer_mx(domaine):
    """Le serveur de réception (MX) d'un domaine, d'après le DNS, ou None s'il n'en a pas."""
    serveurs = outils.dns_mx(domaine)       # tous les MX, du préféré au moins préféré
    if not serveurs:
        return None
    return serveurs[0]


def livrer_au_destinataire(expediteur, destinataire, message):
    """Cherche le MX du domaine du destinataire, et lui envoie le mail. Renvoie None, ou l'erreur."""
    domaine = outils.domaine_de(destinataire)
    mx = recuperer_mx(domaine)
    if mx is None:
        smtp.journal(MON_NOM, "pas de MX pour %s : impossible de savoir à qui livrer" % domaine)
        return "pas de MX pour " + domaine
    smtp.journal(MON_NOM, "le MX de %s est %s" % (domaine, mx))
    return outils.envoyer_au_serveur(mx, expediteur, destinataire, message,
                                     mon_nom=MON_NOM, mon_adresse=MON_ADRESSE)


smtp.servir(MON_NOM, MON_ADRESSE, 587, traiter_un_client)
