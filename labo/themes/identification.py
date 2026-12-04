"""Partie B : s'identifier auprès du serveur d'envoi

Au départ, msa.alice.test accepte n'importe qui. Dans cette partie, vous inventez votre propre
protocole d'identification : une commande, envoyée par le logiciel de messagerie juste après
EHLO, que le serveur d'envoi vérifie. Pour commencer, un simple mot de passe.

Les deux fonctions de cette partie, une de chaque côté :

  ligne_d_identification(compte, mot_de_passe)
      appelée par envoyer_mail.py, sur le poste de l'utilisateur, juste après EHLO.
      Elle renvoie la ligne à envoyer au serveur, par exemple "XIDENT alice@alice.test soleil"
      (c'est vous qui choisissez le nom, qui doit commencer par X, et le format).

  identifier_le_client(ligne)
      appelée par alice_msa.py, juste après EHLO, avec la ligne reçue du client.
      Elle renvoie le compte identifié (par exemple "alice@alice.test"), ou None pour refuser.
      Une fois le compte identifié, alice_msa.py vérifie que l'expéditeur (MAIL FROM) est
      bien l'adresse de ce compte.

Pour commencer cette partie, passez ACTIF à True. Après chaque modification, relancez les
serveurs : ./serveurs.sh (dans imunes/, sur votre poste).

Aide :
  "XIDENT alice@alice.test soleil".split()  ->  ["XIDENT", "alice@alice.test", "soleil"]
  COMPTES.get("alice@alice.test")           ->  "soleil"  (None si le compte n'existe pas)
"""

ACTIF = False       # passez à True pour activer cette partie

# Côté serveur : les comptes de msa.alice.test, et leurs mots de passe
COMPTES = {"alice@alice.test": "soleil"}


def ligne_d_identification(compte, mot_de_passe):
    # TODO : construire et renvoyer la ligne de votre commande d'identification.

    return None


def identifier_le_client(ligne):
    # TODO 1 : découper la ligne reçue, et vérifier que c'est bien votre commande.

    # TODO 2 : vérifier le mot de passe dans COMPTES. Renvoyer le compte s'il est bon,
    #          None sinon.

    return None
