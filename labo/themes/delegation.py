"""Partie D : déléguer l'envoi

La fonction de cette partie :

  verifier_expediteur(ip, expediteur)
      appelée par bob_mta.py (le serveur de réception de bob), juste après MAIL FROM :
        ip           l'adresse IP de la machine qui envoie ;
        expediteur   l'adresse annoncée dans MAIL FROM, par exemple alice@alice.test.
      Elle renvoie None pour accepter, ou un texte pour refuser (la raison du refus).

Après une modification, relancez les serveurs : ./serveurs.sh (dans imunes/, sur votre poste).

Votre travail :
  1. dans la zone d'alice (5MMRAS-TP4/imunes/dns/alice/db.alice.test), publier la liste des machines qui ont le
     droit d'envoyer du courrier pour alice.test, dans un format de votre invention ;
  2. compléter la fonction ci-dessous pour qu'elle vérifie que la machine est dans cette liste.

Aide (voir outils.py) :
  outils.domaine_de("alice@alice.test")  ->  "alice.test"
  outils.dns_txt("nom.alice.test")       ->  liste des textes publiés à ce nom, [] si rien
  "129.88.46.30 35.233.41.7".split()   ->  ["129.88.46.30", "35.233.41.7"]
"""

import outils

ACTIF = True        # False : cette partie est ignorée


def verifier_expediteur(ip, expediteur):
    domaine = outils.domaine_de(expediteur)

    # TODO 1 : lire dans le DNS la liste publiée par ce domaine.

    # TODO 2 : si le domaine n'a rien publié, que faire ? (accepter, pour ne pas bloquer
    #          tous ceux qui n'ont pas encore adopté votre idée : return None)

    # TODO 3 : si ip est dans la liste, accepter (return None) ; sinon, refuser avec une raison.

    return None
