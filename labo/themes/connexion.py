"""Partie A : sécuriser la connexion (deuxième partie : qui se connecte ?)

La fonction de cette partie :

  verifier_connexion(ip, nom_annonce)
      appelée par bob_mta.py (le serveur de réception de bob), juste après MAIL FROM :
        ip           l'adresse IP de la machine qui se connecte (difficile à inventer) ;
        nom_annonce  le nom sous lequel elle s'est présentée (EHLO), qu'elle choisit librement.
      Elle renvoie None pour accepter, ou un texte pour refuser (la raison du refus, renvoyée
      à l'expéditeur et affichée dans le journal des serveurs).

Après une modification, relancez les serveurs : ./serveurs.sh (dans imunes/, sur votre poste).

Votre travail : vérifier, avec le DNS, que le nom annoncé correspond bien à l'adresse.

Aide (voir outils.py) :
  outils.dns_a("mta.alice.test")   ->  ["129.88.46.30"]     (adresses d'un nom)
  outils.dns_ptr("129.88.46.30")   ->  ["mta.alice.test"]   (nom d'une adresse, zone inverse)
  "129.88.46.30" in ["129.88.46.30"] ->  True
"""

import outils

ACTIF = True        # False : cette partie est ignorée


def verifier_connexion(ip, nom_annonce):
    # TODO : demander au DNS les adresses de nom_annonce, et refuser si ip n'en fait pas partie.
    #        Exemple de refus : return "vous dites être " + nom_annonce + ", mais ..."

    return None
