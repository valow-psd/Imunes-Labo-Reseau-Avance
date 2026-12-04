"""Partie C : signer un message

Les fonctions de cette partie :

  signer_le_message(message, mon_domaine)
      appelée par alice_msa.py (le serveur d'envoi d'alice, avec mon_domaine = "alice.test"),
      juste avant de transmettre le mail. Elle renvoie le message, modifié : par exemple avec
      un en-tête de plus qui contient la signature.

  verifier_le_message(message)
      appelée par bob_mta.py (le serveur de réception de bob), juste après DATA. Elle renvoie
      None pour accepter, ou un texte pour refuser (la raison du refus). Un mail sans
      signature est accepté : le bac à sable ne refuse pas les mails non signés.

Après une modification, relancez les serveurs : ./serveurs.sh (dans imunes/, sur votre poste).

Un message est un texte : des en-têtes, une ligne vide, puis le corps.

Votre travail :
  1. créer la paire de clés de alice.test (sur votre poste, depuis 5MMRAS-TP4/imunes/) :
         ../labo/outils.py nouvelle-cle-signature alice.test
  2. compléter signer_le_message() puis verifier_le_message().

Dans le bac à sable, tous les nœuds voient le dossier labo/ : le serveur de bob lit donc la clé
publique d'alice directement, avec outils.cle_publique("alice.test"). En vrai, le serveur de bob
n'a pas accès aux fichiers d'alice : où pourrait-on publier cette clé ?

Aide (voir outils.py) :
  outils.corps(message)                              le corps du message
  outils.entete(message, "Nom")                      valeur d'un en-tête, None s'il n'existe pas
  outils.ajouter_entete(message, "Nom", "valeur")    le message avec un en-tête de plus
  outils.cle_existe("alice.test")                    True si alice.test a une clé de signature
  outils.cle_publique("alice.test")                  la clé publique de alice.test (None si aucune)
  outils.signer(texte, "alice.test")                 signature du texte (clé privée de alice.test)
  outils.verifier_signature(texte, signature, cle)   True si la signature est bonne
  outils.domaine_de("alice@alice.test")              "alice.test"
  "d=alice.test; s=XXXX".split("; ")                 ["d=alice.test", "s=XXXX"]
"""

import outils

ACTIF = True        # False : cette partie est ignorée

NOM_ENTETE = "X-Signature"     # le nom de votre en-tête (vous pouvez le changer)


def signer_le_message(message, mon_domaine):
    if not outils.cle_existe(mon_domaine):
        return message           # ce domaine n'a pas (encore) de clé : on ne signe pas

    # TODO 1 : signer le corps du message avec la clé de mon_domaine.

    # TODO 2 : ajouter un en-tête NOM_ENTETE qui contient le domaine signataire et la signature,
    #          et renvoyer le nouveau message.

    return message


def verifier_le_message(message):
    valeur = outils.entete(message, NOM_ENTETE)

    if valeur is None:
        return None              # pas de signature : on accepte le mail tel quel

    # TODO 1 : retrouver dans l'en-tête le domaine signataire et la signature.

    # TODO 2 : lire la clé publique de ce domaine (outils.cle_publique) ; refuser s'il n'en a pas.

    # TODO 3 : vérifier la signature du corps ; refuser si elle est fausse.

    return None
