"""Partie E : chiffrer de bout en bout. Protocole LVN (groupe Brunner, Guillermo, Munch).

Les fonctions de cette partie, appelées sur les postes des utilisateurs, pas sur les serveurs :

  chiffrer_le_message(message, destinataire)
      appelée par envoyer_mail.py, sur le poste de l'expéditeur, juste avant l'envoi.

  dechiffrer_le_message(message, moi)
      appelée par lire_boite.py, sur le poste du destinataire, juste avant l'affichage.

Le mode se choisit avec la variable d'environnement LVN_MODE, sans toucher au code :

  LVN_MODE=annuaire  (par défaut) notre mécanisme : clé demandée à l'annuaire de confiance (P1-P3)
  LVN_MODE=dns       la solution naïve (l'« avant ») : clé lue dans un TXT de la zone du destinataire
  LVN_MODE=aucun     un logiciel de messagerie qui ne connaît pas LVN (tests de compatibilité, C5)

Règles de l'expéditeur (mode annuaire) :
  - clé trouvée          -> corps chiffré (RSA-OAEP + HMAC), en-tête X-LVN ajouté ;
  - destinataire inconnu -> envoi en clair (il ne connaît pas LVN) ;
  - annuaire injoignable -> envoi en clair avec avertissement, ou refus si LVN_STRICT=1 ;
  - réponse non authentique (défi faux, réponse modifiée) -> REFUS d'envoyer : attaque probable.

Clé de retour de la requête à l'annuaire (LVN_CLE_RETOUR) : la clé personnelle de l'expéditeur
si elle existe (par défaut), ou une clé jetable (LVN_CLE_RETOUR=jetable). Les deux sont permises.
"""

import os
import sys

import lvn
import outils
import rsa_jouet

ACTIF = True        # False : cette partie est ignorée


def _mode():
    return os.environ.get("LVN_MODE", "annuaire").lower()


def _note(texte):
    print("[LVN] %s" % texte, file=sys.stderr, flush=True)


def chiffrer_le_message(message, destinataire):
    mode = _mode()
    if mode == "aucun":
        return message

    if mode == "dns":
        cle = lvn.cle_dans_le_dns(destinataire)
        source = "DNS (%s)" % lvn.nom_dns(destinataire)
    else:
        try:
            cle = lvn.chercher_cle(destinataire, outils.entete(message, "From"))
        except lvn.ReponseInvalide as e:
            sys.exit("✗ [LVN] envoi ANNULÉ : réponse d'annuaire non authentique (%s)" % e)
        except lvn.AnnuaireInjoignable as e:
            if os.environ.get("LVN_STRICT") == "1":
                sys.exit("✗ [LVN] envoi annulé : annuaire injoignable et LVN_STRICT=1 (%s)" % e)
            _note("⚠ annuaire injoignable (%s) : le mail part EN CLAIR" % e)
            return message
        source = "annuaire"

    if cle is None:
        _note("pas de clé pour %s (%s) : le mail part en clair" % (destinataire, source))
        return message
    _note("clé de %s trouvée via %s, empreinte %s : corps chiffré" % (destinataire, source, lvn.empreinte(cle)))
    message = outils.remplacer_corps(message, lvn.chiffrer_corps(outils.corps(message), cle))
    return outils.ajouter_entete(message, lvn.ENTETE, lvn.valeur_entete(cle))


def dechiffrer_le_message(message, moi):
    if _mode() == "aucun":
        return message
    morceaux = lvn.extraire_bloc(outils.corps(message))
    if morceaux is None:
        if outils.entete(message, lvn.ENTETE) is not None:
            return outils.ajouter_entete(message, "X-LVN-Resultat",
                                         "ATTENTION en-tête X-LVN présent mais corps non chiffré")
        return message                                   # mail ordinaire, en clair
    avant, bloc, apres = morceaux
    if not lvn.cle_existe(moi):
        return outils.ajouter_entete(message, "X-LVN-Resultat", "chiffré, mais aucune clé privée pour " + moi)
    try:
        clair = rsa_jouet.dechiffrer(lvn.charger_cle(moi), bloc).decode("utf-8", "replace")
    except ValueError as e:
        return outils.ajouter_entete(message, "X-LVN-Resultat", "ÉCHEC du déchiffrement : %s" % e)
    corps = clair
    if avant or apres:
        # Du texte a été ajouté hors du bloc chiffré (pied de page d'un relais…) : il n'est pas
        # protégé, on le montre à part.
        corps += "\n\n[LVN] texte ajouté hors de la partie chiffrée (NON protégé) :\n" + "\n".join(
            t for t in (avant, apres) if t)
    message = outils.remplacer_corps(message, corps)
    return outils.ajouter_entete(message, "X-LVN-Resultat", "déchiffré avec la clé de %s, intégrité vérifiée" % moi)
