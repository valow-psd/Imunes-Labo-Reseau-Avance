#!/bin/sh
''''true; for p in python3 python3.13 python3.12 python3.11; do command -v $p >/dev/null 2>&1 && exec $p "$0" "$@"; done; echo "Python 3 introuvable"; exit 1 #'''
# (Les deux lignes ci-dessus lancent ce fichier avec Python 3 : ne pas y toucher.)

"""Envoyer un mail, comme le ferait un logiciel de messagerie (un MUA).

Envoi normal, depuis le poste d'alice (alice_client) : le mail est soumis au serveur d'envoi
indiqué par --via (port 587, avec mot de passe), qui se charge ensuite de le livrer.

    ./envoyer_mail.py --de alice@alice.test --a bob@bob.test --sujet "Bonjour" --corps "Salut"
                      --via msa.alice.test

    --via SERVEUR[:PORT]  le serveur d'envoi (port 587 par défaut)
    --incomplet           message sans en-têtes Date ni Message-ID
    --mot-de-passe MDP    le mot de passe, pour s'identifier auprès du serveur d'envoi (partie B) ;
                          sans mot de passe, envoyer_mail.py ne s'identifie pas
    --compte ADRESSE      le compte avec lequel s'identifier (par défaut, l'adresse de --de)

Envoi par Malory, depuis son poste (malory_client) : elle ne passe par aucun serveur d'envoi. Elle se
connecte directement au serveur de réception (MX) du destinataire, port 25.

    ./envoyer_mail.py --malory --de alice@alice.test --a bob@bob.test --sujet "..." --corps "..."

    --helo NOM            le nom sous lequel Malory se présente (par défaut, mta.<domaine de --de>)
"""

import argparse
import email.utils
import os
import sys

import outils
from themes import bout_en_bout, identification


def lire_les_options():
    p = argparse.ArgumentParser(description="Envoyer un mail dans le bac à sable.")
    p.add_argument("--de", required=True, help="adresse de l'expéditeur")
    p.add_argument("--a", required=True, help="adresse du destinataire")
    p.add_argument("--sujet", default="(sans sujet)")
    p.add_argument("--corps", default="")
    p.add_argument("--via", help="serveur d'envoi, ex. msa.alice.test ou msa.alice.test:587")
    p.add_argument("--incomplet", action="store_true", help="sans en-têtes Date ni Message-ID")
    p.add_argument("--mot-de-passe", default="", help="pour s'identifier auprès du serveur d'envoi")
    p.add_argument("--compte", help="compte avec lequel s'identifier (par défaut, --de)")
    p.add_argument("--malory", action="store_true", help="envoyer comme Malory, directement au MX")
    p.add_argument("--helo", help="(avec --malory) nom sous lequel se présenter")
    return p.parse_args()


def ecrire_le_message(options):
    """Le texte du mail : des en-têtes, une ligne vide, le corps."""
    message = "From: %s\nTo: %s\nSubject: %s\n" % (options.de, options.a, options.sujet)
    if not options.incomplet:
        message += "Date: %s\n" % email.utils.formatdate(localtime=True)
        message += "Message-ID: %s\n" % email.utils.make_msgid(domain=outils.domaine_de(options.de))
        message += "Content-Type: text/plain; charset=utf-8\n"
    return message + "\n" + options.corps + "\n"


def envoi_normal(options, message):
    # 1. À quel serveur d'envoi soumettre le mail ?
    if not options.via:
        sys.exit("✗ Je ne sais pas à quel serveur envoyer le mail de %s.\n"
                 "  Indiquez-le avec --via (par exemple --via msa.%s)."
                 % (options.de, outils.domaine_de(options.de)))
    serveur, _, port = options.via.partition(":")
    port = int(port) if port else 587

    # 2. Chiffrement de bout en bout, ici, sur le poste de l'expéditeur (partie E)
    if bout_en_bout.ACTIF:
        message = bout_en_bout.chiffrer_le_message(message, options.a)

    # 3. La ligne d'identification, si la partie B est active : seulement si on a donné un mot
    #    de passe, et auprès d'un serveur d'envoi (port 587). Les autres serveurs (le prestataire,
    #    un serveur de réception) ne connaissent pas votre commande, et la refuseraient.
    ligne = None
    if identification.ACTIF and options.mot_de_passe and port == 587:
        compte = options.compte or options.de
        ligne = identification.ligne_d_identification(compte, options.mot_de_passe)

    # 4. Soumission au serveur d'envoi
    return outils.envoyer_au_serveur(serveur, options.de, options.a, message,
                                     mon_nom="poste." + outils.domaine_de(options.de),
                                     port=port, identification=ligne)


def envoi_malory(options, message):
    # Malory cherche elle-même le MX du destinataire, et lui parle directement, port 25.
    domaine = outils.domaine_de(options.a)
    mx = outils.dns_mx(domaine)
    if not mx:
        sys.exit("✗ pas de MX pour %s" % domaine)
    nom_annonce = options.helo or "mta." + outils.domaine_de(options.de)
    print("Malory se présente comme « %s » au MX de %s (%s)" % (nom_annonce, domaine, mx[0]))
    # (LABO_SOURCE ne sert qu'aux tests de l'enseignant, hors IMUNES : ignorez-le.)
    return outils.envoyer_au_serveur(mx[0], options.de, options.a, message, mon_nom="poste.malory.test",
                                     nom_annonce=nom_annonce, mon_adresse=os.environ.get("LABO_SOURCE"))


def main():
    options = lire_les_options()
    message = ecrire_le_message(options)
    if options.malory:
        erreur = envoi_malory(options, message)
    else:
        erreur = envoi_normal(options, message)
    if erreur:
        sys.exit("✗ refusé : " + erreur)
    print("✓ Mail accepté")


if __name__ == "__main__":
    main()
