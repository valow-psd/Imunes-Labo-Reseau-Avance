#!/bin/sh
''''true; for p in python3 python3.13 python3.12 python3.11; do command -v $p >/dev/null 2>&1 && exec $p "$0" "$@"; done; echo "Python 3 introuvable"; exit 1 #'''
# (Les deux lignes ci-dessus lancent ce fichier avec Python 3 : ne pas y toucher.)

"""Lire une boîte aux lettres, comme le ferait un logiciel de messagerie (un MUA).

À lancer sur le poste de bob (bob_client) :

    ./lire_boite.py bob@bob.test         liste les messages de la boîte
    ./lire_boite.py bob@bob.test 3       affiche le message n°3 en entier, en-têtes compris
    ./lire_boite.py bob@bob.test dernier affiche le dernier message reçu

Les messages sont de simples fichiers, rangés par mda.bob.test dans /var/5MMRAS/boites/ :
start.sh rend ce dossier de bob_mda visible sur le poste de bob.
"""

import os
import sys

import outils
from themes import bout_en_bout


def lire_le_fichier(chemin):
    with open(chemin, "rb") as fichier:
        return outils.en_texte(fichier.read())


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("usage : ./lire_boite.py ADRESSE [NUMÉRO ou dernier]")
    adresse = sys.argv[1]
    boite = os.path.join(outils.DONNEES, "boites", outils.domaine_de(adresse), outils.utilisateur_de(adresse))
    fichiers = sorted(os.listdir(boite)) if os.path.isdir(boite) else []
    if not fichiers:
        print("La boîte de %s est vide." % adresse)
        return

    if len(sys.argv) == 2:                          # la liste des messages
        print("Boîte de %s :" % adresse)
        for nom in fichiers:
            message = lire_le_fichier(os.path.join(boite, nom))
            print("  n°%-3d de %-28s %s" % (int(nom[:3]), outils.entete(message, "From"),
                                            outils.entete(message, "Subject")))
        print("Pour lire un message : %s %s NUMÉRO (ou dernier)" % (sys.argv[0], adresse))
        return

    if sys.argv[2] == "dernier":
        chemin = os.path.join(boite, fichiers[-1])
    elif sys.argv[2].isdigit():
        chemin = os.path.join(boite, "%03d.eml" % int(sys.argv[2]))
    else:
        sys.exit("Donnez un numéro de message, ou dernier.")
    if not os.path.exists(chemin):
        sys.exit("Pas de message n°%s dans la boîte de %s." % (sys.argv[2], adresse))
    message = lire_le_fichier(chemin)
    if bout_en_bout.ACTIF:                          # partie E : déchiffrement, ici, chez bob
        message = bout_en_bout.dechiffrer_le_message(message, adresse)
    print(message)


if __name__ == "__main__":
    main()
