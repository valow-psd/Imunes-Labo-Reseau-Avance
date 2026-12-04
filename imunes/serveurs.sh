#!/bin/sh
# (Re)lance les serveurs de mail, chacun sur son nœud. À lancer en root, sur votre poste, après
# start.sh, ou après une modification d'un serveur (labo/*.py) ou d'un fichier de thèmes.
#
#   ./serveurs.sh                 relance tous les serveurs
#   ./serveurs.sh bob_mta         relance seulement celui du nœud bob_mta
#   ./serveurs.sh bob_mta.py      (on peut aussi donner le nom du programme, ou plusieurs noms)
#
# Sur chaque nœud, le programme tourne en arrière-plan ; ce qu'il affiche (son journal) va dans
# /var/5MMRAS/serveur.log du nœud. Pour tout suivre en direct : ./journal.sh

cd "$(dirname "$0")" || exit 1

#          nœud IMUNES : programme (dans /tmp/5MMRAS/labo)
SERVEURS="alice_msa:alice_msa.py
          alice_mta:alice_mta.py
          bob_mta:bob_mta.py
          bob_mda:bob_mda.py
          thirdservice_host_1:relais.py
          thirdservice_host_2:campagnes.py
          thirdservice_host_4:annuaire.py
          malory_host:annuaire_pirate.py"

BLEU=$(printf '\033[1;94m'); NORMAL=$(printf '\033[0m')

# Les serveurs demandés (tous, si aucun nom n'est donné)
choisis=""
if [ $# -eq 0 ]; then
  choisis=$SERVEURS
else
  for nom in "$@"; do
    trouve=""
    for ligne in $SERVEURS; do
      case "$nom" in "${ligne%%:*}"|"${ligne#*:}") trouve=$ligne ;; esac
    done
    if [ -z "$trouve" ]; then
      echo "✗ serveur inconnu : $nom"
      echo "  noms possibles : alice_msa alice_mta bob_mta bob_mda thirdservice_host_1 thirdservice_host_2 thirdservice_host_4 malory_host"
      exit 1
    fi
    choisis="$choisis $trouve"
  done
fi

# 1. On (re)lance chaque serveur
for ligne in $choisis; do
  noeud=${ligne%%:*}
  programme=${ligne#*:}
  himage "$noeud" sh -c "
    [ -f /var/5MMRAS/serveur.pid ] && kill \$(cat /var/5MMRAS/serveur.pid) 2>/dev/null && sleep 1
    mkdir -p /var/5MMRAS
    PYTHON=\$(command -v python3 || command -v python3.11)
    cd /tmp/5MMRAS/labo && nohup \$PYTHON $programme > /var/5MMRAS/serveur.log 2>&1 &
    echo \$! > /var/5MMRAS/serveur.pid" < /dev/null
done

# 2. On vérifie, une seconde plus tard, qu'il tourne toujours : une erreur dans le code
#    (faute de frappe, mauvaise indentation…) l'arrête dès le démarrage.
sleep 2
erreurs=0
for ligne in $choisis; do
  noeud=${ligne%%:*}
  programme=${ligne#*:}
  if himage "$noeud" sh -c 'kill -0 $(cat /var/5MMRAS/serveur.pid) 2>/dev/null' < /dev/null; then
    echo "✓ $programme lancé sur $noeud"
  else
    erreurs=1
    echo "${BLEU}✗ $programme ne démarre pas sur $noeud : erreur dans le code. Son journal :"
    himage "$noeud" tail -n 15 /var/5MMRAS/serveur.log < /dev/null | sed 's/^/    /'
    printf '%s' "$NORMAL"
  fi
done
[ $erreurs -eq 1 ] && echo "${BLEU}Corrigez le fichier et la ligne indiqués (File \"…\", line …), puis relancez ce serveur.${NORMAL}"
echo "Pour suivre ce que font les serveurs : ./journal.sh"
