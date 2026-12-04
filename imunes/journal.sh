#!/bin/sh
# Affiche en direct le journal de tous les serveurs de mail (Ctrl-C pour quitter).
# À lancer en root, sur votre poste. Chaque ligne commence par le nom du serveur.

NOEUDS="alice_msa alice_mta bob_mta bob_mda thirdservice_host_1 thirdservice_host_2 thirdservice_host_4 malory_host"

fichiers=""
for noeud in $NOEUDS; do
  c=$(jls host.hostname path | awk -v n="$noeud" '$1 == n { print $2; exit }')
  [ -n "$c" ] && fichiers="$fichiers $c/var/5MMRAS/serveur.log"
done
[ -n "$fichiers" ] || { echo "✗ aucun nœud trouvé : l'expérience est-elle lancée ?"; exit 1; }
# Les erreurs dans le code (✗ erreur…, Traceback, File "…", line …, SyntaxError…) sont
# affichées en bleu vif, jusqu'à la ligne normale suivante (qui commence par « [ »).
tail -q -n 20 -F $fichiers | awk '
  BEGIN { bleu = "\033[1;94m"; normal = "\033[0m" }
  /✗|Traceback|^  File "|^[A-Za-z]*(Error|Exception)/ { err = 1 }
  /^\[/ && !/✗/ { err = 0 }
  { if (err) print bleu $0 normal; else print; fflush() }'
