#!/bin/sh
# Démarre le bac à sable, à lancer en root sur votre poste (pas dans un nœud),
# depuis n'importe où, APRÈS Experiment -> Execute dans IMUNES :
#
#   1. monte le dossier du TP (5MMRAS-TP4), en lecture seule, sur /tmp/5MMRAS
#      dans chaque nœud : tous les nœuds voient les mêmes fichiers, et vos
#      modifications sur votre poste y apparaissent aussitôt ;
#   2. indique à chaque nœud son résolveur DNS (8.8.8.8), et fait démarrer les terminaux
#      ouverts dans un nœud directement dans /tmp/5MMRAS/labo ;
#   3. démarre les serveurs DNS ;
#   4. démarre les serveurs de mail (serveurs.sh) ;
#   5. rend les boîtes de bob (rangées sur bob_mda) visibles sur son poste (bob_client) ;
#   6. lance la page d'état (etat.sh), sur thirdservice_host_3 : http://etat.thirdservices.test:8080.
#
# Avant Experiment -> Terminate, lancez ./arret.sh.

cd "$(dirname "$0")" || exit 1
TP=$(cd .. && pwd)

NOEUDS="alice_client alice_msa alice_mta alice_nameserver
        bob_client bob_mta bob_mda bob_nameserver
        thirdservice_host_1 thirdservice_host_2 thirdservice_host_3 thirdservice_host_4
        thirdservice_nameserver malory_client malory_host
        a_root-server_net a_gtld-servers_net dns_resolver router1"

# nœud:dossier de imunes/dns/ (les serveurs faisant autorité d'abord, le résolveur à la fin)
DNS="a_root-server_net:root a_gtld-servers_net:gtld alice_nameserver:alice
     bob_nameserver:bob thirdservice_nameserver:thirdservices malory_host:malory
     dns_resolver:resolveur"

# Chemin, sur le poste, du système de fichiers d'un nœud (la jail qui porte son nom)
chemin() {
  jls host.hostname path | awk -v n="$1" '$1 == n { print $2; exit }'
}

echo "1. Montage de $TP sur /tmp/5MMRAS dans chaque nœud"
for n in $NOEUDS; do
  c=$(chemin "$n")
  [ -n "$c" ] || { echo "✗ nœud $n introuvable : l'expérience est-elle lancée (Experiment -> Execute) ?"; exit 1; }
  mkdir -p "$c/tmp/5MMRAS"
  if ! mount -p | awk '{ print $2 }' | grep -qx "$c/tmp/5MMRAS"; then
    mount -t nullfs -o ro "$TP" "$c/tmp/5MMRAS" || exit 1
  fi
done

# Ajoute une ligne à un fichier, si elle n'y est pas déjà
ajouter_ligne() {
  grep -qxF "$2" "$1" 2>/dev/null || echo "$2" >> "$1"
}

echo "2. Résolveur DNS de chaque nœud : 8.8.8.8, et terminaux ouverts dans /tmp/5MMRAS/labo"
for n in $NOEUDS; do
  himage "$n" sh -c 'echo "nameserver 8.8.8.8" > /etc/resolv.conf'
  # Un terminal ouvert dans le nœud (himage <nœud>, ou double-clic dans IMUNES) démarre
  # directement dans /tmp/5MMRAS/labo, quel que soit son shell (sh, csh ou bash).
  r=$(chemin "$n")/root
  mkdir -p "$r"
  for f in .profile .shrc .bashrc; do
    ajouter_ligne "$r/$f" 'case $- in *i*) cd /tmp/5MMRAS/labo ;; esac'
  done
  ajouter_ligne "$r/.cshrc" 'if ($?prompt) cd /tmp/5MMRAS/labo'
done

echo "3. Serveurs DNS"
for nd in $DNS; do
  himage "${nd%%:*}" sh /tmp/5MMRAS/imunes/dns/lancer_named.sh "${nd#*:}"
done

echo "4. Serveurs de mail"
./serveurs.sh

echo "5. Boîtes de bob : /var/5MMRAS/boites de bob_mda, visible sur bob_client"
mda=$(chemin bob_mda)/var/5MMRAS/boites
poste=$(chemin bob_client)/var/5MMRAS/boites
mkdir -p "$mda" "$poste"
if ! mount -p | awk '{ print $2 }' | grep -qx "$poste"; then
  mount -t nullfs -o ro "$mda" "$poste" || exit 1
fi

echo "6. Page d'état"
./etat.sh

echo "✓ Bac à sable prêt. Test : himage alice_client dig mta.bob.test"
