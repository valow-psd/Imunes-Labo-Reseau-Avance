#!/bin/sh
# (Re)lance la page d'état du bac à sable, sur le nœud thirdservice_host_3, nommé
# etat.thirdservices.test (35.233.41.36). À lancer en root, sur votre poste (start.sh le fait déjà).
# Pour la voir, dans IMUNES : clic droit sur alice_client, puis Web Browser, et l'adresse
# http://etat.thirdservices.test:8080 (ou http://35.233.41.36:8080 si le DNS ne répond plus).
#
# La page tourne sur un nœud sans autre rôle : dans une capture (tcpdump, Wireshark), ses
# connexions de vérification viennent de 35.233.41.36, et ne se mélangent pas aux vrais mails.

cd "$(dirname "$0")" || exit 1

# Une ancienne version de la page tournait sur alice_client : on l'arrête si elle est encore là.
himage alice_client sh -c '[ -f /var/5MMRAS/etat.pid ] && kill $(cat /var/5MMRAS/etat.pid) 2>/dev/null; rm -f /var/5MMRAS/etat.pid' < /dev/null

himage thirdservice_host_3 sh -c '
  [ -f /var/5MMRAS/etat.pid ] && kill $(cat /var/5MMRAS/etat.pid) 2>/dev/null && sleep 1
  mkdir -p /var/5MMRAS
  PYTHON=$(command -v python3 || command -v python3.11)
  nohup $PYTHON /tmp/5MMRAS/imunes/etat.py > /var/5MMRAS/etat.log 2>&1 &
  echo $! > /var/5MMRAS/etat.pid' < /dev/null
echo "✓ Page d'état : http://etat.thirdservices.test:8080 (dans IMUNES : clic droit sur alice_client, Web Browser)"
