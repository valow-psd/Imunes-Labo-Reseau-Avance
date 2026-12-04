#!/bin/sh
# Relance un serveur DNS après une modification de ses zones, puis le résolveur
# (pour vider son cache). À lancer en root, sur votre poste :
#
#   ./recharger_dns.sh alice        (dossiers : root gtld alice bob thirdservices malory)
#   ./recharger_dns.sh resolveur    (relance seulement le résolveur 8.8.8.8)

case "$1" in
  root)          n=a_root-server_net ;;
  gtld)          n=a_gtld-servers_net ;;
  alice)         n=alice_nameserver ;;
  bob)           n=bob_nameserver ;;
  thirdservices) n=thirdservice_nameserver ;;
  malory)        n=malory_host ;;
  resolveur)     exec himage dns_resolver sh /tmp/5MMRAS/imunes/dns/lancer_named.sh resolveur ;;
  *) echo "usage : ./recharger_dns.sh root|gtld|alice|bob|thirdservices|malory|resolveur"; exit 1 ;;
esac

himage "$n" sh /tmp/5MMRAS/imunes/dns/lancer_named.sh "$1" || exit 1
himage dns_resolver sh /tmp/5MMRAS/imunes/dns/lancer_named.sh resolveur
