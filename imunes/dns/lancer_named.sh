#!/bin/sh
# Lancé DANS un nœud DNS (par start.sh et recharger_dns.sh) : (re)démarre named avec la
# configuration du dossier /tmp/5MMRAS/imunes/dns/<dossier>.
#
# /tmp/5MMRAS est monté en lecture seule : la configuration est recopiée dans
# /var/5MMRAS/dns, où named peut écrire (zones signées, état des clés).
#
#   sh /tmp/5MMRAS/imunes/dns/lancer_named.sh alice

SRC=/tmp/5MMRAS/imunes/dns/$1
DST=/var/5MMRAS/dns
[ -n "$1" ] && [ -d "$SRC" ] || { echo "✗ dossier DNS introuvable : $SRC"; exit 1; }

# Arrêter le named qui tourne déjà, s'il y en a un
if [ -f $DST/named.pid ]; then
  kill "$(cat $DST/named.pid)" 2>/dev/null && sleep 1
fi

mkdir -p $DST
cp -R $SRC/ $DST/
chown -R bind:bind $DST

if ! named-checkconf -z $DST/named.conf > /dev/null; then
  echo "✗ erreur dans la configuration DNS ($1) :"
  named-checkconf -z $DST/named.conf | grep -v 'loaded serial'
  exit 1
fi
named -u bind -c $DST/named.conf && echo "✓ DNS $1 démarré"
