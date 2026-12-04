#!/bin/sh
# Diagnostic du DNS du bac à sable. À lancer en root, sur le poste, après ./start.sh :
#   ./diagnostic_dns.sh
# Tout est aussi écrit dans imunes/diagnostic_dns.txt : ramenez ce fichier.
# Ce script ne modifie rien, sauf à l'étape 6 : si named ne tourne pas sur le résolveur, il le
# lance 5 secondes au premier plan pour afficher son erreur, puis l'arrête.

cd "$(dirname "$0")" || exit 1

t() { printf '\n----- %s\n' "$*"; }
c() { printf '$ %s\n' "$*"; "$@" < /dev/null 2>&1; echo "(code de retour : $?)"; }

diagnostic() {
  echo "### diagnostic_dns.sh — $(date) — $(uname -sr)"

  t "1. Les nœuds IMUNES (jails) existent-ils ?"
  jls host.hostname | sort | tr '\n' ' '; echo

  t "2. Le dossier du projet est-il monté dans les nœuds ?"
  c himage dns_resolver ls /tmp/5MMRAS/imunes/dns/resolveur
  c himage dns_resolver ls -la /var/5MMRAS/dns

  t "3. named est-il installé et lancé dans chaque nœud DNS ?"
  c himage dns_resolver sh -c 'command -v named; command -v dig'
  for n in dns_resolver a_root-server_net a_gtld-servers_net bob_nameserver alice_nameserver thirdservice_nameserver; do
    printf '%-26s ' "$n"; himage "$n" sh -c 'ps -ax -o pid,command | grep "[n]amed" || echo "AUCUN named"' < /dev/null
  done

  t "4. Le résolveur écoute-t-il sur le port 53 ?"
  c himage dns_resolver sockstat -4l
  c himage dns_resolver ifconfig eth0

  t "5. Réseau : alice_client atteint-il 8.8.8.8 ?"
  c himage alice_client ping -c 2 -t 3 8.8.8.8
  c himage alice_client netstat -rn -f inet

  t "6. Le résolveur répond-il à lui-même ?"
  c himage dns_resolver dig +time=2 +tries=1 @127.0.0.1 mta.bob.test
  c himage dns_resolver dig +time=2 +tries=1 @8.8.8.8 mta.bob.test
  if ! himage dns_resolver sh -c 'ps -ax | grep -q "[n]amed"' < /dev/null; then
    t "6 bis. named ne tourne pas : on le lance 5 s au premier plan pour voir son erreur"
    c himage dns_resolver named-checkconf -z /var/5MMRAS/dns/named.conf
    c himage dns_resolver timeout 5 named -g -u bind -c /var/5MMRAS/dns/named.conf
  fi

  t "7. Les serveurs faisant autorité répondent-ils (sans passer par le résolveur) ?"
  c himage dns_resolver dig +short +time=2 +tries=1 +norec @198.41.0.4 . SOA
  c himage dns_resolver dig +short +time=2 +tries=1 +norec @192.5.6.30 test. SOA
  c himage dns_resolver dig +short +time=2 +tries=1 +norec @195.83.24.123 mta.bob.test A
  c himage alice_client dig +short +time=2 +tries=1 +norec @195.83.24.123 mta.bob.test A

  t "8. Ce que voit alice_client"
  c himage alice_client cat /etc/resolv.conf
  c himage alice_client dig +time=2 +tries=1 mta.bob.test
}

diagnostic 2>&1 | tee diagnostic_dns.txt
echo
echo "→ Résultat enregistré dans imunes/diagnostic_dns.txt"
