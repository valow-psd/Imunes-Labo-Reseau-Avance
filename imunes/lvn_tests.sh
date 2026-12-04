#!/bin/sh
# Tests du protocole LVN (thème E) dans le bac à sable. À lancer en root, sur le poste (pas dans
# un nœud), APRÈS Experiment -> Execute et ./start.sh :
#
#   ./lvn_tests.sh preparer     clés, liste de confiance, TXT naïf de bob, DNS, serveurs (1 fois)
#   ./lvn_tests.sh tout         prépare, puis joue T0 à T13 dans l'ordre
#   ./lvn_tests.sh T5           un seul test (les tests supposent que les précédents ont tourné)
#
# Tout ce qui s'affiche est aussi ajouté à imunes/lvn_resultats.txt : c'est la matière des
# sections 4 et 5 du bilan. Chaque commande est affichée (« $ ... ») avant sa sortie.

cd "$(dirname "$0")" || exit 1
LABO=/tmp/5MMRAS/labo                       # le dossier labo/, vu depuis les nœuds
BOITE=/var/5MMRAS/boites/bob.test/bob       # la boîte de bob, sur bob_mda (et bob_client)
ZONE_BOB=dns/bob/db.bob.test
RESULTATS=lvn_resultats.txt
CORPS="Mon mot de passe est hunter2"

titre() { printf '\n\n==================== %s ====================\n' "$*"; }
note()  { printf '>>> %s\n' "$*"; }
cmd()   { printf '\n$ %s\n' "$*"; "$@"; }

PY=$(command -v python3 || command -v python3.11)
XENV=""                                     # variables d'environnement en plus pour l'envoi

# Un mail d'alice : envoi MODE [destinataire] [sujet] [options d'envoyer_mail...]
envoi() {
  mode=$1; dest=${2:-bob@bob.test}; sujet=${3:-"Confidentiel ($1)"}
  if [ $# -ge 3 ]; then shift 3; else shift $#; fi
  cmd himage alice_client env LVN_MODE=$mode $XENV $LABO/envoyer_mail.py --de alice@alice.test \
      --mot-de-passe soleil --a "$dest" --sujet "$sujet" --corps "$CORPS" --via msa.alice.test "$@"
}

dernier() { himage bob_mda sh -c "ls ${1:-$BOITE} 2>/dev/null | tail -1"; }
stocke()  { f=$(dernier "$1"); if [ -n "$f" ]; then cmd himage bob_mda cat "${1:-$BOITE}/$f"
            else note "PROBLÈME : aucun mail dans ${1:-$BOITE}"; fi; }
# Le dernier mail stocké chez bob, déchiffré avec la clé de Malory
malory_dechiffre() { f=$(dernier); if [ -n "$f" ]; then
                       cmd himage bob_mda $LABO/lvn.py dechiffrer "$BOITE/$f" malory@malory.test
                     else note "PROBLÈME : aucun mail stocké à déchiffrer"; fi; }
lire_bob() { cmd himage bob_client env LVN_MODE=${1:-annuaire} $LABO/lire_boite.py ${2:-bob@bob.test} dernier; }
verdict() { if himage bob_mda sh -c "grep -q hunter2 $BOITE/\$(ls $BOITE | tail -1)"; then
              note "VERDICT : le mot de passe est LISIBLE dans la copie du serveur de bob"
            else note "VERDICT : la copie du serveur de bob ne contient PAS le mot de passe en clair"; fi; }

# --- DNS -------------------------------------------------------------------------------
# On ne passe pas par recharger_dns.sh : il ne laisse qu'une seconde à l'ancien named pour
# s'arrêter, et le nouveau peut alors ne pas réussir à écouter sur le port 53 (DNS muet,
# « timed out »). Ici, on attend que l'ancien soit vraiment arrêté.
relancer_dns() {        # relancer_dns DOSSIER (root gtld alice bob thirdservices malory resolveur)
  case "$1" in
    root) n=a_root-server_net ;; gtld) n=a_gtld-servers_net ;; alice) n=alice_nameserver ;;
    bob) n=bob_nameserver ;; thirdservices) n=thirdservice_nameserver ;; malory) n=malory_host ;;
    resolveur) n=dns_resolver ;;
  esac
  himage "$n" sh -c '
    p=$(cat /var/5MMRAS/dns/named.pid 2>/dev/null)
    [ -n "$p" ] && kill "$p" 2>/dev/null
    i=0; while [ -n "$p" ] && kill -0 "$p" 2>/dev/null && [ $i -lt 20 ]; do sleep 0.5; i=$((i+1)); done
    pkill -x named 2>/dev/null; sleep 1
    rm -f /var/5MMRAS/dns/named.pid' < /dev/null
  himage "$n" sh /tmp/5MMRAS/imunes/dns/lancer_named.sh "$1" < /dev/null
}

# La topologie d'origine déclarait le résolveur en 8.8.8.8/8 et le routeur en 8.8.8.1/24 :
# IMUNES ne lui donne alors pas de route par défaut, et il ne joint personne (DNS muet).
reparer_route_resolveur() {
  if ! himage dns_resolver netstat -rn -f inet < /dev/null | grep -q '^default'; then
    note "dns_resolver n'a pas de route par défaut : ajout de « default 8.8.8.1 »"
    himage dns_resolver route add default 8.8.8.1 < /dev/null
  fi
}

dns_repond() { [ "$(himage alice_client dig +short +time=2 +tries=1 mta.bob.test < /dev/null)" = "195.83.24.87" ]; }

# Vérifie que le résolveur répond ; sinon le relance proprement, puis abandonne s'il reste muet.
verifier_dns() {
  reparer_route_resolveur
  dns_repond && { note "DNS OK (mta.bob.test -> 195.83.24.87)"; return 0; }
  note "le résolveur 8.8.8.8 ne répond pas : on le relance proprement"
  relancer_dns resolveur; sleep 3
  dns_repond && { note "DNS OK après relance"; return 0; }
  note "PROBLÈME : le DNS ne répond toujours pas."
  note "Vérifiez : himage alice_client dig mta.bob.test ; sinon ./arret.sh, Terminate, Execute, ./start.sh"
  exit 1
}

# Après une modification de la zone de bob : relancer son serveur, puis attendre la fin du
# cache du résolveur (5 s, voir dns/resolveur/named.conf). Le résolveur n'est pas relancé.
# On relance aussi le résolveur : cela vide son cache. Sinon, un nom qui n'existait pas
# (ex. bob._lvn-defi, demandé par l'annuaire juste avant) peut rester « inexistant » : le
# résolveur valide DNSSEC et réutilise les enregistrements NSEC en cache (RFC 8198).
recharger_bob() { printf '\n$ (relance du DNS de bob et du résolveur, pour vider son cache)\n'
                  relancer_dns bob; relancer_dns resolveur; sleep 3; verifier_dns; }

# P4 : enregistre la clé CLE pour bob@bob.test depuis le nœud NOEUD, avec le code lu dans la boîte
# de bob (comme bob le ferait en lisant son mail). Affiche tout. Renvoie le code de confirmer.
# usage : enregistrer NOEUD CLE [voler]   (« voler » : Malory récupère le code dans la boîte)
enregistrer() {
  noeud=$1; cle=$2; DEMANDE=""; CODE=""
  printf '\n$ himage %s %s/lvn.py enregistrer bob@bob.test %s\n' "$noeud" "$LABO" "$cle"
  sortie=$(himage "$noeud" $LABO/lvn.py enregistrer bob@bob.test "$cle"); echo "$sortie"
  DEMANDE=$(echo "$sortie" | sed -n 's/.*confirmer [^ ]* \([a-z2-7]*\) CODE.*/\1/p')
  [ -n "$DEMANDE" ] || { note "pas de numéro de demande"; return 1; }
  note "le mail de l'annuaire, tel que stocké dans la boîte de bob :"
  stocke
  CODE=$(himage bob_mda sh -c "grep -rh -A1 'Demande : $DEMANDE' $BOITE" | sed -n 's/.*Code LVN : \([0-9]*\).*/\1/p' | head -1)
  note "code lu dans la boîte de bob : $CODE"
}
confirmer() { if [ -z "$DEMANDE" ]; then note "PROBLÈME : pas de numéro de demande, confirmation sautée"; return 1; fi
              if [ -n "$3" ]; then cmd himage "$1" $LABO/lvn.py confirmer bob@bob.test "$DEMANDE" "$2" "$3"
              else cmd himage "$1" $LABO/lvn.py confirmer bob@bob.test "$DEMANDE" "$2"; fi; }

config_annuaire() { printf '{"exiger_dns": %s}\n' "$1" > ../labo/annuaire_config.json; note "annuaire : exiger_dns=$1"; }

# --- Préparation ---------------------------------------------------------------------------
preparer() {
  titre "PRÉPARATION"
  [ -n "$(jls host.hostname | grep -x bob_mda)" ] || { echo "✗ l'expérience IMUNES n'est pas lancée"; exit 1; }
  for a in alice@alice.test bob@bob.test malory@malory.test; do
    [ -f ../labo/cles/$a.rsa ] || cmd ../labo/lvn.py nouvelle-cle $a
  done
  [ -f ../labo/cles/annuaire.thirdservices.test.rsa ] || cmd ../labo/lvn.py nouvelle-cle-annuaire
  config_annuaire false
  note "solution naïve : clé de bob publiée en TXT dans sa zone"
  cmd ../labo/lvn.py zone-txt $ZONE_BOB bob._lvn bob@bob.test
  cmd ../labo/lvn.py zone-valeur $ZONE_BOB bob._lvn-defi
  relancer_dns bob
  relancer_dns thirdservices
  relancer_dns resolveur
  sleep 3
  verifier_dns
  note "remise à zéro : clés enregistrées dans l'annuaire, mises à jour reçues par alice"
  himage thirdservice_host_4 rm -f /var/5MMRAS/annuaire/cles.json
  himage alice_client rm -rf /var/5MMRAS/lvn
  cmd ./serveurs.sh
  sleep 2
  cmd himage alice_client dig +short annuaire.thirdservices.test
  cmd himage alice_client $LABO/lvn.py cle-dns bob@bob.test
  cmd himage alice_client $LABO/lvn.py annuaires
}

# --- Les tests -------------------------------------------------------------------------------
T0() {
  titre "T0 · SANS MÉCANISME : la faille (V1)"
  envoi aucun
  stocke; verdict
  lire_bob aucun
}

T1() {
  titre "T1 · SOLUTION NAÏVE : clé de bob dans un TXT de sa zone"
  cmd himage alice_client dig +short TXT bob._lvn.bob.test
  envoi dns
  stocke; verdict
  lire_bob dns
}

T2() {
  titre "T2 · ATTAQUE SUR LA SOLUTION NAÏVE : l'administrateur de la zone de bob publie la clé de Malory"
  cmd ../labo/lvn.py zone-txt $ZONE_BOB bob._lvn malory@malory.test
  recharger_bob
  cmd himage alice_client $LABO/lvn.py cle-dns bob@bob.test
  envoi dns
  verdict
  note "Malory (ou l'admin du serveur de bob, de mèche avec elle) déchiffre la copie stockée :"
  malory_dechiffre
  note "et bob ne peut plus lire son propre mail :"
  lire_bob dns
  note "remise en place de la vraie clé de bob dans le DNS"
  cmd ../labo/lvn.py zone-txt $ZONE_BOB bob._lvn bob@bob.test
  recharger_bob
}

T3() {
  titre "T3 · ANNUAIRE : bob n'est pas encore enregistré (cas 5.2)"
  cmd himage alice_client $LABO/lvn.py chercher bob@bob.test
  envoi annuaire
  verdict
}

T4() {
  titre "T4 · P4 : bob enregistre sa clé (code envoyé par mail)"
  enregistrer bob_client bob@bob.test
  confirmer bob_client "$CODE"
  cmd himage alice_client $LABO/lvn.py chercher bob@bob.test
}

T5() {
  titre "T5 · NOTRE MÉCANISME : alice chiffre avec la clé donnée par l'annuaire"
  envoi annuaire
  stocke; verdict
  lire_bob annuaire
  note "même attaque qu'en T2 : l'admin de la zone de bob y met la clé de Malory"
  cmd ../labo/lvn.py zone-txt $ZONE_BOB bob._lvn malory@malory.test
  recharger_bob
  envoi annuaire "" "Confidentiel (annuaire, TXT piégé)"
  malory_dechiffre
  lire_bob annuaire
  cmd ../labo/lvn.py zone-txt $ZONE_BOB bob._lvn bob@bob.test
  recharger_bob
}

T6() {
  titre "T6 · P4 : Malory tente d'enregistrer SA clé au nom de bob"
  printf '\n$ himage malory_client %s/lvn.py enregistrer bob@bob.test malory@malory.test\n' "$LABO"
  sortie=$(himage malory_client $LABO/lvn.py enregistrer bob@bob.test malory@malory.test); echo "$sortie"
  DEMANDE=$(echo "$sortie" | sed -n 's/.*confirmer [^ ]* \([a-z2-7]*\) CODE.*/\1/p')
  note "Malory n'a pas reçu le code (il est parti chez bob) : elle devine"
  for c in 00000000 12345678 99999999 11111111; do confirmer malory_client $c malory@malory.test; done
  cmd himage alice_client $LABO/lvn.py chercher bob@bob.test
}

T7() {
  titre "T7 · ATTAQUES RÉSEAU SUR L'ANNUAIRE (faux annuaire de Malory, 6.6.66.6)"
  note "a) réponse forgée par Malory"
  XENV="LVN_ANNUAIRE=6.6.66.6:7070"; envoi annuaire "" "MITM forge"
  note "b) relais espion : il voit passer les échanges"
  XENV="LVN_ANNUAIRE=6.6.66.6:7071"; envoi annuaire "" "MITM espion"
  verdict
  note "c) relais qui modifie la réponse"
  XENV="LVN_ANNUAIRE=6.6.66.6:7072"; envoi annuaire "" "MITM modif"; XENV=""
  note "journal du faux annuaire :"
  cmd himage malory_host tail -n 12 /var/5MMRAS/serveur.log
}

T8() {
  titre "T8 · ANNUAIRE INJOIGNABLE"
  XENV="LVN_ANNUAIRE=35.233.41.36:7070"; envoi annuaire "" "annuaire injoignable"
  verdict
  XENV="LVN_ANNUAIRE=35.233.41.36:7070 LVN_STRICT=1"; envoi annuaire "" "annuaire injoignable strict"; XENV=""
}

T9() {
  titre "T9 · INTÉGRITÉ : mail modifié sur le serveur, pied de page d'un relais"
  envoi annuaire "" "sera abîmé"
  f=$(dernier); [ -n "$f" ] && cmd himage bob_mda $LABO/lvn.py alterer "$BOITE/$f"
  lire_bob annuaire
  note "envoi via le relais de filtrage, qui ajoute un pied de page au corps"
  envoi annuaire bob@bob.test "via relais" --via relais.thirdservices.test:25
  stocke
  lire_bob annuaire
}

T10() {
  titre "T10 · LES 4 CAS DE COMPATIBILITÉ (C5)"
  note "5.1 émetteur et récepteur connaissent LVN"
  envoi annuaire "" "cas 5.1"; verdict; lire_bob annuaire
  note "5.2 seul l'émetteur connaît LVN (carol n'a jamais enregistré de clé)"
  envoi annuaire carol@bob.test "cas 5.2"
  cmd himage bob_mda sh -c "cat $(dirname $BOITE)/carol/\$(ls $(dirname $BOITE)/carol | tail -1)"
  cmd himage bob_client env LVN_MODE=aucun $LABO/lire_boite.py carol@bob.test dernier
  note "5.3 seul le récepteur connaît LVN"
  envoi aucun "" "cas 5.3"; verdict; lire_bob annuaire
  note "5.4 aucun des deux"
  envoi aucun "" "cas 5.4"; verdict; lire_bob aucun
  note "cas limite : bob, enregistré, relit un mail chiffré avec un vieux logiciel"
  envoi annuaire "" "cas limite"; lire_bob aucun
}

T11() {
  titre "T11 · P6 : l'annuaire diffuse une nouvelle liste d'annuaires"
  cp ../labo/annuaire_publie.json ../labo/annuaire_publie.json.v1
  note "on ajoute un 2e annuaire (version 2) dans labo/annuaire_publie.json"
  $PY -c "
import json; f='../labo/annuaire_publie.json'; e=json.load(open(f)); a=dict(e['annuaires'][0])
a.update(nom='annuaire2.thirdservices.test', ip='35.233.41.8'); e['annuaires'].append(a); e['version']=2
json.dump(e, open(f,'w'), indent=2)"
  cmd himage alice_client $LABO/lvn.py annuaires
  cmd himage alice_client $LABO/lvn.py chercher bob@bob.test
  cmd himage alice_client $LABO/lvn.py annuaires
  note "retour arrière : l'annuaire republie la version 1 (rejeu d'un ancien état)"
  mv ../labo/annuaire_publie.json.v1 ../labo/annuaire_publie.json
  cmd himage alice_client $LABO/lvn.py chercher bob@bob.test
  cmd himage alice_client $LABO/lvn.py annuaires
  himage alice_client rm -rf /var/5MMRAS/lvn
}

T12() {
  titre "T12 · CE QUI RESTE OUVERT (V7) : qui lit la boîte de bob vole le code"
  config_annuaire false
  note "a) l'admin du serveur de boîtes de bob (bob_mda) lit le code destiné à bob et le donne à Malory"
  enregistrer malory_client malory@malory.test
  confirmer malory_client "$CODE" malory@malory.test
  envoi annuaire "" "après vol de clé"
  malory_dechiffre
  note "bob récupère son identité (nouvel enregistrement)"
  enregistrer bob_client bob@bob.test; confirmer bob_client "$CODE"
  note "b) même vol, mais l'annuaire exige aussi un TXT de défi dans la zone de bob"
  config_annuaire true
  enregistrer malory_client malory@malory.test
  confirmer malory_client "$CODE" malory@malory.test
  note "c) bob, lui, administre sa zone : il publie le défi et confirme"
  enregistrer bob_client bob@bob.test || return 1
  cmd ../labo/lvn.py zone-valeur $ZONE_BOB bob._lvn-defi "$DEMANDE"
  recharger_bob
  note "ce que voit l'annuaire dans le DNS (résolveur, puis serveur de bob directement) :"
  cmd himage thirdservice_host_4 dig +short TXT bob._lvn-defi.bob.test
  cmd himage thirdservice_host_4 dig +short +norec @195.83.24.123 TXT bob._lvn-defi.bob.test
  confirmer bob_client "$CODE"
  cmd ../labo/lvn.py zone-valeur $ZONE_BOB bob._lvn-defi
  recharger_bob
  config_annuaire false
}

T13() {
  titre "T13 · COÛT : délai et volume"
  note "requête à l'annuaire avec la clé personnelle d'alice, puis avec une clé jetable"
  cmd himage alice_client $LABO/lvn.py chercher bob@bob.test alice@alice.test
  cmd himage alice_client env LVN_CLE_RETOUR=jetable $LABO/lvn.py chercher bob@bob.test alice@alice.test
  note "envoi complet avec clé jetable (le journal [LVN] montre quelle clé de retour est utilisée)"
  XENV="LVN_CLE_RETOUR=jetable"; envoi annuaire "" "clé de retour jetable"; XENV=""
  for m in aucun annuaire; do
    note "durée d'un envoi complet, mode $m :"
    debut=$(date +%s)
    envoi $m "" "mesure $m" >/dev/null 2>&1
    f=$(dernier)
    note "$(( $(date +%s) - debut )) s ; taille stockée : $([ -n "$f" ] && himage bob_mda wc -c "$BOITE/$f" | awk '{print $1}') octets"
  done
}

TESTS="T0 T1 T2 T3 T4 T5 T6 T7 T8 T9 T10 T11 T12 T13"

principal() {
  echo "### lvn_tests.sh $* — $(date)"
  case "$1" in
    preparer) preparer ;;
    tout) preparer; for t in $TESTS; do $t; done ;;
    T*) verifier_dns; for t in "$@"; do $t; done ;;
    *) sed -n '2,11p' "$0"; exit 1 ;;
  esac
  titre "FIN"
  echo "Journal des serveurs : ./journal.sh — résultats ajoutés à imunes/$RESULTATS"
}

principal "$@" 2>&1 | tee -a $RESULTATS
