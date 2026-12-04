"""Page d'état du bac à sable : tous les serveurs (mail et DNS) répondent-ils ?

Lancée par etat.sh (et par start.sh) sur le nœud thirdservice_host_3, nommé
etat.thirdservices.test (35.233.41.36), port 8080. Pour la voir, dans IMUNES : clic droit sur
alice_client, puis Web Browser, et l'adresse http://etat.thirdservices.test:8080
(ou http://35.233.41.36:8080 si le DNS ne répond plus).

Elle tourne sur un nœud qui n'a pas d'autre rôle : ses connexions de vérification viennent donc
d'une adresse à part (35.233.41.36), qu'on reconnaît dans une capture tcpdump ou Wireshark. Elle ne
vérifie qu'à l'ouverture et quand on clique sur « Vérifier maintenant » ; l'actualisation
automatique (toutes les 5 secondes) se demande avec http://etat.thirdservices.test:8080/?auto=1.

À chaque affichage, la page interroge chaque serveur, directement par son adresse :
  - serveur de mail : se connecte au port, attend le message d'accueil « 220 », puis raccroche
    sans rien dire (le serveur ne note rien dans son journal) ;
  - serveur DNS : lui demande le SOA de sa zone (numéro de série), et si la zone est signée ;
  - résolveur 8.8.8.8 : lui demande l'adresse de chaque serveur de mail, et le MX de bob.test.
"""

import concurrent.futures
import html
import os
import socket
import socketserver
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ICI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ICI, "..", "labo", "lib"))     # dnspython, livré avec le TP

import dns.exception    # noqa: E402
import dns.flags        # noqa: E402
import dns.message      # noqa: E402
import dns.query        # noqa: E402
import dns.rcode        # noqa: E402
import dns.rdatatype    # noqa: E402

PORT = 8080
RESOLVEUR = "8.8.8.8"
DELAI = 1.5             # secondes d'attente au plus, pour chaque question
ACTUALISATION = 5       # avec ?auto=1, la page se recharge toute seule toutes les 5 secondes
ICI_NOM, ICI_ADRESSE = "etat.thirdservices.test", "35.233.41.36"     # là où tourne la page

#               nom DNS                        adresse          port  nœud IMUNES            rôle
SERVEURS_MAIL = [
    ("msa.alice.test",               "129.88.46.14",  587, "alice_msa",           "serveur d'envoi d'alice"),
    ("mta.alice.test",               "129.88.46.30",  25,  "alice_mta",           "livre le courrier d'alice"),
    ("mta.bob.test",                 "195.83.24.87",  25,  "bob_mta",             "reçoit le courrier de bob (MX)"),
    ("mda.bob.test",                 "195.83.24.178", 25,  "bob_mda",             "range le courrier dans les boîtes de bob"),
    ("relais.thirdservices.test",    "35.233.41.8",   25,  "thirdservice_host_1", "service de filtrage"),
    ("campagnes.thirdservices.test", "35.233.41.7",   587, "thirdservice_host_2", "prestataire d'envoi"),
]

#               nom DNS                  adresse          zone                   nœud IMUNES                dossier de imunes/dns
SERVEURS_DNS = [
    ("a.root-servers.net",    "198.41.0.4",    ".",                   "a_root-server_net",       "root"),
    ("a.gtld-servers.net",    "192.5.6.30",    "test.",               "a_gtld-servers_net",      "gtld"),
    ("ns.alice.test",         "129.88.46.53",  "alice.test.",         "alice_nameserver",        "alice"),
    ("ns.bob.test",           "195.83.24.123", "bob.test.",           "bob_nameserver",          "bob"),
    ("ns.thirdservices.test", "35.233.41.203", "thirdservices.test.", "thirdservice_nameserver", "thirdservices"),
    ("ns.malory.test",        "6.6.66.6",      "malory.test.",        "malory_host",             "malory"),
]

OK, ATTENTION, PANNE = "ok", "attention", "panne"


# --- Les vérifications ----------------------------------------------------------------------

def verifier_mail(adresse, port):
    """Le serveur de mail répond-il « 220 » ? Renvoie (état, texte)."""
    try:
        s = socket.create_connection((adresse, port), timeout=DELAI)
    except ConnectionRefusedError:
        return PANNE, "arrêté : aucun programme n'écoute sur ce port"
    except OSError:
        return PANNE, "injoignable"
    try:
        s.settimeout(DELAI)
        accueil = s.recv(512).decode("utf-8", "replace").strip()
    except socket.timeout:
        return ATTENTION, "bloqué : accepte la connexion mais ne répond pas"
    except OSError:
        return PANNE, "a coupé la connexion"
    finally:
        s.close()
    if accueil.startswith("220"):
        return OK, "répond"
    return ATTENTION, "réponse inattendue : " + accueil[:60]


def question(serveur, nom, type_, recursif):
    q = dns.message.make_query(nom, type_, want_dnssec=True)
    if not recursif:
        q.flags &= ~dns.flags.RD
    return dns.query.udp(q, serveur, timeout=DELAI)


def verifier_zone(adresse, zone):
    """Le serveur DNS sert-il sa zone ? Renvoie (état, texte, numéro de série, signée)."""
    try:
        r = question(adresse, zone, "SOA", recursif=False)
    except dns.exception.Timeout:
        return PANNE, "ne répond pas", None, False
    except OSError:
        return PANNE, "injoignable", None, False
    soa = [rr for rrset in r.answer if rrset.rdtype == dns.rdatatype.SOA for rr in rrset]
    if r.rcode() != dns.rcode.NOERROR or not (r.flags & dns.flags.AA) or not soa:
        return (ATTENTION, "répond, mais ne sert pas la zone (%s) : erreur dans le fichier de zone ?"
                % dns.rcode.to_text(r.rcode()), None, False)
    signee = any(rrset.rdtype == dns.rdatatype.RRSIG for rrset in r.answer)
    return OK, "répond", soa[0].serial, signee


def zone_validee(zone):
    """Le résolveur valide-t-il la zone (flag ad) ?"""
    try:
        r = question(RESOLVEUR, zone, "SOA", recursif=True)
        return bool(r.flags & dns.flags.AD)
    except (dns.exception.Timeout, OSError):
        return False


def verifier_resolveur():
    try:
        r = question(RESOLVEUR, ".", "SOA", recursif=True)
    except dns.exception.Timeout:
        return PANNE, "ne répond pas"
    except OSError:
        return PANNE, "injoignable"
    if r.rcode() != dns.rcode.NOERROR:
        return ATTENTION, "répond, mais en erreur (%s)" % dns.rcode.to_text(r.rcode())
    return OK, "répond" + (", et valide les signatures (DNSSEC)" if r.flags & dns.flags.AD else "")


def resoudre(nom, attendue):
    """Ce que le résolveur donne pour le nom. Renvoie (état, texte)."""
    try:
        r = question(RESOLVEUR, nom + ".", "A", recursif=True)
    except (dns.exception.Timeout, OSError):
        return PANNE, "le résolveur ne répond pas"
    if r.rcode() == dns.rcode.NXDOMAIN:
        return PANNE, "nom inconnu"
    if r.rcode() != dns.rcode.NOERROR:
        return PANNE, "erreur %s (zone cassée, ou signature invalide ?)" % dns.rcode.to_text(r.rcode())
    adresses = [rr.address for rrset in r.answer if rrset.rdtype == dns.rdatatype.A for rr in rrset]
    if not adresses:
        return PANNE, "pas d'adresse pour ce nom"
    if attendue not in adresses:
        return ATTENTION, "%s (le serveur est en %s)" % (", ".join(adresses), attendue)
    return OK, ", ".join(adresses)


def mx_de_bob():
    try:
        r = question(RESOLVEUR, "bob.test.", "MX", recursif=True)
    except (dns.exception.Timeout, OSError):
        return PANNE, "le résolveur ne répond pas"
    mx = sorted((rr.preference, rr.exchange.to_text().rstrip("."))
                for rrset in r.answer if rrset.rdtype == dns.rdatatype.MX for rr in rrset)
    if not mx:
        return PANNE, "aucun MX : personne ne peut écrire à bob"
    return OK, ", ".join(nom for _, nom in mx)


def tout_verifier():
    """Toutes les questions en même temps : la page s'affiche en moins de 2 secondes."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        mail = [(s, ex.submit(verifier_mail, s[1], s[2]), ex.submit(resoudre, s[0], s[1]))
                for s in SERVEURS_MAIL]
        zones = [(s, ex.submit(verifier_zone, s[1], s[2]), ex.submit(zone_validee, s[2]))
                 for s in SERVEURS_DNS]
        resolveur = ex.submit(verifier_resolveur)
        mx = ex.submit(mx_de_bob)
        return ([(s, a.result(), b.result()) for s, a, b in mail],
                [(s, a.result(), b.result()) for s, a, b in zones],
                resolveur.result(), mx.result())


# --- La page --------------------------------------------------------------------------------

STYLE = """
:root { --bg:#f6f7f9; --surface:#fff; --border:#dde1e6; --fg:#1d2025; --muted:#5f6670;
  --ok:#1a7f37; --ok-bg:#e6f4ea; --warn:#9a6700; --warn-bg:#fff4d6; --bad:#c62828; --bad-bg:#fde8e8; }
@media (prefers-color-scheme: dark) { :root { --bg:#16181c; --surface:#1f2228; --border:#33373f;
  --fg:#e6e7ea; --muted:#9aa0a8; --ok:#5fd27a; --ok-bg:#183222; --warn:#f0c04a; --warn-bg:#352c12;
  --bad:#ff7b72; --bad-bg:#3a1a1a; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg); font:15px/1.5 system-ui, sans-serif; }
main { max-width:1080px; margin:0 auto; padding:20px 16px 40px; }
h1 { font-size:22px; margin:0 0 4px; }
h2 { font-size:16px; margin:28px 0 8px; }
.sous { color:var(--muted); margin:0 0 16px; font-size:13px; }
.bilan { padding:12px 16px; border-radius:10px; font-weight:600; border:1px solid; }
.bilan.ok { color:var(--ok); background:var(--ok-bg); border-color:var(--ok); }
.bilan.attention { color:var(--warn); background:var(--warn-bg); border-color:var(--warn); }
.bilan.panne { color:var(--bad); background:var(--bad-bg); border-color:var(--bad); }
.cadre { overflow-x:auto; background:var(--surface); border:1px solid var(--border); border-radius:10px; }
table { border-collapse:collapse; width:100%; font-size:14px; }
th, td { text-align:left; padding:8px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
tr:last-child td { border-bottom:0; }
th { font-size:12px; color:var(--muted); font-weight:600; text-transform:uppercase; letter-spacing:.03em; white-space:nowrap; }
.nom { font-weight:600; }
.mono { font-family:ui-monospace, Menlo, Consolas, monospace; font-size:13px; }
.role { color:var(--muted); font-size:13px; }
.etat { display:inline-block; padding:1px 8px; border-radius:8px; font-weight:600; font-size:13px; }
.etat.ok { color:var(--ok); background:var(--ok-bg); }
.etat.attention { color:var(--warn); background:var(--warn-bg); }
.etat.panne { color:var(--bad); background:var(--bad-bg); }
.conseil { margin-top:4px; font-size:13px; }
.conseil code { font-family:ui-monospace, Menlo, Consolas, monospace; background:var(--bg); padding:0 4px; border-radius:4px; }
.legende { color:var(--muted); font-size:13px; margin-top:20px; }
.actions { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin:0 0 16px; font-size:13px; color:var(--muted); }
.actions a { display:inline-block; padding:5px 12px; border-radius:8px; border:1px solid var(--border); background:var(--surface); color:var(--fg); text-decoration:none; font-weight:600; }
.actions a.principal { border-color:var(--ok); }
.legende .ok { color:var(--ok); } .legende .attention { color:var(--warn); } .legende .panne { color:var(--bad); }
.i { width:1em; height:1em; vertical-align:-0.15em; }
"""

# Icônes en SVG dans la page : le navigateur d'un nœud n'a pas forcément de police pour ✓ ⚠ ✗
_SVG = ('<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">%s</svg>')
SYMBOLE = {
    OK: _SVG % '<path d="M20 6 9 17l-5-5"/>',
    ATTENTION: _SVG % ('<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>'
                       '<path d="M12 9v4M12 17h.01"/>'),
    PANNE: _SVG % '<path d="M18 6 6 18M6 6l12 12"/>',
}


def badge(etat, texte):
    return '<span class="etat %s">%s %s</span>' % (etat, SYMBOLE[etat], html.escape(texte))


def conseil(texte):
    return '<div class="conseil">%s</div>' % texte


def page(auto=False):
    mail, zones, resolveur, mx = tout_verifier()
    pires = []
    lignes_mail = []
    for (nom, adresse, port, noeud, role), (etat, texte), (etat_dns, texte_dns) in mail:
        pires += [etat, etat_dns]
        aide = ""
        if etat == PANNE:
            aide = conseil("Sur votre poste, dans <code>imunes/</code> : <code>./serveurs.sh %s</code>. "
                           "S'il ne démarre pas, l'erreur s'affiche en bleu." % noeud)
        elif etat == ATTENTION:
            aide = conseil("Il traite peut-être un autre mail, ou votre code est bloqué : regardez "
                           "<code>./journal.sh</code>, et relancez-le avec <code>./serveurs.sh %s</code>." % noeud)
        if etat_dns != OK:
            dossier = nom.split(".")[-2]
            aide += conseil("Vérifiez le nom <b>%s</b> dans la zone %s.test, puis "
                            "<code>./recharger_dns.sh %s</code>." % (nom.split(".")[0], dossier, dossier))
        lignes_mail.append(
            "<tr><td><div class='nom mono'>%s</div><div class='role'>%s</div></td>"
            "<td class='mono'>%s</td><td class='mono'>%d</td><td>%s%s</td><td class='mono'>%s</td></tr>"
            % (nom, html.escape(role), noeud, port, badge(etat, texte), aide, badge(etat_dns, texte_dns)))

    etat_mx, texte_mx = mx
    pires.append(etat_mx)

    lignes_dns = []
    for (nom, adresse, zone, noeud, dossier), (etat, texte, serie, signee), validee in zones:
        pires.append(etat)
        aide = ""
        if etat != OK:
            aide = conseil("Sur votre poste, dans <code>imunes/</code> : <code>./recharger_dns.sh %s</code> "
                           "(il affiche l'erreur s'il y en a une)." % dossier)
        if etat != OK:
            dnssec = "<span class='role'>inconnu</span>"
        elif not signee:
            dnssec = "<span class='role'>non signée</span>"
        elif validee:
            dnssec = badge(OK, "validée")
        else:
            dnssec = badge(ATTENTION, "signée, non validée") + conseil(
                "Le DS est-il publié dans la zone parente ?")
        lignes_dns.append(
            "<tr><td class='nom mono'>%s</td><td class='mono'>%s</td><td class='mono'>%s</td>"
            "<td>%s%s</td><td class='mono'>%s</td><td>%s</td></tr>"
            % (nom, noeud, zone, badge(etat, texte), aide, serie if serie is not None else "", dnssec))

    etat_res, texte_res = resolveur
    pires.append(etat_res)
    aide_res = "" if etat_res == OK else conseil(
        "Sur votre poste, dans <code>imunes/</code> : <code>./recharger_dns.sh resolveur</code>.")
    lignes_dns.append(
        "<tr><td class='nom mono'>résolveur 8.8.8.8</td><td class='mono'>dns_resolver</td>"
        "<td class='role'>toutes (récursif)</td><td>%s%s</td><td></td><td></td></tr>"
        % (badge(etat_res, texte_res), aide_res))

    problemes = sum(1 for e in pires if e != OK)
    if problemes == 0:
        bilan = '<div class="bilan ok">%s Tout fonctionne : tous les serveurs répondent.</div>' % SYMBOLE[OK]
    else:
        classe = PANNE if PANNE in pires else ATTENTION
        bilan = ('<div class="bilan %s">%s %d point%s à regarder ci-dessous.</div>'
                 % (classe, SYMBOLE[classe], problemes, "s" if problemes > 1 else ""))

    if auto:
        rafraichir = '<meta http-equiv="refresh" content="%d;url=/?auto=1">' % ACTUALISATION
        actions = ('<a class="principal" href="/">Arrêter l\'actualisation automatique</a>'
                   ' La page se vérifie toute seule toutes les %d secondes.' % ACTUALISATION)
    else:
        rafraichir = ""
        actions = ('<a class="principal" href="/">Vérifier maintenant</a>'
                   '<a href="/?auto=1">Actualiser toutes les %d secondes</a>'
                   ' Évitez l\'actualisation automatique pendant une capture.' % ACTUALISATION)
    return """<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
%s
<title>État du bac à sable</title><style>%s</style></head>
<body><main>
<h1>État du bac à sable</h1>
<p class="sous">Vérifié à %s depuis %s (%s).</p>
<p class="actions">%s</p>
%s
<h2>Serveurs de mail</h2>
<div class="cadre"><table>
<tr><th>Serveur</th><th>Nœud IMUNES</th><th>Port</th><th>État</th><th>Adresse donnée par le DNS</th></tr>
%s
</table></div>
<p class="sous" style="margin-top:8px">MX de bob.test, d'après le DNS : %s</p>
<h2>Serveurs DNS</h2>
<div class="cadre"><table>
<tr><th>Serveur</th><th>Nœud IMUNES</th><th>Zone</th><th>État</th><th>Série</th><th>DNSSEC</th></tr>
%s
</table></div>
<p class="legende"><span class="ok">%s</span> tout va bien &nbsp;·&nbsp; <span class="attention">%s</span> répond, mais quelque chose cloche &nbsp;·&nbsp; <span class="panne">%s</span> ne répond pas.
Cette page ne fait que vérifier : elle ne modifie rien. Chaque vérification ouvre une connexion vers chaque serveur :
dans une capture (tcpdump, Wireshark), les connexions venant de %s sont les siennes.</p>
</main></body></html>""" % (rafraichir, STYLE, time.strftime("%H:%M:%S"), ICI_NOM, ICI_ADRESSE, actions, bilan,
                            "\n".join(lignes_mail), badge(etat_mx, texte_mx), "\n".join(lignes_dns),
                            SYMBOLE[OK], SYMBOLE[ATTENTION], SYMBOLE[PANNE], ICI_ADRESSE)


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        chemin, _, requete = self.path.partition("?")
        if chemin not in ("/", "/index.html"):
            self.send_error(404)
            return
        corps = page(auto=("auto=1" in requete)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(corps)

    def log_message(self, *args):
        pass                                    # pas de ligne à chaque affichage


class ServeurDoublePile(ThreadingHTTPServer):
    """Écoute en IPv6 et en IPv4 (localhost peut désigner l'un ou l'autre)."""
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", PORT


if __name__ == "__main__":
    try:
        serveur = ServeurDoublePile(("::", PORT), Page)
    except OSError:
        serveur = ThreadingHTTPServer(("0.0.0.0", PORT), Page)
    print("Page d'état : http://%s:%d (sur thirdservice_host_3)" % (ICI_NOM, PORT), flush=True)
    serveur.serve_forever()
