"""Tests du protocole LVN hors IMUNES (sur n'importe quel poste avec Python 3).

    python3 tests/test_lvn_local.py

Le DNS et l'envoi de mail sont simulés ; l'annuaire et le faux annuaire tournent pour de vrai,
en TCP sur 127.0.0.1. Rien n'est écrit dans labo/ : tout va dans un dossier temporaire.
"""

import contextlib
import io
import json
import os
import re
import sys
import tempfile

TMP = tempfile.mkdtemp(prefix="lvn-test-")
PORT, PORT_PIRATE = 17070, 17170
os.environ.update(LABO_DONNEES=os.path.join(TMP, "donnees"), LVN_CLES=os.path.join(TMP, "cles"),
                  LVN_ANNUAIRES=os.path.join(TMP, "lvn_annuaires.json"),
                  ANNUAIRE_PUBLIE=os.path.join(TMP, "annuaire_publie.json"),
                  ANNUAIRE_CONFIG=os.path.join(TMP, "annuaire_config.json"),
                  PIRATE_CIBLE="127.0.0.1")
os.environ.pop("LVN_ANNUAIRE", None)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "labo"))

import outils                     # noqa: E402
import lvn                        # noqa: E402
import rsa_jouet                  # noqa: E402

# --- Simulations : DNS et courrier ----------------------------------------------------
ZONE_TXT = {}
BOITE = []                        # mails envoyés par l'annuaire (codes de confirmation)
outils.dns_txt = lambda nom: ZONE_TXT.get(nom, [])
outils.dns_a = lambda nom: []     # l'annuaire est trouvé par son IP de la liste de confiance
outils.dns_mx = lambda d: ["mta." + d]
outils.envoyer_au_serveur = lambda serveur, de, a, message, **k: BOITE.append((a, message))

import annuaire                   # noqa: E402
import annuaire_pirate            # noqa: E402
from themes import bout_en_bout   # noqa: E402

annuaire_pirate.VRAI_ANNUAIRE = ("127.0.0.1", PORT)

ok = 0


def etape(titre):
    print("\n=== %s" % titre)


def verifie(condition, texte):
    global ok
    if not condition:
        raise SystemExit("✗ ÉCHEC : " + texte)
    ok += 1
    print("  ✓ " + texte)


def silence(f, *a):
    sortie = io.StringIO()
    with contextlib.redirect_stdout(sortie), contextlib.redirect_stderr(sortie):
        try:
            r = f(*a)
        except SystemExit as e:
            r = e
    return r, sortie.getvalue()


def mail(corps="Mon mot de passe est hunter2", a="bob@bob.test"):
    return ("From: alice@alice.test\nTo: %s\nSubject: Confidentiel\n"
            "Content-Type: text/plain; charset=utf-8\n\n%s\n" % (a, corps))


def envoyer(mode, a="bob@bob.test", **env):
    os.environ["LVN_MODE"] = mode
    for k in ("LVN_ANNUAIRE", "LVN_STRICT", "LVN_CLE_RETOUR"):
        os.environ.pop(k, None)
    os.environ.update(env)
    return silence(bout_en_bout.chiffrer_le_message, mail(a=a), a)


def lire(message, moi="bob@bob.test", mode="annuaire"):
    os.environ["LVN_MODE"] = mode
    return bout_en_bout.dechiffrer_le_message(message, moi)


def code_recu(adresse):
    a, m = [x for x in BOITE if x[0] == adresse][-1]
    return re.search(r"Demande : (\S+)", m).group(1), re.search(r"Code LVN : (\d+)", m).group(1)


# --- Préparation ------------------------------------------------------------------------
for nom in ("annuaire.thirdservices.test", "bob@bob.test", "malory@malory.test", "bob-nouvelle",
            "alice@alice.test"):
    lvn.nouvelle_cle(nom)
cle_annuaire = lvn.charger_cle("annuaire.thirdservices.test")
etat = {"version": 1, "annuaires": [{"nom": "annuaire.test.local", "ip": "127.0.0.1", "port": PORT,
                                     "cle": lvn.publique_texte(cle_annuaire)}]}
for f in (os.environ["LVN_ANNUAIRES"], os.environ["ANNUAIRE_PUBLIE"]):
    json.dump(etat, open(f, "w"))
json.dump({"exiger_dns": False}, open(os.environ["ANNUAIRE_CONFIG"], "w"))
import threading               # noqa: E402
serveur = annuaire.lancer(cle_annuaire, "127.0.0.1", PORT)
threading.Thread(target=serveur.serve_forever, daemon=True).start()
for i, c in enumerate((annuaire_pirate.forger, annuaire_pirate.espionner, annuaire_pirate.modifier)):
    annuaire_pirate.servir(PORT_PIRATE + i, c)
pub_bob = lvn.publique_texte(lvn.charger_cle("bob@bob.test"))
pub_malory = lvn.publique_texte(lvn.charger_cle("malory@malory.test"))

# --- Avant : sans mécanisme, puis solution naïve ---------------------------------------------
etape("T0 sans mécanisme (LVN_MODE=aucun)")
m, _ = envoyer("aucun")
verifie("hunter2" in m and "X-LVN" not in m, "le mail part en clair : le serveur de bob peut le lire")

etape("T1 solution naïve : clé de bob en TXT dans sa zone")
ZONE_TXT["bob._lvn.bob.test"] = ["v=LVN1; k=rsa; p=" + pub_bob]
m, _ = envoyer("dns")
verifie("hunter2" not in m and "X-LVN:" in m, "le mail stocké est chiffré")
verifie("hunter2" in lire(m) and "déchiffré" in lire(m), "bob le lit en clair")

etape("T2 attaque sur la solution naïve : l'admin de la zone de bob met la clé de Malory")
ZONE_TXT["bob._lvn.bob.test"] = ["v=LVN1; k=rsa; p=" + pub_malory]
m, _ = envoyer("dns")
blob = lvn.extraire_bloc(outils.corps(m))[1]
verifie(b"hunter2" in rsa_jouet.dechiffrer(lvn.charger_cle("malory@malory.test"), blob),
        "FAILLE : Malory déchiffre le mail stocké")
verifie("ÉCHEC" in lire(m), "bob ne peut même plus le lire")

# --- Notre mécanisme -------------------------------------------------------------------------
etape("T3 annuaire : bob pas encore enregistré")
m, sortie = envoyer("annuaire")
verifie("hunter2" in m and "X-LVN" not in m, "destinataire inconnu : le mail part en clair (cas 5.2)")

etape("T4 P4 : enregistrement de la clé de bob (code par mail)")
r, s = silence(lvn.main, ["enregistrer", "bob@bob.test"])
verifie(r == 0 and "EN_ATTENTE" not in s and "demande n°" in s, "demande acceptée, code envoyé")
demande, code = code_recu("bob@bob.test")
r, s = silence(lvn.main, ["confirmer", "bob@bob.test", demande, code, ""])
verifie(r == 0 and "enregistrée" in s, "bob confirme avec le code reçu (nom de clé vide toléré) : clé enregistrée")

etape("T5 P4 : Malory tente d'enregistrer SA clé pour bob@bob.test")
r, s = silence(lvn.main, ["enregistrer", "bob@bob.test", "malory@malory.test"])
verifie(r == 0, "la demande part, mais le code est envoyé à bob, pas à Malory")
demande_m, code_m = code_recu("bob@bob.test")
for essai in range(3):
    r, s = silence(lvn.main, ["confirmer", "bob@bob.test", demande_m, "%08d" % essai, "malory@malory.test"])
    verifie(r == 1 and "code faux" in s, "code deviné n°%d refusé" % (essai + 1))
r, s = silence(lvn.main, ["confirmer", "bob@bob.test", demande_m, code_m, "malory@malory.test"])
verifie(r == 1 and "inconnue" in s, "après 3 essais la demande est annulée, même avec le bon code")
r, s = silence(lvn.main, ["confirmer", "bob@bob.test", demande, code, "malory@malory.test"])
verifie(r == 1, "rejouer l'ancienne confirmation de bob est refusé")

etape("T6 annuaire : alice chiffre pour bob ; l'attaque DNS n'a plus d'effet")
m, sortie = envoyer("annuaire")
verifie("hunter2" not in m and lvn.empreinte(pub_bob) in m, "chiffré avec la VRAIE clé de bob")
verifie("hunter2" in lire(m), "bob le lit")
blob = lvn.extraire_bloc(outils.corps(m))[1]
try:
    rsa_jouet.dechiffrer(lvn.charger_cle("malory@malory.test"), blob)
    verifie(False, "Malory ne doit pas pouvoir déchiffrer")
except ValueError:
    verifie(True, "Malory (qui contrôle toujours le TXT) ne peut pas déchiffrer")

etape("T6 bis clé de retour : personnelle ou jetable (les deux sont permises)")
m, s = envoyer("annuaire")
verifie("hunter2" not in m and "clé personnelle de alice@alice.test" in s, "par défaut : clé personnelle d'alice")
m, s = envoyer("annuaire", LVN_CLE_RETOUR="jetable")
verifie("hunter2" not in m and "clé jetable (demandée)" in s, "LVN_CLE_RETOUR=jetable : clé jetable")
os.rename(lvn.fichier_cle("alice@alice.test"), lvn.fichier_cle("alice-de-cote"))
m, s = envoyer("annuaire")
verifie("hunter2" not in m and "pas de clé personnelle" in s, "alice sans clé : repli sur une clé jetable")
os.rename(lvn.fichier_cle("alice-de-cote"), lvn.fichier_cle("alice@alice.test"))
r, s = silence(lvn.main, ["chercher", "bob@bob.test", "alice@alice.test"])
verifie(r == 0 and "TROUVE" in s and "personnelle" in s, "lvn.py chercher avec la clé d'alice")

etape("T7 attaques réseau sur l'annuaire (faux annuaire de Malory)")
r, s = envoyer("annuaire", LVN_ANNUAIRE="127.0.0.1:%d" % PORT_PIRATE)
verifie(isinstance(r, SystemExit) and "ANNULÉ" in str(r), "réponse forgée : envoi annulé")
m, s = envoyer("annuaire", LVN_ANNUAIRE="127.0.0.1:%d" % (PORT_PIRATE + 1))
verifie("hunter2" not in m and "X-LVN:" in m, "relais espion : ça marche, il n'a rien pu lire")
r, s = envoyer("annuaire", LVN_ANNUAIRE="127.0.0.1:%d" % (PORT_PIRATE + 2))
verifie(isinstance(r, SystemExit) and "ANNULÉ" in str(r), "réponse modifiée : envoi annulé")

etape("T8 annuaire injoignable")
m, s = envoyer("annuaire", LVN_ANNUAIRE="127.0.0.1:1")
verifie("hunter2" in m and "EN CLAIR" in s, "par défaut : envoi en clair avec avertissement")
r, s = envoyer("annuaire", LVN_ANNUAIRE="127.0.0.1:1", LVN_STRICT="1")
verifie(isinstance(r, SystemExit), "LVN_STRICT=1 : envoi refusé")

etape("T9 message modifié en route / pied de page ajouté par un relais")
m, _ = envoyer("annuaire")
lignes = m.split("\n")
i = lignes.index(lvn.DEBUT) + 2
lignes[i] = ("A" if lignes[i][0] != "A" else "B") + lignes[i][1:]
verifie("ÉCHEC" in lire("\n".join(lignes)), "un caractère changé : bob est averti (intégrité)")
m2 = outils.remplacer_corps(m, outils.corps(m) + "\n\n-- \nAnalysé par relais : aucun virus.")
l2 = lire(m2)
verifie("hunter2" in l2 and "NON protégé" in l2, "pied de page ajouté : déchiffré, ajout signalé à part")

etape("T10 les 4 cas de compatibilité (C5)")
m, _ = envoyer("annuaire")
verifie("hunter2" in lire(m, mode="annuaire"), "5.1 les deux connaissent : chiffré puis déchiffré")
m, _ = envoyer("annuaire", a="carol@bob.test")
verifie("hunter2" in m and "hunter2" in lire(m, "carol@bob.test", mode="aucun"),
        "5.2 seul l'émetteur : destinataire absent de l'annuaire, mail en clair, lu")
m, _ = envoyer("aucun")
verifie("hunter2" in lire(m, mode="annuaire") and "X-LVN" not in lire(m), "5.3 seul le récepteur : en clair, lu")
m, _ = envoyer("aucun")
verifie("hunter2" in lire(m, mode="aucun"), "5.4 aucun des deux : en clair, lu")
m, _ = envoyer("annuaire")
verifie(lvn.DEBUT in lire(m, mode="aucun"), "cas limite : bob relit avec un vieux logiciel : bloc chiffré visible")

etape("T11 P6 : l'annuaire publie une nouvelle liste d'annuaires")
nouvel = dict(etat, version=2)
nouvel["annuaires"] = etat["annuaires"] + [{"nom": "annuaire2.test.local", "ip": "127.0.0.2", "port": PORT,
                                             "cle": pub_malory, "revoque": True}]
json.dump(nouvel, open(os.environ["ANNUAIRE_PUBLIE"], "w"))
r, s = silence(lvn.main, ["chercher", "bob@bob.test"])
verifie("version 1 -> 2" in s, "le client reçoit la mise à jour (version 2)")
verifie(lvn.charger_annuaires()["version"] == 2, "elle est enregistrée localement")
json.dump(etat, open(os.environ["ANNUAIRE_PUBLIE"], "w"))
r, s = silence(lvn.main, ["chercher", "bob@bob.test"])
verifie(lvn.charger_annuaires()["version"] == 2 and "mise à jour des annuaires" not in s, "retour à la version 1 refusé (anti-rejeu)")

etape("T12 P4 avec exiger_dns : il faut aussi un TXT de défi dans la zone de bob")
json.dump({"exiger_dns": True}, open(os.environ["ANNUAIRE_CONFIG"], "w"))
r, s = silence(lvn.main, ["enregistrer", "bob@bob.test", "bob-nouvelle"])
demande, code = code_recu("bob@bob.test")
verifie("_lvn-defi" in s, "l'annuaire demande un TXT bob._lvn-defi.bob.test")
r, s = silence(lvn.main, ["confirmer", "bob@bob.test", demande, code, "bob-nouvelle"])
verifie(r == 1 and "défi DNS" in s, "code seul (mail intercepté) : refusé")
r, s = silence(lvn.main, ["enregistrer", "bob@bob.test", "bob-nouvelle"])
demande, code = code_recu("bob@bob.test")
ZONE_TXT["bob._lvn-defi.bob.test"] = [demande]
r, s = silence(lvn.main, ["confirmer", "bob@bob.test", demande, code, "bob-nouvelle"])
verifie(r == 0, "code + TXT : nouvelle clé de bob enregistrée (changement de clé)")
verifie(lvn.chercher_cle("bob@bob.test") == lvn.publique_texte(lvn.charger_cle("bob-nouvelle")),
        "l'annuaire renvoie désormais la nouvelle clé")

etape("T13 modification d'un fichier de zone (lvn.py zone-txt / zone-valeur)")
zone = os.path.join(TMP, "db.test")
open(zone, "w").write("@ IN SOA ns. h. ( 7 3600 600 86400 60 )\n")
lvn.modifier_zone(zone, "bob._lvn", pub_bob)
lvn.modifier_zone(zone, "bob._lvn", pub_malory)
z = open(zone).read()
verifie(" 9 3600" in z and z.count("LVN bob._lvn (début)") == 1, "zone modifiée deux fois, série 7 -> 9, un seul bloc")
lvn.modifier_zone(zone, "bob._lvn", None)
verifie("LVN" not in open(zone).read(), "clé retirée")
r, s = silence(lvn.main, ["zone-valeur", zone, "bob._lvn-defi", "abc"])
verifie('bob._lvn-defi IN TXT "abc"' in open(zone).read(), "défi DNS publié")
m, _ = envoyer("annuaire")
eml = os.path.join(TMP, "x.eml")
open(eml, "wb").write(outils.en_octets(m))
r, s = silence(lvn.main, ["alterer", eml])
verifie("ÉCHEC" in lire(outils.en_texte(open(eml, "rb").read())), "lvn.py alterer : modification détectée")

print("\n✓ %d vérifications réussies" % ok)
