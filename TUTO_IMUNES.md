# Tuto : tester LVN dans IMUNES (PC FreeBSD de l'Ensimag)

Durée : ~20 minutes. Résultat : le fichier `imunes/lvn_resultats.txt`, qui contient toutes les preuves des sections 4 et 5 du bilan.

## 0. Avant de partir (sur le Mac)

Les tests hors IMUNES doivent passer :

```sh
python3 tests/test_lvn_local.py      # doit finir par « ✓ 44 vérifications réussies »
```

Copiez **tout le dossier du projet** sur le PC de l'école (clé USB, `scp`, git…), par exemple dans `~/Projet/`.
Il doit contenir au moins `imunes/` et `labo/` côte à côte. Le nom du dossier n'a pas d'importance.

> Ne copiez pas de clés depuis le Mac : `labo/cles/` doit être vide. Les clés sont créées sur le PC à l'étape 3.

## 1. Lancer la topologie

1. Ouvrir IMUNES avec `imunes/5MMRAS-TP4.imn`.
2. **Experiment → Execute**.

## 2. Démarrer le bac à sable (en root)

```sh
sudo sh                        # ou su -
cd ~/Projet/imunes
./start.sh
```

Lors de cette première fois, `start.sh` signale **deux erreurs normales** : `annuaire.py` et `annuaire_pirate.py` ne démarrent pas, car leurs clés n'existent pas encore. L'étape suivante règle ça.

### 2 bis. Vérifier que le DNS répond (indispensable)

```sh
himage alice_client dig +short mta.bob.test      # doit afficher 195.83.24.87
```

Si `timed out` s'affiche, essayez d'abord (cause trouvée le 4 décembre : le résolveur n'avait pas de route par défaut) :

```sh
himage dns_resolver route add default 8.8.8.1
himage alice_client dig +short mta.bob.test      # 195.83.24.87 ?
```

La topologie est corrigée (`8.8.8.8/24`), mais seulement pour une expérience relancée après rechargement du fichier `.imn`. `lvn_tests.sh` ajoute cette route lui-même si elle manque.

Si ça ne suffit pas, rien ne marchera : les mails ne partent pas (« nom inconnu dans le DNS »). Relancez le résolveur avec `./recharger_dns.sh resolveur`, attendez 5 s et réessayez. Si ça ne marche toujours pas : `./arret.sh`, Terminate, Execute, `./start.sh`.
Depuis le 4 décembre, `lvn_tests.sh` fait cette vérification lui-même et s'arrête si le DNS reste muet.

## 3. Préparer LVN (une seule fois par session)

```sh
./lvn_tests.sh preparer
```

Ce que ça fait :
- crée les clés RSA d'alice, de bob, de Malory et de l'annuaire dans `labo/cles/` ;
- crée la liste de confiance `labo/lvn_annuaires.json` ;
- publie la clé de bob en TXT dans `dns/bob/db.bob.test`, pour la solution naïve ;
- recharge les DNS et relance tous les serveurs.

À la fin, vous devez voir :
- `35.233.41.177` (réponse de `dig annuaire.thirdservices.test`) ;
- `bob._lvn.bob.test : clé xxxx:xxxx:xxxx:xxxx` ;
- la liste des annuaires (version 1).

Si `./serveurs.sh` affiche une erreur en bleu, notez-la : c'est un bug à corriger.

## 4. Lancer tous les tests

```sh
./lvn_tests.sh tout
```

Dans un **deuxième terminal** (root), suivez les serveurs en direct pendant les tests. C'est le bon moment pour faire des captures d'écran :

```sh
cd ~/Projet/imunes && ./journal.sh
```

On peut aussi relancer un seul test, par exemple `./lvn_tests.sh T7`. Attention : T5 à T13 supposent que T4 (l'enregistrement de bob) a déjà tourné.

## 5. Ce que vous devez observer

Vérifiez chaque ligne. Si un test ne donne pas le résultat attendu, notez son numéro et copiez sa sortie.

| Test | Ce qu'on fait | Résultat attendu |
|---|---|---|
| T0 | sans mécanisme | `VERDICT : … LISIBLE` : `hunter2` est en clair dans le `.eml` de `bob_mda` |
| T1 | solution naïve (clé dans le DNS) | `[LVN] clé … via DNS`, `.eml` chiffré (`-----BEGIN LVN MESSAGE-----`), bob lit `hunter2` |
| T2 | attaque : la zone de bob publie la clé de Malory | `✓ DÉCHIFFRÉ avec la clé de malory@malory.test` ; bob : `ÉCHEC du déchiffrement` |
| T3 | annuaire, bob pas enregistré | `statut : INCONNU`, `pas de clé … le mail part en clair` |
| T4 | bob enregistre sa clé (P4) | mail « [LVN] Code de confirmation » dans la boîte de bob, puis `✓ … enregistrée` ; `statut : TROUVE` |
| T5 | notre mécanisme | `.eml` chiffré, bob lit `hunter2`, `X-LVN-Resultat: déchiffré…` ; avec le TXT piégé : Malory `✗ impossible de déchiffrer` |
| T6 | Malory tente d'enregistrer sa clé pour bob | 3 × `code faux`, puis `demande inconnue ou expirée` ; `chercher` renvoie toujours la clé de bob |
| T7 | faux annuaire (forge / espion / modif) | a) `envoi ANNULÉ` · b) mail chiffré envoyé, journal de Malory : « rien de lisible » · c) `envoi ANNULÉ` |
| T8 | annuaire injoignable | `⚠ … le mail part EN CLAIR` puis, avec `LVN_STRICT=1`, `envoi annulé` |
| T9 | mail modifié / pied de page du relais | `ÉCHEC du déchiffrement : message modifié` ; via relais : `hunter2` lu + `[LVN] texte ajouté hors de la partie chiffrée` |
| T10 | 4 cas de compatibilité | 5.1 chiffré et lu ; 5.2, 5.3, 5.4 en clair et lus ; cas limite : bloc chiffré illisible avec un vieux logiciel |
| T11 | P6, nouvelle liste d'annuaires | `mise à jour … version 1 -> 2`, puis `annuaires` affiche 2 entrées ; le retour à la version 1 est ignoré |
| T12 | V7 : vol du code dans la boîte de bob | a) Malory **réussit** (`✓ … enregistrée`, puis `✓ DÉCHIFFRÉ`) ← verrou non levé ; b) avec `exiger_dns` : `défi DNS absent` ; c) bob réussit avec le TXT |
| T13 | coûts | `clé de retour : clé personnelle…` puis `clé jetable…` avec leurs durées ; durée d'envoi et taille du `.eml`, en clair et en chiffré |

## 6. Ramener les résultats

- `imunes/lvn_resultats.txt` : **à ramener absolument** (clé USB, mail…).
- Captures d'écran conseillées, pour le bilan et les diapositives :
  1. T0 et T5 côte à côte : le `.eml` en clair, puis le `.eml` chiffré (l'avant/après).
  2. T2 : Malory déchiffre (la faille de la solution naïve).
  3. T7 : le journal du faux annuaire, dans `./journal.sh`.
  4. T12 a) : la limite V7.

## 7. Arrêter proprement

```sh
./arret.sh
```

Puis **Experiment → Terminate** dans IMUNES.

> Les tests modifient `dns/bob/db.bob.test` (bloc `; --- LVN … ---`), `labo/annuaire_config.json` et `labo/annuaire_publie.json`, et les remettent dans leur état d'origine à la fin. Si un test est interrompu en plein milieu, relancez `./lvn_tests.sh preparer`.

## En cas de problème

| Symptôme | Cause probable / solution |
|---|---|
| `;; communications error to 8.8.8.8#53: timed out`, `nom inconnu dans le DNS` | Le résolveur ne répond pas (souvent : relancé trop vite, l'ancien `named` occupait encore le port 53). Voir §2 bis. |
| `✗ pas de clé pour l'annuaire` dans le journal | `./lvn_tests.sh preparer` n'a pas été lancé, ou l'a été hors de `imunes/`. |
| `annuaire injoignable` dès T3 | L'annuaire ne tourne pas : `himage thirdservice_host_4 cat /var/5MMRAS/serveur.log`. |
| `dig` ne renvoie rien après une modification de zone | `./recharger_dns.sh bob` affiche-t-il une erreur ? Attendre 5 s (cache du résolveur). |
| `Python 3 introuvable` sur le poste | Les commandes `../labo/lvn.py` tournent sur le PC lui-même : vérifiez `python3 --version` (sinon `python3.11`). |
| Le test s'arrête net | Copiez les 30 dernières lignes de `lvn_resultats.txt` et ramenez-les : on corrige ensemble. |

## Commandes à la main (pour une démo ou des captures)

```sh
# alice envoie, en choisissant le mode : annuaire (défaut), dns (naïf) ou aucun
himage alice_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/envoyer_mail.py --de alice@alice.test \
    --mot-de-passe soleil --a bob@bob.test --sujet "Confidentiel" --corps "Mon mot de passe est hunter2" \
    --via msa.alice.test
# bob lit
himage bob_client /tmp/5MMRAS/labo/lire_boite.py bob@bob.test dernier
# ce que le serveur de bob a gardé
himage bob_mda ls /var/5MMRAS/boites/bob.test/bob/
himage bob_mda cat /var/5MMRAS/boites/bob.test/bob/NNN.eml
# demander une clé à l'annuaire, voir la liste de confiance
himage alice_client /tmp/5MMRAS/labo/lvn.py chercher bob@bob.test
himage alice_client /tmp/5MMRAS/labo/lvn.py annuaires
# Malory tente de déchiffrer un mail stocké
himage bob_mda /tmp/5MMRAS/labo/lvn.py dechiffrer /var/5MMRAS/boites/bob.test/bob/NNN.eml malory@malory.test
```
