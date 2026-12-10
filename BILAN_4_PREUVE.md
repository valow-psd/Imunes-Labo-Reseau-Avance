# 4. La preuve dans le bac à sable (C4 · 6 points)

## Comment refaire nos tests

Tous les tests tournent dans le bac à sable IMUNES fourni (topologie `5MMRAS-TP4.imn`), sur un PC de l'Ensimag, en root, depuis le dossier `imunes/` :

```sh
./start.sh                 # lance la topologie et les DNS
./lvn_tests.sh preparer    # crée les clés, publie la clé de bob dans son DNS, lance les serveurs
./lvn_tests.sh tout        # T0 à T13 (ou un seul test : ./lvn_tests.sh T5)
./journal.sh               # ce que les serveurs ont fait (annuaire, faux annuaire, MTA, MDA…)
```

Chaque commande lancée est affichée avant sa sortie (lignes `$ …`). Tout est ajouté à `imunes/lvn_resultats.txt`. Les extraits ci-dessous viennent du passage complet du 4 décembre (09:39), et de `./lvn_tests.sh T12` (09:50) pour T12. Nous avons coupé les en-têtes `Received:` et les lignes de base64 du bloc chiffré, marqués `[…]`. `TUTO_IMUNES.md` donne le pas-à-pas complet.

**Ce qui tourne où :**

| Nœud | Rôle dans nos tests |
|---|---|
| `alice_client` | le poste d'alice : chiffre avant l'envoi (`labo/themes/bout_en_bout.py`) |
| `bob_client` | le poste de bob : déchiffre à la lecture, enregistre sa clé |
| `bob_mda` | le serveur de boîtes de bob : on y lit la copie stockée (`/var/5MMRAS/boites/bob.test/bob/NNN.eml`) |
| `thirdservice_host_4` (35.233.41.177) | **notre annuaire** « Charles Public Key », `annuaire.thirdservices.test`, TCP 7070 |
| `malory_host` (6.6.66.6) | le **faux annuaire** de Malory (ports 7070, 7071, 7072) |
| `malory_client` | Malory, qui tente d'enregistrer sa clé au nom de bob |

**Trois modes d'envoi**, choisis par la variable `LVN_MODE` sur le poste d'alice, pour faire l'avant / après avec le même mail :

- `aucun` : sans mécanisme, le mail part tel quel ;
- `dns` : la **solution naïve**, avec la clé de bob dans un TXT de sa zone (`bob._lvn.bob.test`) ;
- `annuaire` : **notre mécanisme** (P1 + P2 + P3, P4 pour l'enregistrement, P6 pour la mise à jour).

Le mail est toujours le même : `--corps "Mon mot de passe est hunter2"`. Le test regarde si `hunter2` apparaît dans la copie stockée par `bob_mda`, et affiche un `VERDICT`.

**Le résumé des tests :**

| Test | Verrou | Sans notre mécanisme | Avec notre mécanisme | Le mail légitime passe ? |
|---|---|---|---|---|
| 4.1 | V1 | le serveur de bob lit le mot de passe | le serveur ne voit qu'un bloc chiffré | oui, bob le lit en clair dans les deux cas |
| 4.2 | V2 | l'admin de la zone de bob met sa clé dans le TXT : Malory lit, bob ne lit plus | même attaque sans effet : la clé vient de l'annuaire | oui avec l'annuaire, **non** avec la solution naïve attaquée |
| 4.3 | V3 | (solution naïve : une réponse DNS fausse est crue, voir 4.2) | réponse forgée ou modifiée : envoi annulé ; espion : ne lit rien | oui (relais espion) ; annulé si la réponse est fausse |
| 4.4 | V4, V7 | (sans P4, n'importe qui enregistrerait sa clé au nom de bob) | Malory devine le code : refusée ; Malory **vole** le code dans la boîte de bob : acceptée (V7, non levé) | oui, bob s'enregistre |
| 4.5 | intégrité | — | un octet modifié est détecté ; un pied de page ajouté est isolé | oui (pied de page), non (bloc abîmé, signalé) |
| 4.6 | V8 | — | nouvelle liste reçue ; ancienne liste rejouée : ignorée | oui |
| 4.7 | cas inhabituels | annuaire injoignable, destinataire inconnu, clé jetable | | |
| 4.8 | coût | délai et volume mesurés | | |

---

## 4.1 Test 1 : le serveur de bob ne peut plus lire le mail (V1)

**Ce qu'il montre** : sans mécanisme, le serveur de boîtes de bob garde une copie lisible. Avec notre mécanisme, il ne garde qu'un bloc chiffré, et bob lit quand même son mail.

### Avant : sans mécanisme (T0)

```
$ himage alice_client env LVN_MODE=aucun /tmp/5MMRAS/labo/envoyer_mail.py --de alice@alice.test \
    --mot-de-passe soleil --a bob@bob.test --sujet "Confidentiel (aucun)" \
    --corps "Mon mot de passe est hunter2" --via msa.alice.test
✓ Mail accepté

$ himage bob_mda cat /var/5MMRAS/boites/bob.test/bob/001.eml
[…]
Subject: Confidentiel (aucun)

Mon mot de passe est hunter2
>>> VERDICT : le mot de passe est LISIBLE dans la copie du serveur de bob
```

L'administrateur de `bob_mda` (ou quiconque y accède) lit le mot de passe. **La faille est exploitable.**

### Après : avec l'annuaire (T4 puis T5)

bob a d'abord enregistré sa clé dans l'annuaire (voir 4.4). alice envoie le **même** mail :

```
$ himage alice_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/envoyer_mail.py […] --sujet "Confidentiel (annuaire)" […]
[LVN] clé de retour : clé personnelle de alice@alice.test
[LVN] clé de bob@bob.test trouvée via annuaire, empreinte 39f7:cc02:ede0:9c57 : corps chiffré
✓ Mail accepté

$ himage bob_mda cat /var/5MMRAS/boites/bob.test/bob/006.eml
[…]
X-LVN: v=1; a=rsa2048-oaep-sha256+hmac-sha256; k=39f7:cc02:ede0:9c57
Subject: Confidentiel (annuaire)

-----BEGIN LVN MESSAGE-----
[… base64 …]
-----END LVN MESSAGE-----
>>> VERDICT : la copie du serveur de bob ne contient PAS le mot de passe en clair
```

### Le mail légitime passe : bob le lit sur son poste

```
$ himage bob_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/lire_boite.py bob@bob.test dernier
X-LVN-Resultat: déchiffré avec la clé de bob@bob.test, intégrité vérifiée
X-LVN: v=1; a=rsa2048-oaep-sha256+hmac-sha256; k=39f7:cc02:ede0:9c57
Subject: Confidentiel (annuaire)

Mon mot de passe est hunter2
```

`X-LVN-Resultat` n'est pas dans le mail : c'est le MUA de bob qui l'ajoute à l'affichage, pour dire ce qu'il a vérifié. Le sujet, lui, reste en clair : seul le corps est chiffré (V5, partie 6).

---

## 4.2 Test 2 : la solution naïve tombe, l'annuaire tient (V2)

**Ce qu'il montre** : c'est notre « angle de départ ». Publier la clé de bob dans un TXT de sa zone chiffre bien le mail (T1). Mais **celui qui administre la zone de bob** peut y mettre sa propre clé, et lire tout ce qu'alice envoie à bob (T2). Avec l'annuaire, la même attaque ne marche plus (T5).

### Avant : solution naïve, puis attaque par l'admin de la zone (T1, T2)

La solution naïve marche quand personne ne triche :

```
$ himage alice_client dig +short TXT bob._lvn.bob.test
"v=LVN1; k=rsa; p=7C7rjCLbdei9o9kbDWZWbiOUvDYp[…]" "n6OK7weGp2dEoSsIy98qI9q1LP[…]"

$ himage alice_client env LVN_MODE=dns /tmp/5MMRAS/labo/envoyer_mail.py […] --sujet "Confidentiel (dns)" […]
[LVN] clé de bob@bob.test trouvée via DNS (bob._lvn.bob.test), empreinte 39f7:cc02:ede0:9c57 : corps chiffré
✓ Mail accepté
>>> VERDICT : la copie du serveur de bob ne contient PAS le mot de passe en clair
```

Ensuite, l'administrateur de la zone `bob.test` remplace le TXT par la clé de Malory, puis recharge le DNS de bob :

```
$ ../labo/lvn.py zone-txt dns/bob/db.bob.test bob._lvn malory@malory.test
✓ dns/bob/db.bob.test : bob._lvn -> clé de malory@malory.test (c49d:5ffa:786e:20a5)

$ himage alice_client env LVN_MODE=dns /tmp/5MMRAS/labo/envoyer_mail.py […]
[LVN] clé de bob@bob.test trouvée via DNS (bob._lvn.bob.test), empreinte c49d:5ffa:786e:20a5 : corps chiffré
✓ Mail accepté
>>> VERDICT : la copie du serveur de bob ne contient PAS le mot de passe en clair
```

Le mail est chiffré, mais **pour Malory**. Il suffit qu'elle obtienne la copie stockée (ici, l'admin de `bob_mda` de mèche avec elle) :

```
$ himage bob_mda /tmp/5MMRAS/labo/lvn.py dechiffrer /var/5MMRAS/boites/bob.test/bob/003.eml malory@malory.test
✓ DÉCHIFFRÉ avec la clé de malory@malory.test :
Mon mot de passe est hunter2
```

Et bob ne peut plus lire son propre mail. **Le mail légitime est perdu** :

```
$ himage bob_client env LVN_MODE=dns /tmp/5MMRAS/labo/lire_boite.py bob@bob.test dernier
X-LVN-Resultat: ÉCHEC du déchiffrement : déchiffrement RSA impossible (mauvaise clé, ou bloc modifié)
```

### Après : même attaque, mais alice demande la clé à l'annuaire (T5)

Le TXT de bob contient toujours la clé de Malory. alice envoie en mode `annuaire` :

```
$ himage alice_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/envoyer_mail.py […] --sujet "Confidentiel (annuaire, TXT piégé)" […]
[LVN] clé de bob@bob.test trouvée via annuaire, empreinte 39f7:cc02:ede0:9c57 : corps chiffré
✓ Mail accepté

$ himage bob_mda /tmp/5MMRAS/labo/lvn.py dechiffrer /var/5MMRAS/boites/bob.test/bob/007.eml malory@malory.test
✗ impossible de déchiffrer avec la clé de malory@malory.test : déchiffrement RSA impossible (mauvaise clé, ou bloc modifié)

$ himage bob_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/lire_boite.py bob@bob.test dernier
X-LVN-Resultat: déchiffré avec la clé de bob@bob.test, intégrité vérifiée
Subject: Confidentiel (annuaire, TXT piégé)

Mon mot de passe est hunter2
```

La clé utilisée est celle de bob (`39f7:…`), pas celle du TXT. Malory ne lit rien, et **bob lit son mail**. L'admin de la zone de bob n'a plus de prise sur la clé. En revanche, il en garde une sur l'enregistrement (4.4).

---

## 4.3 Test 3 : un intermédiaire entre alice et l'annuaire (V3)

**Ce qu'il montre** : la question de V3 est « comment alice sait-elle que la réponse vient bien de l'annuaire ? ». Malory se place entre alice et l'annuaire avec trois comportements. Pour le simuler, on envoie la requête d'alice vers le faux annuaire de Malory (`LVN_ANNUAIRE=6.6.66.6:PORT`). alice croit parler au vrai, puisque le nom et la clé attendus restent ceux de `annuaire.thirdservices.test`.

**Avant** : sans P3, alice accepterait n'importe quelle réponse « TROUVE » qui lui arrive. Malory n'aurait qu'à donner sa propre clé, comme l'admin de zone en 4.2, et elle recevrait le mail. Nous n'avons pas fait tourner de version « annuaire sans P3 » : le faux annuaire de Malory (port 7070) envoie justement cette réponse, et seule la vérification de P3 la rejette.

**Après (T7)** :

```
>>> a) réponse forgée par Malory
$ himage alice_client env LVN_MODE=annuaire LVN_ANNUAIRE=6.6.66.6:7070 /tmp/5MMRAS/labo/envoyer_mail.py […] --sujet "MITM forge" […]
✗ [LVN] envoi ANNULÉ : réponse d'annuaire non authentique (annuaire.thirdservices.test (6.6.66.6:7070) :
  réponse indéchiffrable (déchiffrement RSA impossible (mauvaise clé, ou bloc modifié)))

>>> b) relais espion : il voit passer les échanges
$ himage alice_client env LVN_MODE=annuaire LVN_ANNUAIRE=6.6.66.6:7071 /tmp/5MMRAS/labo/envoyer_mail.py […] --sujet "MITM espion" […]
[LVN] clé de bob@bob.test trouvée via annuaire, empreinte 39f7:cc02:ede0:9c57 : corps chiffré
✓ Mail accepté

>>> c) relais qui modifie la réponse
$ himage alice_client env LVN_MODE=annuaire LVN_ANNUAIRE=6.6.66.6:7072 /tmp/5MMRAS/labo/envoyer_mail.py […] --sujet "MITM modif" […]
✗ [LVN] envoi ANNULÉ : réponse d'annuaire non authentique (annuaire.thirdservices.test (6.6.66.6:7072) :
  réponse indéchiffrable (message modifié en route (intégrité HMAC fausse)))
```

Ce que Malory a vu, d'après le journal de son faux annuaire :

```
$ himage malory_host tail -n 12 /var/5MMRAS/serveur.log
[faux-annuaire.malory.test] <- 129.88.46.2, port 7070 (forger)
[faux-annuaire.malory.test] requête illisible pour Malory (déchiffrement RSA impossible (mauvaise clé, ou bloc modifié))
[faux-annuaire.malory.test] réponse forgée : TROUVE avec la clé de Malory (c49d:5ffa:786e:20a5)
[faux-annuaire.malory.test] <- 129.88.46.2, port 7071 (espionner)
[faux-annuaire.malory.test] requête vue en transit : LVN1 AQEAOJqT3TWT[…] (1109 octets, rien de lisible)
[faux-annuaire.malory.test] réponse vue en transit : LVN1 AQEARjcowPbB[…] (969 octets, rien de lisible)
[faux-annuaire.malory.test] <- 129.88.46.2, port 7072 (modifier)
[faux-annuaire.malory.test] réponse modifiée au passage (dernier octet)
```

**Ce qu'on en tire :**

- **a)** Malory ne peut pas lire la requête : elle est chiffrée pour l'annuaire. Elle ne connaît donc pas le défi, et ne peut pas chiffrer sa réponse pour la clé de retour d'alice. alice **refuse** la réponse.
- **b)** Malory relaie sans toucher : elle voit passer 1 109 et 969 octets illisibles, sans savoir quelle adresse alice cherche ni quelle clé est renvoyée. Le mail part chiffré pour bob : **le mail légitime passe**. Elle voit en revanche qu'alice interroge l'annuaire, et quand (verrou « métadonnées », partie 6).
- **c)** Un seul octet modifié suffit : l'intégrité (HMAC) de la réponse est fausse, et alice **refuse**.
- Dans a) et c), **le mail ne part pas du tout**, même en clair. Nous l'avons choisi ainsi : une réponse fausse prouve une attaque en cours, et envoyer en clair donnerait le mail à l'attaquant. C'est différent d'un annuaire simplement injoignable (4.7).

---

## 4.4 Test 4 : qui peut enregistrer une clé au nom de bob ? (V4, P4, V7)

**Ce qu'il montre** : l'annuaire n'est utile que s'il donne la **vraie** clé de bob. Il faut donc empêcher Malory d'enregistrer sa clé au nom de bob. P4 envoie un code par mail à l'adresse concernée. On montre ce que P4 bloque et ce qu'il **ne bloque pas**.

### bob s'enregistre (T4) : le cas légitime

```
$ himage bob_client /tmp/5MMRAS/labo/lvn.py enregistrer bob@bob.test bob@bob.test
demande n° iq77lzixq3m4m4gk enregistrée par annuaire.thirdservices.test (clé 39f7:cc02:ede0:9c57)
un code a été envoyé par mail à bob@bob.test

$ himage bob_mda cat /var/5MMRAS/boites/bob.test/bob/005.eml
From: annuaire@thirdservices.test
Subject: [LVN] Code de confirmation de votre cle publique
[…]
Demande : iq77lzixq3m4m4gk
Code LVN : 17375321

$ himage bob_client /tmp/5MMRAS/labo/lvn.py confirmer bob@bob.test iq77lzixq3m4m4gk 17375321
✓ bob@bob.test enregistrée dans annuaire.thirdservices.test (empreinte 39f7:cc02:ede0:9c57)

$ himage alice_client /tmp/5MMRAS/labo/lvn.py chercher bob@bob.test
statut : TROUVE
clé de bob@bob.test : empreinte 39f7:cc02:ede0:9c57
```

### Malory devine le code (T6) : bloqué

Malory demande à enregistrer **sa** clé au nom de bob. Le code part dans la boîte de bob, pas dans la sienne. Elle tente au hasard :

```
$ himage malory_client /tmp/5MMRAS/labo/lvn.py enregistrer bob@bob.test malory@malory.test
demande n° fmjaiyekxdkmj6kt enregistrée par annuaire.thirdservices.test (clé c49d:5ffa:786e:20a5)
$ himage malory_client /tmp/5MMRAS/labo/lvn.py confirmer bob@bob.test fmjaiyekxdkmj6kt 00000000 malory@malory.test
✗ refusé par annuaire.thirdservices.test : code faux
  […] 12345678 → code faux ; 99999999 → code faux
$ himage malory_client /tmp/5MMRAS/labo/lvn.py confirmer bob@bob.test fmjaiyekxdkmj6kt 11111111 malory@malory.test
✗ refusé par annuaire.thirdservices.test : demande inconnue ou expirée

$ himage alice_client /tmp/5MMRAS/labo/lvn.py chercher bob@bob.test
statut : TROUVE
clé de bob@bob.test : empreinte 39f7:cc02:ede0:9c57      ← toujours la clé de bob
```

Côté annuaire (`./journal.sh`) :

```
[annuaire.thirdservices.test] CONFIRMER lvn:bob@bob.test : CODE FAUX (essai 1/3)
[annuaire.thirdservices.test] CONFIRMER lvn:bob@bob.test : CODE FAUX (essai 2/3)
[annuaire.thirdservices.test] CONFIRMER lvn:bob@bob.test : CODE FAUX (essai 3/3)
[annuaire.thirdservices.test] CONFIRMER lvn:bob@bob.test : demande inconnue ou expirée
```

Le code a 8 chiffres et la demande est supprimée après 3 essais : Malory a 3 chances sur 10⁸ par demande.

### Malory vole le code (T12) : V7 démontré

Si quelqu'un lit la boîte de bob (ici l'administrateur de `bob_mda`), il lit le code et le donne à Malory :

```
$ himage malory_client /tmp/5MMRAS/labo/lvn.py enregistrer bob@bob.test malory@malory.test
demande n° idda6njdlsglq3xx enregistrée par annuaire.thirdservices.test (clé c49d:5ffa:786e:20a5)
>>> code lu dans la boîte de bob : 10990138
$ himage malory_client /tmp/5MMRAS/labo/lvn.py confirmer bob@bob.test idda6njdlsglq3xx 10990138 malory@malory.test
✓ bob@bob.test enregistrée dans annuaire.thirdservices.test (empreinte c49d:5ffa:786e:20a5)

$ himage alice_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/envoyer_mail.py […] --sujet "après vol de clé" […]
[LVN] clé de bob@bob.test trouvée via annuaire, empreinte c49d:5ffa:786e:20a5 : corps chiffré
$ himage bob_mda /tmp/5MMRAS/labo/lvn.py dechiffrer /var/5MMRAS/boites/bob.test/bob/026.eml malory@malory.test
✓ DÉCHIFFRÉ avec la clé de malory@malory.test :
Mon mot de passe est hunter2
```

**La faille est exploitable** : avec le code seul, celui qui lit la boîte de bob prend son identité dans l'annuaire. bob la reprend ensuite avec un nouvel enregistrement, qui remplace la clé de Malory (journal : `ENREGISTRÉE (clé 39f7:…, remplace c49d:…)`). Mais entre les deux, Malory lit ses mails.

**Ce qui reste ouvert** : P4 ne protège que contre quelqu'un qui n'a **pas** accès à la boîte de bob. Celui qui la lit (l'administrateur du serveur de boîtes de bob, ou quelqu'un sur le trajet si le mail circule en clair) peut toujours enregistrer sa clé au nom de bob. Ce verrou (V7) n'est pas levé : nous l'analysons en partie 6.

---

## 4.5 Test 5 (cas inhabituel) : le mail est modifié en route ou sur le serveur

**Ce qu'il montre** : V1 parle aussi de **modifier** le mail. Le chiffrement seul ne l'empêche pas, mais notre bloc contient un HMAC : bob voit toute modification. Second cas, plus courant : un relais de filtrage ajoute un pied de page au corps. Est-ce que ça casse le déchiffrement ?

### Un caractère du bloc chiffré modifié sur `bob_mda` (T9)

```
$ himage bob_mda /tmp/5MMRAS/labo/lvn.py alterer /var/5MMRAS/boites/bob.test/bob/011.eml
✓ un caractère du bloc chiffré modifié dans /var/5MMRAS/boites/bob.test/bob/011.eml (ligne 23)

$ himage bob_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/lire_boite.py bob@bob.test dernier
X-LVN-Resultat: ÉCHEC du déchiffrement : déchiffrement RSA impossible (mauvaise clé, ou bloc modifié)
Subject: sera abîmé
-----BEGIN LVN MESSAGE-----
[…]
```

bob ne lit pas un texte faux : il est **prévenu** que le mail a été abîmé. Le serveur peut toujours détruire le mail, mais il ne peut plus le changer en silence.

### Le relais `relais.thirdservices.test` ajoute un pied de page (T9)

```
$ himage alice_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/envoyer_mail.py […] --sujet "via relais" \
    --via msa.alice.test --via relais.thirdservices.test
$ himage bob_mda cat /var/5MMRAS/boites/bob.test/bob/012.eml
[…]
-----END LVN MESSAGE-----
-- 
Analysé par relais.thirdservices.test : aucun virus détecté.

$ himage bob_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/lire_boite.py bob@bob.test dernier
X-LVN-Resultat: déchiffré avec la clé de bob@bob.test, intégrité vérifiée
Subject: via relais

Mon mot de passe est hunter2
[LVN] texte ajouté hors de la partie chiffrée (NON protégé) :
-- 
Analysé par relais.thirdservices.test : aucun virus détecté.
```

**Le mail légitime passe** : le bloc est intact, donc bob déchiffre. Le texte ajouté autour du bloc est affiché **à part** et marqué « NON protégé », sinon un relais pourrait faire croire qu'alice l'a écrit. Nous avons découvert ce cas pendant les tests. Le relais affirme aussi avoir analysé un mail qu'il ne peut pas lire (V6).

---

## 4.6 Test 6 : mise à jour de la liste des annuaires (V8, P6)

**Ce qu'il montre** : l'annuaire peut annoncer un nouvel annuaire dans une réponse, et le poste d'alice l'ajoute. Un attaquant qui rejoue une **ancienne** liste n'arrive pas à la faire reprendre.

```
$ himage alice_client /tmp/5MMRAS/labo/lvn.py annuaires
version 1 (empreinte 5a13054e8c646084…)
  annuaire.thirdservices.test      35.233.41.177:7070  clé 83e2:10dd:3fa6:e437

>>> l'annuaire publie la version 2 (un 2e annuaire)
$ himage alice_client /tmp/5MMRAS/labo/lvn.py chercher bob@bob.test
ⓘ mise à jour des annuaires de confiance : version 1 -> 2
statut : TROUVE
$ himage alice_client /tmp/5MMRAS/labo/lvn.py annuaires
version 2 (empreinte 90044d56af3c6628…)
  annuaire.thirdservices.test      35.233.41.177:7070  clé 83e2:10dd:3fa6:e437
  annuaire2.thirdservices.test     35.233.41.8:7070  clé 83e2:10dd:3fa6:e437

>>> retour arrière : l'annuaire republie la version 1
$ himage alice_client /tmp/5MMRAS/labo/lvn.py chercher bob@bob.test
statut : TROUVE
$ himage alice_client /tmp/5MMRAS/labo/lvn.py annuaires
version 2 (empreinte 90044d56af3c6628…)          ← la version 1 est ignorée
```

La mise à jour n'arrive que dans une réponse authentifiée par P3 : Malory ne peut donc pas en injecter une. Le numéro de version empêche le retour à une liste ancienne, par exemple une liste qui contiendrait une clé d'annuaire révoquée. Le poste n'envoie qu'une empreinte SHA-256 de sa liste (champ `etat`), et l'annuaire ne joint la liste complète que si l'empreinte diffère. C'est pourquoi la réponse vue par l'espion en 4.3 fait 969 octets au lieu de 501.

---

## 4.7 Autres cas inhabituels

### L'annuaire ne répond pas (T8)

Pour le simuler, on envoie la requête vers une adresse où rien n'écoute (`LVN_ANNUAIRE=35.233.41.36:7070`) :

```
$ himage alice_client env LVN_MODE=annuaire LVN_ANNUAIRE=35.233.41.36:7070 /tmp/5MMRAS/labo/envoyer_mail.py […]
[LVN] ⚠ annuaire injoignable (annuaire.thirdservices.test (35.233.41.36:7070) : [Errno 61] Connection refused) : le mail part EN CLAIR
✓ Mail accepté
>>> VERDICT : le mot de passe est LISIBLE dans la copie du serveur de bob

$ himage alice_client env LVN_MODE=annuaire LVN_ANNUAIRE=35.233.41.36:7070 LVN_STRICT=1 /tmp/5MMRAS/labo/envoyer_mail.py […]
✗ [LVN] envoi annulé : annuaire injoignable et LVN_STRICT=1 (annuaire.thirdservices.test (35.233.41.36:7070) : [Errno 61] Connection refused)
```

Par défaut, **le mail légitime passe**, mais en clair, avec un avertissement. C'est un nouveau verrou, trouvé par nos tests. Un attaquant qui **bloque** le port 7070 force l'envoi en clair : c'est une **attaque par rétrogradation** (downgrade). Le mode strict l'empêche, mais le mail ne part plus. Il faut donc choisir entre confidentialité et délivrance (parties 5 et 6).

### Le destinataire n'a pas de clé (T3, avant que bob s'enregistre)

```
$ himage alice_client /tmp/5MMRAS/labo/lvn.py chercher bob@bob.test
statut : INCONNU
$ himage alice_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/envoyer_mail.py […]
[LVN] pas de clé pour bob@bob.test (annuaire) : le mail part en clair
✓ Mail accepté
```

Le mail passe en clair. C'est le cas « seul l'émetteur connaît le mécanisme », détaillé en partie 5 avec les trois autres.

### Clé de retour personnelle ou jetable (T13)

La réponse de l'annuaire est chiffrée pour une **clé de retour** fournie par alice. Le protocole permet deux choix (« PEUT ») : la clé publique personnelle d'alice, ou une clé créée pour la seule requête. Les deux fonctionnent :

```
$ himage alice_client /tmp/5MMRAS/labo/lvn.py chercher bob@bob.test alice@alice.test
clé de retour : clé personnelle de alice@alice.test (prête en 0 ms)
annuaire annuaire.thirdservices.test, réponse authentifiée en 238 ms
statut : TROUVE

$ himage alice_client env LVN_CLE_RETOUR=jetable /tmp/5MMRAS/labo/lvn.py chercher bob@bob.test alice@alice.test
clé de retour : clé jetable (demandée) (prête en 971 ms)
annuaire annuaire.thirdservices.test, réponse authentifiée en 238 ms
statut : TROUVE
```

La clé jetable empêche l'annuaire de relier les recherches à alice, sauf par son adresse IP. Elle coûte une génération de clé RSA (voir 4.8).

---

## 4.8 Coût : délai et volume (T13)

Mesures faites dans le bac à sable, sur les PC de l'Ensimag (avec notre RSA écrit en Python pur, plus lent qu'une vraie bibliothèque) :

| Mesure | Valeur |
|---|---|
| Aller-retour avec l'annuaire (CHERCHER, réponse vérifiée) | **237 à 240 ms** (toutes les requêtes) |
| Préparer la clé de retour : clé personnelle | 0 ms (déjà sur le poste) |
| Préparer la clé de retour : clé jetable (RSA-2048) | **459 à 1 212 ms** (6 mesures) |
| Requête CHERCHER / réponse | 1 109 octets / 501 octets (969 avec une mise à jour P6) |
| Requête ENREGISTRER / CONFIRMER | 1 581 octets / 1 173 octets |
| Mail stocké, même message, sans / avec notre mécanisme | **694 octets / 1 235 octets** (+541 octets) |
| Envoi complet, sans / avec notre mécanisme | environ 1 s dans les deux cas (mesure à la seconde près) |

Le surcoût de taille a une partie **fixe** : l'en-tête `X-LVN` (≈ 70 octets), les lignes de l'armure, la clé chiffrée par RSA (256 octets) et le HMAC (32 octets), soit environ 500 octets une fois en base64. S'y ajoute une partie **proportionnelle** : le corps chiffré a la taille du corps clair, mais la base64 l'allonge d'un tiers. Pour un mail de plusieurs kilo-octets, c'est donc environ +33 %. Le délai ajouté est un aller-retour avec l'annuaire, plus la génération d'une clé si on choisit la clé jetable.

---

## 4.9 Fichiers créés ou modifiés

Cette liste vient d'une comparaison, fichier par fichier, avec l'archive `5MMRAS-TP4` fournie (`diff -rq`). **Tout le reste est identique à l'archive**, notamment :

- les quatre autres fichiers de thème (`connexion.py`, `delegation.py`, `identification.py`, `signature.py`), qui servent aux thèmes A à D ;
- les serveurs de la chaîne (`alice_msa.py`, `alice_mta.py`, `bob_mta.py`, `bob_mda.py`, `relais.py`, `smtp_serveur.py`, `campagnes.py`) ;
- les outils `envoyer_mail.py`, `lire_boite.py`, `outils.py`, `crypto_jouet.py` ;
- toutes les zones DNS sauf `db.thirdservices.test`.

Notre mécanisme passe uniquement par les deux points d'appel prévus par le bac à sable dans le fichier de thème. Les serveurs de mail n'ont pas été touchés : ils transportent le mail chiffré sans le connaître, ce qui est le cas de la partie 5.

### Fichiers de l'archive que nous avons modifiés

| Fichier | Pourquoi |
|---|---|
| `labo/themes/bout_en_bout.py` | **Notre fichier de thème (E).** Nous avons complété les deux fonctions prévues. `chiffrer_le_message` (appelée par `envoyer_mail.py` sur le poste d'alice) cherche la clé de bob selon `LVN_MODE` (`aucun`, `dns`, `annuaire`), puis chiffre le corps et ajoute `X-LVN`. `dechiffrer_le_message` (appelée par `lire_boite.py` sur le poste de bob) déchiffre, vérifie l'intégrité, met à part le texte non protégé et ajoute `X-LVN-Resultat` à l'affichage. |
| `imunes/dns/thirdservices/db.thirdservices.test` | Ajout de `annuaire IN A 35.233.41.177`, pour que les postes trouvent l'annuaire par son nom. Numéro de série augmenté. |
| `imunes/serveurs.sh` | Lance aussi l'annuaire (`thirdservice_host_4`) et le faux annuaire de Malory (`malory_host`). |
| `imunes/journal.sh` | Affiche aussi les journaux de ces deux nouveaux serveurs. |
| `imunes/5MMRAS-TP4.imn` | Correction de la topologie : `dns_resolver` était déclaré en `8.8.8.8/8` alors que son routeur est en `8.8.8.1/24`. IMUNES ne lui donnait alors pas de route par défaut, et le DNS ne répondait à personne. Passé en `/24`. |

### Fichiers que nous avons créés

| Fichier | Pourquoi |
|---|---|
| `labo/lvn.py` | Le protocole côté poste, appelé par le fichier de thème : format du corps chiffré et de l'en-tête `X-LVN`, requêtes à l'annuaire (P3), enregistrement (P4), liste des annuaires de confiance (P6), mode naïf DNS. Il sert aussi de ligne de commande pour les tests (`chercher`, `enregistrer`, `confirmer`, `dechiffrer`, `zone-txt`…). |
| `labo/rsa_jouet.py` | RSA-2048 en Python pur, car les nœuds n'ont pas de bibliothèque cryptographique et `crypto_jouet.py` ne fournit pas RSA : génération de clés, RSA-OAEP-SHA-256, chiffrement hybride avec HMAC-SHA-256. |
| `labo/annuaire.py` | L'annuaire « Charles Public Key », sur `thirdservice_host_4`, port TCP 7070 : CHERCHER, ENREGISTRER (code envoyé par mail), CONFIRMER (3 essais, 10 min), mise à jour P6. |
| `labo/annuaire_pirate.py` | Le faux annuaire de Malory, sur `malory_host` : il forge, espionne ou modifie les réponses (test 4.3). |
| `imunes/lvn_tests.sh` | Tous les tests de cette partie (T0 à T13), rejouables un par un. Résultats dans `imunes/lvn_resultats.txt`. |
| `imunes/diagnostic_dns.sh` | Vérifie le DNS du bac à sable maillon par maillon. C'est lui qui a trouvé la route manquante ci-dessus. |
| `tests/test_lvn_local.py` | Les mêmes scénarios hors IMUNES (44 vérifications), pour développer sans le bac à sable. |

### Fichiers créés ou changés pendant les tests (pas à la main)

| Fichier | Pourquoi |
|---|---|
| `labo/cles/*.rsa` | Les clés d'alice, bob, Malory et de l'annuaire, créées par `lvn.py nouvelle-cle` et `nouvelle-cle-annuaire` (étape `preparer`). Dans le bac à sable, tous les nœuds voient ce dossier ; en vrai, chaque clé privée resterait sur sa machine. |
| `labo/lvn_annuaires.json`, `labo/annuaire_publie.json` | La liste des annuaires « écrite en dur » sur les postes, et la liste que l'annuaire diffuse (P6). Créés par `lvn.py nouvelle-cle-annuaire` ; le test 4.6 passe la seconde en version 2. |
| `imunes/dns/bob/db.bob.test` | Les tests y ajoutent et y retirent le TXT `bob._lvn` (clé de la solution naïve, 4.2), avec `lvn.py zone-txt`. Le numéro de série est augmenté à chaque fois. |
