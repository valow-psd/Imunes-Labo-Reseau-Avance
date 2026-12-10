# Projet 5MMRAS — Thème E : chiffrement de bout en bout

Groupe : Léonard BRUNNER, Nathan GUILLERMO, Valentin MUNCH
Fichier de suivi : une ligne par étape, avec son état (⬜ à faire · 🟨 en cours · ✅ fait · ⛔ bloqué).

## Échéances

| Livrable | Date | Poids |
|---|---|---|
| Point d'étape n°3 (Moodle) | **ven. 4 décembre, 23 h 59** | 5 % (tout ou rien) |
| Bilan + RFC | dim. 13 décembre, au soir | 45 % + 20 % |
| Support de présentation | jeu. 17 décembre, 23 h 59 | — |
| Présentation orale | ven. 18 décembre | 20 % |

## Ce qu'on a déjà (état au 2 décembre)

- **Bilan rédigé en partie** : sections 1 (problème), 2 (verrous V1 à V8), 3 (propositions P1 à P4 et P6), 6 (ce qui reste ouvert).
- **Vides** : section 4 (preuve dans le bac à sable), section 5 (observations des 4 cas), section 8 (contributions).
- **Code** (au 2 déc., soir) : tout le mécanisme est implémenté et testé hors IMUNES. Voir le tableau du plan ci-dessous.

## Ce que le bac à sable fournit (utile pour nous)

- `outils.chiffrer` / `outils.dechiffrer` : chiffrement **X25519 + HMAC** (pas de RSA).
- `outils.signer` / `outils.verifier_signature` : signature **Ed25519**.
- `outils.dns_txt(...)` : lecture d'un enregistrement TXT.
- Nœud libre : **`thirdservice_host_4`** (35.233.41.177, nom DNS `service4.thirdservices.test`, « rôle à définir »). C'est là qu'on peut mettre l'annuaire « Charles Public Key ».
- Points d'appel déjà branchés : `envoyer_mail.py` appelle `chiffrer_le_message()` côté alice, `lire_boite.py` appelle `dechiffrer_le_message()` côté bob.

## Incohérences à corriger dans le bilan

1. ~~RSA indisponible dans le bac à sable~~ : on a écrit RSA nous-mêmes (`labo/rsa_jouet.py`). Dans P1, préciser « RSA-2048, OAEP-SHA-256, chiffrement **hybride** » et pourquoi (note 1 ci-dessous).
2. P1 dit « Levé ? oui » pour V1, mais V3 (MITM sur la clé) doit être levé pour que V1 le soit vraiment : à relier explicitement.
3. Section 3 : il manque la proposition **P5** (numérotation P1 à P4 puis P6).
4. Le titre de P4 (« Mr Griddy vs Muzammil » + photo) est à remplacer avant le rendu.
5. 6.1 apparaît trois fois (6.1, 6.1, 6.1) : renuméroter 6.1 / 6.2 / 6.3.

## Plan, étape par étape

Légende : ✅ fait · 🧪 codé et testé hors IMUNES (reste à prouver dans IMUNES) · ⬜ à faire

| Étape | État | Où |
|---|---|---|
| 0. Cadrage | ✅ | ce fichier |
| 1. Solution naïve : clé de bob en TXT (le « avant ») | 🧪 | `LVN_MODE=dns`, `lvn.py zone-txt` · test T1 |
| 2. Faille de la solution naïve (admin de la zone de bob) | 🧪 | test T2 |
| 3. Annuaire « Charles Public Key » (P2 + P3) | 🧪 | `labo/annuaire.py`, `labo/lvn.py` · tests T3, T7 |
| 4. MUA : chiffrement + en-tête `X-LVN` (P1) | 🧪 | `labo/themes/bout_en_bout.py` · test T5 |
| 5. Preuve « après » + cas inhabituels | 🧪 | tests T5, T7, T8, T9 |
| 6. Les 4 cas de compatibilité (C5) | 🧪 | test T10 |
| 7. Enregistrement de clé (P4) | 🧪 | tests T4, T6, T12 |
| 7 bis. Mise à jour des annuaires (P6) | 🧪 | test T11 |
| 7 ter. Mesure du coût | 🧪 | test T13 |
| **8. Séance IMUNES à l'Ensimag** | ⬜ | suivre [TUTO_IMUNES.md](TUTO_IMUNES.md), ramener `imunes/lvn_resultats.txt` |
| 9. Rédaction : bilan (sections 3 à 6) et RFC | ⬜ | à partir de `lvn_resultats.txt` et des notes ci-dessous |
| 10. Support de présentation | ⬜ | |

## Fichiers créés ou modifiés (pour la section 4.3 du bilan)

| Fichier | Rôle |
|---|---|
| `labo/rsa_jouet.py` (nouveau) | RSA en Python pur : génération de clés, RSA-OAEP-SHA-256, chiffrement hybride (OAEP + flux SHA-256 + HMAC). |
| `labo/lvn.py` (nouveau) | Bibliothèque et ligne de commande du protocole : clés, liste de confiance, requêtes à l'annuaire, format du corps chiffré, mode naïf DNS. |
| `labo/annuaire.py` (nouveau) | Serveur de l'annuaire (TCP 7070) sur `thirdservice_host_4` : CHERCHER, ENREGISTRER, CONFIRMER, diffusion P6. |
| `labo/annuaire_pirate.py` (nouveau) | Faux annuaire de Malory sur `malory_host` (ports 7070 forge, 7071 espion, 7072 modifie). |
| `labo/lvn_annuaires.json`, `labo/annuaire_publie.json` | Générés sur le PC par `lvn.py nouvelle-cle-annuaire` : liste de confiance « en dur » et état diffusé (P6). |
| `labo/themes/bout_en_bout.py` | Le thème E : chiffrement côté alice, déchiffrement côté bob, 3 modes (`LVN_MODE`), clé de retour personnelle ou jetable (`LVN_CLE_RETOUR`). |
| `imunes/dns/thirdservices/db.thirdservices.test` | + `annuaire IN A 35.233.41.177` (série 2 → 3). |
| `imunes/dns/bob/db.bob.test` | Modifié par les tests : TXT `bob._lvn` (solution naïve). |
| `imunes/serveurs.sh`, `imunes/journal.sh` | + l'annuaire et le faux annuaire. |
| `imunes/5MMRAS-TP4.imn` | `dns_resolver` : `8.8.8.8/8` → `8.8.8.8/24`, cohérent avec le routeur (sinon pas de route par défaut, DNS muet). |
| `imunes/diagnostic_dns.sh` (nouveau) | Diagnostic du DNS du bac à sable, maillon par maillon. |
| `imunes/lvn_tests.sh` (nouveau) | Tous les tests IMUNES, T0 à T13, résultats dans `imunes/lvn_resultats.txt`. |
| `tests/test_lvn_local.py` (nouveau) | Les mêmes scénarios hors IMUNES (44 vérifications) : `python3 tests/test_lvn_local.py`. |

## Le protocole tel qu'implémenté (base de la RFC)

**Spécification détaillée (formats exacts, ABNF, défi, règles, exemples réels, points à trancher) : [SPEC_PROTOCOLE_LVN.md](SPEC_PROTOCOLE_LVN.md).** Résumé :

- **Corps chiffré** : `-----BEGIN LVN MESSAGE-----`, base64 par lignes de 64, `-----END LVN MESSAGE-----`. Bloc = `01 | longueur(2) | RSA-OAEP(clé 32 o) | HMAC-SHA-256(32) | chiffré`.
- **En-tête** : `X-LVN: v=1; a=rsa2048-oaep-sha256+hmac-sha256; k=<empreinte de la clé du destinataire>`.
- **Annuaire** : TCP 7070, une ligne `LVN1 <base64>` par sens. Requête JSON `{v, op, id: "lvn:<adresse>", defi, cle_retour, etat, …}` chiffrée pour l'annuaire. Réponse chiffrée pour `cle_retour`, avec le même `defi`. Erreur non chiffrée : `LVN1-ERREUR <texte>`.
- **Opérations** : `CHERCHER` → `TROUVE` / `INCONNU` · `ENREGISTRER` → `EN_ATTENTE` + code par mail · `CONFIRMER` → `ENREGISTRE` / `REFUSE` (3 essais, 10 minutes).
- **P6** : le client envoie `etat` = SHA-256 de sa liste ; si elle diffère, la réponse contient `maj` ; le client n'accepte qu'une `version` plus grande.
- **Mode naïf** : TXT `<user>._lvn.<domaine>` = `v=LVN1; k=rsa; p=<base64 du module>`.

## Notes pour le bilan : ce que le développement a révélé

Ce sont des verrous et des impasses trouvés « par notre propre travail », ce que la grille valorise en C2 et C3.

1. **Impasse RSA (P1)** : RSA-2048 ne chiffre que 190 octets. Un mail ne tient pas dedans, d'où le **chiffrement hybride**. Bonus : le HMAC donne l'intégrité, donc une modification est détectée (T9).
2. **Clé de retour de P3 (décidé le 2 déc.)** : les deux options sont permises (« MAY »). Le client envoie soit **sa clé publique** (par défaut, si elle existe), soit une **clé jetable** créée pour la requête (`LVN_CLE_RETOUR=jetable`, ou automatiquement si l'expéditeur n'a pas de clé). Pour la RFC : la clé jetable PEUT être utilisée et DOIT l'être faute de clé personnelle. Compromis : la clé jetable empêche l'annuaire de relier les requêtes à une personne, mais coûte une génération RSA (environ 0,5 s sur le Mac, mesurée dans T13). L'annuaire ne fait aucune différence entre les deux.
3. **Preuve de possession (P4)** : la réponse à ENREGISTRER est chiffrée avec la clé à enregistrer, donc seul son détenteur obtient le numéro de demande.
4. **Nouveau verrou : rétrogradation (downgrade)**. Si l'annuaire est injoignable, on envoie en clair (C5 : le mail doit passer). Un attaquant qui bloque le port 7070 force donc l'envoi en clair. `LVN_STRICT=1` l'empêche, mais bloque alors le mail (T8). À mettre en C2 et C6.
5. **Nouveau verrou : un relais modifie le corps** (pied de page de `relais.thirdservices.test`). Le texte ajouté hors du bloc est affiché à part comme « non protégé », et le déchiffrement fonctionne (T9).
6. **Vieux logiciel de messagerie** : un bob enregistré qui lit avec un logiciel sans LVN voit un bloc illisible. Le mail n'est pas perdu, mais il est inutilisable (T10).
7. **V7 démontré** : qui lit la boîte de bob (l'admin de `bob_mda`) peut voler le code et faire enregistrer sa clé (T12). Le défi DNS a été envisagé, puis retiré (voir journal, 9 déc.).
8. **Nouveau verrou : métadonnées côté annuaire**. L'annuaire voit qui cherche la clé de qui, et à quelle heure. La clé jetable cache l'identité de la clé, mais pas l'adresse IP.
9. **Nouveau verrou : clé privée de l'annuaire**. Si elle fuit, tout tombe (fausses réponses acceptées). Il faudrait la faire tourner via P6, en distribuant la nouvelle clé avant de révoquer l'ancienne.
10. **P6 et retour arrière** : un annuaire qui republie une vieille liste est ignoré grâce au numéro de version (T11). Limite : le client reçoit `maj` à chaque requête tant que les états diffèrent.
11. **Pas d'authentification de l'expéditeur** : n'importe qui peut chiffrer pour bob. Hors sujet (thèmes A et C), à citer dans les hypothèses.

## Décisions prises

| Sujet | Décision | Conséquence |
|---|---|---|
| Algorithme | **RSA** (on garde le bilan) | RSA écrit en Python pur (`labo/rsa_jouet.py`), car les nœuds n'ont pas de bibliothèque crypto. RSA ne chiffre que ~200 octets : **chiffrement hybride** (RSA-OAEP chiffre une clé aléatoire, qui chiffre le corps). À raconter dans le bilan comme une impasse (« RSA seul sur le corps ne marche pas »). |
| Annuaire | `thirdservice_host_4` (35.233.41.177) | Nom `annuaire.thirdservices.test` à ajouter dans `imunes/dns/thirdservices/db.thirdservices.test`. Pas de modification du `.imn`. |
| Périmètre | Le plus possible : P1, P2, P3, P4, P6 | P1–P3 d'abord (indispensables pour C4/C5), puis P4, puis P6. |

## Questions ouvertes

- ~~Où lancer IMUNES ?~~ → **PC de l'Ensimag** (décidé le 2 déc.). Pas de VM FreeBSD perso : trop coûteux à monter (voir journal).
  - Développement et tests : **sur le Mac, hors IMUNES** (serveurs en local, DNS simulé).
  - Preuves finales (sections 4 et 5 du bilan) : **dans IMUNES, sur les PC Ensimag**, en une ou deux sessions, avec une liste de commandes préparée à l'avance.

## Journal

- **9 déc.** : **défi DNS de P4 retiré** du code, des tests et du bilan. Décision du groupe : trop complexe et trop contraignant (il faut que l'utilisateur administre la zone de son domaine). Il reste seulement comme idée écartée dans P4. Retirés : option `exiger_dns`, fichier `labo/annuaire_config.json`, commande `lvn.py zone-valeur`, T12 b et c. T12 ne montre plus que le vol du code (V7) et le réenregistrement de bob. `tests/test_lvn_local.py` : 41 vérifications OK. **Pas besoin de refaire IMUNES** : les extraits de T12 a gardés dans le bilan ne changent pas.
- **2 déc.** : cadrage. Fichier de suivi créé. Décisions : RSA, annuaire sur `thirdservice_host_4`, périmètre P1–P6.
- **4 déc.** : **3e passage IMUNES** (09:39), avec le correctif de `confirmer`. Fichiers : `lvn_resultats.txt` (3e bloc), `journal_resultat.txt`. **Tout est valable sauf T12 c.**
  - T4 : bob s'enregistre (code reçu par mail, confirmé), puis CHERCHER → TROUVE `39f7:cc02:ede0:9c57`.
  - T5 : chiffré via l'annuaire, bob déchiffre. Avec le TXT piégé, Malory **échoue** à déchiffrer : l'annuaire neutralise l'attaque T2.
  - T9 : un octet modifié → échec du déchiffrement chez bob. Le pied de page du relais est affiché « NON protégé » et le corps est intact.
  - T10 : 5.1 chiffré ; cas limite : un vieux logiciel affiche l'armure.
  - T12 a : Malory vole le code (admin `bob_mda`), son enregistrement remplace la clé de bob et elle déchiffre (V7). Bob récupère ensuite son identité. T12 b : le défi DNS bloque Malory.
  - Le faux annuaire (T7 b) voit passer une réponse de 969 octets (avec `maj`, hors T13).
  - **T12 c a échoué** : bob publie `bob._lvn-defi` mais l'annuaire répond « défi DNS absent ». Hypothèse : le résolveur valide DNSSEC, et la requête de T12 b a mis en cache un NXDOMAIN prouvé par NSEC. Il le réutilise (RFC 8198) même après la relance du DNS de bob. Correctif : `recharger_bob` relance aussi le résolveur, ce qui vide son cache, et T12 c affiche ce que voit l'annuaire (`dig` depuis `thirdservice_host_4`). **Refait à 09:50 (`./lvn_tests.sh T12`) : T12 c réussi.** Le TXT est vu par le résolveur et par le serveur de bob, et l'annuaire enregistre la clé de bob (`39f7:cc02:ede0:9c57`). T12 a et b sont identiques au 3e passage. **Tous les tests T0–T13 sont désormais valables.** Note pour le bilan : en vrai, un défi DNS doit tenir compte des caches négatifs (même souci qu'avec ACME/Let's Encrypt).
- **4 déc.** : **2e passage IMUNES**, DNS réparé (`route add default 8.8.8.1`). Fichiers : `lvn_resultats.txt`, `journal_resultats.txt`.
  - **Valables** : T0 (avant : en clair chez bob), T1 (naïf chiffré), T2 (attaque naïve : Malory déchiffre, bob ne peut plus lire), T3 (inconnu → clair), T6 (Malory devine : 3 refus puis demande annulée), T7, T8 (le mail passe en clair ; strict refuse), T10 cas 5.2, 5.3, 5.4, T11, T12 a (V7 : Malory vole le code et déchiffre) et T12 b (défi DNS bloque Malory), T13 (mesures).
  - **Bug du script** : `confirmer` passait un nom de clé vide (`""`) pour bob, d'où `cles/.rsa` introuvable. **Bob n'a jamais été enregistré**, donc T4, T5, T9, T10 5.1 et le cas limite, et T12 c, ont envoyé en clair et ne prouvent rien. Corrigé dans `lvn.py` (un nom vide vaut l'adresse) et dans `lvn_tests.sh`. **À refaire.**
  - Mesures : annuaire 237–239 ms ; clé de retour personnelle 0 ms et clé jetable 563–1625 ms ; mail stocké 694 octets en clair et 1 235 octets chiffré.
- **4 déc.** : **cause trouvée** grâce à `imunes/diagnostic_dns.sh` : `dns_resolver` n'a **pas de route par défaut**. La topologie fournie le déclare en `8.8.8.8/8` alors que le routeur est en `8.8.8.1/24`, donc IMUNES ne crée pas la route. Le résolveur ne joint ni la racine (SERVFAIL) ni les clients (timeout). Ma première hypothèse (relance trop rapide de `named`) était fausse. Corrections : `.imn` passé en `/24` ; `lvn_tests.sh` ajoute `route add default 8.8.8.1` si elle manque.
- **4 déc.** : **1re séance IMUNES** (ensipc605). Le résolveur DNS 8.8.8.8 est resté muet pendant toute la séance. Cause probable : `lancer_named.sh` ne laisse qu'1 s à l'ancien `named` pour s'arrêter, et la préparation relançait le résolveur deux fois de suite. Aucun mail n'a pu partir (« msa.alice.test : nom inconnu dans le DNS »).
  - **Résultats valables** (ne dépendent pas du DNS) : T7 (3 attaques sur l'annuaire), T8 (annuaire injoignable, mode strict), T11 (P6 et refus du retour arrière), coût de la clé jetable, tailles des requêtes.
  - **À refaire** : T0 à T6, T9, T10, T12, T13 (envois).
  - Correction : `lvn_tests.sh` arrête proprement `named` et vérifie le DNS (`verifier_dns`), et le tuto a un §2 bis. Résultats bruts : `lvn_resultats.txt`, `resulat_journal.txt`.
- **4 déc.** : spécification détaillée du protocole écrite pour la RFC (`SPEC_PROTOCOLE_LVN.md`), avec 11 points à trancher.
- **2 déc.** : développement complet hors IMUNES (RSA, annuaire, P3, P4, P6, faux annuaire), 40 vérifications locales OK. Script `imunes/lvn_tests.sh` et tuto prêts, **non testés dans IMUNES**.
- **2 déc.** : VM FreeBSD écartée. Le Mac est en ARM, il faudrait FreeBSD arm64 sous UTM, l'interface graphique (X11) pour IMUNES, et reconstruire le système des nœuds avec `named`, `dig` et Python comme sur les PC de l'école. Trop long et risqué avant le 13 décembre. On garde les PC Ensimag.
