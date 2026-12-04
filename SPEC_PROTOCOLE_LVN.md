# Spécification du protocole LVN, telle qu'implémentée

Document de travail pour écrire la RFC. **Tout ce qui suit décrit le code actuel** (`labo/lvn.py`, `labo/rsa_jouet.py`, `labo/annuaire.py`, `labo/themes/bout_en_bout.py`).
Les mots DOIT / NE DOIT PAS / DEVRAIT / PEUT sont des propositions de formulation pour la RFC. Chacun correspond à ce que fait le code.
Les points où le code fait un choix discutable sont regroupés à la fin (§12). Il faut les trancher avant d'écrire la RFC : soit on corrige le code, soit on décrit ce choix.

---

## 1. Vue d'ensemble

| Élément | Où ça circule | Format |
|---|---|---|
| Mail chiffré | chaîne SMTP normale (MSA → MTA → MX → MDA) | en-tête `X-LVN` + corps « armure » (§4) |
| Requête à l'annuaire | TCP, du poste vers l'annuaire, port **7070** | une ligne `LVN1 <base64>` (§5) |
| Réponse de l'annuaire | TCP, même connexion | une ligne `LVN1 <base64>` ou `LVN1-ERREUR <texte>` (§5) |
| Mail de confirmation (P4) | SMTP, de l'annuaire vers l'adresse à vérifier | mail texte (§7.3) |
| Défi DNS (P4, option) | zone DNS du domaine de l'utilisateur | TXT `<local>._lvn-defi.<domaine>` (§7.4) |
| Liste de confiance (P2/P6) | fichier sur le poste + champ `maj` des réponses | JSON (§8) |
| Mode naïf (l'« avant », hors protocole) | zone DNS du destinataire | TXT `<local>._lvn.<domaine>` (§10) |

Terminologie (à reprendre telle quelle dans la RFC et le bilan) :
- **client LVN** : le logiciel de messagerie (MUA) de l'expéditeur ou du destinataire ;
- **annuaire** : le serveur de clés de confiance (« Charles Public Key ») ;
- **liste de confiance** : les annuaires connus du client, avec leurs clés (écrite « en dur » sur le poste) ;
- **défi** : la valeur aléatoire envoyée dans une requête, que la réponse doit contenir ;
- **clé de retour** : la clé publique pour laquelle l'annuaire chiffre sa réponse ;
- **demande** : un enregistrement de clé en attente de confirmation (P4) ;
- **code** : le secret envoyé par mail pour confirmer une demande.

---

## 2. Briques cryptographiques

### 2.1 Clés RSA

- Taille : **2048 bits** pour toutes les clés générées : utilisateurs, annuaire, clés jetables.
- Exposant public **e = 65537**, toujours. Il n'est jamais transmis.
- **Forme texte d'une clé publique** (`cle`, `cle_retour`, TXT naïf, liste de confiance) : base64 standard (RFC 4648 §4, avec `=` de remplissage) du module `n` en gros-boutiste, sur exactement `k = ceil(bits/8)` octets (256 octets → **344 caractères**).
- Le récepteur d'une clé DOIT la refuser si le base64 est invalide ou si `n` fait moins de **1024 bits**.

### 2.2 Empreinte d'une clé

`empreinte = SHA-256(octets de n)`. On garde les 16 premiers caractères hexadécimaux en minuscules, groupés par 4 avec `:`.
Exemple : `7a0a:8391:f0c1:1adb`. Elle sert à l'affichage et dans l'en-tête `X-LVN` (paramètre `k`).

### 2.3 RSA-OAEP

RSAES-OAEP de la RFC 8017 §7.1, avec : fonction de hachage **SHA-256**, MGF **MGF1-SHA-256**, étiquette (label) **vide**.
Taille maximale du message : `k − 66` octets (190 octets en 2048 bits).

### 2.4 Bloc hybride LVN

Tout ce qui est chiffré (corps de mail, requêtes, réponses) l'est sous cette forme :

```
bloc = version (1 octet, 0x01)
     | L (2 octets, gros-boutiste) = longueur de l'enveloppe = k (256 en RSA-2048)
     | enveloppe = RSA-OAEP(clé publique du destinataire, K)      (L octets)
     | tag = HMAC-SHA-256(Ki, version | L | enveloppe | C)        (32 octets, non tronqué)
     | C   = texte chiffré                                         (même longueur que le clair)
```

Avec :
- `K` = 32 octets aléatoires, tirés à chaque bloc ;
- `Kc = SHA-256("LVN-chiffrement" ‖ K)` et `Ki = SHA-256("LVN-integrite" ‖ K)` (préfixes ASCII, sans accent ni zéro final) ;
- flux : `F = SHA-256(Kc ‖ 0⁸) ‖ SHA-256(Kc ‖ 1⁸) ‖ …`, où `i⁸` est le compteur `i` sur 8 octets gros-boutistes, à partir de 0 ; on garde les premiers octets ;
- `C = clair XOR F`.

Surcoût fixe : **291 octets** (1 + 2 + 256 + 32) avant base64.

Déchiffrement : le récepteur DOIT, dans cet ordre :
1. vérifier que `version = 0x01` et que la longueur totale est ≥ 3 + L + 32 ;
2. déchiffrer l'enveloppe avec OAEP (échec si mauvaise clé) ;
3. vérifier le tag HMAC en temps constant, **avant** d'utiliser le clair ;
4. déchiffrer `C`.

Tout échec DOIT être traité comme « mauvaise clé ou bloc modifié ». Le clair NE DOIT PAS être utilisé.

> À dire dans la RFC : le flux SHA-256 + HMAC est la construction « jouet » du bac à sable. Une version réelle utiliserait AES-GCM ou ChaCha20-Poly1305 à cet endroit.

---

## 3. Identifiants

- **Identifiant LVN** d'une adresse : `lvn:` + l'adresse, sans `<>` ni espaces, **en minuscules**. Exemple : `lvn:bob@bob.test`.
- L'annuaire DOIT refuser tout identifiant qui ne correspond pas à :
  `^lvn:[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]+$`
- Le préfixe `lvn:` sépare les espaces de noms. Un autre protocole PEUT utiliser le même annuaire avec un autre préfixe : c'est votre section 7 du bilan.

ABNF :
```abnf
lvn-id      = "lvn:" local "@" domain
local       = 1*( %x61-7A / DIGIT / "." / "_" / "%" / "+" / "-" )   ; minuscules
domain      = 1*( %x61-7A / DIGIT / "." / "-" ) "." 1*%x61-7A
```

---

## 4. Le mail chiffré (P1)

### 4.1 Ce que fait l'expéditeur

1. Il obtient la clé du destinataire (§6, opération CHERCHER).
2. Il chiffre **uniquement le corps** : les octets UTF-8 du corps, sans les sauts de ligne finaux. Les en-têtes (From, To, **Subject**, Date…) restent en clair. C'est le verrou V5.
3. Il remplace le corps par l'**armure** (§4.3).
4. Il ajoute l'en-tête `X-LVN` **en première ligne** des en-têtes.
5. Il ne change pas `Content-Type` (`text/plain; charset=utf-8`). Le mail n'utilise pas de structure MIME en plusieurs parties.

### 4.2 En-tête `X-LVN`

```
X-LVN: v=1; a=rsa2048-oaep-sha256+hmac-sha256; k=7a0a:8391:f0c1:1adb
```

```abnf
x-lvn-header = "X-LVN:" SP "v=1" ";" SP "a=" algo ";" SP "k=" fingerprint CRLF
algo         = "rsa2048-oaep-sha256+hmac-sha256"
fingerprint  = 4HEXDIGL ":" 4HEXDIGL ":" 4HEXDIGL ":" 4HEXDIGL
HEXDIGL      = DIGIT / %x61-66                       ; hexadécimal minuscule
```
`k` = empreinte (§2.2) de la clé **du destinataire** utilisée pour chiffrer.

### 4.3 Armure du corps

```
-----BEGIN LVN MESSAGE-----
<base64 du bloc hybride, lignes de 64 caractères, la dernière éventuellement plus courte>
-----END LVN MESSAGE-----
```

```abnf
lvn-body   = begin-line 1*b64-line end-line
begin-line = "-----BEGIN LVN MESSAGE-----" CRLF
end-line   = "-----END LVN MESSAGE-----" [CRLF]
b64-line   = 1*64( ALPHA / DIGIT / "+" / "/" / "=" ) CRLF
```

Exemple réel (corps « Mon mot de passe est hunter2 », 28 octets → bloc de 319 octets) :
```
X-LVN: v=1; a=rsa2048-oaep-sha256+hmac-sha256; k=7a0a:8391:f0c1:1adb
From: alice@alice.test
To: bob@bob.test
Subject: Confidentiel
Date: ...
Message-ID: ...
Content-Type: text/plain; charset=utf-8

-----BEGIN LVN MESSAGE-----
AQEAVVeXRkVkHu+08Yq1HgXqcqsqyJg2Kef6OTqiFAganyeU2zxa2/K/ozEHReKv
jHwJ2A/Zblu4Fh1hlhnmV6XQ0dOVO10ZHmEp0DGrk3CYinOjrlLgPiRSMx1qJoMX
C6FnKRmKyhXPfieqT5iM0zN2c8fpAEocaHbkerF3pY9MSwRiuPFRdi05GGxHZOdK
kHhzKt8oa1Vi8OI0j4Pr4yTrfLTPm5g+TVn/R+f5Mujjl93IQjNpigAn+Ym2rV6d
CSATlV78YXUpT/CUvh3irRqLIhH2uugPuInP7NKn45oLRPaISj90u4x0jTHURjwO
fUjKqoeD6MrxpsX9mRuECIbCfeGQD1WpCV5KlYLfo2MHbYDqbdv9JOzAc1BNv7ie
FRJ3AvUBcSXTCc5xKC1VnrjAkgaNGPTd7irz/VEufA==
-----END LVN MESSAGE-----
```
(`AQEA` en tête = octets `01 01 00` : version 1, L = 0x0100 = 256.)

### 4.4 Ce que fait le destinataire

- Il cherche dans le corps la **première** ligne `-----BEGIN LVN MESSAGE-----`, puis la ligne `-----END LVN MESSAGE-----` suivante. Les espaces autour sont ignorés.
- **Le déchiffrement est tenté dès que l'armure est présente, même sans en-tête `X-LVN`** (voir §12).
- Il concatène les lignes intermédiaires, décode le base64 (base64 invalide = échec), puis déchiffre avec sa clé privée (§2.4).
- Tout texte **avant ou après** l'armure n'est pas protégé : un serveur a pu l'ajouter, comme le pied de page du relais. Le client DOIT l'afficher séparément, signalé comme « non protégé ». Il NE DOIT PAS le mélanger au texte déchiffré.
- En cas d'échec (mauvaise clé, tag faux), le client DOIT avertir l'utilisateur et NE DOIT PAS afficher de clair.
- En-tête `X-LVN` présent mais pas d'armure : le client DEVRAIT avertir (« X-LVN présent mais corps non chiffré »).
- Pas d'armure et pas d'en-tête : mail ordinaire, affiché tel quel.
- L'implémentation ajoute, **à l'affichage uniquement** (il ne circule jamais), un en-tête `X-LVN-Resultat` : `déchiffré…`, `ÉCHEC du déchiffrement : …`, `chiffré, mais aucune clé privée…`.

---

## 5. Transport avec l'annuaire

- **TCP**, port **7070**. **Une** requête et **une** réponse par connexion. L'annuaire ferme ensuite.
- Chaque message tient sur **une ligne ASCII** terminée par `LF` (`\n`). Le récepteur ignore les espaces et `CR` en fin de ligne. Taille maximale lue : **256 Kio**.
- Délais dans le code : le client attend au plus **10 s** pour se connecter, puis 10 s pour lire. L'annuaire abandonne une connexion muette après **15 s**.

```abnf
request-line  = "LVN1" SP b64 LF                  ; b64 = bloc hybride (§2.4) chiffré pour l'annuaire
response-line = "LVN1" SP b64 LF                  ; bloc hybride chiffré pour la clé de retour
              / "LVN1-ERREUR" SP error-text LF    ; non chiffré, non authentifié
b64           = 1*( ALPHA / DIGIT / "+" / "/" / "=" )
error-text    = 1*( %x20-7E / UTF8-non-ascii )
```

Les deux seules erreurs non chiffrées de l'annuaire :

| Cas | Ligne renvoyée |
|---|---|
| la ligne ne commence pas par `LVN1 ` | `LVN1-ERREUR format inconnu` |
| base64 invalide, déchiffrement impossible, JSON invalide, `v ≠ 1`, `cle_retour` invalide, `defi` absent ou de moins de 16 caractères | `LVN1-ERREUR requête illisible` |

Toutes les autres erreurs sont renvoyées **chiffrées et authentifiées**, avec `statut: "REFUSE"` (§6).

---

## 6. Requêtes et réponses (P3)

### 6.1 Encodage JSON

Le contenu chiffré est un objet JSON encodé en UTF-8, sous **forme canonique** : clés triées, aucun espace (`,` et `:` sans espace), caractères non ASCII écrits tels quels (sans `\u`).
La forme canonique n'est **obligatoire que pour le calcul de `etat`** (§8.2). Pour le reste, n'importe quel JSON valide est accepté. Les champs inconnus sont ignorés.

### 6.2 Champs communs d'une requête

| Champ | Type | Valeur |
|---|---|---|
| `v` | entier | `1` |
| `op` | texte | `"CHERCHER"`, `"ENREGISTRER"` ou `"CONFIRMER"` |
| `id` | texte | identifiant LVN (§3) |
| `defi` | texte | **base64 de 32 octets aléatoires** (44 caractères), tirés à chaque requête et à chaque annuaire essayé |
| `cle_retour` | texte | clé publique (§2.1) pour laquelle l'annuaire chiffrera sa réponse |
| `etat` | texte | SHA-256 de la liste de confiance du client, en hexadécimal minuscule (64 caractères) (§8.2) |

### 6.3 Champs communs d'une réponse

| Champ | Type | Valeur |
|---|---|---|
| `v` | entier | `1` |
| `defi` | texte | **exactement la valeur `defi` de la requête, renvoyée à l'identique** |
| `statut` | texte | `TROUVE`, `INCONNU`, `EN_ATTENTE`, `ENREGISTRE` ou `REFUSE` |
| `raison` | texte | présent si `statut = REFUSE` : explication lisible |
| `maj` | objet | présent si l'`etat` du client diffère de la liste diffusée par l'annuaire (§8) |

### 6.4 Le défi : valeur attendue et ce qu'il prouve

- Le client tire 32 octets aléatoires (générateur cryptographique) et envoie leur base64 dans `defi`.
- L'annuaire **ne calcule rien** : il recopie `defi` tel quel dans la réponse.
- Le client DOIT rejeter la réponse si `defi` n'est pas **identique, caractère pour caractère**, à celui qu'il a envoyé.
- Le défi prouve l'origine de la réponse sans signature. Il ne circule que **dans la requête chiffrée pour la clé de l'annuaire**. Seul le détenteur de la clé privée de l'annuaire peut donc le connaître et le renvoyer.
- Il empêche aussi le **rejeu** : une ancienne réponse contient un ancien défi.

### 6.5 Règles du client à la réception

Pour chaque annuaire de la liste de confiance, dans l'ordre, en sautant ceux marqués `revoque` :

1. Calculer l'adresse : résolution DNS (A) du `nom` de l'annuaire, sinon le champ `ip`. Le port vient du champ `port`, sinon 7070.
2. **Échec réseau** (connexion refusée, délai dépassé…) : passer à l'annuaire suivant. Si aucun ne répond : **« annuaire injoignable »** (§9).
3. **Quelque chose a répondu** : la suite est jugée définitivement, **sans essayer les annuaires suivants**. Le client DOIT rejeter la réponse (« réponse non authentique », §9) dans chacun de ces cas :
   - la ligne ne commence pas par `LVN1 `. Cela inclut `LVN1-ERREUR …` et une connexion fermée sans réponse ;
   - le base64 ou le déchiffrement échoue (tag HMAC faux = réponse modifiée en route) ;
   - le JSON n'est pas un objet, ou `defi` est différent.
4. Sinon, appliquer `maj` s'il est présent (§8.3), puis traiter `statut`.

Le nom DNS de l'annuaire sert seulement à le **trouver**, jamais à lui faire confiance. Un DNS détourné mène au mieux à un « réponse non authentique » (test T7).

### 6.6 La clé de retour

| Opération | Clé de retour |
|---|---|
| CHERCHER | **au choix du client** : sa clé personnelle (comportement par défaut) **OU** une clé jetable (`LVN_CLE_RETOUR=jetable`). S'il n'a pas de clé personnelle, il DOIT utiliser une clé jetable. L'annuaire ne fait aucune différence. |
| ENREGISTRER | la clé à enregistrer, et elle seule : c'est la preuve de possession (§7.1) |
| CONFIRMER | la clé de la demande |

Une clé jetable est une paire RSA-2048 générée pour une seule requête puis oubliée. Elle coûte environ 0,5 s à générer en Python pur.

---

## 7. Les opérations

### 7.1 CHERCHER

Requête : champs communs.

Exemple de clair de la requête (forme canonique ; les clés RSA sont tronquées ici, elles font 344 caractères) :
```json
{"cle_retour":"zX8g+jRpxDp4…","defi":"8Hq3…(44 car.)","etat":"060ecd4f694cfae2733f580823092ecabfd711dd03dd4c28b617bf72f2e5af3b","id":"lvn:bob@bob.test","op":"CHERCHER","v":1}
```
Taille réelle : JSON d'environ 535 octets → bloc de 826 octets → ligne `LVN1 …` d'environ **1 109 caractères**.

Réponses :
| statut | champs en plus | sens |
|---|---|---|
| `TROUVE` | `cle` | la clé publique enregistrée pour `id` |
| `INCONNU` | — | aucune clé pour `id` |
| `REFUSE` | `raison` | identifiant invalide, opération inconnue, champ manquant |

```json
{"cle":"4MTXZ8WaRIu4…","defi":"8Hq3…","statut":"TROUVE","v":1}
```

Le client DOIT vérifier que `cle` est une clé valide (§2.1).

### 7.2 ENREGISTRER (P4, étape 1)

Requête : champs communs + `cle` (la clé publique à enregistrer). `cle_retour` DOIT être **identique** à `cle`, sinon `REFUSE` (« cle_retour doit être la clé à enregistrer »).

Ce que fait l'annuaire :
1. Il crée une **demande** : 10 octets aléatoires en base32 minuscule sans `=`, soit **16 caractères** `[a-z2-7]` (ex. `vzwqwdo46j5rw2mt`).
2. Il crée un **code** : 8 chiffres décimaux, avec zéros à gauche (ex. `04718263`).
3. Il garde en mémoire `{id, cle, code, expire = maintenant + 600 s, essais = 0}`.
4. Il envoie le code par mail à l'adresse (§7.3). Si l'envoi échoue : `REFUSE` (« impossible d'envoyer le code par mail : … »).

Réponse :
```json
{"defi":"…","demande":"vzwqwdo46j5rw2mt","statut":"EN_ATTENTE","v":1}
```
Si l'annuaire exige le défi DNS (option `exiger_dns`), il ajoute :
```json
"dns":{"nom":"bob._lvn-defi.bob.test","valeur":"vzwqwdo46j5rw2mt"}
```

La réponse est chiffrée pour la clé à enregistrer. Seul celui qui détient la clé privée correspondante connaît donc le numéro de demande.

Une demande ne remplace pas les précédentes : plusieurs demandes peuvent être en attente pour le même `id`.

### 7.3 Le mail de confirmation

Envoyé directement au MX du domaine (port 25), depuis `annuaire@thirdservices.test`, avec `EHLO annuaire.thirdservices.test` :

```
From: annuaire@thirdservices.test
To: bob@bob.test
Subject: [LVN] Code de confirmation de votre cle publique
Content-Type: text/plain; charset=utf-8

Quelqu'un (vous ?) demande a enregistrer une cle publique pour bob@bob.test.
Empreinte de la cle : 7a0a:8391:f0c1:1adb
Demande : vzwqwdo46j5rw2mt
Code LVN : 04718263

Si ce n'est pas vous, ignorez ce message : sans ce code, la cle ne sera pas enregistree.
```
Les lignes `Demande : ` et `Code LVN : ` sont celles que lisent les tests automatiques. Pour la RFC, seuls le code et la demande comptent ; le texte autour est libre.

### 7.4 CONFIRMER (P4, étape 2)

Requête : champs communs + `demande` (16 caractères) + `code` (8 chiffres). `cle_retour` = la clé de la demande.

L'annuaire vérifie **dans cet ordre** et s'arrête à la première erreur (toutes renvoient `REFUSE` avec la `raison` indiquée) :

| # | Vérification | `raison` |
|---|---|---|
| 1 | la demande existe, appartient au même `id` et n'a pas expiré (600 s) | `demande inconnue ou expirée` |
| 2 | `cle_retour` = clé de la demande | `la confirmation doit venir du détenteur de la clé` |
| 3 | `code` correct (comparaison en temps constant). Sinon `essais + 1` ; au **3e** essai faux, la demande est **supprimée** | `code faux` |
| 4 | si `exiger_dns` : un TXT au nom `<local>._lvn-defi.<domaine>` a pour valeur **exactement** le numéro de demande | `défi DNS absent de <nom>` |

Si tout est bon : la demande est supprimée (usage unique), la clé est enregistrée pour `id` et **remplace** l'éventuelle clé précédente. Réponse :
```json
{"defi":"…","statut":"ENREGISTRE","v":1}
```

Défi DNS, format de zone :
```
bob._lvn-defi IN TXT "vzwqwdo46j5rw2mt"
```
`<local>` est la partie locale de l'adresse, en minuscules.

---

## 8. Liste de confiance et mises à jour (P2, P6)

### 8.1 Format

```json
{
  "version": 1,
  "annuaires": [
    {"nom": "annuaire.thirdservices.test", "ip": "35.233.41.177", "port": 7070,
     "cle": "<clé publique, 344 car.>"},
    {"nom": "…", "ip": "…", "port": 7070, "cle": "…", "revoque": true}
  ]
}
```
| Champ | Obligatoire | Sens |
|---|---|---|
| `version` | oui | entier, croissant à chaque changement |
| `annuaires[].nom` | oui | nom DNS, pour le trouver (§6.5) |
| `annuaires[].ip` | oui | adresse de secours si le DNS ne répond pas |
| `annuaires[].port` | non (7070) | port TCP |
| `annuaires[].cle` | oui | clé publique de l'annuaire : **c'est elle qui porte la confiance** |
| `annuaires[].revoque` | non (faux) | `true` : ne plus jamais contacter cet annuaire |

Sur le poste : la liste **livrée avec le système** (`labo/lvn_annuaires.json`, en lecture seule) et la **dernière mise à jour reçue** (`/var/5MMRAS/lvn/annuaires.json`). Le client utilise celle des deux qui a la `version` la plus grande.

### 8.2 Le champ `etat`

`etat = SHA-256( JSON canonique (§6.1) de la liste de confiance complète utilisée par le client )`, en hexadécimal minuscule.
Pour que client et annuaire trouvent la même empreinte, la RFC DOIT fixer la forme canonique exactement :
- clés triées par ordre des codes Unicode ;
- séparateurs `,` et `:` sans espace ;
- UTF-8 sans échappement `\u` ;
- nombres entiers en décimal.

Exemple de début de forme canonique :
```
{"annuaires":[{"cle":"qo/+l1B6…","ip":"35.233.41.177","nom":"annuaire.thirdservices.test","port":7070}],"version":1}
```

### 8.3 Comportement

- Annuaire : si `etat` de la requête ≠ empreinte de la liste qu'il diffuse, il DOIT joindre `maj` = **sa liste complète** (même format qu'en §8.1) à la réponse, quelle que soit l'opération.
- Client : il NE DOIT accepter `maj` que :
  - dans une réponse **déjà authentifiée** (défi correct) ;
  - si `maj.version` est **strictement supérieure** à la sienne : un retour à une version plus ancienne est ignoré (test T11) ;
  - si toutes les clés de la liste sont valides.
  Il l'enregistre alors localement et l'utilise à partir de la **requête suivante**.

---

## 9. Règles de l'expéditeur (et compatibilité, C5)

| Situation | Comportement du client (code) | Formulation RFC proposée |
|---|---|---|
| CHERCHER → `TROUVE` | chiffre le corps, ajoute `X-LVN` | DOIT chiffrer |
| CHERCHER → `INCONNU` (destinataire sans LVN) | envoie **en clair**, sans `X-LVN` | DOIT envoyer en clair, sans `X-LVN` |
| aucun annuaire joignable | envoie **en clair** avec un avertissement ; avec `LVN_STRICT=1`, **refuse d'envoyer** | DEVRAIT avertir ; PEUT refuser (mode strict) |
| réponse non authentique (§6.5 point 3) | **refuse d'envoyer** (« envoi ANNULÉ ») | DOIT refuser d'envoyer et avertir : attaque probable |
| CHERCHER → `REFUSE` ou statut inconnu | traité comme une réponse non authentique → refus d'envoyer | à trancher (§12) |

Les 4 cas (testés en T10) :
| Expéditeur LVN | Destinataire LVN (clé enregistrée) | Résultat |
|---|---|---|
| oui | oui | chiffré, déchiffré à la lecture |
| oui | non | `INCONNU` → en clair |
| non | oui | en clair, sans `X-LVN` → affiché tel quel |
| non | non | en clair |

À la lecture, un client sans LVN qui reçoit un mail chiffré affiche l'armure, illisible (cas limite de T10).

---

## 10. Mode naïf (l'« avant », hors protocole)

Il ne fait pas partie du protocole LVN. On le décrit dans la RFC comme l'alternative écartée, ou seulement dans le bilan.

- Nom : `<local en minuscules>._lvn.<domaine>`, ex. `bob._lvn.bob.test`.
- Valeur TXT (après concaténation des chaînes) : `v=LVN1; k=rsa; p=<clé publique §2.1>`.
- Lecture : on découpe sur `;`, puis on lit les paires `clé=valeur`, en ignorant les espaces. On retient le premier TXT qui a `v=LVN1`, `k=rsa` et `p` non vide.
- Dans la zone, la valeur est découpée en chaînes de 200 caractères (`"…" "…"`), car une chaîne TXT est limitée à 255 octets.

---

## 11. Constantes

| Constante | Valeur |
|---|---|
| Version de protocole | `1` (préfixe de ligne `LVN1`, champ `v`, octet de version du bloc `0x01`) |
| Port TCP de l'annuaire | 7070 |
| Taille des clés | RSA-2048, e = 65537, minimum accepté 1024 bits |
| Défi | 32 octets aléatoires, base64 (44 car.) ; l'annuaire exige au moins 16 caractères |
| Demande | 10 octets aléatoires, base32 minuscule, 16 caractères |
| Code | 8 chiffres décimaux |
| Validité d'une demande | 600 s |
| Essais de code | 3, puis la demande est supprimée |
| Longueur maximale d'une ligne | 256 Kio |
| Délais | client 10 s, annuaire 15 s |
| Lignes d'armure | 64 caractères base64 |
| Préfixe d'identifiant | `lvn:` |
| Noms DNS | `<local>._lvn.<dom>` (mode naïf), `<local>._lvn-defi.<dom>` (défi P4), `annuaire.thirdservices.test` (annuaire) |
| Expéditeur des codes | `annuaire@thirdservices.test` |

---

## 12. Points à trancher avant d'écrire la RFC

Le code fait les choix suivants, souvent par simplicité. Pour chacun : soit on l'écrit tel quel dans la RFC, soit on corrige le code (c'est rapide) pour que les deux restent cohérents. La grille (R1) exige que « la RFC corresponde à ce que vous avez implémenté ».

1. **Connexion fermée sans réponse** (ou `LVN1-ERREUR`) = « réponse non authentique » → envoi annulé. On pourrait plutôt la traiter comme « injoignable » et essayer l'annuaire suivant. Le comportement actuel est plus sûr, mais un annuaire en panne bloque l'envoi.
2. **`REFUSE` sur CHERCHER** → envoi annulé (classé « statut inattendu »). On pourrait envoyer en clair avec un avertissement.
3. **Le destinataire déchiffre même sans en-tête `X-LVN`** si l'armure est présente. C'est tolérant (un relais pourrait supprimer l'en-tête), mais la RFC du bilan dit « le destinataire lit le header ». Il faut choisir : DOIT ou DEVRAIT tenir compte de l'en-tête.
4. **Le paramètre `k` de `X-LVN` n'est pas vérifié** par le destinataire. Il pourrait l'utiliser pour choisir la bonne clé privée s'il en a plusieurs (après un changement de clé, les anciens mails sont chiffrés pour l'ancienne).
5. **`a=rsa2048-…` est écrit en dur**, même si la clé faisait une autre taille. Une seule valeur est définie pour l'instant ; il suffit de l'écrire ainsi dans la RFC.
6. **La partie locale de l'adresse est mise en minuscules.** Strictement, SMTP (RFC 5321) la considère sensible à la casse. C'est un choix simplificateur à assumer.
7. **Les demandes en attente sont en mémoire** : un redémarrage de l'annuaire les perd. C'est sans conséquence pour la sécurité, mais à mentionner.
8. **`maj` est renvoyé à chaque requête** tant que l'empreinte du client diffère, même si le client a une version plus récente. C'est du volume inutile, pas une faille (le client l'ignore).
9. **Pas d'opération de suppression ni de révocation** d'une clé utilisateur : on ne peut que la remplacer par ENREGISTRER + CONFIRMER.
10. **L'annuaire ne fait pas tourner sa propre clé** (P6 transporte les clés d'annuaires, mais aucune transition n'est prévue). C'est la limite de la section 6 du bilan (« pas eu le temps »).
11. **Pas de taille maximale du corps** ni de délai pour les mails. Le chiffrement accepte n'importe quelle taille.
