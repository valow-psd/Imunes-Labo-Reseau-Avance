---
title: RFC Protocole LVN pour le chiffrement bout en bout de mail
abbrev: RFC LVN
docname: draft-5mmras-groupe-E-mecanisme-E
category: Expérimental
date: 2026-12-13
workgroup: 5MMRAS
lang: fr
author: Nathan Guillermo | Grenoble INP - Ensimag | nathan.guillermo@grenoble-inp.org
author: Léonard Brunner | Grenoble INP - Ensimag | leonard.brunner@grenoble-inp.org
author: Valentin Munch | Grenoble INP - Ensimag | valentin.munch@grenoble-inp.org
---

<!--
  Modèle de RFC, en français. Pour écrire en anglais, partez de rfc-en.md.
  Ces commentaires sont des consignes : ils n'apparaissent pas dans la RFC produite.
  Après chaque modification : make, puis ouvrez rfc-fr.txt ou rfc-fr.html.

  Le but : qu'un autre groupe puisse implémenter votre mécanisme avec ce seul document,
  sans vous poser de question (critère R1 de la grille).
-->

# Résumé {-}

<!-- Cinq lignes au plus : le problème, et ce que le mécanisme apporte. -->

Ce document spécifie le protocole LVN permettant le chiffrement de bout en bout du corps des mails.
Il repose sur l'utilisation d'annuaires de cles publiques de confiance.
Le but est de résoudre le problème de l'entité à qui il faut faire confiance. Ce protocole repose sur quelques annuaires considérés comme de confiance, en se basant sur un modèle similaire à celui du DNS. Un mécanisme de challenge permet de récupérer ces clés de manière sécurisée auprès de l'annuaire.
Le protocole assure la confidentialité des messages vis-à-vis des serveurs intermédiaires ainsi que la compatibilité avec l'infrastructure de messagerie existante.

# Introduction

<!--
  Le problème et la faille traitée, en quelques paragraphes. Renvoyez au bilan pour le
  détail de votre démarche : ici, on décrit le mécanisme, pas le chemin pour y arriver.
-->

Lors d'une communication mail non chiffré tout intermédiaires peut lire ou modifier les communications.

Le protocole LVN répond à ce problème en proposant un chiffrement de bout en bout du corps des messages directement au niveau des clients de messagerie (MUA). L'émetteur chiffre le message à l'aide de la clé publique du destinataire, qui peut ensuite le déchiffrer à l'aide de sa clé privée.

La principale difficulté réside dans l'obtention d'une clé publique authentique. Un attaquant capable de substituer la clé publique du destinataire par la sienne pourrait intercepter et déchiffrer les messages. Pour répondre à cette problématique, LVN repose sur des annuaires centralisés de confiance et un mécanisme de challenge permettant d'authentifier leurs réponses.

Le protocole conserve la compatibilité avec l'infrastructure de messagerie existante sans nécessiter de modification du protocole SMTP.
Il se limite à la protection du corps des messages et ne garantit pas la confidentialité des métadonnées (pièces jointes, sujets)

# Conventions et terminologie

Les mots-clés « DOIT », « NE DOIT PAS », « OBLIGATOIRE », « DEVRAIT », « NE DEVRAIT PAS »,
« RECOMMANDÉ », « PEUT » et « OPTIONNEL » de ce document doivent être interprétés comme décrit
dans le BCP 14 [RFC2119] [RFC8174] quand, et seulement quand, ils apparaissent en majuscules,
comme ici. Leur correspondance avec les mots-clés anglais :

| Ce document         | BCP 14                      |
| ------------------- | --------------------------- |
| DOIT, OBLIGATOIRE   | MUST, REQUIRED, SHALL       |
| NE DOIT PAS         | MUST NOT, SHALL NOT         |
| DEVRAIT, RECOMMANDÉ | SHOULD, RECOMMENDED         |
| NE DEVRAIT PAS      | SHOULD NOT, NOT RECOMMENDED |
| PEUT, OPTIONNEL     | MAY, OPTIONAL               |

Ce document emploie les termes de l'architecture du courrier définis dans [RFC5598] (MUA, MSA,
MTA, MDA).

<!-- Définissez ici chaque terme propre à votre mécanisme, une fois pour toutes. -->

- LVN : Nom du protocole.
- L'annuaire : Un ou plusieurs serveurs du protocole LVN
- L'émetteur : La personne qui souhaite envoyer un mail
- Le récepteur : La personne qui reçoit le mail
- Le client : La personne qui réalise une requête à l'annuaire


# Vue d'ensemble

## Récupération de la clé publique du destinataire

Pour envoyer un mail chiffré, l'emetteur DOIT récupérer la clé publique de chiffrement du destinataire via l'annuaire en utilisant le protocole LVN.
L'emetteur DOIT formuler sa requête a une des adresses de l'annuaire qu'il connait et être chiffré en utilisant la clé publique de l'annuaire.
La requête DOIT contenir l'identifiant de la clé publique à obtenir. L'identifiant est au format `lvn:<email-destinataire>`.
La requête DOIT contenir la clé publique avec laquelle l'annuaire chiffre sa réponse (clé de retour).

L'annuaire DOIT répondre via un message chiffré en utilisant la clé publique de l'émetteur de la demande.
La reponse DOIT contenir le challenge (`defi`) de la requête, recopié à l'identique. S'il ne correspond pas, la réponse DOIT être ignorée.
La reponse DEVRAIT contenir la clé publique demandée, s'il elle existe. Sinon le champs de réponse DOIT être vide.
La reponse PEUT contenir des informations complémentaires sur l'annuaire, tel qu'un nouvel annuaire, la supression d'un annuaire ou la moditication des clés publiques.

Si la reponse ne contient pas la clé publique, le MUA PEUT avertir l'utilisateur que son mail ne peut être chiffré et le mail est envoyé sans chiffrement.

## Envoi d'un mail

L'émétteur du mail DOIT utiliser la clé publique du destinataire et ajouter l'en-tête `X-LVN`. Il chiffre le corps du message entre des balises LVN.

A la réception d'un mail, le MUA DOIT vérifier la présence de l'entête X-LVN. Si l'entête est présent, le corps du mail DOIT être décodé en utilisant sa clé privée.

## Mise à jour de sa clé publique dans l'annuaire

Pour mettre à jour ou ajouter une clé publique dans l'annuaire, l'utilisateur DOIT contacter l'annuaire via TCP.
L'utilisateur DOIT envoyer un premier message en indiquant qu'il souhaite mettre à jour la clé `lvn:<son-mail>`.

L'annuaire detecte le prefix `lvn:` et DOIT communiquer un secret en clair qu'il envoye au mail indiqué via la demande.
L'annuaire DEVRAIT conserver en mémoire le secret au plus 10 min après la demande de secret.
L'utilisateur DOIT attendre le mail contenant le secret, le sujet du mail commence par `[LVN]`.
L'utilisateur DOIT envoyer un second message avec la clé `lvn:<son-mail>` et le secret ainsi que sa nouvelle clé publique. Le message DOIT être envoyé au plus tard 10 minutes après l'envoie du premier message.
Le serveur DOIT répondre qu'il a mis à jour l'annuaire si la demande est un succès.


<!--
  Les acteurs, et le déroulement d'un échange : ce qui est publié, ce qui circule, qui vérifie
  quoi. Une figure aide souvent (72 colonnes au plus, entre deux lignes ```).
-->

```
              (1) CHERCHER          +------------+
  +----------+ -------------------> |  Annuaire  |
  | Émetteur |                      | (TCP 7070) |
  | (Alice)  | <------------------- +------------+
  +----------+ (2) TROUVE + clé       |        ^
       |                     (B) code |        | (A) ENREGISTRER
       | (3) mail chiffré     par mail|        |     puis CONFIRMER
       |     (en-tête X-LVN)          v        |
       |     MSA -> MTA -> MDA      +------------+
       +--------------------------> | Récepteur  |
                                    |   (Bob)    |
                                    +------------+
```

(A) et (B) : le récepteur enregistre sa clé publique une fois, avant de recevoir des mails chiffrés. (1) à (3) : l'émetteur récupère cette clé, puis envoie son mail chiffré par les serveurs de mail habituels.

# Spécification

## Données publiées

<!-- Ce qui est publié (dans le DNS, par exemple) : le format exact, et un exemple complet. -->

L'annuaire DOIT publier sous forme de clés valeurs les clés publiques. Les clés DOIVENT être sous la forme `lvn:<email>`. Les valeurs sont des clés publiques au format décrit dans « Clés et chiffrement hybride ».

| Clé | Valeur |
|-----|--------|
| lvn:alice@example.fr | 0LpwG8Ke2Fv1… |
| lvn:bob@example.org | 4MTXZ8WaRIu4… |

## Éléments du protocole

<!--
  Ce qui circule (en-tête, commande SMTP, paramètre…) : la syntaxe exacte en ABNF [RFC5234],
  puis un exemple.
-->

### Clés et chiffrement hybride

Les clés LVN sont des clés RSA [RFC8017] de 2048 bits, avec un exposant public égal à 65537. Une clé publique est transmise sous forme de texte : le module n, écrit en octets (big-endian, 256 octets), puis encodé en base 64 [RFC4648]. L'exposant n'est pas transmis.

L'empreinte d'une clé publique est formée des 16 premiers caractères hexadécimaux (en minuscules) du SHA-256 [FIPS180-4] des octets du module, regroupés par 4 et séparés par `:`. Exemple : `7a0a:8391:f0c1:1adb`.

RSA ne permet de chiffrer que des données courtes. Toute donnée chiffrée par LVN (requête, réponse, corps du mail) DOIT donc utiliser le chiffrement hybride suivant :

1. L'émetteur tire au hasard une clé K de 32 octets, différente pour chaque message.
2. Il calcule Kc = SHA-256("LVN-chiffrement" || K) et Ki = SHA-256("LVN-integrite" || K).
3. Il chiffre K avec RSA-OAEP [RFC8017] pour la clé publique du destinataire, avec SHA-256, MGF1-SHA-256 et un label vide. Le résultat est l'enveloppe.
4. Il chiffre les données par un OU exclusif avec le flux SHA-256(Kc || 0) || SHA-256(Kc || 1) || …, où le compteur est un entier de 8 octets big-endian. Le flux est coupé à la longueur des données.
5. Il calcule un HMAC-SHA-256 [RFC2104] avec la clé Ki, sur la tête du bloc (version, longueur et enveloppe) suivie des données chiffrées.

```
bloc      = version longueur enveloppe hmac chiffre
version   = %x01
longueur  = 2OCTET    ; taille de l'enveloppe, big-endian
enveloppe = *OCTET    ; K chiffrée par RSA-OAEP (256 octets)
hmac      = 32OCTET   ; HMAC-SHA-256 avec Ki, sur
                      ; version longueur enveloppe chiffre
chiffre   = *OCTET    ; données XOR flux(Kc)
```

Le destinataire déchiffre K avec sa clé privée, recalcule Kc et Ki, et DOIT vérifier le HMAC avant de déchiffrer les données. Si la version est inconnue, si le bloc est trop court, ou si le HMAC est faux, le bloc DOIT être rejeté : il a été modifié en route, ou il n'est pas destiné à cette clé.

### Trame de communication

Le protocole d'échange avec l'annuaire est réalisé en TCP sur le port 7070.
Toute requêtes doivent respecter les règles suivantes :

#### Encapsulation LVN

Une requête DOIT toujours commencer par `LVN1`. Suivi d'un espace, puis du corps du message qui correspond à du JSON chiffré, encodé en base 64. La requête DOIT finir par un saut de ligne.

Une réponse valide DOIT commencer par `LVN1` suivi d'un espace. Ensuite la réponse DOIT contenir l'objet JSON de réponse encodé en base 64 suivi d'un saut de ligne. 
Une réponse contenant une erreur commence par `LVN1-ERREUR` suivi d'un espace. Du motif du refus en clair et d'un saut de ligne.

```
request-line  = "LVN1" SP b64 LF
                ; b64 = bloc hybride chiffré pour l'annuaire
response-line = "LVN1" SP b64 LF
                ; bloc hybride chiffré pour la clé de retour
              / "LVN1-ERREUR" SP error-text LF
                ; non chiffré, non authentifié
b64           = 1*( ALPHA / DIGIT / "+" / "/" / "=" )
error-text    = 1*( %x20-7E / UTF8-non-ascii )
```

La réponse `LVN1-ERREUR` se produit si la requête ne peut pas être lue (déchiffrement impossible, JSON mal formaté, version invalide, champs `defi` ou `cle_retour` absents ou invalides).
Si la requête est lisible mais que l'opération est inconnue, que l'identifiant est invalide ou qu'il manque un champ propre à l'opération, l'annuaire répond normalement avec le statut `REFUSE`.


Le client DOIT envoyer sa requête à l'un des annuaires qu'il connait, par exemple dans l'ordre de sa liste. Si une connexion à un annuaire échoue il DEVRAIT tenter un autre annuaire.
Si un annuaire répond mais que la réponse est invalide (indéchiffrable, ou avec un `defi` différent), le client DOIT la rejeter et NE DOIT PAS tenter un autre annuaire pour la même requête : un tiers répond à la place de l'annuaire.

Le client DEVRAIT chercher l'adresse IP de l'annuaire à partir de son nom dans le DNS, et utiliser l'adresse IP de sa liste si le DNS ne répond pas. Une fausse adresse donnée par le DNS ne permet pas d'attaque : seul le vrai annuaire possède la clé privée qui permet de lire la requête et d'y répondre.

Exemple (corps du message tronqué) :
```bash
# Requête et réponse
LVN1 ewogICJ2Ijo...fQ= 

LVN1-ERREUR Impossible de déchiffrer le message
```


#### Corps du message

Le corps du message DOIT être un objet JSON [RFC8259] chiffré avec le chiffrement hybride (voir « Clés et chiffrement hybride »), pour la clé publique du destinataire : la clé de l'annuaire pour une requête, la `cle_retour` pour une réponse.

##### Requête

Un objet JSON de **requête** DOIT toujours contenir les entrées suivantes :
| Clé | Valeur | Description |
|-----|--------|-------------|
| `v`| 1| Version du protocole |
| `op`| `CHERCHER` \| `ENREGISTRER` \| `CONFIRMER` | Opération demandé à l'annuaire |
| `id`| IDENTIFIANT| Valeur de la ressource demandé|
| `defi` | texte| Valeur aléatoire du secret |
| `cle_retour` | texte| Clé publique utilisé par le l'annuaire pour chiffrer la réponse |
| `etat`| texte| Empreinte des méta-données des annuaires que le client possède (voir « Méta-données et Mise à jour des annuaires »)|

L'ABNF de l'identifiant :
```
lvn-id      = "lvn:" local "@" domain
local       = 1*( %x61-7A / DIGIT / "." / "_" / "%" / "+" / "-" )
              ; minuscules
domain      = 1*( %x61-7A / DIGIT / "." / "-" ) "." 1*%x61-7A
```

Le champs defi DOIT faire au moins 16 caractères, DOIT être aléatoirement créé et DOIT être différent pour chaque requête. Il DEVRAIT correspondre à 32 octets aléatoires encodés en base 64. Dans les exemples de ce document, sa valeur est tronquée.

---

Un objet JSON de **réponse** DOIT toujours contenir les entrées suivantes :
| Clé | Valeur | Description |
|-----|--------|-------------|
| `v`| 1| Version du protocole |
| `statut`| `TROUVE` \| `INCONNU` \| `EN_ATTENTE` \| `ENREGISTRE` \| `REFUSE` | Réponse de la requete |
| `defi` | texte| Valeur identique au secret de la requête |

Un objet JSON de **réponse** PEUT contenir les entrées suivantes :
| Clé | Présent si  | Valeur | Description |
|-|---|-|-|
| `raison` | `statut = REFUSE`  | texte| Indique en langage naturel la raison du refus |
| `cle` | `statut = TROUVE` | texte| Clé publique demandée |
| `demande` | `statut = EN_ATTENTE` | texte| Identifiant de la demande d'enregistrement |
| `maj`| Si l'`etat` de la requete diffère de l'empreinte des méta-données de l'annuaire | objet JSON| Méta-données des annuaires à jour|

L'entrée `maj` contient un objet JSON qui contient les IPs et Clé publique des annuaires.

---

Si la réponse contient un defi différent de celui de la requête, l'émetteur DOIT ignorer la réponse. C'est un signe que la communication a été compromise et la réponse ne peut être authentifié comme provenant de l'annuaire.

### Requête de clé publique

#### Requête
L'emetteur DOIT utiliser l'op `CHERCHER` pour demander une clé publique. L'id du corps du message DOIT correspondre à la clé demandée au format `lvn:<email>`.
La `cle_retour` est libre de choix de l'utilisateur, il peut s'agir d'une clé jetable ou d'une clé persistante. Une clé jetable évite que l'annuaire sache quel utilisateur fait la recherche (voir « Considérations de vie privée »).

Exemple de corps de message de la requête de clé publique (valeurs tronquées) :
```json
{
  "v":1,
  "op":"CHERCHER",
  "id":"lvn:bob@bob.test",  
  "cle_retour":"zX8g+jRpxDp4…",
  "defi":"8Hq3",
  "etat":"3f1c9a07…"
}
```

#### Réponse

Le statut de la réponse DOIT soit être `TROUVE` si la clé existe dans l'annuaire ou `INCONNU` si la clé n'est pas présente.
Le champs `cle` de la réponse contient la ressource demandée.

Exemple de réponse si la ressource est trouvée ou si elle n'est pas trouvée :
```json
{
  "v":1,
  "statut":"TROUVE",
  "cle":"4MTXZ8WaRIu4…",
  "defi":"8Hq3"
}
```
```json
{
  "v":1,
  "statut":"INCONNU",
  "defi":"8Hq3"
}
```


### Mise à jour de clé publique

La requête de mise à jour de la clé publique dans l'annuaire DOIT se faire en 2 étapes.

#### Etape 1 - Requête

La requête DOIT utiliser l'op `ENREGISTRER`.
La requête DOIT contenir un champs `cle` qui correspond à la nouvelle clé publique à mettre dans l'annuaire. La `cle` et `cle_retour` DOIVENT être identique pour prouver que l'emetteur de la requete possède bien cette clé publique en confirmant qu'il a pu déchiffrer la réponse du serveur.

Exemple de la requête
```json
{
  "v":1,
  "op":"ENREGISTRER",
  "id":"lvn:bob@bob.test",
  "cle":"4MTXZ8WaRIu4…",
  "cle_retour":"4MTXZ8WaRIu4…",
  "defi":"9E8z",
  "etat":"3f1c9a07…"
}
```

#### Etape 1 - Reponse

A la réception d'une demande de mise à jour : 
L'annuaire DOIT verifier que la `cle` et `cle_retour` sont identiques et DOIT refuse la demande dans le cas contraire.
L'annuaire DOIT générer une demande en attente de mise à jour de clé publique avec un identifiant unique de 16 caractères (10 octets aléatoires encodés en base 32 [RFC4648], en minuscules).
L'annuaire DOIT associer à cet identifiant un secret de 8 chiffres.

L'annuaire DOIT envoyer ces identifiant par mail au mail correspondant au champs `id` dans la requête, en supprimant `lvn:` de la valeur du champs.
Le sujet mail DOIT commencer par [LVN].
Le contenu du mail DOIT contenir l'identifiant et le secret au format suivant :
```
mail            = "Demande" SP ":" SP identifiant LF
                  "Code LVN" SP ":" SP code LF
identifiant     = 16( %x61-7A / %x32-37 )   ; base 32 en minuscules
code            = 8DIGIT
```

Le mail PEUT contenir d'autres informations, notamment pour avertir le client de l'utilité du mail.
Le mail DEVRAIT contenir l'empreinte de la clé à enregistrer. Si la demande ne vient pas du propriétaire de l'adresse, celui-ci voit ainsi qu'une autre personne tente d'enregistrer une clé à son nom.

```
Empreinte de la cle : 7a0a:8391:f0c1:1adb
Demande : vzwqwdo46j5rw2mt
Code LVN : 04718263
```
Si l'envoi du mail échoue, l'annuaire DOIT refuser la demande (statut `REFUSE`).

L'annuaire DOIT supprimer la demande si aucune confirmation n'est enregistrée en 10 minutes ou si 3 tentatives de confirmation échouées ont été reçues.

Si l'envoi du mail est un succès le serveur répond avec le statut `EN_ATTENTE` et le champs `demande` correspondant à l'identifiant.

Exemple :
```json
{
  "v":1,
  "statut":"EN_ATTENTE",
  "demande":"vzwqwdo46j5rw2mt",
  "defi":"9E8z"  
}
```

#### Etape 2 - Requête

Le client DOIT attendre la réception du mail dans un délai maximum de 10 minutes, sinon il DOIT abandonner la requête en cours.
A la reception du mail commançant par [LVN] et contenant l'identifiant et le secret, le client DOIT envoyer un second message.
Le second message DOIT avoir pour op `CONFIRMER`. Il DOIT contenir les champs `demande` correspondant à l'identifiant reçu par mail et le `code` correspondant au secret. La `cle_retour` DOIT toujours être identique à la nouvelle clé inséré dans l'annuaire.

Exemple de la requête
```json
{
  "v":1,
  "op":"CONFIRMER",
  "id":"lvn:bob@bob.test",
  "demande": "vzwqwdo46j5rw2mt",
  "code": "04718263",
  "cle_retour":"4MTXZ8WaRIu4…",
  "defi":"ER45",
  "etat":"3f1c9a07…"
}
```

#### Etape 2 - Reponse

L'annuaire DOIT verifier que la requête dont l'identifiant correspond au champs `demande` existe, et qu'elle a été faite pour le même `id`.
L'annuaire DOIT verifier que la demande a été créé il y a moins de 10 minutes et que les requêtes de confirmation reçu pour cette demande n'excede pas 3 requêtes.
L'annuaire DOIT verifier que la cle_retour est égale à la clé à insérer dans l'annuaire présente dans la demande.
L'annuaire DOIT verifier que le code reçu est bien celui attentu pour la requête, ainsi on confirme que le client réalisant la demande de mise à jour a bien accès au mail qu'il prétend posséder.
Sinon le serveur DOIT refuser cette requête de confirmation.

Si la requête contient toutes les bonnes informations l'annuaire DOIT supprimer la demande et mettre à jour la nouvelle valeur de clé publique dans l'annuaire pour la clé demandé. Cette mise à jour PEUT être propagée aux autres annuaires. Ce mécanisme n'est pas spécifié dans ce document.

L'annuaire répond à la requête avec une réponse avec le statut `ENREGISTRE`.
Exemple :
```
{
  "v":1,
  "statut":"ENREGISTRE",
  "defi":"ER45"  
}
```

### Entête et contenu du mail

L'entête X-LVN dans les métadonnées du mail DOIT contenir la version du protocole, l'algorithme utilisé pour chiffrer le corps du message et l'empreinte de la clé utilisée pour chiffrer le message.

Le client DOIT chiffrer le corps du mail avec le chiffrement hybride (voir « Clés et chiffrement hybride »). La valeur de l'algorithme est alors `rsa2048-oaep-sha256+hmac-sha256`.

Exemple :
```
X-LVN: v=1; a=rsa2048-oaep-sha256+hmac-sha256; k=7a0a:8391:f0c1:1adb
```

ABNF de l'entête X-LVN :
```
x-lvn-header = "X-LVN:" SP "v=1" ";" SP "a=" algo ";" SP
               "k=" fingerprint CRLF
algo         = "rsa2048-oaep-sha256+hmac-sha256"
fingerprint  = 4HEXDIGL ":" 4HEXDIGL ":" 4HEXDIGL ":" 4HEXDIGL
HEXDIGL      = DIGIT / %x61-66      
```

Le corps du mail DOIT être entre des balises LVN si le corps du message est chiffré et encodé en base 64 :
```
-----BEGIN LVN MESSAGE-----
<corps du mail chiffré en base 64, avec ligne de 64 caractères,
 excepté la dernière ligne qui peut être plus petite>
-----END LVN MESSAGE-----
```

```
lvn-body   = begin-line 1*b64-line end-line
begin-line = "-----BEGIN LVN MESSAGE-----" CRLF
end-line   = "-----END LVN MESSAGE-----" [CRLF]
b64-line   = 1*64( ALPHA / DIGIT / "+" / "/" / "=" ) CRLF
```

Exemple d'une source de mail utilisant LVN :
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


### Méta-données et Mise à jour des annuaires

Lors de toutes requête, le client DEVRAIT y insérer un champs `etat` correspondant à l'empreinte des méta-données des annuaires qu'il possède : le SHA-256, écrit en hexadécimal, de leur forme JSON canonique (clés triées, sans espace, encodée en UTF-8). Si cette empreinte diffère de celle des méta-données de l'annuaire, l'annuaire DOIT insérer dans sa réponse le champs `maj` avec ses méta-données.

Les méta-données sont un objet JSON. Il DOIT contenir un champs `version` qui est incrémenté à chaque mise à jour des méta-données de l'annuaire. Il DOIT posséder un champs `annuaires` qui correspond à une liste des annuaires. Cette objet JSON est décrit formellement comme suit :

| Champ | Obligatoire | Sens |
|---|---|---|
| `version` | oui | entier, croissant à chaque changement |
| `annuaires[].nom` | oui | nom DNS de l'annuaire |
| `annuaires[].ip` | oui | ip du serveur annuaire |
| `annuaires[].port` | non (7070) | port TCP (7070 par défaut) |
| `annuaires[].cle` | oui | clé publique de l'annuaire |
| `annuaires[].revoque` | non (faux) | si vrai, l'annuaire NE DOIT plus être contacté |

Le client DOIT ignorer un champs `maj` dont la `version` n'est pas strictement supérieure à celle de ses méta-données. Un attaquant ne peut donc pas remettre en place une ancienne liste d'annuaires, par exemple une liste qui contient encore la clé d'un annuaire compromis.
Le client DOIT vérifier que les clés de `maj` sont des clés publiques valides, et DEVRAIT conserver les nouvelles méta-données pour ses requêtes suivantes.
Le client connait une première liste d'annuaires avant toute requête, livrée avec son MUA ou son système, comme les adresses des serveurs racine du DNS.

Exemple de méta-données (clés tronquées) :
```json
{
  "version":2,
  "annuaires":[
    {"nom":"annuaire.test","ip":"10.0.9.10","port":7070,
     "cle":"0LpwG8Ke…"},
    {"nom":"ancien.test","ip":"10.0.9.11","port":7070,
     "cle":"r2Yt7Pq1…","revoque":true}
  ]
}
```


## Comportement de l'émetteur

<!-- Ce que l'émetteur DOIT, DEVRAIT et PEUT faire, dans l'ordre. -->
### Envoyer un mail

L'émetteur DOIT demander la clé publique du destinataire à l'annuaire et DOIT respecter le format de la requête.
L'émetteur DEVRAIT utiliser la clé publique du destinataire, si fourni par l'annuaire. 
L'émetteur DOIT chiffrer le corps du message avec la clé publique du destinataire et DOIT ajouter l'entête X-LVN avec l'empreinte de la clé publique utilisée.
L'émetteur PEUT ne pas chiffrer le message si aucune clé publique n'est retourné par l'annuaire et DEVRAIT avertir l'utilisateur de l'absence de chiffrement.

Si aucun annuaire ne répond, l'émetteur PEUT envoyer le message sans chiffrement, pour que le mail légitime soit remis, et DEVRAIT avertir l'utilisateur. Un attaquant capable de bloquer les échanges avec les annuaires peut alors forcer l'envoi en clair (voir « Considérations de sécurité »). L'émetteur DEVRAIT donc proposer un mode strict, dans lequel le message n'est pas envoyé si aucun annuaire ne répond.

Si un annuaire répond avec une réponse invalide (indéchiffrable, ou avec un `defi` différent), l'émetteur NE DOIT PAS envoyer le message, ni chiffré, ni en clair : un tiers se fait passer pour l'annuaire.

## Comportement du récepteur

<!-- Ce que le récepteur fait, et ce qu'il fait dans chaque cas d'erreur. -->
### Réception d'un mail

Le recepteur DOIT analyser la présence de l'entête `X-LVN`. Si l'entête est présent, le recepteur DOIT déchiffrer le corps du message en utilisant la clé privée associée à l'empreinte présente dans l'entête.
Si le recepteur ne peut trouver la clé privée associée, l'utilisateur DEVRAIT être averti. Le MUA PEUT réaliser une vérification de la clé publique présente sur l'annuaire.

Si le HMAC du bloc est faux, le message a été modifié en route. Le récepteur NE DOIT PAS présenter le message comme intact, et DOIT avertir l'utilisateur.

Si du texte se trouve en dehors des balises LVN, par exemple un pied de page ajouté par un serveur, le récepteur DOIT l'afficher séparément du texte déchiffré, en indiquant qu'il n'est pas protégé.

Si le MUA indique le résultat du déchiffrement dans un en-tête du mail, il DEVRAIT d'abord supprimer tout en-tête du même nom déjà présent dans le mail reçu : n'importe quel expéditeur peut écrire cet en-tête dans un mail en clair.

### Mise à jour de clé publique

Le récepteur qui crée ou change sa clé DOIT suivre la procédure de mise à jour (`ENREGISTRER` puis `CONFIRMER`). Sa clé privée NE DOIT jamais quitter ses appareils.
Il DEVRAIT conserver ses anciennes clés privées, pour lire les messages chiffrés avant le changement : l'empreinte de l'en-tête X-LVN indique quelle clé utiliser.
S'il reçoit un mail de code LVN qu'il n'a pas demandé, il DEVRAIT l'ignorer : sans ce code, la clé n'est pas enregistrée. L'empreinte dans le mail lui indique qu'une autre personne tente d'enregistrer une clé à son nom.

# Interopérabilité avec un pair non compatible

<!--
  Le comportement face à un serveur qui ne connaît pas le mécanisme, des deux côtés, et
  pendant la période où seuls certains serveurs sont à jour (critère R2).
-->

## Émetteur non compatible
Si l'émetteur n'est pas compatible, alors il envoie le mail de manière non chiffrée et sans en-tête X-LVN. Le récepteur DOIT accepter et afficher ces mails comme des mails classiques. Ainsi, les clients reçoivent les mails de la part de tous les émetteurs, mais le chiffrement de bout en bout n'aura pas lieu.  

## Récepteur non compatible
Si le récepteur n'est pas compatible, alors l'émetteur ne trouve pas la clé publique associée dans l'annuaire. Donc, l'émetteur DOIT envoyer un mail classique sans utiliser le chiffrement de bout en bout au récepteur. Ainsi, le récepteur reçoit des mails de la part de tous les émetteurs, mais le chiffrement de bout en bout n'aura pas lieu.


## Déploiement progressif

Pendant le déploiement, seuls certains utilisateurs ont enregistré une clé. L'émetteur chiffre pour les destinataires dont la clé est dans l'annuaire, et envoie en clair aux autres (voir « Comportement de l'émetteur »).

Le protocole ne demande aucune modification des MTA ni des MDA : un mail chiffré est un mail texte classique, avec un en-tête supplémentaire et un corps en base 64. Les serveurs qui ne connaissent pas LVN le transportent sans le modifier. S'ils ajoutent du texte autour du bloc chiffré, celui-ci reste lisible (voir « Comportement du récepteur »).

Un MUA qui ne connait pas LVN affiche le bloc chiffré sans pouvoir le lire. Un utilisateur qui lit ses mails sur plusieurs appareils DEVRAIT installer sa clé privée et un MUA compatible sur chacun d'eux avant d'enregistrer sa clé : dès l'enregistrement, tous les mails qu'on lui envoie sont chiffrés.

# Considérations de sécurité

<!--
  Section obligatoire (critère R3). Les failles traitées ; ce qui reste exploitable ; ce dont
  le mécanisme dépend (DNS, DNSSEC, clés…) et ce qui se passe si cela tombe ; la gestion des
  clés (création, publication, remplacement).
-->

Le protocole LVN traite les failles de type Man-In-The-Middle en chiffrant le corps du message. Un serveur de transfert de mail (MX) ne peut lire le contenu du mail. Seul l'émetteur connait le contenu du mail et seul le receveur peut déchiffrer le contenu. C'est un chiffrement bout-en-bout.
L'annuaire ne connait que les clés publique, il ne peut pas déchiffrer de messages.

Le protocole repose sur la fiabilité des annuaires, une clé privé d'un annuaire ne doit pas être fuité et doit au plus vite être supprimé. Si une clé privée d'annuaire fuite, un utilisateur malveillant peut se faire passer pour un annuaire, et répondre avec sa propre clé publique à chaque requête et lire le contenu de tous les mails qu'il peut intercepter. Il peut aussi envoyer une fausse mise à jour des méta-données (`maj`) avec une version plus grande, qui retire les vrais annuaires de la liste. Une clé d'annuaire compromise DEVRAIT être révoquée au plus vite par une mise à jour des méta-données (`revoque`).

Le protocole repose sur la sécurité des échanges de mails entre l'annuaire et la personne souhaitant mettre à jour sa clé publique. Si un utilisateur malveillant est en capacité d'intercepter le mail entre l'annuaire et la victime de l'usurpation, il peut lire le contenu du mail et obtenir le code secret pour mettre à jour la clé publique de la victime avec la sienne et lire tous les mails qui sont destinés à la victime s'il peut les intercepter. C'est le cas de l'administrateur du serveur de mail de la victime. Le protocole suppose que seule la victime lit sa boîte mail.
Un attaquant peut aussi faire envoyer de nombreux mails de code à une victime, en faisant des demandes à sa place. L'annuaire DEVRAIT limiter le nombre de demandes par adresse. Le code de 8 chiffres, limité à 3 essais et 10 minutes, empêche de le deviner.

Il est également possible pour des attaquants ayant accès à l'ordinateur d'un client de corrompre les méta-données des annuaires qu'il contient. Les clients vont contacter les faux annuaires plutôt que les annuaires de confiance. Par le réseau, ce n'est pas possible : une mise à jour ne peut venir que d'un annuaire de confiance, et une ancienne version est refusée.

Un attaquant sur le réseau ne peut pas fausser la réponse d'un annuaire, mais il peut la bloquer. Si l'émetteur envoie alors le mail en clair, l'attaquant force l'absence de chiffrement (attaque par rétrogradation). Le mode strict (voir « Comportement de l'émetteur ») empêche cette attaque, au prix des mails légitimes qui ne partent plus quand l'annuaire est injoignable.

Le chiffrement ne protège que le texte entre les balises LVN. Un serveur peut ajouter du texte autour, et un expéditeur peut écrire lui-même un en-tête de résultat de déchiffrement dans un mail en clair. Le récepteur DOIT donc séparer clairement ce qui est protégé de ce qui ne l'est pas (voir « Comportement du récepteur »).

Le chiffrement n'authentifie pas l'expéditeur : n'importe qui connaissant la clé publique du récepteur peut lui écrire un mail chiffré. L'authentification de l'expéditeur n'est pas traitée par ce document.

Les clés sont toujours générées en local par la personne les utilisant, dans le protocole uniquement des clés publiques circulent.

# Considérations de vie privée

<!-- Facultatif. Ce que le mécanisme révèle, ou cache, sur qui écrit à qui. Sinon, supprimez. -->
Le mécanisme chiffre le corps du message, qui est le plus critique.
Cependant, il ne chiffre pas les pièces jointes, le sujet ou les destinataires.
Par ailleurs, l'appel à un annuaire pour récupérer la clé publique du ou des destinataires peut permettre aux annuaires de savoir qui souhaite écrire à qui.
Le client PEUT utiliser une clé de retour jetable : l'annuaire ne sait alors plus quel utilisateur fait la recherche, mais il voit toujours son adresse IP.
Ce problème pourrait aussi être réduit en mettant en place plusieurs annuaires qui se synchronisent entre eux, mais qui appartiennent à des autorités de confiance différentes, pour éviter la concentration d'informations à un endroit critique.
L'IP de l'émetteur est visible depuis l'annuaire, de la même manière que pour les serveurs de messagerie.

# Références

## Références normatives

- [FIPS180-4] National Institute of Standards and Technology, "Secure Hash Standard (SHS)", FIPS PUB 180-4, DOI 10.6028/NIST.FIPS.180-4, August 2015.
- [RFC2104] Krawczyk, H., Bellare, M., and R. Canetti, "HMAC: Keyed-Hashing for Message Authentication", RFC 2104, DOI 10.17487/RFC2104, February 1997.
- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, DOI 10.17487/RFC2119, March 1997.
- [RFC5234] Crocker, D., Ed. and P. Overell, "Augmented BNF for Syntax Specifications: ABNF", STD 68, RFC 5234, DOI 10.17487/RFC5234, January 2008.
- [RFC4648] Josefsson, S., "The Base16, Base32, and Base64 Data Encodings", RFC 4648, DOI 10.17487/RFC4648, October 2006.
- [RFC5321] Klensin, J., "Simple Mail Transfer Protocol", RFC 5321, DOI 10.17487/RFC5321, October 2008.
- [RFC5322] Resnick, P., Ed., "Internet Message Format", RFC 5322, DOI 10.17487/RFC5322, October 2008.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, DOI 10.17487/RFC8174, May 2017.
- [RFC8017] Moriarty, K., Ed., Kaliski, B., Jonsson, J., and A. Rusch, "PKCS #1: RSA Cryptography Specifications Version 2.2", RFC 8017, DOI 10.17487/RFC8017, November 2016.
- [RFC8259] Bray, T., Ed., "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, RFC 8259, DOI 10.17487/RFC8259, December 2017.

## Références informatives

- [RFC5598] Crocker, D., "Internet Mail Architecture", RFC 5598, DOI 10.17487/RFC5598, July 2009.

# Annexe : Exemple complet

## Bob envoie sa clé publique à l'annuaire

<!-- Un échange complet, de bout en bout : ce qui est publié, ce qui circule, ce qui est vérifié. -->

- Bob génère une clé RSA-2048 en local
- Bob contacte l'annuaire
- L'annuaire verifie les critère, génère une demande et envoie un mail
- Bob lit le code secret dans le mail et confirme la demande
- L'annuaire met à jour la clé de bob dans sa base de données

## Alice veut envoyer un message à Bob

- Alice fait une demande de la clé publique de bob à l'annuaire
- L'annuaire renvoi la clé publique à Alice
- Alice verifie le defi, et chiffre son message avec la clé
- Alice envoie son message
- Un intermediaire ne peut lire le contenu
- Bob recoit le message et note la présence de l'entete X-LVN
- Bob déchiffre le message avec sa clé

## Alice veut envoyer un message à Charles, qui n'a pas implémenté LVN

- Alice fait une demande de clé publique de Charles à l'annuaire
- L'annuaire répond qu'il ne connait pas la clé de Charles
- Alice envoie le mail sans chiffrer le contenu
- Charles recoit le message en clair

## Alice veut demander la clé de Bob mais Malory écoute le réseau

- Alice envoie sa demande chiffré à l'annuaire
- Malory intercepte la demande 
- Malory ne peut lire le contenu de la demande
- Malory lui renvoie une réponse avec SA clé publique
- Alice refuse la réponse car le defi ne correspond pas à celui initialement indiqué

## Malory veut usurper l'identité de Bob

- Malory demande à l'annuaire de mettre à jour la Clé de Bob
- L'annuaire envoi un mail à Bob avec un secret
- Malory ne voit jamais le Mail, malory ne peut pas envoyer la confirmation
- Malory ne peut pas tenter tous les codes possibles, au bout de 3 tests ou de 10 minutes la demande expire.
- Bob voit dans le mail l'empreinte d'une clé qui n'est pas la sienne : il sait qu'une autre personne tente de prendre son identité.

## Malory lit la boîte mail de Bob

- Malory est l'administratrice du serveur de mail de Bob
- Malory demande à l'annuaire de mettre à jour la clé de Bob
- L'annuaire envoie un mail à Bob avec un secret
- Malory lit ce mail dans la boîte de Bob et confirme la demande
- L'annuaire enregistre la clé de Malory pour Bob
- Les mails envoyés ensuite à Bob sont chiffrés pour Malory
- C'est une limite du protocole (voir « Considérations de sécurité ») : l'annuaire ne peut vérifier l'identité de Bob qu'à travers sa boîte mail