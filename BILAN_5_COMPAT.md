# 5. Face à un serveur qui ne connaît pas notre mécanisme (C5 · 7 points)

## Qui doit connaître notre mécanisme ?

Seuls **les MUA** (Mail User Agent, le client de messagerie) d'alice et de bob le connaissent : le chiffrement se fait par le MUA d'alice, sur son poste, juste avant l'envoi, et le déchiffrement par le MUA de bob, juste avant l'affichage. **Aucun serveur de mail n'a été modifié** (MSA, MTA, relais, MDA : voir 4.9). Pour eux, un mail chiffré est un mail ordinaire, avec un en-tête de plus (`X-LVN`) et un corps en texte ASCII (l'armure `-----BEGIN LVN MESSAGE-----`, en base64). Tous les mails chiffrés de la partie 4 ont donc traversé une chaîne qui ignore notre mécanisme, y compris le relais de filtrage qui ajoute un pied de page (4.5).

La question de cette partie est donc : que se passe-t-il quand **l'un des deux MUA**, ou les deux, ne connaissent pas notre mécanisme ?

- **L'émetteur connaît** le mécanisme s'il interroge l'annuaire avant d'envoyer (`LVN_MODE=annuaire`).
- **Le récepteur connaît** le mécanisme s'il a **enregistré sa clé** dans l'annuaire (P4), et si son MUA déchiffre à la lecture.

Pour l'émetteur, la seule façon de savoir si le destinataire connaît le mécanisme est la réponse de l'annuaire : `TROUVE` (il le connaît) ou `INCONNU`. L'en-tête `X-LVN` sert au récepteur : il dit que le corps est chiffré, et pour quelle clé (`k=`, l'empreinte).

**Comment refaire** : `./lvn_tests.sh T10`, après `preparer` et T4 (bob enregistré). carol (`carol@bob.test`) est une utilisatrice de bob.test qui n'a jamais enregistré de clé. Le MUA qui ne connaît pas le mécanisme est simulé par `LVN_MODE=aucun` : `envoyer_mail.py` et `lire_boite.py` se comportent alors exactement comme ceux de l'archive d'origine. Extraits du 4 décembre, 09:39, en-têtes `Received:` coupés.

**Résumé :**

| Cas | Émetteur | Récepteur | Prévu | Observé | Le mail légitime passe ? |
|---|---|---|---|---|---|
| 5.1 | connaît | connaît | chiffré, bob déchiffre | chiffré, bob déchiffre | **oui** |
| 5.2 | connaît | ne connaît pas | en clair | en clair (annuaire : `INCONNU`) | **oui** |
| 5.3 | ne connaît pas | connaît | en clair, lu tel quel | en clair, lu tel quel | **oui** |
| 5.4 | ne connaît pas | ne connaît pas | en clair | en clair | **oui** |
| 5.5 bis | connaît | enregistré, mais lit avec un ancien MUA | — | bloc chiffré affiché | **reçu mais illisible** sur ce poste |

---

## 5.1 L'émetteur et le récepteur connaissent le mécanisme

**Prévu** : alice demande la clé de bob à l'annuaire. Le corps du mail est chiffré avec cette clé, et le mail contient l'en-tête `X-LVN`. Le MUA de bob voit le corps chiffré, le déchiffre avec sa clé privée et vérifie son intégrité.

**Observé** : conforme.

```
$ himage alice_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/envoyer_mail.py --de alice@alice.test \
    --mot-de-passe soleil --a bob@bob.test --sujet "cas 5.1" --corps "Mon mot de passe est hunter2" --via msa.alice.test
[LVN] clé de retour : clé personnelle de alice@alice.test
[LVN] clé de bob@bob.test trouvée via annuaire, empreinte 39f7:cc02:ede0:9c57 : corps chiffré
✓ Mail accepté
>>> VERDICT : la copie du serveur de bob ne contient PAS le mot de passe en clair

$ himage bob_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/lire_boite.py bob@bob.test dernier
X-LVN-Resultat: déchiffré avec la clé de bob@bob.test, intégrité vérifiée
X-LVN: v=1; a=rsa2048-oaep-sha256+hmac-sha256; k=39f7:cc02:ede0:9c57
Subject: cas 5.1

Mon mot de passe est hunter2
```

Les MTA et le MDA de bob, qui ne connaissent pas le mécanisme, ont accepté, transmis et stocké ce mail sans erreur.

**Écart avec ce que nous avions prévu** : nous pensions que le MUA de bob déchiffrerait **parce qu'il voit l'en-tête** `X-LVN`. En pratique, il déchiffre quand il trouve **le bloc chiffré** dans le corps. L'en-tête sert à annoncer le mécanisme et la clé utilisée. Un en-tête `X-LVN` sans bloc chiffré est signalé (`ATTENTION en-tête X-LVN présent mais corps non chiffré`). Nous avons fait ce choix parce qu'un serveur peut retirer ou réécrire des en-têtes, alors que le bloc, lui, est protégé par le HMAC. La RFC devra trancher ce point.

---

## 5.2 Seul l'émetteur le connaît

**Prévu** : alice cherche la clé publique de carol dans l'annuaire. carol ne connaît pas le mécanisme, donc l'annuaire n'a pas sa clé. alice envoie le mail sans chiffrer le contenu.

**Observé** : conforme. Le MUA d'alice le dit à alice.

```
$ himage alice_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/envoyer_mail.py --de alice@alice.test \
    --mot-de-passe soleil --a carol@bob.test --sujet "cas 5.2" --corps "Mon mot de passe est hunter2" --via msa.alice.test
[LVN] clé de retour : clé personnelle de alice@alice.test
[LVN] pas de clé pour carol@bob.test (annuaire) : le mail part en clair
✓ Mail accepté

$ himage bob_mda sh -c 'cat /var/5MMRAS/boites/bob.test/carol/$(ls /var/5MMRAS/boites/bob.test/carol | tail -1)'
[…]
Subject: cas 5.2

Mon mot de passe est hunter2

$ himage bob_client env LVN_MODE=aucun /tmp/5MMRAS/labo/lire_boite.py carol@bob.test dernier
Subject: cas 5.2

Mon mot de passe est hunter2
```

carol lit son mail avec un MUA qui ignore tout du mécanisme. **Le mail légitime passe**, mais le serveur de carol le lit aussi : la faille V1 reste exploitable pour elle.

L'annuaire ne fait pas de différence entre « carol ne connaît pas le mécanisme » et « carol le connaît mais ne s'est pas encore enregistrée ». Pour l'émetteur, le résultat est le même : `INCONNU`, donc envoi en clair. On peut le vérifier directement (même test sur bob avant qu'il s'enregistre, T3) :

```
$ himage alice_client /tmp/5MMRAS/labo/lvn.py chercher bob@bob.test
annuaire annuaire.thirdservices.test, réponse authentifiée en 240 ms
statut : INCONNU
```

La réponse `INCONNU` est **authentifiée** comme les autres (P3). Un attaquant sur le réseau ne peut donc pas faire croire à alice que bob est inconnu pour la pousser à envoyer en clair : la réponse forgée serait refusée (4.3 a). Il peut en revanche **bloquer** l'annuaire (5.5).

---

## 5.3 Seul le récepteur le connaît

**Prévu** : alice n'a pas chiffré le mail et n'a pas mis l'en-tête `X-LVN`. Le MUA de bob ne trouve pas de partie chiffrée, ne cherche pas à déchiffrer, et bob lit le contenu directement.

**Observé** : conforme. bob a pourtant une clé enregistrée et un MUA qui connaît le mécanisme.

```
$ himage alice_client env LVN_MODE=aucun /tmp/5MMRAS/labo/envoyer_mail.py --de alice@alice.test \
    --mot-de-passe soleil --a bob@bob.test --sujet "cas 5.3" --corps "Mon mot de passe est hunter2" --via msa.alice.test
✓ Mail accepté
>>> VERDICT : le mot de passe est LISIBLE dans la copie du serveur de bob

$ himage bob_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/lire_boite.py bob@bob.test dernier
Subject: cas 5.3

Mon mot de passe est hunter2
```

**Le mail légitime passe**, mais en clair. Le MUA d'alice ne parle pas à l'annuaire : la clé de bob, pourtant disponible, n'est pas utilisée. Le MUA de bob affiche le mail **sans aucune indication** qu'il n'était pas protégé (pas de `X-LVN-Resultat`). bob ne voit donc pas la différence avec un mail que le serveur aurait pu lire (voir 5.5).

---

## 5.4 Aucun des deux ne le connaît

**Prévu** : le mail est envoyé en clair et reçu en clair par le destinataire.

**Observé** : conforme. C'est exactement le comportement du bac à sable d'origine (T0, partie 4.1).

```
$ himage alice_client env LVN_MODE=aucun /tmp/5MMRAS/labo/envoyer_mail.py […] --sujet "cas 5.4" […]
✓ Mail accepté
>>> VERDICT : le mot de passe est LISIBLE dans la copie du serveur de bob

$ himage bob_client env LVN_MODE=aucun /tmp/5MMRAS/labo/lire_boite.py bob@bob.test dernier
Subject: cas 5.4

Mon mot de passe est hunter2
```

Notre mécanisme ne change rien à ce cas : il n'ajoute ni en-tête, ni requête, ni délai.

---

## 5.5 Ce qui reste exploitable

### Un cas que la matrice ne montre pas : bob est enregistré, mais lit avec un ancien MUA

C'est le cas le plus gênant, et nous l'avons trouvé en testant. bob a enregistré sa clé, donc l'annuaire répond `TROUVE` et alice chiffre. Mais bob lit ce mail avec un MUA qui ne connaît pas le mécanisme (celui de son téléphone, un webmail…) :

```
$ himage alice_client env LVN_MODE=annuaire /tmp/5MMRAS/labo/envoyer_mail.py […] --sujet "cas limite" […]
[LVN] clé de bob@bob.test trouvée via annuaire, empreinte 39f7:cc02:ede0:9c57 : corps chiffré
✓ Mail accepté

$ himage bob_client env LVN_MODE=aucun /tmp/5MMRAS/labo/lire_boite.py bob@bob.test dernier
X-LVN: v=1; a=rsa2048-oaep-sha256+hmac-sha256; k=39f7:cc02:ede0:9c57
Subject: cas limite

-----BEGIN LVN MESSAGE-----
[… base64 …]
-----END LVN MESSAGE-----
```

Le mail n'est pas perdu : il est livré, et il redevient lisible dès que bob l'ouvre avec un MUA qui a sa clé privée. Mais sur ce poste, il est **inutilisable**. L'enregistrement dans l'annuaire est une promesse globale (« tous mes mails peuvent être chiffrés »), alors que la clé privée est sur un seul poste. Corriger cela demande de copier la clé privée sur chaque appareil, ou d'enregistrer une clé par appareil et de chiffrer pour toutes, ce que notre annuaire ne sait pas faire (une seule clé par adresse).

### Pendant le déploiement : tout ce qui part en clair reste lisible

Dans les cas 5.2, 5.3 et 5.4, le mail passe en clair : **V1 reste entièrement exploitable**. Les serveurs d'envoi, les relais et le serveur de boîtes du destinataire lisent et peuvent modifier le corps. La protection n'existe que si **les deux** côtés ont le mécanisme. Tant que peu de gens sont enregistrés, la plupart des mails restent en clair. Nous l'acceptons : c'est le prix pour que le mail légitime passe toujours (C5). Refuser d'envoyer à un destinataire inconnu empêcherait d'écrire à quiconque n'a pas encore le mécanisme.

### L'attaque par rétrogradation (downgrade)

Le cas 5.2 crée un moyen de forcer l'envoi en clair. Un attaquant sur le réseau ne peut ni lire ni forger la réponse de l'annuaire (4.3), mais il peut **la bloquer**. Si l'annuaire est injoignable, alice envoie en clair, avec un avertissement (4.7, T8). L'attaquant obtient ainsi le même résultat que si bob n'avait jamais enregistré sa clé.

- `LVN_STRICT=1` l'empêche : le mail n'est pas envoyé. Mais alors **le mail légitime ne passe plus**, ce qui va contre le but de cette partie.
- Une parade moins coûteuse, que nous n'avons pas implémentée : le poste d'alice **garde en mémoire** les clés déjà obtenues. Si l'annuaire est injoignable, il chiffre avec la clé connue au lieu d'envoyer en clair. Cela protège les correspondants habituels, pas les nouveaux. Il faut aussi limiter la durée de ce cache, pour ne pas continuer à chiffrer pour une clé que bob a remplacée.

### Le récepteur ne sait pas qu'un mail aurait dû être chiffré

Dans le cas 5.3, rien ne signale à bob que le mail est arrivé en clair. Un serveur ne peut pas transformer un mail chiffré en mail clair, puisqu'il n'a pas la clé de bob. Mais il peut le **remplacer** par un mail en clair qu'il a écrit lui-même, et bob le lira sans méfiance. L'authentification de l'expéditeur est hors de notre sujet (hypothèse 1.3, thèmes A et C). La correction simple serait côté affichage : le MUA de bob marquerait tout mail non chiffré comme « non protégé ».

Nous avons trouvé une faiblesse proche en relisant notre code. `X-LVN-Resultat` est ajouté par le MUA de bob, mais il ne retire pas un en-tête du même nom **déjà présent** dans le mail reçu. N'importe quel expéditeur ou serveur peut donc écrire `X-LVN-Resultat: déchiffré avec la clé de bob@bob.test, intégrité vérifiée` dans un mail en clair. Pour un mail en clair, le MUA de bob n'ajoute rien (5.3) : cet en-tête forgé est alors le **seul** affiché, et bob croit le mail chiffré et intègre. La correction est simple : le MUA doit supprimer tout `X-LVN-Resultat` reçu avant d'ajouter le sien. La RFC doit l'imposer (DOIT).

### Ce que les serveurs ne peuvent plus faire

Les serveurs qui ne connaissent pas le mécanisme transportent bien le mail. En revanche, ils ne peuvent plus **analyser** le corps : anti-virus, anti-spam, tri (V6, partie 6). Le relais `relais.thirdservices.test` en est l'exemple : il ajoute « aucun virus détecté » à un mail qu'il ne peut pas lire (4.5). Son pied de page est hors du bloc chiffré, et le MUA de bob le montre comme « NON protégé ». Mais un MUA sans le mécanisme l'affichera comme une vraie analyse.

### Ce qui reste visible dans les quatre cas

Même dans le cas 5.1, les en-têtes restent en clair : expéditeur, destinataire, **sujet**, date. Les serveurs les lisent, et ils en ont besoin pour acheminer le mail, sauf le sujet (V5). L'en-tête `X-LVN` révèle en plus que le mail est chiffré, et l'empreinte de la clé de bob. C'est un choix : sans cet en-tête, le MUA de bob devrait deviner. Enfin, l'annuaire voit qui cherche la clé de qui, et quand : c'est une nouvelle métadonnée que notre mécanisme crée.
