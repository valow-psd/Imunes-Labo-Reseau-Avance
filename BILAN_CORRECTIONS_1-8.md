# Passages corrigés du bilan (points 1 à 8)

Pour chaque point : où se trouve le passage dans le bilan, puis le texte à mettre à la place. Le reste ne change pas.

---

## Point 1 · 3.6 Proposition P7 Chiffrement Hybride

**Remplacer « Ce que vous proposez » et « Pourquoi ce choix », et ajouter « Les idées écartées » :**

**Ce que vous proposez** : Pour chaque mail, Alice génère une clé aléatoire. Seule cette clé est chiffrée avec la clé publique de Bob (RSA-2048). Le corps du mail, lui, est chiffré avec cette clé aléatoire, par un chiffrement symétrique.
À partir de cette clé aléatoire, on calcule deux clés : une pour chiffrer le corps, une pour vérifier son intégrité. Le chiffrement du corps utilise SHA-256 : on produit une suite d'octets pseudo-aléatoires que l'on combine avec le corps (XOR). L'intégrité est assurée par un HMAC-SHA-256, calculé sur la clé chiffrée et sur le corps chiffré.
Le mail contient donc la clé chiffrée pour Bob, le HMAC et le corps chiffré, le tout encodé en base64 entre deux lignes « BEGIN LVN MESSAGE » et « END LVN MESSAGE ». À la réception, Bob déchiffre la clé avec sa clé privée, vérifie le HMAC, puis déchiffre le corps. Si le mail a été modifié, même d'un seul octet, le HMAC ne correspond plus et Bob est prévenu (test 4.5).

**Pourquoi ce choix** : En nous renseignant sur les possibilités, nous avons remarqué que le chiffrement hybride était le standard pour ce type d'échange : RSA ne chiffre qu'une petite clé, et le chiffrement symétrique chiffre tout le reste, sans limite de taille. Le HMAC répond aussi à une partie de V1 que le chiffrement seul ne règle pas : un serveur ne peut plus modifier le contenu sans que Bob s'en aperçoive.

**Les idées écartées** : Nous aurions utilisé AES-256 pour le chiffrement symétrique. Cependant, les machines du bac à sable n'ont pas de bibliothèque cryptographique, nous avons donc tout écrit nous-mêmes en Python, et un chiffrement à base de SHA-256 était bien plus simple à écrire correctement qu'AES. L'en-tête X-LVN indique les algorithmes utilisés (a=rsa2048-oaep-sha256+hmac-sha256), il serait donc possible de passer à AES plus tard sans changer le reste du protocole.
Nous avons aussi écarté un chiffrement sans contrôle d'intégrité, car il laisserait un serveur modifier le corps sans que Bob le voie.

---

## Point 2 · 3.5 Proposition P6 Mise à jour des annuaires

**Remplacer « Ce que vous proposez » et « Les idées écartées » :**

**Ce que vous proposez** : Chaque machine garde la liste des annuaires de confiance (nom, adresse IP, port et clé publique de chaque annuaire), avec un numéro de version pour toute la liste. Lorsqu'un acteur fait une requête auprès d'un annuaire, l'annuaire peut ajouter dans sa réponse une nouvelle liste : un nouvel annuaire, une nouvelle IP, une nouvelle clé publique, ou au contraire un annuaire retiré qui ne doit plus être utilisé.
Pour éviter d'envoyer la liste à chaque requête, l'émetteur envoie une empreinte (un hash SHA-256) de la liste qu'il possède. L'annuaire la compare avec l'empreinte de sa propre liste, et n'envoie la nouvelle liste que si elles sont différentes.
L'émetteur n'accepte la nouvelle liste que si son numéro de version est plus grand que celui de sa liste actuelle. Cela empêche un attaquant de lui faire reprendre une ancienne liste, par exemple une liste qui contient encore la clé d'un annuaire révoqué. De plus, la mise à jour arrive dans une réponse protégée par P3 : un intermédiaire ne peut ni l'ajouter ni la modifier (test 4.6).

**Pourquoi ce choix** : *(garder votre texte, et ajouter :)* La mise à jour ne demande aucun échange en plus : elle profite des requêtes que la machine fait déjà. L'empreinte ne prend que quelques dizaines d'octets par requête, et la liste complète (environ 470 octets) n'est envoyée que lorsque la machine n'est pas à jour.

**Les idées écartées** : Nous avions pensé à n'envoyer que le numéro de version. Cependant, l'empreinte permet de détecter n'importe quelle différence entre les deux listes, même une liste abîmée sur la machine de l'émetteur. Le numéro de version reste utile, mais pour une autre raison : refuser le retour à une ancienne liste.

**Les impasses** : Lors de nos tests, nous avons remarqué une limite. Si l'annuaire republie une liste plus ancienne que celle de l'émetteur, les empreintes sont différentes : l'annuaire renvoie donc la liste à chaque requête, et l'émetteur la refuse à chaque fois. Ce n'est pas dangereux, mais cela ajoute environ 470 octets à chaque réponse tant que l'annuaire n'est pas corrigé.

*(Les autres passages qui parlent de P6, en 3.3, 4.3 et 4.6, sont déjà justes.)*

---

## Point 3 · 3.4 Proposition P4

**Remplacer le titre et « Levé ? » :**

**3.4 Proposition P4 : Challenge mail**

**Levé ?** pas totalement

**Remplacer « Pourquoi ce choix », « Les idées écartées » et « Les impasses » :**

**Pourquoi ce choix** : Le choix d'envoyer un mail à Bob avec un secret permet de s'assurer que la personne qui demande la mise à jour de la clé de Bob a bien accès à la boîte mail de Bob. C'est une vérification que tout utilisateur peut faire, et que beaucoup de services utilisent déjà pour vérifier une adresse mail.
Un simple challenge mail réduit fortement les risques d'usurpation. Mais une personne qui peut lire la boîte de Bob peut récupérer le code et se faire passer pour Bob auprès de l'annuaire (test 4.4).

**Les idées écartées** : Chiffrer le challenge ne résout pas le problème, car il serait chiffré avec la clé de la demande, donc celle de Malory si c'est elle qui la fait.
Nous avons aussi envisagé un défi DNS : l'annuaire demande à Bob de publier dans la zone DNS de son domaine un enregistrement TXT qui dépend de la demande, et n'accepte la clé que si le mail et le DNS concordent. Nous l'avons écarté car il est trop complexe et trop contraignant : il demande que Bob puisse modifier la zone DNS de son domaine, ce qui exclut la plupart des utilisateurs. Et il ne sert à rien si la même personne gère la boîte mail et la zone, ce qui est le cas chez un grand fournisseur de mail.

**Les impasses** : Nous n'avons pas réussi à résoudre le problème d'interception du mail de challenge. Le test 4.4 le confirme : avec le code seul, celui qui lit la boîte de Bob prend son identité dans l'annuaire (voir V7, partie 6).
Également, la confirmation par mail peut engendrer du spam : n'importe qui peut faire envoyer des mails de code à Bob en faisant des demandes à sa place. L'annuaire devrait limiter le nombre de demandes par adresse, mais nous ne l'avons pas implémenté. Le code a 8 chiffres, et la demande est supprimée après 3 essais faux ou au bout de 10 minutes.

---

## Point 4 · V7 et les autres sujets (1.3, 3.4, 6.3)

**Ce que je propose** : ne plus écrire que V7 est « résolu par le sujet A ». Le sujet A vérifie qui se connecte à un serveur, mais il n'empêche ni l'administrateur du serveur de Bob de lire sa boîte, ni quelqu'un de lire le mail en route. Aucun des sujets A à D ne protège le mail de code. On garde donc l'idée que ce n'est pas notre sujet, mais on l'écrit comme une hypothèse, en disant ce qui se passe si elle est fausse.

**1.3 Vos hypothèses · Remplacer la première hypothèse par :**

On suppose que l'expéditeur d'un mail est authentifié (sujets A et C). Notre mécanisme chiffre le mail pour Bob, mais n'importe qui connaissant la clé publique de Bob peut lui écrire : sans cette hypothèse, Bob ne peut pas savoir qui lui a écrit.

On suppose que la boîte mail de Bob n'est lue que par Bob. L'annuaire envoie son code de confirmation dans cette boîte : celui qui peut la lire peut enregistrer sa clé au nom de Bob (V7). Aucun autre sujet ne protège ce point. Nous montrons ce qui reste exploitable quand cette hypothèse est fausse (4.4 et 6.3).

**3.4 P4 · Supprimer la phrase** « Cette faille de sécurité et également résoulu par les autres sujet (notamment le A) ». Le nouveau texte du point 3 la remplace déjà.

**6.3 V7 · Remplacer la section :**

**Ce qui reste exploitable** : Une personne qui peut lire la boîte mail de Bob peut enregistrer sa propre clé au nom de Bob. Ce peut être l'administrateur du serveur de mail de Bob, ou quelqu'un sur le réseau si le mail circule en clair entre les serveurs. Les mails envoyés ensuite à Bob sont alors chiffrés pour elle, et non pour Bob (test 4.4).

**Pourquoi** : L'annuaire ne peut vérifier l'identité de Bob qu'à travers sa boîte mail. Tous ceux qui ont accès à cette boîte peuvent donc se faire passer pour lui.

**Coût d'une correction** : Chiffrer les échanges entre les serveurs de mail protégerait contre une personne sur le réseau, mais pas contre l'administrateur du serveur de Bob.
Bob reçoit le mail de code même quand c'est Malory qui fait la demande : ce mail contient l'empreinte de la clé demandée, et lui permet de voir qu'une autre personne essaie de prendre son identité. L'annuaire pourrait aussi prévenir Bob quand sa clé est remplacée, et attendre un certain délai avant d'appliquer le changement, pour laisser à Bob le temps de réagir.

**Manque de temps, ou limite de votre approche ?** Les deux. Prévenir Bob et ajouter un délai avant le remplacement sont simples à ajouter dans l'annuaire : c'est un manque de temps. Mais tant que la preuve d'identité passe par la boîte mail de Bob, celui qui contrôle cette boîte peut se faire passer pour lui : c'est une limite de notre approche.

---

## Point 5 · Les idées non implémentées (3.2 et 3.4)

**3.2 P2 · Remplacer « Pourquoi ce choix » :**

**Pourquoi ce choix** : Ce choix est très inspiré du DNS pour placer l'entité de confiance de façon simple. Les machines utilisant le protocole contiennent déjà le nom, l'adresse IP et la clé publique de plusieurs annuaires, comme les adresses des serveurs racine du DNS. La machine cherche l'adresse de l'annuaire dans le DNS, et garde l'adresse IP de sa liste en secours. Même si le DNS donne une fausse adresse, ce n'est pas un problème : la clé publique de l'annuaire est connue à l'avance, donc un faux annuaire ne peut pas répondre (test 4.3). Par ailleurs, cette liste peut être mise à jour lors de la connexion à un annuaire (P6).
Ainsi, notre protocole cherche à éviter au maximum les attaques MITM en s'assurant que chaque communication avec l'annuaire est chiffrée. Nous choisissons de renforcer la communication avec les annuaires, et nous faisons confiance aux autorités qui les détiennent.

**3.2 P2 · Ajouter à la fin :**

**Ce que nous n'avons pas implémenté** : Nous avions imaginé que les annuaires se connaissent entre eux et se partagent les clés enregistrées. Cette partie n'est pas implémentée. Une machine peut avoir plusieurs annuaires dans sa liste, mais elle ne passe au suivant que si le premier ne répond pas, et une clé enregistrée dans un annuaire n'est pas connue des autres. Il faudrait que les annuaires se transmettent les enregistrements, ou que Bob s'enregistre auprès de chacun d'eux.

**3.4 P4 · Les quotas** : la phrase est déjà reformulée comme une idée non implémentée dans le texte du point 3.

---

## Point 6 · 3.3 Proposition P3 : le défi est renvoyé, pas résolu

**Remplacer le deuxième paragraphe de « Ce que vous proposez » :**

L'envoyeur fait une requête chiffrée avec la clé publique de l'annuaire. Cette requête contient l'identifiant de la clé publique demandée (ici le mail), une clé de retour et un challenge, c'est-à-dire une valeur aléatoire. Pour la clé de retour, l'envoyeur peut donner sa propre clé publique, ou une clé jetable créée seulement pour cette requête. La clé jetable empêche l'annuaire de savoir qui cherche la clé de qui, mais elle prend du temps à générer (entre 0,5 et 1 s environ, voir 4.8). Si l'envoyeur n'a pas de clé publique, il utilise forcément une clé jetable.
L'annuaire répond en chiffrant sa réponse avec la clé de retour. Cette réponse contient la clé publique demandée si elle est trouvée, et le même challenge, renvoyé tel quel. La réponse peut aussi contenir une mise à jour des annuaires (P6).

**Remplacer « Pourquoi ce choix » :**

**Pourquoi ce choix** : L'annuaire n'a aucun calcul à faire sur le challenge, il le renvoie simplement. La sécurité vient de deux éléments. D'abord, le challenge est secret : il est dans la requête, chiffrée avec la clé publique de l'annuaire, donc seul le vrai annuaire peut le lire. Ensuite, la réponse est chiffrée avec la clé de retour et protégée par un HMAC (P7) : seul l'envoyeur peut la lire, et une modification se voit.
Une personne au milieu ne peut donc ni lire une demande, ni fabriquer une fausse réponse avec le bon challenge, ni modifier une vraie réponse. Le challenge permet aussi de relier chaque réponse à sa requête : si une personne au milieu renvoie une ancienne réponse, elle contient un ancien challenge et elle est refusée.

**Dans le schéma de P3, changer ces étiquettes :**

- Étape 1 : « Génère un challenge et prépare la requête » devient « Génère un challenge aléatoire et prépare la requête ».
- Étape 3 : « Résout le challenge » devient « Recopie le challenge dans la réponse ».
- Étapes 4 et 5 : « réponse au challenge » devient « le même challenge ».

---

## Point 7 · 7. Avec un autre groupe

**Remplacer le premier paragraphe :**

Notre annuaire pourrait être compatible avec d'autres protocoles nécessitant de trouver des clés publiques. Pour notre protocole, chaque identifiant dans l'annuaire (le mail) est préfixé par le nom du protocole (lvn:). Aujourd'hui, l'annuaire n'accepte que le préfixe lvn:. Pour qu'un autre groupe puisse l'utiliser, il faudrait ajouter son préfixe à ceux qui sont acceptés, et le laisser choisir sa propre vérification (challenge mail, DNS ou autre). La recherche de clé (P3) et la mise à jour des annuaires (P6) resteraient les mêmes.

---

## Point 8 · 1.2 La faille

**Remplacer le paragraphe « Un chiffrement bout en bout n'empêche pas aux serveurs intermédiaires d'altérer le contenu du message… » :**

Un chiffrement seul n'empêche pas les serveurs intermédiaires de modifier le contenu du message : ils peuvent changer des octets sans savoir ce qu'ils changent. C'est pourquoi notre mécanisme ajoute un contrôle d'intégrité (P7). Si le message chiffré a été modifié, Bob ne lit pas un faux message : il est prévenu que le mail a été modifié. Un serveur peut toujours supprimer ou abîmer le mail, mais il ne peut plus le modifier sans que Bob le voie (test 4.5). Le texte qu'un serveur ajoute autour de la partie chiffrée, comme le pied de page d'un relais, est affiché à part et signalé comme non protégé.
