# Passages corrigés du bilan (points 9 à 11) et liste des corrections de forme

---

## Point 9 · Partie 2 : les nouveaux verrous (à ajouter après V11)

**V12 : Attaque par rétrogradation (downgrade)**
**Nature** : faille de sécurité
**Pourquoi il bloque** : Si l'annuaire ne répond pas, le mail part en clair pour que le mail légitime passe. Un attaquant sur le réseau ne peut pas fausser la réponse de l'annuaire, mais il peut la bloquer : il force alors l'envoi en clair, même si Bob a enregistré sa clé.
**Comment vous l'avez découvert** : Lors des tests, en simulant un annuaire injoignable (4.7).

**V13 : Plusieurs appareils pour une même adresse**
**Nature** : obstacle de conception
**Pourquoi il bloque** : Une fois que Bob a enregistré sa clé, tous les mails qu'on lui envoie sont chiffrés. Mais s'il lit ses mails sur un autre appareil (téléphone, webmail) qui n'a pas sa clé privée ou qui ne connaît pas LVN, il ne peut pas les lire.
**Comment vous l'avez découvert** : Lors des tests, en lisant un mail chiffré avec un MUA qui ne connaît pas LVN (5.5).

**V14 : Texte ajouté hors de la partie chiffrée**
**Nature** : faille de sécurité ET obstacle de conception
**Pourquoi il bloque** : Un serveur, comme un relais anti-virus, peut ajouter du texte autour de la partie chiffrée, par exemple un pied de page. Ce texte n'est pas protégé, mais Bob pourrait croire qu'il a été écrit par Alice. À l'inverse, refuser tout le mail à cause de ce texte bloquerait le mail légitime.
**Comment vous l'avez découvert** : Lors des tests, en envoyant un mail chiffré à travers le relais du bac à sable (4.5).

**V15 : Faux résultat de déchiffrement**
**Nature** : faille de sécurité
**Pourquoi il bloque** : Le MUA de Bob affiche un en-tête qui dit si le mail a bien été déchiffré (X-LVN-Resultat). N'importe quel expéditeur peut écrire ce même en-tête dans un mail en clair, et faire croire à Bob que le mail était chiffré et intact.
**Comment vous l'avez découvert** : En relisant notre code lors de la rédaction du bilan.

**V16 : L'annuaire voit qui écrit à qui**
**Nature** : faille de sécurité
**Pourquoi il bloque** : Pour chiffrer un mail, Alice doit demander la clé de Bob à l'annuaire. L'annuaire sait donc qui cherche la clé de qui, et à quel moment : il apprend une partie des métadonnées que l'on voulait protéger.
**Comment vous l'avez découvert** : Discussion entre nous sur le choix de la clé de retour (clé personnelle ou clé jetable).

**V17 : Fuite de la clé privée d'un annuaire**
**Nature** : faille de sécurité
**Pourquoi il bloque** : Toute la sécurité des échanges avec l'annuaire repose sur sa clé privée. Si elle fuite, n'importe qui peut se faire passer pour cet annuaire, donner de fausses clés, et même envoyer une fausse mise à jour de la liste des annuaires (P6).
**Comment vous l'avez découvert** : Discussion entre nous, réflexion sur les aspects sécurité critiques de notre protocole.

> V17 correspond à votre 6.6 : ajoutez « V17 : » à son titre.

---

## Point 10 · Partie 3 : les verrous sans proposition (nouvelle sous-section après P7)

### 3.7 Les verrous sans proposition, ou levés en partie

**Verrous visés** : V5, V6, V9, V11, V13, V15, V17
**Levé ?** non
**Pourquoi** : V5 (métadonnées) est le sujet d'un autre groupe (sujet F). V6 (analyse du contenu) est une conséquence directe du chiffrement bout en bout : on ne peut pas à la fois cacher le contenu aux serveurs et leur demander de l'analyser. Pour V9 (un seul algorithme) et V11 (envoi en groupe), nous avons choisi de nous concentrer sur l'échange entre deux personnes avec un seul algorithme. V13, V15 et V17 sont apparus pendant les tests ou la rédaction, trop tard pour être traités. Chacun de ces verrous est analysé dans la partie 6 (ou en 5.5) : ce qui reste exploitable, et ce que coûterait de le corriger.

**Verrous visés** : V12, V14, V16
**Levé ?** en partie
**Ce que vous proposez** :
- V12 (rétrogradation) : l'émetteur peut activer un mode strict. Si l'annuaire ne répond pas, le mail n'est pas envoyé au lieu de partir en clair. Mais le mail légitime ne passe plus (4.7).
- V14 (texte hors de la partie chiffrée) : le MUA de Bob déchiffre la partie chiffrée, et affiche le texte ajouté à part, avec la mention « NON protégé » (4.5).
- V16 (métadonnées vues par l'annuaire) : l'émetteur peut utiliser une clé jetable comme clé de retour (P3). L'annuaire ne sait plus quelle personne fait la recherche, mais il voit toujours son adresse IP.

---

## Point 11 · Partie 6

### 6.1 V5 : Chiffrement des métadonnées

**Ce qui reste exploitable** : Les serveurs MX et les autres intermédiaires peuvent toujours lire les métadonnées du mail : l'expéditeur, le destinataire, la date et le sujet. L'en-tête X-LVN indique aussi que le mail est chiffré, et pour quelle clé.

**Pourquoi** : Les serveurs ont besoin de l'expéditeur et du destinataire pour acheminer le mail. Le sujet, lui, n'est pas utile au transport, mais notre mécanisme ne chiffre que le corps.

**Coût d'une correction** : Pour le sujet, la correction serait simple : le placer dans la partie chiffrée, et ne laisser dans l'en-tête qu'un sujet neutre. Pour l'expéditeur et le destinataire, il faudrait revoir le fonctionnement de SMTP, ce qui est très complexe.

**Manque de temps, ou limite de votre approche ?** Pour le sujet, c'est un manque de temps. Pour l'expéditeur et le destinataire, c'est une limite de l'approche, et c'est le sujet d'un autre groupe (sujet F).

### 6.2 V6 : Analyse du contenu du mail

*(Garder « Ce qui reste exploitable », « Pourquoi » et « Coût d'une correction ». Remplacer seulement la dernière ligne :)*

**Manque de temps, ou limite de votre approche ?** C'est une limite de l'approche : le chiffrement bout en bout empêche justement les serveurs de lire le contenu, donc aussi de l'analyser. Le relais du bac à sable l'illustre : il annonce « aucun virus détecté » sur un mail qu'il ne peut pas lire (4.5).

### 6.5 V11 : Support multi destinataire

Pas de changement de fond. Seulement les coquilles (voir la liste de forme ci-dessous).

### 6.6 V17 : Fuite de la clé privée d'un annuaire

**Ce qui reste exploitable** : Si la clé privée d'un annuaire fuite, n'importe qui peut se faire passer pour cet annuaire : lire les requêtes qui lui sont envoyées et donner de fausses clés publiques. Pire, il peut envoyer une fausse mise à jour de la liste des annuaires (P6), avec un numéro de version plus grand. Les machines l'acceptent, puisqu'elle vient d'un annuaire de confiance. L'attaquant peut alors retirer les vrais annuaires de la liste, et garder le contrôle même après que la fuite a été découverte.

**Pourquoi** : Une machine fait confiance à toute réponse chiffrée avec la bonne clé d'annuaire. Rien ne permet de distinguer le vrai annuaire de celui qui a volé sa clé.

**Coût d'une correction** : P6 permet déjà de diffuser une nouvelle clé pour un annuaire : il suffit de publier une liste avec une version plus grande. Ce qui manque, c'est d'empêcher l'attaquant de faire la même chose. On pourrait séparer les deux usages : la clé de l'annuaire sert à répondre aux requêtes, et une autre clé, gardée hors ligne, sert seulement à signer les mises à jour de la liste. Une fuite de la clé de l'annuaire ne permettrait plus alors de modifier la liste. Il faudrait aussi pouvoir détecter la fuite, par exemple si les annuaires comparent entre eux les clés qu'ils donnent.

**Manque de temps, ou limite de votre approche ?** C'est un manque de temps. Le changement de clé d'un annuaire est déjà possible avec P6, mais la protection de la liste contre un annuaire compromis n'est ni implémentée ni spécifiée dans la RFC.

### Paragraphe à ajouter à la fin de la partie 6 (6.7)

### 6.7 Les autres verrous non levés

Les verrous trouvés pendant les tests sont analysés dans les parties 4 et 5, avec ce qui reste exploitable et ce que coûterait de les corriger :
- V12 (rétrogradation), V13 (plusieurs appareils) et V15 (faux résultat de déchiffrement) : partie 5.5 ;
- V14 (texte hors de la partie chiffrée) : partie 4.5 ;
- V16 (l'annuaire voit qui écrit à qui) : partie 5.5, dernier paragraphe.

V12, V13 et V16 sont des limites de notre approche. V15 est un manque de temps : sa correction est simple (supprimer l'en-tête reçu avant d'afficher le sien).

---

## Corrections de forme : où tout se trouve

Les numéros de page sont ceux du PDF « Bilan-Réseaux-Avancés-2.pdf ».

### Éléments du modèle à retirer ou compléter

| Page | Où | Quoi |
|---|---|---|
| 1 | Titre | « Bilan : titre de votre projet » : mettre votre titre |
| 1 | Sous le titre | Encadré « Ce modèle est une indication… » : à supprimer |
| 1 | 0. Le groupe | « Groupe partenaire : … » : à supprimer |
| 8 | Début de la partie 4 | Encadré de consigne, puis titres vides « 4.1 Test 1 : ce qu'il montre », « 4.2 Test 2 », « 4.3 Fichiers modifiés » et leur consigne : à supprimer (4.0 devient le début de la partie 4) |
| 26 | Début de la partie 5 | Encadré de consigne : à supprimer |
| 32 | Début de la partie 6 | Encadré de consigne : à supprimer |
| 33 | Partie 7 | Encadré de consigne : à supprimer |
| 33 | Partie 8 | Encadré « Qui a mené quoi » : à supprimer |
| 33 | Annexe | Vide : à remplir ou à supprimer |
| 4 à 8 | Partie 3 | Pas de P5 (on passe de P4 à P6) : renuméroter P6 → P5 et P7 → P6, ou dire pourquoi P5 a disparu |

### « Logiciel » à remplacer par « MUA »

| Page | Où | Texte |
|---|---|---|
| 11 | 4.1, après le dernier bloc | « c'est le logiciel de Bob qui l'ajoute » |
| 26 | 5.1, Prévu | « Le logiciel de Bob voit le corps chiffré » |
| 27 | 5.1, Écart | « le logiciel de bob déchiffrerait » |
| 27 | 5.2, Observé | « Le logiciel d'Alice le dit à Alice » |
| 28 | 5.2, après le bloc | « Carol lit son mail avec un logiciel » |

### Termes à harmoniser dans tout le bilan

- **Malory / Mallory** : « Mallory » en P4 (pages 6-7), « Malory » partout ailleurs (et dans le bac à sable).
- **bob / Bob, alice / Alice** : majuscule dans les parties 1 à 3, minuscule à plusieurs endroits des parties 4 et 5 (p. 16 « bob s'enregistre », p. 18 « la boîte de bob », p. 19 « bob voit toute modification », p. 21 « le poste d'Alice », p. 27 « le logiciel de bob », p. 28 « le serveur de carol », p. 31 « MUA de bob »…). Les noms dans les commandes (`bob@bob.test`) restent en minuscules.
- **challenge / défi** : « challenge » dans les parties 2 et 3. Si « défi » reste ailleurs, le remplacer par « challenge ».
- **clé / clef** : « clefs » en 1.3 (p. 2), « clés » partout ailleurs.
- **« Charles Public Key »** : le nom a disparu de 1.3, mais il est encore en 4.9 (p. 26, `labo/annuaire.py`). Le remettre en 1.3 ou le retirer de 4.9.

### Coquilles et formulations

| Page | Où | Écrit | Correction |
|---|---|---|---|
| 1 | 1.1 | empeĉhant | empêchant |
| 1 | 1.1 | informations confidentiels | informations confidentielles |
| 1 | 1.1 | intérmédiaires | intermédiaires |
| 1 | 1.2 | exepediteur ; n'importe qui qui connait | expéditeur ; n'importe qui connaissant |
| 2 | V1 | Problème qui est indu de la faille | Problème induit par la faille |
| 2 | V1 | sans que le destinataires puisse | sans que le destinataire puisse |
| 4 | V10 | souhations ; asymetrique | souhaitions ; asymétrique |
| 4 | V11 (titre) | Envoie en groupe | Envoi en groupe |
| 4 | V11 | personnes impliqués ; reflexion | personnes impliquées ; réflexion |
| 4 | P1 | protôcole | protocole |
| 4 | P1 | La chiffrement asymétrique ; clé publique (et privé) | Le chiffrement asymétrique ; clé publique (et privée) |
| 4 | P1, idées écartées | plus resistant et notamment dit « Post-quantique » aurait été | plus résistants, notamment dits « post-quantiques », auraient été |
| 4 | P1, impasses | l'utilisation du chiffrement asymétrique | l'utilisation du chiffrement hybride (P7) |
| 6 | P3, impasses | récupértion ; permis à aboutir ; reflexion | récupération ; permis d'aboutir ; réflexion |
| 7 | P4 | L'annuaire envoie à Bob un secret par mail à Bob | L'annuaire envoie un secret par mail à Bob |
| 7 | P6 | l'annuaire envoi ; Nous etions ; nous sommes aperçu | l'annuaire envoie ; Nous étions ; nous sommes aperçus (remplacé si vous prenez le point 2) |
| 7 | P7 | echange ; générée aléatoirement sur le tas | échange ; générée aléatoirement à chaque mail (remplacé si vous prenez le point 1) |
| 13 | 4.3 (titre) | un intermédiaire en Alice et l'annuaire | un intermédiaire entre Alice et l'annuaire |
| 15 | 4.3, point 1 | car chiffrée par l'annuaire. […] De plus, | car chiffrée pour l'annuaire. […] (supprimer « De plus, » en fin de point) |
| 19 | 4.5 | Le V1 parle aussi | V1 parle aussi |
| 29 | 5.3 | la clé de Bob, pourtant disponible mais n'est pas utilisée | la clé de Bob, pourtant disponible, n'est pas utilisée |
| 31 | 5.5, cas 2 (titre) | (logique) | à supprimer |
| 31 | 5.5, cas 3 | Si on a LVN_STRICT=1, ça l'empêche | Le mode strict (LVN_STRICT=1) l'empêche |
| 32 | 6.3 | gérer par d'autres protocoles | gérés par d'autres protocoles (remplacé si vous prenez le point 4) |
| 32 | 6.4 | resistant ; souhations | résistant ; souhaitions |
| 32 | 6.4 | lequels (deux fois) ; précisier ; L'entête | lesquels ; préciser ; L'en-tête |
| 33 | 6.5 | envoie groupé ; Par soucis ; le soucis | envoi groupé ; Par souci ; le souci |
| 33 | 6.5 | hors en SMTP […], hors chaque message | or en SMTP […], or chaque message |
| 33 | 6.6 | clé privé ; clés privés ; detecter | clé privée ; clés privées ; détecter |
| 33 | 6.6 | n'est pas implémenté, ni spécifié | n'est pas implémentée, ni spécifiée |
| 33 | 7 | prôtocole | protocole |
