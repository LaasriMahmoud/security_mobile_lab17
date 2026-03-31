# 🛡️ Lab 17 : Reverse Engineering, Patching et Analyse de Code Natif (UnCrackable-Level3)

Ce laboratoire détaillé aborde la résolution pas-à-pas du challenge **UnCrackable-Level3** proposé par le projet OWASP (Mobile Security Testing Guide). L'objectif est double : comprendre et contourner les multiples protections d'une application (anti-root, anti-tampering, et anti-debugging) puis extraire la clé secrète dissimulée au sein d’une librairie native obfusquée et sécurisée avec du code parasite.

---

## 📋 Table des Matières
1. [Étape 1 : Analyse statique simple avec Jadx-GUI (Comprendre la logique Java)](#étape-1--analyse-statique-simple-avec-jadx-gui-comprendre-le-java)
2. [Étape 2 : Décompiler l'APK avec apktool](#étape-2--décompiler-lapk-avec-apktool-pour-pouvoir-modifier)
3. [Étape 3 : Patch smali – Supprimer le message "tampered" / root](#étape-3--patch-smali--supprimer-le-message-tampered--root)
4. [Étape 4 : Patch de la librairie native avec Ghidra (Contournement Anti-Debug)](#étape-4--patch-de-la-librairie-native-avec-ghidra-anti-debug--anti-frida)
5. [Reconstruction, signature et installation](#reconstruction-signature-et-installation-de-lapk-patché)
6. [Étape 5 : Analyse approfondie de la logique native (libuncrackable3.so)](#étape-5--analyser-la-logique-native-de-vérification-dans-libuncrackable3so)
7. [Conclusion et Validation](#validation-de-létape)

---

## 🔍 Étape 1 : Analyse statique simple avec Jadx-GUI (comprendre le Java)

La première étape de tout reverse engineering Android consiste à analyser le comportement de l'application via son code source Java décompilé.

1. **Exploration du package principal** : En ouvrant l'APK dans l'outil Jadx-GUI, on se dirige vers le package applicatif `sg.vantagepoint.uncrackable3`, et plus précisément dans le point d'entrée `MainActivity`.
2. **Identification des mécanismes défensifs :**
   - **Méthode `verifyLibs()`** : Cette fonction Java a pour but de vérifier l'intégrité de l'application. Elle calcule un CRC (contrôle de redondance cyclique) des fichiers bibliothèques `.so` ainsi que du fichier exécutable Dalvik `.dex`. Cette vérification s'appuie sur une autre fonction native nommée `baz`. Si les hachages/signatures ne correspondent pas à ce qui est attendu, cela signifie que l'application a été modifiée. Dans ce cas, une variable `tampered` se voit attribuer la valeur bloquante `31337`.
   - **Méthode `onCreate()`** : C'est la fonction s'exécutant au lancement de l'activité. Elle vérifie si le téléphone est identifié comme rooté (compromis) ou si la variable `tampered` est non nulle (indiquant une falsification). Si l'un de ces tests s'avère positif, la méthode appelle `showDialog()` et l'application affiche un message d'alerte puis quitte inopinément, empêchant toute interaction avec le challenge.
3. **Chargement de la logique clé** : Nous pouvons observer l'instruction `System.loadLibrary("foo")` qui ordonne à la machine virtuelle de charger explicitement la librairie `libfoo.so`. 
   *Pourquoi est-ce pertinent ?* On comprend rapidement, en ne trouvant aucune logique de mot de passe tangible en Java, que la véritable vérification du mot de passe s'effectuera en toute sécurité dans cette couche native (C/C++) compilée, hors de la zone facilement décompilable des de la machine virtuelle Dalvik/ART.

*Aperçus de l'analyse dans Jadx-GUI :*

![Analyse statique 1](images/1.png)
![Analyse statique 2](images/2.png)
![Analyse statique 3](images/3.png)

---

## 🛠️ Étape 2 : Décompiler l’APK avec apktool (pour pouvoir modifier)

Une fois l'application comprise statiquement, nous devons passer à l'action. Pour modifier le fonctionnement de l'application et neutraliser ses défenses (patching), nous ne pouvons pas directement modifier le fichier compilié APK. Nous devons le décompiler de façon complète.

```bash
apktool d UnCrackable-Level3.apk -o uncrackable3
```

Cette commande de l'outil `apktool` "désassemble" l'archive et crée un espace de travail dans le répertoire `uncrackable3/` contenant :
- Un dossier `smali/` : Il contient la représentation purement assembleur de la machine virtuelle Android (Dalvik). C'est ce pseudo-code (`.smali`) que nous allons patcher afin de modifier le flux d'exécution, car contrairement au Java, on peut le recompiler directement et réinjecter les classes.
- Des dossiers `lib/x86_64/`, `arm64-v8a` (...et `armeabi-v7a` selon l'architecture cible de notre émulateur/téléphone) qui stockent le code natif dont la `libfoo.so` qui assure la défense anti-trace et analyse.

*Pourquoi faire ceci ?* Sans Apktool, il serait techniquement impossible de manipuler et de modifier intelligemment les instructions formelles de byte-code et il serait inenvisageable de recompiler l'application à la main de manière viable.

![Décompilation Apktool](images/4.png)
![Dossier lib](images/5.png)

---

## 💉 Étape 3 : Patch smali – Supprimer le message « tampered » / root

Le processus de patch commence par neutraliser le message bloquant « Rooting or tampering detected. » généré par le système défensif de `onCreate()` au premier démarrage.

1. **Repérage précis du fichier ciblé** :
   Attention au cheminement correct (contrairement aux précédents labos, le package n'est pas "owasp" mais il est natif du package "vantagepoint"). Dans le dossier de reverse `uncrackable3/`, on ouvre le fichier ciblé via un éditeur de texte standard (tel que VS Code) : `uncrackable3/smali/sg/vantagepoint/uncrackable3/MainActivity.smali`. 
   On commence par rechercher la directive `.class public Lsg/vantagepoint/uncrackable3/MainActivity;` afin de certifier se trouver exactement sur le bon script.
2. **Identification du bloc de détection** :
   En cherchant (via `Ctrl+F`) le terme `showDialog`, on trouve la structure `onCreate()` (`autour de la ligne 126`) qui contient une série d'instructions `invoke-static` vers `RootDetection;->checkRoot` et une vérification `sget v0, Lsg/vantagepoint/uncrackable3/MainActivity;->tampered:I`. 
   Si l'application est repérée altérée ou en environnement rooté, le flux passe à l'instruction d'affichage critique : `invoke-direct {p0, v0}, Lsg/vantagepoint/uncrackable3/MainActivity;->showDialog(Ljava/lang/String;)V`.
3. **Application du Patch (Explications Techniques)** :
   - **Méthode A (Simpliste, recommandée pour débutants)** : Nous remplaçons purement et simplement ce code d'invocation à la fonction d'erreur par l'instruction unique `return-void`. Ainsi, lorsque le code détectera une condition illégale (tampering), le flux atteindra ce point de code, et au lieu d'afficher le dialogue critique coupant obligatoirement l'appli, le processeur retournera simplement de la fonction sans déclencher la moindre restriction, et sans causer de dommage collatéral. L'application continuera alors son cycle d'exécution vers l'interface.
   - **Alternative (Méthode B)** : Il serait également possible d'écrire de l'assembleur relatif tel que `goto :cond_1` pour forcer le code à sauter très proprement le bloc de la fonction d'erreur d'une étiquette logique de condition à une autre.
4. **Bonus "Propre" (Neutralisation totale)** : Nous avons également neutralisé la déclaration de comportement de la méthode `showDialog()` de manière globale dans tout le fichier, en vidant la fonction C et en la résumant uniquement à son prologue et un passage à la trappe `return-void` immédiat.

*Instructions modifiées :*

![Patch Smali 1](images/6.png)
![Patch Smali 2](images/7.png)

*Fonction showDialog rendue aveugle (Bonus) :*

![Patch Bonus](images/8.png)
![Application patchée (pas d'erreur)](images/9.png)

---

## ⚙️ Étape 4 : Patch de la librairie native avec Ghidra (anti-debug + anti-Frida)

Bien que l'application soit désormais exempte de fermetures en milieu Java et laisse naviguer jusqu'à l'écran secret, ses mécanismes de défense natifs (qui s'exécutent en profondeur C/C++) assurent encore une garde passive via `libfoo.so`. Si nous essayons d'analyser dynamiquement le runtime de l'application avec Frida ou avec un débogueur logiciel comme LLDB, l'application crashera volontairement.

1. **Inspection dans Ghidra** : Nous récupérons un exemplaire de l'architecture analysée pointant vers `libfoo.so` depuis `uncrackable3/lib/x86_64/` (ou `arm64-v8a`), que l'on va importer au format standard dans **Ghidra**, et en requérant l'analyse automatique dans le `CodeBrowser`.
2. **L'analyse du constructeur initial** : En cherchant dans la vue dynamique des fonctions, nous identifions `sub_73D0` (dont l'adresse peut différer selon l'architecture). Il s'agit d'un hook natif : une fonction s'exécutant très tôt au chargement du module via l'indicateur d'entrée vectoriel `INIT array` (soit `.init_array` de l'elf).
   *Fonctionnement défensif :*
   - Elle s'initialise puis elle ouvre impérativement un descripteur de scan sur le fichier système d'orchestration de mémoire `/proc/self/maps` (procédure très standard sous Linux) et tente de trouver par correspondance littérale des mots-clés spécifiques aux analyses, comme `"frida"` ou `"xposed"`. 
   - Elle effectue concurremment des appels systèmes de type `ptrace` (la vérification anti-debug par excellence sous les noyaux Unix) pour valider au système qu'un débogueur n'est pas déjà accroché au descripteur de parentage de l'app.
   - Si les tests remontent une information inattendue, elle appelle immédiatement `goodbye()` suivi d'un `exit`/crash inopiné.
3. **Patch radical ultra-simple** : Pour le contourner en conservant tout l'environnement stable, la méthode la plus drastique (patch du blog d'étude) s'applique sans réfléchir au paramétrage du flux: trouver la toute première instruction de la routine suspecte (telle qu'un `STP`, `BL` ou même la réservation du pointeur sur Pile). Grâce à `Edit -> Patch Instruction`, nous la remplaçons par l'instruction de contrôle brute de fondement: `RET` (Return).
   *Pourquoi ?* En instaurant un retour prématuré formel, la fonction anti-debug/anti-frida s’interrompt obligatoirement avant même de lancer sa charge utile. Les contrôles `ptrace` et la lecture du fichier `maps` n'ont physiquement aucune chance d’être sollicités.
4. **Exportation** : Une fois modifiée à la surface, nous exportons ce nouveau fichier depuis GHIDRA (`File → Export Program -> Format Origine`) et écrasons purement l'ancien `libfoo.so` de notre dossier Apktool local avant reconstruction.

![Analyse Ghidra](images/10.png)
![Patch Instruction 1](images/11.png)
![Patch Instruction 2](images/12.png)
![Remplacement librairie](images/13.png)

---

## 🏗️ Reconstruction, signature et installation de l’APK patché

Un patch en reverse-engineering ne se valide complétement qu'une fois la ressource reconstituée sur l'environnement simulé d'un terminal.
Après nos modifications en harmonie sur la partie logico-interface (Java/Smali) et logico-moteur (C/so), l'application globale modifiée doit être de nouveau condensée, re-signée et injectée dans l'émulateur.

Explication détaillée des commandes terminal (Bash / PowerShell) :
```bash
# 1. Reconstruction : La commande 'apktool b' va recompacter et relier (build) notre arborescence ainsi que remonter nos fichiers Smali en un fichier compressé APK.
apktool b uncrackable3 -o UnCrackable-Level3-patched.apk

# 2. Signature : Pour que le système d'exploitation du runtime (Android) autorise l'installation, celle-ci doit avoir une signature correcte. apksigner l'autentifie via notre identité de clé v1/v2 au format debug.
apksigner sign --ks "%USERPROFILE%\.android\debug.keystore" UnCrackable-Level3-patched.apk

# 3. Vérification ADB et Désinstallation : On s'assure par acquis de conscience de la liaison de terminal via 'adb devices' et, par stricte sécurité, on force la suppression de la trace en cache de la configuration de 'uncrackable3' originelle.
adb uninstall owasp.mstg.uncrackable3

# 4. Installation : Déploiement logiciel du nouvel exécutable rooté et bypassé.
adb install -r UnCrackable-Level3-patched.apk

# 5. Contrôle Environnemental : (Observation optionnelle) Confirmation visuelle de l'ABI de l'architecture d'exécution de l'émulateur.
adb shell getprop ro.product.cpu.abi
```
**Résultats confirmés :**
La console témoigne par un 'Success' d'installation réussi. Le lancement confirme le retrait des mécanismes de sabotage et laisse se profiler à l'écran : "Enter the secret code".

![Reconstruction APK](images/14.png)
![Signature APK](images/15.png)

---

## 🕵️ Étape 5 : Analyser la logique native de vérification dans libuncrackable3.so

La logique applicative locale a été neutralisée. Néanmoins, il s'agit maintenant d'analyser l'aspect vérificateur d'un challenge CTF et d'y retrouver un "Flag"/Mot de passe final.  Dans JADX, le point d'entrée pour le test de soumission du champ `edit_text` répond de la manière suivante : `if (this.check.check_code(string)) { // OUI! }`. Les connaisseurs reconnaissent qu'il n'y a pas d'implémentation Java propre de cette vérification ; elle s'affranchit du cadre applicatif et délègue intégralement par appel JNI l'information saisie vers l'espace C/C++. Il n’y a plus le choix, il faut plonger dans le bytecode `.so`.

1. **Découverte du wrapper JNI et de son cœur** : Dans l'onglet *Symbol Tree* de Ghidra en parcourant la liste de toutes les fonctions exportées de `libuncrackable3.so`, nous rencontrons la zone de la fonction passerelle typique de la méthode `check_code`, normalisée à savoir `Java_sg_vantagepoint_uncrackable3_Check_check_code`. Un simple parcours des références d'appel via `FUN` (`Find References to` ou `Call Tree`) pointe fermement vers la réelle fonction technique qui centralise tous les comportements de vérification et comparaison : la routine `FUN_001012c0`.
2. **Identification du bruit d'obfuscation massive (Techniques de type O-LLVM/Tigress)** : Dès l'observation initiale du pseudo code sur `FUN_001012c0` dans le CodeBrowser, l'analyste fait face à un volume très conséquent de données non sémantiques. Près de 90 occurences à travers d'immenses structures imbriquées.
   On peut caractériser formellement des directives qui n'ont pour vocation que de la Diversion de Reverse-Engineering. Voici ce qu'il faut ignorer visuellement afin de ne s'intéresser qu'au code principal utile :
   - De véritables appels factices sans retour logique sur des allocations d'espace mémoire via des séquences très denses et répétées : `malloc(0x10)`.
   - Du calcul pur d'instructions sans utilisation postérieure. Il y est employé des cycles LCG (Générateurs Congruentiels Linéaires) `(0x41c64e6d + 0x3039)`.
   - La déclaration et l'initialisation constante de listes structurées chainées sans vocation (`_1_sub_doit__opaque_list1_1`).
   *Conclusion sur le motif : Ces éléments caractéristiques sont des "empreintes" certifiées laissées par des compilateurs spéciaux pour l'obfuscation dont l'objectif consiste purement à noyer le praticien dans un bloc cognitif, afin d'épuiser le Reverse Engineer. Cela est catalogué de control flow-flattening additionné de la génération d'opaque predicates.*
3. **Extraction de la donnée finale de résolution** : Le "bruit" ignoré, lorsqu'on atteint à travers les scrolls verticaux les dernières instructions consécutives en toute fin de la fonction `FUN_001012c0`, on peut remarquer la compilation d'un travail mémoire cohérent. La fonction finit par assembler la réponse dans un buffer paramétré, nommément `param_1`. Ces informations sont structurées en 3 directives fixes (des fragments de 8 octets - un QWORD - de données à valider) avec un buffer précis de **24 cases (0x18)** :
   - La clé chiffrée décortiquée et lue : `1d 08 11 13 0f 17 49 15  0d 00 03 19 5a 1d 13 15  08 0e 5a 00 17 08 13 14`.
   *(Remarque analytique de lecture : En pointant le Visualiseur Hexadécimal - ou Windows -> Byte Viewer - l'affichage de l'ordonnance mémoire confirme l'architecture classique: la distribution s'est faite via un protocole LSB Little-Endian ou l'octet dominant se trouve codé au fond).*
4. **Compréhension de la vérification dynamique comparative** : On observe parallèlement à ce code de définition de paramètre la boucle de vérification. D'un simple clic-droit et "Find References to" de ce bloc tampon, un code émerge plus avant justifiant ce bloc de taille 24.
   *La description technique en est flagrante :*
   Ce fragment impose tout d'abord au paramètre saisi d'être exact avec la condition `iVar1 == 0x18` (qui s'assure donc que la saisie soit composée d'exactement 24 octets). Ceci franchi, l'analyse bit-à-bit s'orchestre avec la variable temporaire formatée `uVar4`.
   L'application itère et, à chaque intervalle (avec pas séquentiel de bloc calculé, ici modulo/jump local de 3), elle compare le texte soumis contre le condensat mémoire (issu de `DAT_00107040`, `DAT_00107041` en conjonction d'un pont avec `local_48`) dans une routine d'encodage statique, usuellement traduite par cryptographie asymétrique simple **(une opération porte logique binaire : le XOR (`^`))**. Tout bit de saisie erroné propulsera et "brankera" (*Branche Échec* : le saut impératif direct sous `LAB_00103b1b`). En parcourant les 24 pas avec brio, la clef aura été vérifiée sans faute.

*Aperçu des fonctions JNI décompilées à l'aide de Ghidra (Avant l'identification des processus natifs) :*

![Fonction JNI Check](images/16.png)
![Structure Obfusquée 1](images/17.png)
![Structure Obfusquée 2](images/18.png)
![Comparaison des octets 1](images/19.png)
![Comparaison des octets 2](images/20.png)

### Décodage Mathématique de la Constante Secrète avec Python
L'exercice de l'étape de décryptage inverse s'effectue hors environnement. Les opérations cryptographiques par porte logique XOR jouissent d'une propriété dite *involutive* : `(A ^ B = C), alors (C ^ B == A)`.
En connaissant le masque `xor_key` (une châine constante dissimulée primitivement dans les variables publiques de Java, ici formellement extraite à `pizzapizzapizzapizzapizzapizza` — s'étalant sur nos 24 emplacements requis), et le buffer chiffré cible analysé dans Ghidra (soit `"1d0811130f1749..."`), la création d'un simple decode script python mettra la solution en évidence.

Script de décodage python intégral et structuré :
```python
# === DÉCODAGE INVERSE DE LA CLÉ ENCODÉE (MODE XOR) ===
# Constante encodée sous matrice par le code C natif
encoded = bytes.fromhex("1d0811130f1749150d0003195a1d1315080e5a0017081314")
# Le masque itératif qui a originellement crypté le code, codé à la volée. 
xor_key = b"pizzapizzapizzapizzapizzapizza"   # D'une taille parfaite de 24 octets

# Un bitwise XOR dynamique zip() décrypte séquentiellement la clé pour révéler la string claire.
secret = bytes(a ^ b for a, b in zip(encoded, xor_key))
print("Clé secrète trouvée :", secret.decode())
```

**Résultat de l'exécution :**
```text
🔑 Clé secrète trouvée : making owasp great again
```

![Résultat du script python](images/21.png)

En saisissant à la ligne cette chaîne exacte de syntaxe dans le composant InputText de l'application UnCrackable simulée...

![Success Screenshot](images/22.png)
Nous sommes félicités avec le popup escompté : Succès Validé.

---

## ✅ Conclusion et Validation de L'étape CTF

Ce laboratoire long format couvre un vaste pan transversal de l'analyse d'application mobile et propose un résumé académique quant aux apprentissages tirés des couches natives Android.

- **Le rôle architectural exclusif de `check.check_code()`** : Cette fonction implémentée sous l'interface Java agit exclusivement de pont asymétrique (wrapper en sémantique JNI). Sa vocation unique est de capter par le SDK l'entrée à l'écran sous forme de chaîne (`String`) et de refouler la routine des comparaisons d'exigences à une section C native invisible de fait. L'avantage sécuritaire préférentiel de refactoriser des décisions dans du code Natif NDK par rapport à un flux pur SDK/Java se confirme par sa difficulté extrême à la décompilation. Contrairement à Dalvik, le code compile vers du code machine assembleur (x86_64, Arm) où un simple JADX est aveugle.
- **La structure réelle derrière `FUN_001012c0`** : Derrière ce libellé automatique, Ghidra présente la charpente de la véritable fonctionnalité check_code JNI. Son comportement repose sur la préparation en mémoire active des séquences de calcul, calculs formels de variables encodées en constantes, pour alimenter les variables finales à livrer au contrôleur de conformité, c’est le socle fondamental et utile de la vérification.
- **Les indices massifs d'obfuscation observés sur le code source C** : L'analyse visuelle de cette même fonction permet d'observer un appel frénétique injustifié et abusif de `malloc(0x10)`, le déploiement insensé de cycles paraxitaux `(LCG)`, l'éminence du motif anti-décompilateur *Control-flow Flattening* via l'élaboration de structures arbitrairement fermées (type "*Linked Lists opaques*"). Ce sur-habillage systématique de complexité est non pas écrit à la main mais induit volontairement au moment du make/build de la compilation, à l’instar de certaines solutions industrielles avancées ou défenses ouvertes populaires (`O-LLVM`, ou le transformateur `Tigress`).
- **Compréhension Finale du Buffer param_1 de 24 octets** : Saisir que l’obfusquation logicielle ou les parades mathématiques (les centaines de directives mortes C++) ne sont de l'ingénierie inversée qu'un *mirage chronophage*. Un observateur aguerri conclura toujours que les écritures concrètes à l'achèvement d'une fonction demeurent inaliénables du design. Même avec un flot de données détourné, le flux doit obligatoirement aboutir à son calcul terminal utile : en pointant des informations déterministes sur un point statique du processeur avant la demande. Dans cette application, cette "source ultime et vulnérable" résidait dans les tout-derniers appels QWORD définissant par force les 24 octets finaux avant que ne passe la délégation de la clé, mettant à jour la faille définitive du challenge.

---
*Fin du document du Lab 17. Ce dépôt et ses concepts ont été rigoureusement édités pour mettre à couvert les stratégies défensives du système Android CTF.*
