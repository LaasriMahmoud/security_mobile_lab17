# 🛡️ Lab 17 : Reverse Engineering et Patching (UnCrackable-Level3)

Ce laboratoire détaille la résolution du challenge **UnCrackable-Level3** de l'OWASP. L'objectif est de contourner les protections anti-root, anti-tampering (falsification) et anti-debugging, pour finalement extraire la clé secrète dissimulée dans une librairie native obfusquée.

---

## 📋 Table des Matières
1. [Étape 1 : Analyse statique simple avec Jadx-GUI](#étape-1--analyse-statique-simple-avec-jadx-gui-comprendre-le-java)
2. [Étape 2 : Décompiler l'APK avec apktool](#étape-2--décompiler-lapk-avec-apktool-pour-pouvoir-modifier)
3. [Étape 3 : Patch smali – Supprimer le message d'erreur](#étape-3--patch-smali--supprimer-le-message--tampered---root)
4. [Étape 4 : Patch de la librairie native avec Ghidra](#étape-4--patch-de-la-librairie-native-avec-ghidra-anti-debug--anti-frida)
5. [Reconstruction, signature et installation](#reconstruction-signature-et-installation-de-lapk-patché)
6. [Étape 5 : Analyser la logique native et extraire la clé](#étape-5--analyser-la-logique-native-de-vérification-dans-libuncrackable3so)
7. [Conclusion et Validation](#validation-de-létape)

---

## 🔍 Étape 1 : Analyse statique simple avec Jadx-GUI (comprendre le Java)

L'APK contient plusieurs mécanismes de défense que l'on commence par inspecter au niveau Java.

1. **Ouverture de l'APK dans Jadx-GUI** et navigation dans `sg.vantagepoint.uncrackable3 → MainActivity`.
2. **Observation de la fonction `verifyLibs()`** : Elle vérifie le checksum CRC des fichiers `.so` et du code `.dex` (via la fonction native `baz`).
   - S'il y a altération, la variable `tampered` devient `31337`.
3. **Observation de la fonction `onCreate()`** : Elle détecte si le téléphone est rooté ou si `tampered` est modifié. Si c'est le cas, elle appelle `showDialog()` et l'application quitte inopinément.
4. **Chargement de la librairie native** : On note `System.loadLibrary("foo")` qui charge `libfoo.so`. La vraie vérification du mot de passe s'effectue dans le code natif.

*Aperçus de l'analyse dans Jadx-GUI :*

![Analyse statique 1](images/1.png)
![Analyse statique 2](images/2.png)
![Analyse statique 3](images/3.png)

---

## 🛠️ Étape 2 : Décompiler l’APK avec apktool (pour pouvoir modifier)

Pour pouvoir modifier le comportement de l'application, nous devons décompiler l'APK pour obtenir le code machine Android (Smali).

```bash
apktool d UnCrackable-Level3.apk -o uncrackable3
```

Cela crée un répertoire `uncrackable3/` contenant :
- `smali/` : Le code source smali de l'application.
- `lib/x86_64/libfoo.so` (ainsi que les autres architectures, comme `arm64-v8a`) contenant la logique native.

![Décompilation Apktool](images/4.png)
![Dossier lib](images/5.png)

---

## 💉 Étape 3 : Patch smali – Supprimer le message « tampered » / root

L'objectif est de supprimer le message d'erreur ("Rooting or tampering detected.") et d'empêcher l'application de s'arrêter brutalement au démarrage.

1. **Recherche du fichier ciblé** : `uncrackable3/smali/sg/vantagepoint/uncrackable3/MainActivity.smali`.
2. **Identification du bloc d'erreur** : On recherche la méthode `showDialog` invoquée dans la fonction `onCreate()`. C'est elle qui vérifie si l'environnement est rooté ou falsifié.
3. **Application du Patch (Méthode A)** : On remplace l'appel à la fonction `showDialog()` par un simple `return-void`. Ainsi, la condition d'erreur passera silencieusement à la suite sans afficher le popup intempestif.

*Avant/Après le patch :*

![Patch Smali 1](images/6.png)
![Patch Smali 2](images/7.png)

*Neutralisation de la fonction `showDialog` entière (*Bonus*) :*

![Patch Bonus](images/8.png)
![Application patchée (pas d'erreur)](images/9.png)

---

## ⚙️ Étape 4 : Patch de la librairie native avec Ghidra (anti-debug + anti-Frida)

Maintenant que l'application se lance en apparence correctement, il faut s'occuper de `libfoo.so` qui empêche l'analyse (`ptrace` + anti-Frida via `/proc/self/maps`).

1. Ouverture de `libfoo.so` dans **Ghidra**.
2. Analyse de la fonction exécutée à l'initialisation (`sub_73D0` dans `.init_array`).
3. **Patch de la fonction** : Remplacer la première instruction confirmant les sécurités par `RET` (Return). La fonction effectue instantanément un retour sans lancer la série de vérifications.
4. Export de la nouvelle `libfoo.so` dans les ressources décompilées de l'application.

![Analyse Ghidra](images/10.png)
![Patch Instruction 1](images/11.png)
![Patch Instruction 2](images/12.png)
![Remplacement librairie](images/13.png)

---

## 🏗️ Reconstruction, signature et installation de l’APK patché

Avec le Smali patché et la `libfoo.so` remplacée dans ses dossiers, on procède à la recompilation de l'archive APK pour la tester sur l'émulateur.

```bash
# Reconstruction de l'APK
apktool b uncrackable3 -o UnCrackable-Level3-patched.apk

# Signature
apksigner sign --ks "%USERPROFILE%\.android\debug.keystore" UnCrackable-Level3-patched.apk

# Remplacement de l'application sur l'émulateur
adb uninstall owasp.mstg.uncrackable3
adb install -r UnCrackable-Level3-patched.apk
```
*Le lancement montre que les contrôles de falsification et de root n'apparaissent plus. On accède directement au champ "Enter the secret code".*

![Reconstruction APK](images/14.png)
![Signature APK](images/15.png)

---

## 🕵️ Étape 5 : Analyser la logique native de vérification dans libuncrackable3.so

La décision finale d'approbation d'un code-secret saisi n'est pas traitée par Java mais par un appel JNI via la méthode java `check_code(string)`.

1. **Identifier la fonction JNI** : Dans Ghidra, nous trouvons la fonction native `Java_sg_vantagepoint_uncrackable3_Check_check_code` et la fonction de calcul `FUN_001012c0`.
2. **Identification du bruit d'obfuscation** : Ce bloc contient plus de 90 occurences d'instructions purement parasites (fonctions de LCG imbriquées, multiples appels à `malloc(0x10)`, élaboration de listes chaînées...) visant à décourager le reverse engineering.
3. **Extraction de la donnée utile** : Tout à la fin de `FUN_001012c0`, on peut observer la copie en mémoire des constantes contenant l'information de validation encodée :
   - Clé obfusquée en little-endian : `1d 08 11 13 0f 17 49 15  0d 00 03 19 5a 1d 13 15  08 0e 5a 00 17 08 13 14`
4. **Compréhension de la vérification** : Un sous-buffer vérifie l'entrée au travers d'une opération `XOR` avant toute acceptation.

*Aperçu des fonctions JNI décompilées à l'aide de Ghidra:*

![Fonction JNI Check](images/16.png)
![Structure Obfusquée 1](images/17.png)
![Structure Obfusquée 2](images/18.png)
![Comparaison des octets 1](images/19.png)
![Comparaison des octets 2](images/20.png)

### Décodage de la constante secrète en Python
En se basant sur la lecture statique et le fait de trouver la clé maître dans le code Java (masque de 24 octets : `pizzapizzapizzapizzapizzapizza`), un simple XOR scripté permet de faire jaillir la bonne donnée.

```python
# === DÉCODAGE DE LA CLÉ ENCODÉE ===
encoded = bytes.fromhex("1d0811130f1749150d0003195a1d1315080e5a0017081314")
xor_key = b"pizzapizzapizzapizzapizzapizza"   # 24 octets

secret = bytes(a ^ b for a, b in zip(encoded, xor_key))
print("Clé secrète trouvée :", secret.decode())
```

**Résultat de l'exécution :**
```text
🔑 Clé secrète trouvée : making owasp great again
```

![Résultat du script python](images/21.png)

En saisissant  ce code exact dans l'application craquée... Succès !

![Success Screenshot](images/22.png)

---

## ✅ Validation de l'étape

- **Le rôle de `check.check_code()`** : Cette fonction Java agit comme un simple pont (wrapper JNI) qui prend l'entrée utilisateur et délègue la vérification de sa validité à la bibliothèque native, cachant ainsi sa logique à des décompilateurs purement Java comme Jadx.
- **Le rôle de `FUN_001012c0`** : Il s'agit de la véritable fonction native qui prépare en mémoire (de manière ofbusquée) la séquence d'octets de référence secrète (les constantes chiffrées/XORées) pour la vérifier ensuite contre le buffer de l'utilisateur.
- **Les indices d'obfuscation observés** : La fonction appelle plus de 90 fois des instructions de type `malloc(0x10)`, calcule des processus LCG en boucle sans répercussion tangible sur les sorties finales, et construit des structures de données telles des listes chaînées opaques. Ceci correspond à une signature forte d'obfuscation du flux de contrôle et de variables/calculs morts, caractéristique des générateurs O-LLVM ou Tigress.
- **Pourquoi le buffer final est la clé du challenge** : Parce que malgré la surcharge astronomique de méthodes de diversion, toutes ces fonctions finissent un jour par assembler et par stocker des suites de bytes concrètes dans un buffer mémoire statique spécifique de 24 octets (mis en place par les directives QWORD/DWORDS conclusives). C'est ce buffer, la seule donnée de vérité, qui fait office de système de validation contre notre entrée finalisée.

---
*Ce dépôt et ce compte-rendu font partie des solutions étudiées pour la complétion totale mais pédagogique de l'application UnCrackable-Level3.*
