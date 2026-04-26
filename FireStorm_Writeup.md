# FireStorm — CTF Writeup

**Catégorie :** Mobile / Android  
**Niveau :** Moyen  
**Flag :** `PWNSEC{...}`  
**Outils :** JADX, radare2, Frida, Python, pyrebase

---

## Description

> Descriptions are boring, just solve the challenge meh!

---

## Résumé de la stratégie

```
APK
 └─ strings.xml       → morceaux de strings
 └─ MainActivity.java → assemble l'input
 └─ libfirestorm.so   → mélange → password
                               ↓
                      Firebase Auth
                               ↓
                      Firebase Database
                               ↓
                          PWNSEC{flag}
```

---

## Étape 1 — Analyse statique avec JADX

### Décompiler l'APK

```bash
jadx -d firestorm_output/ FireStorm.apk
```

### Trouver la logique sensible

Dans `MainActivity.java`, on trouve une fonction `Password()` non appelée dans le code :

```java
static {
    System.loadLibrary("firestorm");
}

public native String generateRandomString(String str);

public String Password() {
    StringBuilder sb = new StringBuilder();
    String string  = getString(R.string.Friday_Night);
    String string2 = getString(R.string.Author);
    String string3 = getString(R.string.JustRandomString);
    String string4 = getString(R.string.URL);
    String string5 = getString(R.string.IDKMaybethepasswordpassowrd);
    String string6 = getString(R.string.Token);
    sb.append(string.substring(5, 9));
    sb.append(string4.substring(1, 6));
    sb.append(string2.substring(2, 6));
    sb.append(string5.substring(5, 8));
    sb.append(string3);
    sb.append(string6.substring(18, 26));
    return generateRandomString(String.valueOf(sb));
}
```

### Pourquoi la statique ne suffit pas

La fonction `generateRandomString()` est une **fonction native** dans `libfirestorm.so`. On ne peut pas lire son résultat sans l'exécuter sur un appareil Android.

---

## Étape 2 — Extraction des strings

Dans `strings.xml` on trouve toutes les valeurs nécessaires :

```xml
<string name="Author">TK757567</string>
<string name="Friday_Night">It's Friday, and PwnSec CTF is here!!!!!</string>
<string name="IDKMaybethepasswordpassowrd">v1n4of.5EY?%0z</string>
<string name="JustRandomString">or_is_it_random???</string>
<string name="Token">eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX25hbWUiOiJQd25TZWNBZG1pbiIsInVzZXJfaWQiOiIxMTFyMjNxdzEycnExMnJxdzEiLCJleHAiOjE3MjQ1NzU1MzAsIkZsYWciOiJGTEFHe0Zha2VfRmxhZ30ifQ.G7zWJ_AoW5twGcskDo78dVMw8MpQpd3Gi50DjJqx4z4</string>
<string name="URL">https://pwnsec.xyz/flag?auth=</string>
```

### Décodage du JWT Token (faux flag)

Le token contient intentionnellement un **faux flag** pour tromper les participants :

```json
{
  "user_name": "PwnSecAdmin",
  "user_id": "111r23qw12rq12rqw1",
  "exp": 1724575530,
  "Flag": "FLAG{Fake_Flag}"
}
```

### Reconstitution de l'input

```python
friday  = "It's Friday, and PwnSec CTF is here!!!!!"
url     = "https://pwnsec.xyz/flag?auth="
author  = "TK757567"
idk     = "v1n4of.5EY?%0z"
random_s = "or_is_it_random???"
token   = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."

input_str = friday[5:9] + url[1:6] + author[2:6] + idk[5:8] + random_s + token[18:26]
# → "Fridttps:7575f.5or_is_it_random???IsInR5cC"
```

---

## Étape 3 — Analyse de la lib native

### Extraire et analyser avec radare2

```bash
unzip -o FireStorm.apk "lib/*" -d apk_extracted/
r2 apk_extracted/lib/x86/libfirestorm.so
```

```
> aaa
> pdf @ sym.Java_com_pwnsec_firestorm_MainActivity_generateRandomString
```

### Algorithme identifié

La fonction utilise un **Fisher-Yates Shuffle déterministe** avec deux seeds fixes :

```
Seed 1 : 0x3ede152  → génère indices1[]
Seed 2 : 0x1d1092e1 → génère indices2[]
→ mélange les caractères de l'input
→ retourne la string mélangée
```

---

## Étape 4 — Analyse dynamique avec Frida

Puisque la lib native ne peut pas être reproduite exactement en Python (libc Android ≠ libc Linux), on utilise **Frida** pour intercepter le résultat directement.

### Préparer l'environnement

```bash
# Installer frida-tools
pip3 install frida-tools --break-system-packages

# Lancer l'émulateur Android (API 28, sans Google Play = rooté)
emulator -avd Pixel_5_API_28 &

# Pousser frida-server
adb push frida-server /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell "su -c '/data/local/tmp/frida-server &'"

# Installer l'APK
adb install FireStorm.apk
```

### Script Frida

```javascript
Java.perform(function() {
    var MainActivity = Java.use('com.pwnsec.firestorm.MainActivity');
    MainActivity.Password.implementation = function() {
        var result = this.Password();
        console.log('[*] Password = ' + result);
        return result;
    };
});
```

### Lancer le hook

```bash
frida -U -f com.pwnsec.firestorm -l hook_password.js --no-pause
```

### Résultat

```
[*] Password = C7_dotpsC7t7f_._In_i.IdttpaofoaIIdIdnndIfC
```

---

## Étape 5 — Déduction des credentials Firebase

En combinant les informations de `strings.xml` :

| Champ | Source | Valeur |
|-------|--------|--------|
| Email | `Author` + domaine `URL` | `TK757567@pwnsec.xyz` |
| Password | Résultat de `generateRandomString()` | `C7_dotpsC7t7f_._In_i.IdttpaofoaIIdIdnndIfC` |

---

## Étape 6 — Récupérer le flag depuis Firebase

```bash
pip3 install pyrebase4 --break-system-packages
```

```python
import pyrebase

config = {
    "apiKey": "AIzaSyAXsK0qsx4RuLSA9C8IPSWd0eQ67HVHuJY",
    "authDomain": "firestorm-9d3db-default-rtdb",
    "databaseURL": "https://firestorm-9d3db-default-rtdb.firebaseio.com/",
    "projectId": "firestorm-9d3db",
    "storageBucket": "firestorm-9d3db.appspot.com",
    "messagingSenderId": "426921051409",
    "appId": "1:426921051409:android:f2b7cc516a47bc7fb2b8b0"
}

firebase = pyrebase.initialize_app(config)
auth = firebase.auth()

email    = "TK757567@pwnsec.xyz"
password = "C7_dotpsC7t7f_._In_i.IdttpaofoaIIdIdnndIfC"

user = auth.sign_in_with_email_and_password(email, password)
db = firebase.database()
all_data = db.get(user['idToken']).val()
print(all_data)
# → PWNSEC{...}
```

---

## Conclusion

| Phase | Outil | Résultat |
|-------|-------|---------|
| Décompilation | JADX | Code Java lisible |
| Extraction strings | JADX | Valeurs des strings |
| Analyse native | radare2 | Algorithme shuffle identifié |
| Exécution dynamique | Frida | Password récupéré |
| Authentification | pyrebase | Connexion Firebase |
| Flag | Python | `PWNSEC{...}` |

> **Leçon principale :** Le flag n'était pas dans l'APK mais dans une base de données Firebase protégée par un mot de passe calculé dynamiquement par une fonction native. L'analyse statique seule ne suffit pas — Frida est indispensable pour intercepter le résultat de la fonction native.
