# SEC5 — Incidents réels : réutilisation de nonce et mauvais générateur aléatoire

## 1. Rappel mathématique
En ECDSA, s = k^-1 (z + r d) mod n et r dépend seulement de k. Si deux messages sont signés avec le même k, les deux signatures ont le même r, et :

k = (z1 - z2) / (s1 - s2) mod n, puis d = (s1 k - z1) / r mod n.

(Avec la forme low-s, s peut avoir été remplacé par n - s : il faut essayer les deux signes.)

## 2. PlayStation 3 (2010)
Au congrès 27C3, le 29 décembre 2010, le groupe fail0verflow a montré que Sony utilisait la même valeur aléatoire dans ses signatures ECDSA de code [1][2]. La clé privée de signature pouvait alors être calculée, ce qui permettait de signer des logiciels non autorisés. La clé était embarquée dans la confiance de toutes les consoles : la remplacer était très difficile.

## 3. Portefeuilles Bitcoin sur Android (2013)
Le 11 août 2013, une alerte a signalé une faiblesse de la classe Java SecureRandom d'Android [3]. Google a confirmé que des applications utilisant l'architecture cryptographique Java pouvaient recevoir des valeurs faibles à cause d'une mauvaise initialisation du générateur [4]. Des signatures avec des valeurs r identiques ont permis de retrouver des clés privées et de voler des fonds [5]. Correctifs : initialiser le générateur avec /dev/urandom, créer une nouvelle clé et y transférer les fonds.

## 4. Leçons
- La sécurité d'ECDSA dépend de k à chaque signature, pas seulement de la clé.
- RFC 6979 calcule k de façon déterministe à partir de la clé et du message (utilisé dans notre ecdsa.py).
- Ed25519 dérive aussi son nonce de façon déterministe.
- Le déterminisme ne protège pas contre les attaques par canaux auxiliaires ou par fautes.

## Références
[1] fail0verflow, Console Hacking 2010, 27C3 : https://fahrplan.events.ccc.de/congress/2010/Fahrplan/attachments/1780_27c3_console_hacking_2010.pdf
[2] Discussion sci.crypt : https://groups.google.com/g/sci.crypt/c/3isJl28Slrw
[3] The Register, 12 août 2013 : https://www.theregister.com/2013/08/12/android_bug_batters_bitcoin_wallets/
[4] Android Developers Blog, Some SecureRandom Thoughts : https://android-developers.googleblog.com/2013/08/some-securerandom-thoughts.html
[5] Symantec : https://www.symantec.com/connect/blogs/android-cryptographic-issue-may-affect-hundreds-thousands-apps
