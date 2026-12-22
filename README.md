# Crypto Fails - Projet 2

## Documents du projet

- [Rapport PDF](documents/Rapport_Projet_Crypto_Fails.pdf)
- [Présentation PowerPoint](documents/Presentation_Projet_Crypto_Fails.pptx)

Le projet contient deux paquets Python. Le premier présente les comportements vulnérables et le second présente les corrections. Chaque commande exécute un seul cas, de `c1` à `c4`.

## Installation sous Windows

Dans l'invite de commandes, depuis le dossier du projet, exécutez les commandes suivantes.

    py -m venv .venv
    .venv\Scripts\activate.bat
    python -m pip install -r requirements.txt

## Version vulnérable

    python -m crypto_fails_vulnerable c1
    python -m crypto_fails_vulnerable c2
    python -m crypto_fails_vulnerable c3
    python -m crypto_fails_vulnerable c4

## Version corrigée

    python -m crypto_fails_fixed c1
    python -m crypto_fails_fixed c2
    python -m crypto_fails_fixed c3
    python -m crypto_fails_fixed c4

## Rôle de `common.py`

Chaque paquet contient un fichier `common.py` avec la fonction `print_json()`. Le fichier `__main__.py` appelle cette fonction pour afficher le résultat du cas choisi dans le terminal au format JSON, avec une indentation et des clés triées. Cela permet aux quatre cas d'utiliser le même format d'affichage sans répéter ce code.

## Les quatre cas

- **C1 — Chiffrement d'une image.** Les images sont enregistrées dans `artifacts/vulnerable` ou `artifacts/fixed`. La version vulnérable produit aussi une carte qui affiche les blocs chiffrés identiques avec la même couleur. La version corrigée vérifie en mémoire le texte chiffré et le tag d'authentification AES-GCM. Le BMP chiffré sert à visualiser les octets chiffrés.
- **C2 — Génération de jetons.** La version vulnérable montre des jetons prévisibles générés avec `random`. La version corrigée utilise `secrets`.
- **C3 — Gestion des clés.** La version vulnérable utilise une clé commune codée en dur. La version corrigée dérive une clé par utilisateur avec HKDF. Elle lit la clé maîtresse dans la variable d'environnement `CRYPTO_FAILS_MASTER_KEY_HEX` ou en génère une temporaire si la variable est absente.
- **C4 — Vérification de signature.** La version vulnérable accepte un message modifié sans vérifier sa signature. La version corrigée vérifie la signature et rejette le message modifié.
