# Améliorations — triage statique PE / ELF

Notes pour plus tard. Le fichier n’est **jamais** exécuté : tout reste de l’analyse statique, sauf la section « lab » (VM isolée).

## Contexte actuel

- CLI : `static-triage stats` et `static-triage triage` (hashes, entropy, strings, imports suspects, imphash, ressources PE).
- GUI : `triage_gui` (egui).
- Binaires release ELF : `target/release/static-triage`, `target/release/triage_gui`.

---

## 1. Priorité — plus de signal PE/ELF

- **Rich header** : timestamp COFF → date, machine, subsystem, characteristic `IMAGE_FILE_DLL`, `ASLR` / `NX` / `CFG` (dll characteristics). Un sample « compilé en 2099 » ou sans ASLR se voit tout de suite.
- **Overlay** : octets après la fin du PE (souvent dropper / zip / config). Taille + entropy.
- **Exports** : un EXE qui exporte comme une DLL, ou des noms bizarres.
- **TLS callbacks** (PE) : exécution avant `entry` — classique anti-sandbox.
- **Strings filtrées** : URLs, IPs, chemins `C:\`, `powershell`, `cmd.exe`, mutex. Aujourd’hui la liste est brute (plafond 400), trop bruyante.
- **ssdeep / TLSH** (fuzzy hash) : proches cousins d’un sample, là où SHA-256 ne dit rien.

À brancher dans le rapport JSON **et** les onglets GUI.

## 2. Workflow d’analyste

- **Dossier entier** : trier un répertoire de samples, tableau (hash, imphash, entropy, pistes), export CSV/JSON. C’est là que l’imphash sert vraiment.
- **Comparer deux fichiers** : même imphash ? sections différentes ? overlay ?
- **Historique local** : SQLite des reports (hash → premier vu, tags). Pas besoin de serveur.
- **Règles simples** (mini-YARA maison ou `yara-x`) : ex. `pe.imports("VirtualAlloc") and entropy > 7.2`.

## 3. Qualité outil (Rust / prod)

- **Fichiers plus gros** : plafond actuel 64 Mo — mmap ou lecture par chunks.
- **GUI** : drag-and-drop, barre de progression, ne pas geler le thread UI pendant le parse.
- **ELF statique musl** pour coller le binaire sur une VM d’analyse sans dépendances.
- **Tests sur vrais PE** de test (pas des malwares) : fixtures goblin, un hello-world Windows.

## 4. Plus tard — lab, pas le poste

Sandbox, dump mémoire, hook d’API : **VM isolée**, jamais sur la machine de dev. Rust peut le faire (QEMU + agent) : c’est un autre projet.

---

## Reco d’ordre

1. Overlay + flags PE (ASLR/NX) + strings classées (URL / IP / path).
2. Mode dossier.
3. Le reste.
