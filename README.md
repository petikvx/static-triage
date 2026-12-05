# static-triage

Trieur **statique** PE / ELF : hashes, imphash, entropy, imports, ressources.

Le fichier n’est **jamais** exécuté.

## CLI

```bash
cargo run -- triage ./sample.exe
cargo run -- triage --json ./sample.exe
cargo run -- triage --extract-rsrc ./rsrc ./sample.exe
cargo run -- stats --top 10 src
```

Binaire release : `target/release/static-triage`

## GUI

```bash
cargo run --bin triage_gui
```

Binaire release : `target/release/triage_gui`

## Cadre

Analyse uniquement des fichiers que tu as le droit d’examiner. Pas d’exécution de samples sur la machine de travail.

Pistes futures : [AMELIORATIONS.md](AMELIORATIONS.md)
