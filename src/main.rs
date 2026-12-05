use std::env;
use std::path::PathBuf;
use std::process;

use static_triage::pe_resources;
use static_triage::stats::{collect_files, count_paths, top_words};
use static_triage::tour;
use static_triage::triage::{
    print_directory_table, print_report, triage_directory, triage_path, write_directory_csv,
};

fn print_help() {
    eprintln!(
        "\
static-triage — stats de texte + triage statique de binaires (PE/ELF)

Le triage ne lance jamais le fichier : hashes, entropy, sections, imports, strings.

Usage:
  static-triage stats [--top N] <chemin>
  static-triage triage [--json] [--csv] [--min-str N] [--extract-rsrc DIR] <fichier|dossier>
  static-triage --help

Interface graphique :
  cargo run --bin triage_gui

Exemples:
  cargo run -- stats --top 10 src
  cargo run -- triage /bin/ls
  cargo run -- triage --json ./sample.exe
  cargo run -- triage --extract-rsrc ./rsrc ./sample.exe
"
    );
}

enum Cmd {
    Help,
    Stats { path: PathBuf, top: Option<usize> },
    Triage {
        path: PathBuf,
        json: bool,
        csv: bool,
        min_str: usize,
        extract_rsrc: Option<PathBuf>,
    },
}

fn parse_args(argv: &[String]) -> Result<Cmd, String> {
    if argv.len() < 2 {
        return Err("manque une commande (stats | triage)".into());
    }
    match argv[1].as_str() {
        "--help" | "-h" | "help" => Ok(Cmd::Help),
        "stats" => parse_stats(&argv[2..]),
        "triage" => parse_triage(&argv[2..]),
        other if other.starts_with('-') => Err(format!("option inconnue: {other}")),
        // compat : `cargo run -- src` reste des stats
        _ => parse_stats(&argv[1..]),
    }
}

fn parse_stats(args: &[String]) -> Result<Cmd, String> {
    let mut top = None;
    let mut path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return Ok(Cmd::Help),
            "--top" => {
                let value = args.get(i + 1).ok_or("manque N après --top")?;
                let n = tour::parse_positive(value)?;
                top = Some(n as usize);
                i += 2;
            }
            flag if flag.starts_with('-') => return Err(format!("option inconnue: {flag}")),
            other => {
                if path.is_some() {
                    return Err("un seul chemin attendu".into());
                }
                path = Some(PathBuf::from(other));
                i += 1;
            }
        }
    }
    let path = path.ok_or("manque le chemin (fichier ou dossier)")?;
    Ok(Cmd::Stats { path, top })
}

fn parse_triage(args: &[String]) -> Result<Cmd, String> {
    let mut json = false;
    let mut csv = false;
    let mut min_str = 6usize;
    let mut extract_rsrc = None;
    let mut path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return Ok(Cmd::Help),
            "--json" => {
                json = true;
                i += 1;
            }
            "--csv" => {
                csv = true;
                i += 1;
            }
            "--min-str" => {
                let value = args.get(i + 1).ok_or("manque N après --min-str")?;
                min_str = tour::parse_positive(value)? as usize;
                i += 2;
            }
            "--extract-rsrc" => {
                let value = args.get(i + 1).ok_or("manque DIR après --extract-rsrc")?;
                extract_rsrc = Some(PathBuf::from(value));
                i += 2;
            }
            flag if flag.starts_with('-') => return Err(format!("option inconnue: {flag}")),
            other => {
                if path.is_some() {
                    return Err("un seul fichier attendu".into());
                }
                path = Some(PathBuf::from(other));
                i += 1;
            }
        }
    }
    let path = path.ok_or("manque le fichier ou dossier à trier")?;
    Ok(Cmd::Triage {
        path,
        json,
        csv,
        min_str,
        extract_rsrc,
    })
}

fn run_stats(path: PathBuf, top: Option<usize>) -> i32 {
    if !path.exists() {
        eprintln!("introuvable: {}", path.display());
        return 1;
    }
    let files = match collect_files(&path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("lecture {}: {e}", path.display());
            return 1;
        }
    };
    let report = count_paths(&files, top.is_some());
    println!("chemin : {}", path.display());
    println!("fichiers : {}", report.stats.files);
    println!("lignes   : {}", report.stats.lines);
    println!("mots     : {}", report.stats.words);
    println!("octets   : {}", report.stats.bytes);
    if let Some(n) = top {
        println!("\ntop {n} mots :");
        for (i, (word, count)) in top_words(&report.word_counts, n).into_iter().enumerate() {
            println!("  {:2}. {word} ({count})", i + 1);
        }
    }
    0
}

fn run_triage_dir(path: PathBuf, json: bool, csv: bool, min_str: usize) -> i32 {
    match triage_directory(&path, min_str) {
        Ok(rows) => {
            if json {
                match serde_json::to_string_pretty(&rows) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("json: {e}");
                        return 1;
                    }
                }
            } else if csv {
                if let Err(e) = write_directory_csv(&rows, &mut std::io::stdout()) {
                    eprintln!("csv: {e}");
                    return 1;
                }
            } else {
                println!("dossier : {}", path.display());
                print_directory_table(&rows);
            }
            0
        }
        Err(e) => {
            eprintln!("triage dossier {}: {e}", path.display());
            1
        }
    }
}

fn run_triage(
    path: PathBuf,
    json: bool,
    csv: bool,
    min_str: usize,
    extract_rsrc: Option<PathBuf>,
) -> i32 {
    if !path.exists() {
        eprintln!("introuvable: {}", path.display());
        return 1;
    }
    if path.is_dir() {
        if extract_rsrc.is_some() {
            eprintln!("--extract-rsrc ne s’applique pas à un dossier entier");
            return 1;
        }
        return run_triage_dir(path, json, csv, min_str);
    }
    if csv {
        eprintln!("--csv nécessite un dossier (utilise --json pour un fichier unique)");
        return 1;
    }
    match triage_path(&path, min_str) {
        Ok(report) => {
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("json: {e}");
                        return 1;
                    }
                }
            } else {
                print_report(&report);
            }
            if let Some(dir) = extract_rsrc {
                let resources = report
                    .format
                    .as_ref()
                    .map(|f| f.resources.as_slice())
                    .unwrap_or(&[]);
                if resources.is_empty() {
                    eprintln!("aucune ressource PE à extraire");
                } else {
                    match pe_resources::dump(resources, &dir) {
                        Ok(files) => {
                            eprintln!("extrait {} ressource(s) vers {}", files.len(), dir.display());
                            for f in files {
                                eprintln!("  {f}");
                            }
                        }
                        Err(e) => {
                            eprintln!("extraction {}: {e}", dir.display());
                            return 1;
                        }
                    }
                }
            }
            0
        }
        Err(e) => {
            eprintln!("triage {}: {e}", path.display());
            1
        }
    }
}

fn main() {
    let argv: Vec<String> = env::args().collect();
    let cmd = match parse_args(&argv) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("erreur: {msg}\n");
            print_help();
            process::exit(2);
        }
    };
    let code = match cmd {
        Cmd::Help => {
            print_help();
            0
        }
        Cmd::Stats { path, top } => run_stats(path, top),
        Cmd::Triage {
            path,
            json,
            csv,
            min_str,
            extract_rsrc,
        } => run_triage(path, json, csv, min_str, extract_rsrc),
    };
    process::exit(code);
}
