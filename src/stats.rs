//! Comptage de fichiers : ownership des stats, `Result` pour l’I/O,
//! `&str` pour le texte, itérateurs pour mots/lignes, rayon pour le parallèle.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rayon::prelude::*;

/// Agrégat possédé : chaque thread produit le sien, puis on fusionne.
/// (`Copy` n’irait pas : `files` est un compteur, pas une vue.)
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    pub files: usize,
    pub lines: usize,
    pub words: usize,
    pub bytes: u64,
}

impl Stats {
    pub fn merge(mut self, other: Stats) -> Stats {
        self.files += other.files;
        self.lines += other.lines;
        self.words += other.words;
        self.bytes += other.bytes;
        self
    }
}

/// Stats d’un fichier + histogramme optionnel (pour `--top`).
#[derive(Debug, Default)]
pub struct FileReport {
    pub stats: Stats,
    pub word_counts: HashMap<String, usize>,
}

impl FileReport {
    fn merge(mut self, other: FileReport) -> FileReport {
        self.stats = self.stats.merge(other.stats);
        for (word, count) in other.word_counts {
            *self.word_counts.entry(word).or_insert(0) += count;
        }
        self
    }
}

/// Normalise un mot : minuscules, on garde l’alphanumérique Unicode.
pub fn normalize_word(word: &str) -> Option<String> {
    let cleaned: String = word
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Compte lignes / mots / octets sur une **vue** `&str` (pas besoin de posséder).
pub fn count_text(text: &str) -> Stats {
    let lines = if text.is_empty() {
        0
    } else {
        text.lines().count()
    };
    let words = text.split_whitespace().count();
    Stats {
        files: 0,
        lines,
        words,
        bytes: text.len() as u64,
    }
}

pub fn count_words_in_text(text: &str) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for raw in text.split_whitespace() {
        if let Some(word) = normalize_word(raw) {
            *map.entry(word).or_insert(0) += 1;
        }
    }
    map
}

/// `Result` : le caller décide (afficher, ignorer, propager avec `?`).
pub fn count_file(path: &Path, with_top: bool) -> io::Result<FileReport> {
    let bytes_meta = fs::metadata(path)?.len();
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Ok(FileReport {
                stats: Stats {
                    files: 1,
                    lines: 0,
                    words: 0,
                    bytes: bytes_meta,
                },
                word_counts: HashMap::new(),
            });
        }
        Err(e) => return Err(e),
    };

    let mut stats = count_text(&text);
    stats.files = 1;
    stats.bytes = bytes_meta;

    let word_counts = if with_top {
        count_words_in_text(&text)
    } else {
        HashMap::new()
    };

    Ok(FileReport { stats, word_counts })
}

pub fn collect_files(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    collect_files_inner(root, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_files_inner(path: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if !path.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let child = entry.path();
        if child.is_dir() {
            collect_files_inner(&child, out)?;
        } else if child.is_file() {
            out.push(child);
        }
    }
    Ok(())
}

/// Parallèle : chaque fichier est indépendant (`Send`). Rayon refuse à la
/// compile de partager un `&mut HashMap` entre threads sans sync.
pub fn count_paths(paths: &[PathBuf], with_top: bool) -> FileReport {
    paths
        .par_iter()
        .filter_map(|path| match count_file(path, with_top) {
            Ok(report) => Some(report),
            Err(e) => {
                eprintln!("ignore {}: {e}", path.display());
                None
            }
        })
        .reduce(FileReport::default, FileReport::merge)
}

pub fn top_words(counts: &HashMap<String, usize>, n: usize) -> Vec<(String, usize)> {
    let mut items: Vec<(String, usize)> = counts
        .iter()
        .map(|(w, c)| (w.clone(), *c))
        .collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(n);
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "static-triage-stats-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn count_text_basic() {
        let s = count_text("bonjour rust\nencore une ligne\n");
        assert_eq!(s.lines, 2);
        assert_eq!(s.words, 5);
        assert!(s.bytes > 0);
    }

    #[test]
    fn normalize_strips_punct() {
        assert_eq!(normalize_word("Rust!"), Some("rust".into()));
        assert_eq!(normalize_word("..."), None);
    }

    #[test]
    fn walks_and_counts_files() {
        let dir = temp_dir();
        fs::write(dir.join("a.txt"), "un deux trois\n").unwrap();
        fs::write(dir.join("b.txt"), "quatre\n").unwrap();
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/c.txt"), "cinq six\n").unwrap();

        let files = collect_files(&dir).unwrap();
        assert_eq!(files.len(), 3);

        let report = count_paths(&files, true);
        assert_eq!(report.stats.files, 3);
        assert_eq!(report.stats.words, 6);
        let top = top_words(&report.word_counts, 3);
        assert_eq!(top[0].1, 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
