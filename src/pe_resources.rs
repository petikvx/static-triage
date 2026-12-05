//! Parcours de l’arbre de ressources PE (Type → Nom → Langue) et extraction disque.

use std::fs;
use std::io;
use std::path::Path;

use goblin::pe::resource::{
    ImageResourceDirectory, ResourceDataEntry, ResourceEntry, RESOURCE_ENTRY_SIZE, RT_ACCELERATOR,
    RT_ANICURSOR, RT_ANIICON, RT_BITMAP, RT_CURSOR, RT_DIALOG, RT_DLGINCLUDE, RT_FONT, RT_FONTDIR,
    RT_GROUP_CURSOR, RT_GROUP_ICON, RT_HTML, RT_ICON, RT_MANIFEST, RT_MENU, RT_MESSAGETABLE,
    RT_PLUGPLAY, RT_RCDATA, RT_STRING, RT_VERSION, RT_VXD,
};
use goblin::pe::utils::find_offset;
use goblin::pe::PE;
use scroll::Pread;
use serde::Serialize;

use crate::hashutil::{sha256_hex, shannon_entropy};

const MAX_RESOURCES: usize = 2048;
const MAX_DEPTH: usize = 8;

#[derive(Debug, Clone, Serialize)]
pub struct ResourceInfo {
    pub res_type: String,
    pub name: String,
    pub lang: String,
    pub size: u32,
    pub entropy: f64,
    pub sha256: String,
    /// Aperçu UTF-8 si le blob est du texte (manifest, HTML…).
    pub preview: Option<String>,
    #[serde(skip)]
    pub data: Vec<u8>,
}

pub fn type_label(id: u16) -> String {
    match id {
        RT_CURSOR => "RT_CURSOR".into(),
        RT_BITMAP => "RT_BITMAP".into(),
        RT_ICON => "RT_ICON".into(),
        RT_MENU => "RT_MENU".into(),
        RT_DIALOG => "RT_DIALOG".into(),
        RT_STRING => "RT_STRING".into(),
        RT_FONTDIR => "RT_FONTDIR".into(),
        RT_FONT => "RT_FONT".into(),
        RT_ACCELERATOR => "RT_ACCELERATOR".into(),
        RT_RCDATA => "RT_RCDATA".into(),
        RT_MESSAGETABLE => "RT_MESSAGETABLE".into(),
        RT_GROUP_CURSOR => "RT_GROUP_CURSOR".into(),
        RT_GROUP_ICON => "RT_GROUP_ICON".into(),
        RT_VERSION => "RT_VERSION".into(),
        RT_DLGINCLUDE => "RT_DLGINCLUDE".into(),
        RT_PLUGPLAY => "RT_PLUGPLAY".into(),
        RT_VXD => "RT_VXD".into(),
        RT_ANICURSOR => "RT_ANICURSOR".into(),
        RT_ANIICON => "RT_ANIICON".into(),
        RT_HTML => "RT_HTML".into(),
        RT_MANIFEST => "RT_MANIFEST".into(),
        other => format!("RT_{other}"),
    }
}

fn utf16_dir_string(rsrc: &[u8], offset: u32) -> String {
    let off = offset as usize;
    if off + 2 > rsrc.len() {
        return format!("name@{offset:#x}");
    }
    let Ok(len) = rsrc.pread_with::<u16>(off, scroll::LE) else {
        return format!("name@{offset:#x}");
    };
    let bytes_len = (len as usize).saturating_mul(2);
    let start = off + 2;
    let end = start.saturating_add(bytes_len);
    if end > rsrc.len() {
        return format!("name@{offset:#x}");
    }
    let units: Vec<u16> = rsrc[start..end]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn entry_label(rsrc: &[u8], entry: &ResourceEntry, depth: usize) -> String {
    if entry.name_is_string() {
        return utf16_dir_string(rsrc, entry.name_offset());
    }
    let id = entry.id().unwrap_or(0);
    if depth == 0 {
        type_label(id)
    } else {
        id.to_string()
    }
}

fn file_alignment(pe: &PE) -> u32 {
    pe.header
        .optional_header
        .map(|h| h.windows_fields.file_alignment)
        .unwrap_or(0x200)
}

fn preview_text(data: &[u8]) -> Option<String> {
    if data.is_empty() {
        return None;
    }
    let sample = &data[..data.len().min(512)];
    if !sample
        .iter()
        .all(|b| *b == b'\t' || *b == b'\n' || *b == b'\r' || (0x20..=0x7e).contains(b))
    {
        return None;
    }
    let s = String::from_utf8_lossy(data);
    let trimmed: String = s.chars().take(240).collect();
    Some(trimmed)
}

fn collect_dir(
    pe_bytes: &[u8],
    rsrc: &[u8],
    pe: &PE,
    dir_off: usize,
    depth: usize,
    path: &mut Vec<String>,
    out: &mut Vec<ResourceInfo>,
    visited: &mut Vec<usize>,
) {
    if depth > MAX_DEPTH || out.len() >= MAX_RESOURCES {
        return;
    }
    if visited.contains(&dir_off) {
        return;
    }
    visited.push(dir_off);
    if dir_off + std::mem::size_of::<ImageResourceDirectory>() > rsrc.len() {
        return;
    }
    let Ok(dir) = rsrc.pread_with::<ImageResourceDirectory>(dir_off, scroll::LE) else {
        return;
    };
    let mut cursor = dir_off + std::mem::size_of::<ImageResourceDirectory>();
    let count = dir.count() as usize;
    for _ in 0..count {
        if out.len() >= MAX_RESOURCES {
            break;
        }
        if cursor + RESOURCE_ENTRY_SIZE > rsrc.len() {
            break;
        }
        let Ok(entry) = rsrc.pread_with::<ResourceEntry>(cursor, scroll::LE) else {
            break;
        };
        cursor += RESOURCE_ENTRY_SIZE;
        let label = entry_label(rsrc, &entry, depth);
        path.push(label);
        if entry.data_is_directory() {
            collect_dir(
                pe_bytes,
                rsrc,
                pe,
                entry.offset_to_directory() as usize,
                depth + 1,
                path,
                out,
                visited,
            );
        } else if let Some(data_off) = entry.offset_to_data() {
            if let Some(info) = read_data_entry(pe_bytes, rsrc, pe, data_off as usize, path) {
                out.push(info);
            }
        }
        path.pop();
    }
}

fn read_data_entry(
    pe_bytes: &[u8],
    rsrc: &[u8],
    pe: &PE,
    offset: usize,
    path: &[String],
) -> Option<ResourceInfo> {
    if offset + std::mem::size_of::<ResourceDataEntry>() > rsrc.len() {
        return None;
    }
    let entry: ResourceDataEntry = rsrc.pread_with(offset, scroll::LE).ok()?;
    let fa = file_alignment(pe);
    let opts = goblin::pe::options::ParseOptions::default();
    let file_off = find_offset(
        entry.offset_to_data as usize,
        &pe.sections,
        fa,
        &opts,
    )?;
    let end = file_off.checked_add(entry.size as usize)?;
    if end > pe_bytes.len() {
        return None;
    }
    let data = pe_bytes[file_off..end].to_vec();
    let res_type = path.first().cloned().unwrap_or_else(|| "?".into());
    let name = path.get(1).cloned().unwrap_or_else(|| "-".into());
    let lang = path.get(2).cloned().unwrap_or_else(|| "-".into());
    Some(ResourceInfo {
        preview: preview_text(&data),
        entropy: shannon_entropy(&data),
        sha256: sha256_hex(&data),
        res_type,
        name,
        lang,
        size: entry.size,
        data,
    })
}

pub fn collect(pe_bytes: &[u8], pe: &PE) -> Vec<ResourceInfo> {
    let Some(rd) = pe.resource_data.as_ref() else {
        return Vec::new();
    };
    // `data` n’est pas pub : on reprend la table via le data directory.
    let Some(opt) = pe.header.optional_header else {
        return Vec::new();
    };
    let Some(dd) = opt.data_directories.get_resource_table() else {
        return Vec::new();
    };
    let opts = goblin::pe::options::ParseOptions::default();
    let Some(off) = find_offset(
        dd.virtual_address as usize,
        &pe.sections,
        file_alignment(pe),
        &opts,
    ) else {
        return Vec::new();
    };
    let end = off.saturating_add(dd.size as usize).min(pe_bytes.len());
    if off >= end {
        return Vec::new();
    }
    let rsrc = &pe_bytes[off..end];
    let _ = rd;
    let mut out = Vec::new();
    let mut path = Vec::new();
    let mut visited = Vec::new();
    collect_dir(pe_bytes, rsrc, pe, 0, 0, &mut path, &mut out, &mut visited);
    out
}

fn safe_component(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if t.is_empty() {
        "x".into()
    } else {
        t.chars().take(64).collect()
    }
}

/// Écrit chaque ressource dans `dir`. Retourne les chemins écrits.
pub fn dump(resources: &[ResourceInfo], dir: &Path) -> io::Result<Vec<String>> {
    fs::create_dir_all(dir)?;
    let mut written = Vec::new();
    for (i, res) in resources.iter().enumerate() {
        let ext = if res.res_type == "RT_MANIFEST" || res.preview.is_some() {
            "txt"
        } else if res.res_type == "RT_BITMAP" {
            "bmp"
        } else if res.res_type.contains("ICON") {
            "bin"
        } else {
            "bin"
        };
        let name = format!(
            "{:03}_{}_{}_{}.{}",
            i,
            safe_component(&res.res_type),
            safe_component(&res.name),
            safe_component(&res.lang),
            ext
        );
        let path = dir.join(name);
        fs::write(&path, &res.data)?;
        written.push(path.display().to_string());
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_known_types() {
        assert_eq!(type_label(RT_MANIFEST), "RT_MANIFEST");
        assert_eq!(type_label(RT_RCDATA), "RT_RCDATA");
        assert_eq!(type_label(99), "RT_99");
    }
}
