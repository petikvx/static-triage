//! Triage statique PE / ELF : hashes, entropy, sections, imports, strings.
//! Le fichier n’est **jamais** exécuté.

use std::fs;
use std::io;
use std::path::Path;

use goblin::elf::program_header::PT_LOAD;
use goblin::elf::section_header;
use goblin::pe::{characteristic, dll_characteristic};
use goblin::Object;
use rayon::prelude::*;
use serde::Serialize;

use crate::hashutil::{md5_hex, sha256_hex, shannon_entropy};
use crate::stats::collect_files;
use crate::imphash;
use crate::indicators;
use crate::pe_resources::{self, ResourceInfo};
use crate::strings;

const MAX_FILE: u64 = 64 * 1024 * 1024;
const DEFAULT_STRING_CAP: usize = 400;

#[derive(Debug, Serialize)]
pub struct SectionInfo {
    pub name: String,
    pub size: u64,
    pub entropy: f64,
    pub packer_name: bool,
}

#[derive(Debug, Serialize)]
pub struct ImportHit {
    pub from: String,
    pub name: String,
    pub suspicious: bool,
}

#[derive(Debug, Serialize, Clone)]
pub struct PeSecurityFlags {
    pub aslr: bool,
    pub nx: bool,
    pub cfg: bool,
    pub coff_image_dll: bool,
}

#[derive(Debug, Serialize, Clone)]
pub struct OverlayInfo {
    pub offset: u64,
    pub size: u64,
    pub entropy: f64,
}

#[derive(Debug, Serialize)]
pub struct FormatInfo {
    pub kind: String,
    pub bits: u32,
    pub entry: String,
    pub extra: Vec<String>,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportHit>,
    /// MD5 de la table d’imports (PE), None pour ELF.
    pub imphash: Option<String>,
    pub resources: Vec<ResourceInfo>,
    /// ASLR / NX / CFG / COFF DLL (PE uniquement).
    pub pe_security: Option<PeSecurityFlags>,
}

#[derive(Debug, Serialize)]
pub struct TriageReport {
    pub path: String,
    pub size: u64,
    pub md5: String,
    pub sha256: String,
    pub entropy: f64,
    pub high_entropy: bool,
    pub magic: String,
    pub format: Option<FormatInfo>,
    pub overlay: Option<OverlayInfo>,
    pub suspicious: Vec<String>,
    pub strings: Vec<String>,
    pub classified: strings::ClassifiedStrings,
    pub notes: Vec<String>,
}

/// Ligne synthétique pour le triage d’un dossier (CSV / JSON / tableau).
#[derive(Debug, Serialize, Clone)]
pub struct TriageSummaryRow {
    pub path: String,
    pub size: u64,
    pub md5: String,
    pub sha256: String,
    pub entropy: f64,
    pub imphash: Option<String>,
    pub kind: Option<String>,
    pub overlay_size: Option<u64>,
    pub pistes_count: usize,
    pub pistes: Vec<String>,
}

fn magic_label(data: &[u8]) -> String {
    if data.len() >= 2 && data[0] == b'M' && data[1] == b'Z' {
        return "MZ (PE probable)".into();
    }
    if data.len() >= 4 && data[0..4] == [0x7f, b'E', b'L', b'F'] {
        return "ELF".into();
    }
    "inconnu / pas un PE-ELF".into()
}

fn read_capped(path: &Path) -> io::Result<Vec<u8>> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_FILE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "fichier trop gros ({} octets, max {MAX_FILE}) — découpe ou analyse ailleurs",
                meta.len()
            ),
        ));
    }
    fs::read(path)
}

fn slice_at(data: &[u8], offset: u64, size: u64) -> &[u8] {
    let start = offset as usize;
    if start >= data.len() {
        return &[];
    }
    let end = (start + size as usize).min(data.len());
    &data[start..end]
}

fn pe_security_flags(pe: &goblin::pe::PE) -> Option<PeSecurityFlags> {
    let opt = pe.header.optional_header?;
    let dc = opt.windows_fields.dll_characteristics;
    let coff = pe.header.coff_header.characteristics;
    Some(PeSecurityFlags {
        aslr: dc & dll_characteristic::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0,
        nx: dc & dll_characteristic::IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0,
        cfg: dc & dll_characteristic::IMAGE_DLLCHARACTERISTICS_GUARD_CF != 0,
        coff_image_dll: coff & characteristic::IMAGE_FILE_DLL != 0,
    })
}

fn pe_layout_end(data: &[u8], pe: &goblin::pe::PE) -> usize {
    let mut end = 0usize;
    for s in &pe.sections {
        let off = s.pointer_to_raw_data as usize;
        let sz = s.size_of_raw_data as usize;
        if sz > 0 {
            end = end.max(off.saturating_add(sz));
        }
    }
    if let Some(opt) = pe.header.optional_header {
        if let Some(cert) = opt.data_directories.get_certificate_table() {
            if cert.size > 0 {
                let cert_end = cert.virtual_address as usize + cert.size as usize;
                end = end.max(cert_end);
            }
        }
    }
    end.min(data.len())
}

fn elf_layout_end(elf: &goblin::elf::Elf) -> usize {
    let mut end = 0usize;
    for sh in &elf.section_headers {
        if sh.sh_type == section_header::SHT_NOBITS {
            continue;
        }
        end = end.max((sh.sh_offset + sh.sh_size) as usize);
    }
    end
}

fn overlay_info(data: &[u8], layout_end: usize) -> Option<OverlayInfo> {
    if layout_end >= data.len() {
        return None;
    }
    let tail = &data[layout_end..];
    Some(OverlayInfo {
        offset: layout_end as u64,
        size: tail.len() as u64,
        entropy: shannon_entropy(tail),
    })
}

fn analyze_pe(data: &[u8], pe: &goblin::pe::PE) -> FormatInfo {
    let bits = if pe.is_64 { 64 } else { 32 };
    let kind = if pe.is_lib {
        format!("PE{bits} DLL")
    } else {
        format!("PE{bits} EXE")
    };

    let mut extra = vec![
        format!("machine: {:?}", pe.header.coff_header.machine),
        format!("timestamp COFF: {}", pe.header.coff_header.time_date_stamp),
        format!("subsystem: {:?}", pe.header.optional_header.map(|h| h.windows_fields.subsystem)),
    ];
    extra.push(format!("image base: {:#x}", pe.image_base));
    if let Some(rd) = pe.resource_data.as_ref() {
        if let Some(ver) = rd.version_info {
            let si = ver.string_info;
            if let Some(s) = si.company_name() {
                extra.push(format!("version CompanyName: {s}"));
            }
            if let Some(s) = si.file_description() {
                extra.push(format!("version FileDescription: {s}"));
            }
            if let Some(s) = si.original_filename() {
                extra.push(format!("version OriginalFilename: {s}"));
            }
            if let Some(s) = si.product_name() {
                extra.push(format!("version ProductName: {s}"));
            }
            if let Some(s) = si.file_version() {
                extra.push(format!("version FileVersion: {s}"));
            }
        }
        if let Some(man) = rd.manifest_data {
            extra.push(format!("manifest: {} octets", man.data.len()));
        }
    }

    let sections: Vec<SectionInfo> = pe
        .sections
        .iter()
        .map(|s| {
            let name = String::from_utf8_lossy(&s.name)
                .trim_end_matches('\0')
                .to_string();
            let raw = slice_at(
                data,
                u64::from(s.pointer_to_raw_data),
                u64::from(s.size_of_raw_data),
            );
            SectionInfo {
                packer_name: indicators::packer_section_name(&name),
                name,
                size: u64::from(s.size_of_raw_data),
                entropy: shannon_entropy(raw),
            }
        })
        .collect();

    let imports: Vec<ImportHit> = pe
        .imports
        .iter()
        .map(|imp| {
            let name = imp.name.to_string();
            let from = imp.dll.to_string();
            let suspicious = indicators::match_pe_import(&from, &name);
            ImportHit {
                from,
                name,
                suspicious,
            }
        })
        .collect();

    let imphash = imphash::imphash(&pe.imports);
    let resources = pe_resources::collect(data, pe);
    extra.push(format!("ressources PE: {}", resources.len()));
    let pe_security = pe_security_flags(pe);
    if let Some(sec) = &pe_security {
        extra.push(format!(
            "ASLR={} NX={} CFG={} IMAGE_FILE_DLL={}",
            sec.aslr, sec.nx, sec.cfg, sec.coff_image_dll
        ));
    }

    FormatInfo {
        kind,
        bits,
        entry: format!("{:#x}", pe.entry),
        extra,
        sections,
        imports,
        imphash,
        resources,
        pe_security,
    }
}

fn analyze_elf(data: &[u8], elf: &goblin::elf::Elf) -> FormatInfo {
    let bits = if elf.is_64 { 64 } else { 32 };
    let kind = format!("ELF{bits}");
    let mut extra = vec![
        format!("endian: {}", if elf.little_endian { "LE" } else { "BE" }),
        format!("type: {:?}", elf.header.e_type),
        format!("machine: {:?}", elf.header.e_machine),
    ];
    if let Some(interp) = elf.interpreter {
        extra.push(format!("interpreter: {interp}"));
    }
    if let Some(soname) = elf.soname {
        extra.push(format!("soname: {soname}"));
    }
    for lib in &elf.libraries {
        extra.push(format!("needed: {lib}"));
    }

    let sections: Vec<SectionInfo> = elf
        .section_headers
        .iter()
        .filter(|sh| sh.sh_type != section_header::SHT_NULL)
        .map(|sh| {
            let name = elf
                .shdr_strtab
                .get_at(sh.sh_name)
                .unwrap_or("")
                .to_string();
            let raw = if sh.sh_type == section_header::SHT_NOBITS {
                &[][..]
            } else {
                slice_at(data, sh.sh_offset, sh.sh_size)
            };
            SectionInfo {
                packer_name: indicators::packer_section_name(&name),
                name,
                size: sh.sh_size,
                entropy: shannon_entropy(raw),
            }
        })
        .collect();

    let mut imports: Vec<ImportHit> = Vec::new();
    for sym in elf.dynsyms.iter() {
        if sym.st_shndx != goblin::elf::section_header::SHN_UNDEF as usize {
            continue;
        }
        let Some(name) = elf.dynstrtab.get_at(sym.st_name) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let suspicious = indicators::match_elf_symbol(name);
        imports.push(ImportHit {
            from: "dynsym".into(),
            name: name.to_string(),
            suspicious,
        });
    }

    let has_load = elf.program_headers.iter().any(|p| p.p_type == PT_LOAD);
    extra.push(format!("PT_LOAD: {has_load}"));

    FormatInfo {
        kind,
        bits,
        entry: format!("{:#x}", elf.entry),
        extra,
        sections,
        imports,
        imphash: None,
        resources: Vec::new(),
        pe_security: None,
    }
}

pub fn summary_from_report(report: &TriageReport) -> TriageSummaryRow {
    TriageSummaryRow {
        path: report.path.clone(),
        size: report.size,
        md5: report.md5.clone(),
        sha256: report.sha256.clone(),
        entropy: report.entropy,
        imphash: report
            .format
            .as_ref()
            .and_then(|f| f.imphash.clone()),
        kind: report.format.as_ref().map(|f| f.kind.clone()),
        overlay_size: report
            .overlay
            .as_ref()
            .filter(|o| o.size > 0)
            .map(|o| o.size),
        pistes_count: report.suspicious.len(),
        pistes: report.suspicious.iter().take(8).cloned().collect(),
    }
}

pub fn triage_directory(root: &Path, min_str: usize) -> io::Result<Vec<TriageSummaryRow>> {
    let files = collect_files(root)?;
    let rows = files
        .par_iter()
        .filter_map(|path| match triage_path(path, min_str) {
            Ok(report) => Some(summary_from_report(&report)),
            Err(e) => {
                eprintln!("ignore {}: {e}", path.display());
                None
            }
        })
        .collect();
    Ok(rows)
}

pub fn triage_bytes(path: &str, data: &[u8], min_str: usize) -> TriageReport {
    let entropy = shannon_entropy(data);
    let high_entropy = entropy >= 7.2;
    let mut notes = Vec::new();
    if high_entropy {
        notes.push(
            "entropy globale élevée (≥ 7.2) : packing, chiffrement, ou données compressées"
                .into(),
        );
    }

    let mut overlay = None;
    let format = match Object::parse(data) {
        Ok(Object::PE(pe)) => {
            overlay = overlay_info(data, pe_layout_end(data, &pe));
            Some(analyze_pe(data, &pe))
        }
        Ok(Object::Elf(elf)) => {
            let end = elf_layout_end(&elf).min(data.len());
            overlay = overlay_info(data, end);
            Some(analyze_elf(data, &elf))
        }
        Ok(Object::Mach(_)) => {
            notes.push("Mach-O détecté : parsing détaillé non implémenté dans ce mini-projet".into());
            None
        }
        Ok(Object::Archive(_)) => {
            notes.push("archive (ar) détectée".into());
            None
        }
        Ok(_) => None,
        Err(e) => {
            notes.push(format!("goblin n’a pas pu parser: {e}"));
            None
        }
    };

    let mut suspicious = Vec::new();
    if let Some(fmt) = format.as_ref() {
        for sec in &fmt.sections {
            if sec.packer_name {
                suspicious.push(format!("section packer-like: {}", sec.name));
            }
            if sec.size > 0 && sec.entropy >= 7.2 {
                suspicious.push(format!(
                    "section {} entropy {:.2}",
                    sec.name, sec.entropy
                ));
            }
        }
        for imp in fmt.imports.iter().filter(|i| i.suspicious) {
            suspicious.push(format!("import: {}!{}", imp.from, imp.name));
        }
        if let Some(sec) = &fmt.pe_security {
            if !sec.aslr {
                suspicious.push("PE sans ASLR (DYNAMIC_BASE)".into());
            }
            if !sec.nx {
                suspicious.push("PE sans NX (NX_COMPAT)".into());
            }
        }
    }
    if let Some(ov) = &overlay {
        if ov.size > 0 {
            suspicious.push(format!(
                "overlay: {} octets @ {:#x}, entropy {:.2}",
                ov.size, ov.offset, ov.entropy
            ));
            if ov.entropy >= 7.2 {
                suspicious.push("overlay à haute entropy".into());
            }
        }
    }

    suspicious.sort();
    suspicious.dedup();

    let all_strings = strings::collect_all(data, min_str);
    let classified = strings::classify(&all_strings);
    let extracted = strings::extract(data, min_str, DEFAULT_STRING_CAP);

    TriageReport {
        path: path.to_string(),
        size: data.len() as u64,
        md5: md5_hex(data),
        sha256: sha256_hex(data),
        entropy,
        high_entropy,
        magic: magic_label(data),
        format,
        overlay,
        suspicious,
        strings: extracted,
        classified,
        notes,
    }
}

pub fn triage_path(path: &Path, min_str: usize) -> io::Result<TriageReport> {
    let data = read_capped(path)?;
    Ok(triage_bytes(&path.display().to_string(), &data, min_str))
}

pub fn print_report(report: &TriageReport) {
    println!("fichier     : {}", report.path);
    println!("taille      : {} octets", report.size);
    println!("md5         : {}", report.md5);
    println!("sha256      : {}", report.sha256);
    println!("magic       : {}", report.magic);
    println!("entropy     : {:.2} / 8{}", report.entropy, if report.high_entropy { "  [haute]" } else { "" });

    if let Some(ov) = &report.overlay {
        if ov.size > 0 {
            println!(
                "overlay     : {} octets @ {:#x}  H={:.2}",
                ov.size, ov.offset, ov.entropy
            );
        }
    }

    if let Some(fmt) = &report.format {
        println!("format      : {}  entry {}", fmt.kind, fmt.entry);
        if let Some(h) = &fmt.imphash {
            println!("imphash     : {h}");
        }
        if let Some(sec) = &fmt.pe_security {
            println!(
                "PE flags    : ASLR={} NX={} CFG={} IMAGE_FILE_DLL={}",
                sec.aslr, sec.nx, sec.cfg, sec.coff_image_dll
            );
        }
        for line in &fmt.extra {
            println!("  {line}");
        }
        println!("sections    : {}", fmt.sections.len());
        for s in &fmt.sections {
            let mark = if s.packer_name { "  PACKER?" } else { "" };
            println!(
                "  {:<16} {:>10} o  H={:.2}{mark}",
                s.name, s.size, s.entropy
            );
        }
        let hits: Vec<_> = fmt.imports.iter().filter(|i| i.suspicious).collect();
        println!(
            "imports     : {} ({} suspects)",
            fmt.imports.len(),
            hits.len()
        );
        for h in hits.iter().take(40) {
            println!("  {}!{}", h.from, h.name);
        }
        if hits.len() > 40 {
            println!("  … {} de plus", hits.len() - 40);
        }
        if !fmt.resources.is_empty() {
            println!("ressources  : {}", fmt.resources.len());
            for r in fmt.resources.iter().take(30) {
                println!(
                    "  {} name={} lang={} {} o  H={:.2}  {}",
                    r.res_type, r.name, r.lang, r.size, r.entropy, &r.sha256[..16.min(r.sha256.len())]
                );
                if let Some(p) = &r.preview {
                    let one = p.replace('\n', " ").replace('\r', "");
                    println!("      {one}");
                }
            }
            if fmt.resources.len() > 30 {
                println!("  … {} de plus", fmt.resources.len() - 30);
            }
        }
    }

    if !report.suspicious.is_empty() {
        println!("pistes ({}):", report.suspicious.len());
        for s in report.suspicious.iter().take(30) {
            println!("  - {s}");
        }
    }
    if !report.notes.is_empty() {
        println!("notes :");
        for n in &report.notes {
            println!("  {n}");
        }
    }

    print_classified_cli(&report.classified);
    println!("strings extraites : {} (plafond {DEFAULT_STRING_CAP})", report.strings.len());
}

fn print_classified_cli(c: &strings::ClassifiedStrings) {
    if !c.urls.is_empty() {
        println!("URLs ({}):", c.urls.len());
        for s in c.urls.iter().take(15) {
            println!("  {s}");
        }
    }
    if !c.ips.is_empty() {
        println!("IPs ({}):", c.ips.len());
        for s in c.ips.iter().take(15) {
            println!("  {s}");
        }
    }
    if !c.paths.is_empty() {
        println!("chemins ({}):", c.paths.len());
        for s in c.paths.iter().take(15) {
            println!("  {s}");
        }
    }
    if !c.keywords.is_empty() {
        println!("mots-clés ({}):", c.keywords.len());
        for s in c.keywords.iter().take(15) {
            println!("  {s}");
        }
    }
}

pub fn print_directory_table(rows: &[TriageSummaryRow]) {
    println!(
        "{:<40} {:>10} {:>6} {:>32} {:>8} {}",
        "fichier", "octets", "H glob", "sha256", "overlay", "pistes"
    );
    for r in rows {
        let short = Path::new(&r.path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| r.path.clone());
        let name = if short.len() > 38 {
            format!("…{}", &short[short.len().saturating_sub(37)..])
        } else {
            short
        };
        let sha_short = &r.sha256[..16.min(r.sha256.len())];
        let ov = r
            .overlay_size
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".into());
        println!(
            "{:<40} {:>10} {:>6.2} {:>32} {:>8} {}",
            name,
            r.size,
            r.entropy,
            sha_short,
            ov,
            r.pistes_count
        );
    }
    println!("{} fichier(s) trié(s)", rows.len());
}

pub fn write_directory_csv(rows: &[TriageSummaryRow], out: &mut impl io::Write) -> io::Result<()> {
    writeln!(
        out,
        "path,size,md5,sha256,entropy,imphash,kind,overlay_size,pistes_count,pistes"
    )?;
    for r in rows {
        let imph = r.imphash.as_deref().unwrap_or("");
        let kind = r.kind.as_deref().unwrap_or("");
        let ov = r
            .overlay_size
            .map(|s| s.to_string())
            .unwrap_or_default();
        let pistes = r.pistes.join("|");
        writeln!(
            out,
            "{},{},{},{},{:.4},{},{},{},{},\"{}\"",
            csv_escape(&r.path),
            r.size,
            r.md5,
            r.sha256,
            r.entropy,
            imph,
            kind,
            ov,
            r.pistes_count,
            pistes
        )?;
    }
    Ok(())
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_zeros_is_zero() {
        assert!((shannon_entropy(&[0; 1024]) - 0.0).abs() < 1e-9);
    }

    #[test]
    fn known_hashes() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn triages_current_elf() {
        let path = std::env::current_exe().unwrap();
        let report = triage_path(&path, 6).unwrap();
        assert!(report.magic.contains("ELF") || report.format.is_some());
        let fmt = report.format.expect("ELF parse");
        assert!(fmt.kind.contains("ELF"));
        assert!(!fmt.sections.is_empty());
    }
}
