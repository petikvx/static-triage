//! Interface de triage statique. Le fichier n’est jamais exécuté.

use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText, Ui};
use static_triage::pe_resources;
use static_triage::triage::{triage_path, FormatInfo, TriageReport};

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([800.0, 520.0])
            .with_title("Triage statique PE / ELF"),
        ..Default::default()
    };
    eframe::run_native(
        "triage-gui",
        options,
        Box::new(|cc| Ok(Box::new(TriageApp::new(cc)))),
    )
}

#[derive(Default)]
struct TriageApp {
    report: Option<TriageReport>,
    error: Option<String>,
    status: String,
    tab: Tab,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Tab {
    #[default]
    Resume,
    Sections,
    Imports,
    Ressources,
    Strings,
    Pistes,
}

impl TriageApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut style = (*cc.egui_ctx.style()).clone();
        style.visuals = egui::Visuals::dark();
        cc.egui_ctx.set_style(style);
        Self {
            status: "Ouvre un PE ou un ELF — analyse statique uniquement.".into(),
            ..Default::default()
        }
    }

    fn open_file(&mut self) {
        let picked = rfd::FileDialog::new()
            .set_title("Fichier à trier (non exécuté)")
            .pick_file();
        if let Some(path) = picked {
            self.load(path);
        }
    }

    fn load(&mut self, path: PathBuf) {
        self.error = None;
        match triage_path(&path, 6) {
            Ok(report) => {
                let n_res = report
                    .format
                    .as_ref()
                    .map(|f| f.resources.len())
                    .unwrap_or(0);
                self.status = format!(
                    "{} — {} octets — {} ressource(s) PE",
                    report.path, report.size, n_res
                );
                self.report = Some(report);
            }
            Err(e) => {
                self.report = None;
                self.error = Some(format!("{}: {e}", path.display()));
                self.status = "Échec du triage.".into();
            }
        }
    }

    fn extract_resources(&mut self) {
        let Some(report) = self.report.as_ref() else {
            self.status = "Aucun rapport : ouvre un fichier d’abord.".into();
            return;
        };
        let resources = report
            .format
            .as_ref()
            .map(|f| f.resources.as_slice())
            .unwrap_or(&[]);
        if resources.is_empty() {
            self.status = "Pas de ressources PE (ELF ou binaire sans .rsrc).".into();
            return;
        }
        let Some(dir) = rfd::FileDialog::new()
            .set_title("Dossier d’extraction")
            .pick_folder()
        else {
            return;
        };
        match pe_resources::dump(resources, &dir) {
            Ok(files) => {
                self.status = format!(
                    "Extrait {} fichier(s) vers {}",
                    files.len(),
                    dir.display()
                );
                self.error = None;
            }
            Err(e) => {
                self.error = Some(format!("extraction: {e}"));
            }
        }
    }
}

impl eframe::App for TriageApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::TopBottomPanel::top("bar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("Ouvrir un fichier…").clicked() {
                    self.open_file();
                }
                if ui
                    .add_enabled(self.report.is_some(), egui::Button::new("Extraire les ressources PE…"))
                    .clicked()
                {
                    self.extract_resources();
                }
                let sha = self.report.as_ref().map(|r| r.sha256.clone());
                let imph = self
                    .report
                    .as_ref()
                    .and_then(|r| r.format.as_ref().and_then(|f| f.imphash.clone()));
                if let Some(sha) = sha {
                    if ui.button("Copier SHA-256").clicked() {
                        ctx.copy_text(sha);
                        self.status = "SHA-256 copié.".into();
                    }
                }
                if let Some(h) = imph {
                    if ui.button("Copier imphash").clicked() {
                        ctx.copy_text(h);
                        self.status = "imphash copié.".into();
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new("jamais exécuté").weak().small());
                });
            });
            ui.add_space(2.0);
        });

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            if let Some(err) = &self.error {
                ui.colored_label(Color32::from_rgb(240, 110, 110), err);
            } else {
                ui.label(RichText::new(&self.status).weak());
            }
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            if self.report.is_none() {
                ui.vertical_centered(|ui| {
                    ui.add_space(80.0);
                    ui.heading("Triage statique PE / ELF");
                    ui.label(
                        "Hashes, entropy, imphash, imports, ressources — sans lancer le binaire.",
                    );
                    ui.add_space(12.0);
                    if ui.button("Ouvrir un fichier…").clicked() {
                        self.open_file();
                    }
                });
                return;
            }

            if let Some(report) = self.report.as_ref() {
                summary_grid(ui, report);
            }

            ui.add_space(8.0);
            ui.separator();
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Resume, "Résumé");
                ui.selectable_value(&mut self.tab, Tab::Sections, "Sections");
                ui.selectable_value(&mut self.tab, Tab::Imports, "Imports");
                ui.selectable_value(&mut self.tab, Tab::Ressources, "Ressources");
                ui.selectable_value(&mut self.tab, Tab::Strings, "Strings");
                ui.selectable_value(&mut self.tab, Tab::Pistes, "Pistes");
            });
            ui.separator();

            let tab = self.tab;
            let report = self.report.as_ref().unwrap();
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .show(ui, |ui| match tab {
                    Tab::Resume => tab_resume(ui, report),
                    Tab::Sections => tab_sections(ui, report.format.as_ref()),
                    Tab::Imports => tab_imports(ui, report.format.as_ref()),
                    Tab::Ressources => tab_resources(ui, report.format.as_ref()),
                    Tab::Strings => tab_strings(ui, report),
                    Tab::Pistes => tab_pistes(ui, report),
                });
        });
    }
}

fn mono(text: impl AsRef<str>) -> RichText {
    RichText::new(text.as_ref()).monospace()
}

fn summary_grid(ui: &mut Ui, report: &TriageReport) {
    egui::Grid::new("sum")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            kv(ui, "Fichier", &report.path);
            kv(ui, "Taille", &format!("{} octets", report.size));
            kv(ui, "Magic", &report.magic);
            kv(
                ui,
                "Entropy",
                &format!(
                    "{:.2} / 8{}",
                    report.entropy,
                    if report.high_entropy { "  (haute)" } else { "" }
                ),
            );
            kv(ui, "MD5", &report.md5);
            kv(ui, "SHA-256", &report.sha256);
            if let Some(fmt) = &report.format {
                kv(ui, "Format", &format!("{}  entry {}", fmt.kind, fmt.entry));
                if let Some(h) = &fmt.imphash {
                    kv(ui, "imphash", h);
                }
            }
        });
}

fn kv(ui: &mut Ui, key: &str, value: &str) {
    ui.label(RichText::new(key).strong());
    ui.label(mono(value));
    ui.end_row();
}

fn tab_resume(ui: &mut Ui, report: &TriageReport) {
    if let Some(fmt) = &report.format {
        ui.label(RichText::new("Métadonnées").strong());
        for line in &fmt.extra {
            ui.label(line);
        }
    }
    if !report.notes.is_empty() {
        ui.add_space(8.0);
        ui.label(RichText::new("Notes").strong());
        for n in &report.notes {
            ui.label(n);
        }
    }
}

fn tab_sections(ui: &mut Ui, fmt: Option<&FormatInfo>) {
    let Some(fmt) = fmt else {
        ui.label("Pas de format parsé.");
        return;
    };
    egui::Grid::new("sec")
        .striped(true)
        .num_columns(4)
        .show(ui, |ui| {
            ui.strong("Nom");
            ui.strong("Taille");
            ui.strong("Entropy");
            ui.strong("");
            ui.end_row();
            for s in &fmt.sections {
                ui.label(mono(&s.name));
                ui.label(format!("{} o", s.size));
                ui.label(format!("{:.2}", s.entropy));
                if s.packer_name {
                    ui.colored_label(Color32::from_rgb(255, 180, 80), "packer?");
                } else {
                    ui.label("");
                }
                ui.end_row();
            }
        });
}

fn tab_imports(ui: &mut Ui, fmt: Option<&FormatInfo>) {
    let Some(fmt) = fmt else {
        ui.label("Pas d’imports.");
        return;
    };
    ui.label(format!(
        "{} import(s), {} suspect(s)",
        fmt.imports.len(),
        fmt.imports.iter().filter(|i| i.suspicious).count()
    ));
    egui::Grid::new("imp")
        .striped(true)
        .num_columns(3)
        .show(ui, |ui| {
            ui.strong("DLL / source");
            ui.strong("Nom");
            ui.strong("");
            ui.end_row();
            for imp in &fmt.imports {
                ui.label(mono(&imp.from));
                ui.label(mono(&imp.name));
                if imp.suspicious {
                    ui.colored_label(Color32::from_rgb(255, 140, 90), "piste");
                } else {
                    ui.label("");
                }
                ui.end_row();
            }
        });
}

fn tab_resources(ui: &mut Ui, fmt: Option<&FormatInfo>) {
    let Some(fmt) = fmt else {
        ui.label("Pas de ressources.");
        return;
    };
    if fmt.resources.is_empty() {
        ui.label("Aucune ressource PE.");
        return;
    }
    egui::Grid::new("rsrc")
        .striped(true)
        .num_columns(6)
        .show(ui, |ui| {
            ui.strong("Type");
            ui.strong("Nom");
            ui.strong("Lang");
            ui.strong("Taille");
            ui.strong("H");
            ui.strong("SHA-256");
            ui.end_row();
            for r in &fmt.resources {
                ui.label(&r.res_type);
                ui.label(&r.name);
                ui.label(&r.lang);
                ui.label(format!("{} o", r.size));
                ui.label(format!("{:.2}", r.entropy));
                ui.label(mono(&r.sha256));
                ui.end_row();
                if let Some(p) = &r.preview {
                    ui.label("");
                    ui.label(RichText::new(p.replace(['\n', '\r'], " ")).italics().small());
                    ui.end_row();
                }
            }
        });
}

fn tab_strings(ui: &mut Ui, report: &TriageReport) {
    ui.label(format!("{} chaîne(s) (plafond)", report.strings.len()));
    for s in &report.strings {
        ui.label(mono(s));
    }
}

fn tab_pistes(ui: &mut Ui, report: &TriageReport) {
    if report.suspicious.is_empty() {
        ui.label("Aucune piste automatique (ce n’est pas un verdict).");
        return;
    }
    ui.label("Heuristiques — à vérifier, pas un verdict.");
    for s in &report.suspicious {
        ui.label(format!("• {s}"));
    }
}
