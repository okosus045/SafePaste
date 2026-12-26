use eframe::egui;
struct App {
    input: String,
    result: Option<serde_json::Value>,
    status: String,
}
impl App {
    fn new() -> Self {
        Self {
            input: String::new(),
            result: None,
            status: "No review yet".into(),
        }
    }
    fn invalidate(&mut self) {
        self.result = None;
        self.status = "Input changed • review again".into();
    }
    fn review(&mut self) {
        match safepaste::analyze(&self.input) {
            Ok(v) => {
                let high = v["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|x| x["severity"] == "high")
                    .count();
                self.status = format!(
                    "{} warnings · {} high · {} lines · {} omitted",
                    v["warning_count"], high, v["line_count"], v["omitted_warnings"]
                );
                self.result = Some(v)
            }
            Err(e) => {
                self.result = None;
                self.status = e
            }
        }
    }
    fn draw(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("SafePaste");
            ui.weak("Local static command review • no execution");
            ui.label(
                "Paste or load command text before running it elsewhere. Nothing here executes.",
            );
            let mut paste_requested = false;
            ui.horizontal(|ui| {
                if ui.button("Review").clicked() {
                    self.review()
                }
                if ui.button("Paste").clicked() {
                    paste_requested = true;
                }
                if ui.button("Open text…").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_file() {
                        match safepaste::read_text(&p) {
                            Ok(s) => {
                                self.input = s;
                                self.invalidate()
                            }
                            Err(e) => {
                                self.status = e;
                                self.result = None
                            }
                        }
                    }
                }
                if ui.button("Clear").clicked() {
                    self.input.clear();
                    self.invalidate();
                }
                if let Some(r) = &self.result {
                    if ui.button("Copy redacted report").clicked() {
                        ctx.copy_text(serde_json::to_string_pretty(r).unwrap())
                    }
                }
            });
            let input = ui.add_sized(
                [ui.available_width(), 210.],
                egui::TextEdit::multiline(&mut self.input)
                    .font(egui::TextStyle::Monospace)
                    .id_source("input"),
            );
            if paste_requested {
                input.request_focus();
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
            }
            if input.changed() {
                self.invalidate()
            }
            // Paste is explicitly requested and delivered only to the editor while focused.
            if ui.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::Enter)) {
                self.review()
            }
            ui.heading(&self.status);
            if let Some(r) = &self.result {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    egui::Grid::new("findings").striped(true).show(ui, |ui| {
                        for h in ["Line", "Severity", "Category", "Why it matters"] {
                            ui.strong(h);
                        }
                        ui.end_row();
                        for f in r["findings"].as_array().unwrap() {
                            ui.label(f["line"].to_string());
                            let sev = f["severity"].as_str().unwrap();
                            ui.colored_label(
                                if sev == "high" {
                                    egui::Color32::LIGHT_RED
                                } else {
                                    egui::Color32::YELLOW
                                },
                                sev,
                            );
                            ui.label(f["category"].as_str().unwrap());
                            ui.label(f["explanation"].as_str().unwrap());
                            ui.end_row();
                        }
                    });
                });
            }
            ui.weak(
                "Warnings are heuristic, not a safety verdict. Reports contain no command text.",
            );
        });
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.draw(ctx)
    }
}
pub fn launch() -> eframe::Result {
    eframe::run_native(
        "SafePaste",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([1000., 720.])
                .with_min_inner_size([720., 580.]),
            ..Default::default()
        },
        Box::new(|cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(App::new()))
        }),
    )
}
