mod job;
#[cfg(test)]
mod tests;

use cpui::{
    Align, App, Color, CursorIcon, DragEnd, DragOut, FileDialog, IconName, Locale, Options, Rect,
    Shortcut, Ui,
};
use job::{Error, Output, Progress};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Default)]
struct Xloge {
    task: Option<Task>,
    result: Option<Arc<Output>>,
    error: Option<String>,
    saved: bool,
}

struct Task {
    title: &'static str,
    name: String,
    progress: Option<Progress>,
    updates: mpsc::Receiver<Progress>,
    cancel: Arc<AtomicBool>,
    handle: JoinHandle<Result<Option<Output>, Error>>,
}

impl Xloge {
    fn start(&mut self, path: PathBuf, saving: bool) {
        let (tx, updates) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let output = if saving { self.result.clone() } else { None };
        let title = if saving {
            "正在保存结果"
        } else if path.is_dir() {
            "正在准备日志"
        } else {
            "正在解压文件"
        };
        let name = file_name(&path);
        let handle = thread::spawn(move || {
            if let Some(result) = output {
                result.save(&path, &flag)?;
                Ok(None)
            } else {
                job::prepare(&path, &flag, |p| {
                    let _ = tx.send(p);
                })
                .map(Some)
            }
        });
        self.task = Some(Task {
            title,
            name,
            progress: None,
            updates,
            cancel,
            handle,
        });
        self.error = None;
    }

    fn poll(&mut self) {
        let Some(task) = self.task.as_mut() else {
            return;
        };
        if let Some(progress) = task.updates.try_iter().last() {
            task.progress = Some(progress);
        }
        if !task.handle.is_finished() {
            return;
        }
        let Some(task) = self.task.take() else { return };
        match task.handle.join() {
            Ok(Ok(Some(result))) => {
                self.result = Some(Arc::new(result));
                self.saved = false;
            }
            Ok(Ok(None)) => self.saved = true,
            Ok(Err(Error::Cancelled)) => {}
            Ok(Err(error)) => self.error = Some(error.to_string()),
            Err(_) => self.error = Some("处理意外中断，请重试".into()),
        }
    }

    fn result_ui(&mut self, ui: &mut Ui<'_>, output: &Output) {
        let theme = ui.theme();
        let name = file_name(&output.path);
        let issues = output.issues.len();
        let (icon, color, label) = if issues > 0 {
            (
                IconName::Warning,
                theme.warning,
                format!("{issues} 个文件需检查，已保留原文件"),
            )
        } else {
            (IconName::Check, theme.success, "处理完成".to_owned())
        };
        ui.row().gap(5).children(|ui| {
            ui.icon(icon).size(16).text_color(color);
            ui.text(label).text_color(color);
        });
        let (_, card) = ui
            .column()
            .w(310)
            .center()
            .gap(6)
            .py(16)
            .px(12)
            .rounded(12)
            .border(1, theme.border)
            .bg_surface()
            .hover(|s| s.border(1, blue(theme.is_dark())))
            .children_with_response(|ui| {
                folder_icon(ui, false);
                ui.text(&name)
                    .font_semibold()
                    .text_size(14)
                    .w_fill()
                    .text_align(Align::Center)
                    .truncate()
                    .tooltip(&name);
                ui.text(format_args!(
                    "已解码 {} 个文件 · 保留目录结构",
                    output.decoded
                ))
                .text_sm()
                .muted();
            });
        if card.hovered() {
            ui.set_cursor(CursorIcon::Grab);
        }
        if ui.drag_out(&card, || DragOut::files([output.path.clone()])) == Some(DragEnd::Dropped)
            && ui.dropped_files().is_empty()
        {
            self.saved = true;
            self.error = None;
        }
        if let Some(error) = &self.error {
            ui.text(error)
                .text_color(theme.danger)
                .w(400)
                .text_align(Align::Center)
                .line_clamp(2)
                .tooltip(error);
        } else if self.saved {
            ui.text("已导出结果文件夹").text_color(theme.success);
        } else {
            ui.row().gap(5).children(|ui| {
                ui.icon(IconName::ArrowUpRight)
                    .size(14)
                    .text_color(theme.muted_foreground);
                ui.text("拖到桌面或任意文件夹保存").muted();
            });
        }
        ui.row().gap(8).children(|ui| {
            if ui.button("另存到…").outline().clicked() || card.clicked() {
                ui.show_file_dialog(
                    "save",
                    FileDialog::save_file()
                        .title("存储结果文件夹")
                        .file_name(&name),
                );
            }
            if issues > 0 && ui.button("查看详情").ghost().clicked() {
                ui.open_dialog("issues");
            }
            if ui.button("处理下一份").ghost().clicked() {
                self.result = None;
                self.error = None;
                self.saved = false;
                ui.request_repaint();
            }
        });
        ui.dialog("issues")
            .title("未完整解码的文件")
            .children(|ui| {
                ui.scroll().w_fill().h(150).gap(10).children(|ui| {
                    for issue in &output.issues {
                        ui.text(issue).w_fill().selectable();
                    }
                });
                if ui.button("知道了").clicked() {
                    ui.close_dialog("issues");
                }
            });
    }
}

impl Drop for Xloge {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.cancel.store(true, Ordering::Relaxed);
            let _ = task.handle.join();
        }
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

fn blue(dark: bool) -> Color {
    Color::hex(if dark { 0x7aa9ff } else { 0x3976dd })
}

fn folder_icon(ui: &mut Ui<'_>, input: bool) {
    let theme = ui.theme();
    let accent = blue(theme.is_dark());
    ui.canvas(76, if input { 74 } else { 56 })
        .pointer_events_none()
        .paint(|p| {
            let y = if input { 19.0 } else { 1.0 };
            p.rounded(Rect::new(6.0, y + 2.0, 27.0, 17.0), 5.0, accent.alpha(0.55));
            p.rounded(Rect::new(6.0, y + 9.0, 64.0, 41.0), 5.0, accent.alpha(0.55));
            if input {
                p.rounded(Rect::new(24.0, 1.0, 30.0, 47.0), 4.0, accent);
                p.rounded(Rect::new(25.5, 2.5, 27.0, 44.0), 3.0, theme.surface);
                for (i, w) in [16.0, 13.0, 16.0].into_iter().enumerate() {
                    p.rounded(
                        Rect::new(31.0, 10.0 + i as f32 * 6.0, w, 2.0),
                        1.0,
                        accent.alpha(0.65),
                    );
                }
            }
            p.rounded(Rect::new(5.0, y + 16.0, 66.0, 36.0), 5.0, accent);
            if input {
                p.icon(
                    IconName::ArrowDown,
                    Rect::new(27.0, y + 22.0, 22.0, 22.0),
                    theme.surface,
                );
            }
        });
}

fn idle(ui: &mut Ui<'_>, error: Option<&str>) {
    let hover = ui.files_hovering();
    let theme = ui.theme();
    let accent = blue(theme.is_dark());
    let edge = if theme.is_dark() {
        Color::hex(0x4b505a)
    } else {
        Color::hex(0xd8dce3)
    };
    ui.column()
        .fill()
        .rounded(12)
        .center()
        .gap(17)
        .when(hover, |s| s.bg(accent.alpha(0.1)).border(6, accent))
        .when(!hover, |s| s.bg_surface().border(6, edge).border_dashed())
        .children(|ui| {
            if hover || error.is_none() {
                folder_icon(ui, true);
            } else {
                ui.icon(IconName::Warning)
                    .size(42)
                    .text_color(theme.warning);
            }
            ui.column().items_center().gap(6).children(|ui| {
                if let (false, Some(message)) = (hover, error) {
                    ui.text(message)
                        .w(368)
                        .text_align(Align::Center)
                        .font_medium()
                        .line_clamp(3)
                        .tooltip(message);
                    ui.text("请拖入包含 .xlog 的 ZIP 压缩包或文件夹").muted();
                } else {
                    ui.text(if hover {
                        "松开，开始处理"
                    } else {
                        "把日志拖到这里"
                    })
                    .text_size(21)
                    .font_semibold();
                    ui.text("ZIP 压缩包或文件夹").muted();
                }
            });
            let choose = ui
                .button(if error.is_some() {
                    "重新选择…"
                } else {
                    "选择 ZIP 或文件夹…"
                })
                .outline()
                .response();
            ui.dropdown_menu(&choose).children(|ui| {
                if ui
                    .menu_item("ZIP 压缩包…")
                    .icon(IconName::FileArchive)
                    .clicked()
                {
                    ui.show_file_dialog(
                        "open",
                        FileDialog::open_file()
                            .title("选择日志压缩包")
                            .filter("ZIP", &["zip"]),
                    );
                }
                if ui.menu_item("文件夹…").icon(IconName::FolderOpen).clicked() {
                    ui.show_file_dialog("open", FileDialog::open_folder().title("选择日志文件夹"));
                }
            });
        });
}

fn busy(ui: &mut Ui<'_>, task: &Task) {
    let cancel = task.cancel.load(Ordering::Relaxed);
    let title = if cancel {
        "正在取消…"
    } else if task.progress.is_some() {
        "正在解码日志"
    } else {
        task.title
    };
    let accent = blue(ui.theme().is_dark());
    ui.icon(IconName::FileCode).size(40).text_color(accent);
    ui.text(title).text_size(21).font_semibold();
    ui.text(&task.name)
        .w(360)
        .text_align(Align::Center)
        .truncate()
        .muted();
    if let Some(p) = &task.progress {
        ui.row().w(300).gap(12).children(|ui| {
            ui.text(&p.name).w_fill().truncate().muted();
            ui.text(format_args!("{} / {}", p.done + 1, p.total))
                .tabular_nums(true);
        });
        ui.progress(p.done as f64 / p.total as f64).w(300);
    } else {
        ui.progress(None).w(300);
    }
    if ui.button("取消").ghost().disabled(cancel).clicked() {
        task.cancel.store(true, Ordering::Relaxed);
    }
}

impl App for Xloge {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        if ui.shortcut_pressed(Shortcut::command('w')) {
            ui.close_window();
        }
        self.poll();
        if self.task.is_none() {
            if self.result.is_some() {
                if let Some([dest]) = ui.file_dialog_result("save") {
                    self.start(dest.clone(), true);
                }
            } else {
                let paths = ui
                    .file_dialog_result("open")
                    .unwrap_or_else(|| ui.dropped_files());
                match paths {
                    [path] => self.start(path.clone(), false),
                    [] => {}
                    _ => self.error = Some(Error::InvalidInput.to_string()),
                }
            }
        }
        let top = (ui.title_bar_insets().height + 8.0).max(20.0);
        ui.column()
            .fill()
            .drag_window()
            .center()
            .px(24)
            .pt(top)
            .pb(20)
            .gap(14)
            .children(|ui| {
                if let Some(task) = &self.task {
                    busy(ui, task);
                    ui.request_repaint_after(Duration::from_millis(40));
                } else if let Some(output) = self.result.clone() {
                    self.result_ui(ui, &output);
                } else {
                    idle(ui, self.error.as_deref());
                }
            });
    }
}

fn main() -> Result<(), cpui::Error> {
    let options = Options::new("xloge")
        .size(480, 346)
        .integrated_title_bar(true)
        .centered()
        .resizable(false)
        .locale(Locale::zh_cn());
    let mut app = Xloge::default();
    if let Some(path) = std::env::args_os()
        .nth(1)
        .filter(|arg| !arg.to_string_lossy().starts_with("-psn_"))
    {
        app.start(PathBuf::from(path), false);
    }
    cpui::run(options, app)
}
