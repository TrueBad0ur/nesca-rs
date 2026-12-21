//! Cyberpunk egui frontend reproducing the original NESCA 3 layout plus
//! country maps, camera stream viewing and SSH/Telnet consoles.

use crate::analytics::{self, MapService};
use crate::app::{AppState, FtpPreview, ScanStatus};
use crate::config::{ScanInputMode, SessionData};
use crate::fingerprint::Category;
use crate::model::{FoundRecord, LogLine, LogLevel, ScanStats, VisualMode};
use crate::netmap::{self, GraphEdgeKind, GraphNodeKind, NetworkGraph};
use crate::theme::*;
use egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Id, Pos2, Rect, Response,
    Sense, Stroke, StrokeKind, Vec2,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

const WIN_W: f32 = 500.0;
const WIN_H: f32 = 800.0;
const MIN_UI_ZOOM: f32 = 0.6;
const MAX_UI_ZOOM: f32 = 2.5;
const UI_ZOOM_STEP: f32 = 0.05;

#[cfg(target_os = "windows")]
struct WindowDragState {
    hwnd: windows_sys::Win32::Foundation::HWND,
    start_cursor: (i32, i32),
    start_window: (i32, i32),
}

#[cfg(target_os = "windows")]
impl WindowDragState {
    fn start() -> Option<Self> {
        use windows_sys::Win32::Foundation::{POINT, RECT};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            FindWindowW, GetCursorPos, GetForegroundWindow, GetWindowRect,
        };
        let title: Vec<u16> = "nesca-rs — port of original NESCA 3 to Rust\0"
            .encode_utf16()
            .collect();
        unsafe {
            let mut hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
            if hwnd.is_null() {
                hwnd = GetForegroundWindow();
            }
            if hwnd.is_null() {
                return None;
            }
            let mut rect: RECT = std::mem::zeroed();
            if GetWindowRect(hwnd, &mut rect) == 0 {
                return None;
            }
            let mut pt: POINT = std::mem::zeroed();
            if GetCursorPos(&mut pt) == 0 {
                return None;
            }
            Some(Self {
                hwnd,
                start_cursor: (pt.x, pt.y),
                start_window: (rect.left, rect.top),
            })
        }
    }

    fn update(&self) {
        use windows_sys::Win32::Foundation::POINT;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetCursorPos, SetWindowPos, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER,
        };
        unsafe {
            let mut pt: POINT = std::mem::zeroed();
            if GetCursorPos(&mut pt) == 0 {
                return;
            }
            let x = self.start_window.0 + (pt.x - self.start_cursor.0);
            let y = self.start_window.1 + (pt.y - self.start_cursor.1);
            SetWindowPos(
                self.hwnd,
                std::ptr::null_mut(),
                x,
                y,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
}

pub struct NescaApp {
    pub state: AppState,
    frame_texture: Option<egui::TextureHandle>,
    last_frame_seq: u64,
    picker_manual_path: String,
    job_scroll: usize,
    map_scroll: usize,
    map_zoom: f32,
    map_pan: egui::Vec2,
    ftp_scroll: usize,
    ftp_texture: Option<egui::TextureHandle>,
    ftp_uploaded_seq: u64,
    net_graph: Option<NetworkGraph>,
    net_signature: (usize, usize, u64, u64, usize),
    net_zoom: f32,
    net_pan: egui::Vec2,
    net_selected: Option<usize>,
    net_labels: bool,
    ui_zoom: f32,
    ui_zoom_ready: bool,
    ui_zoom_fit: f32,
    ui_pan: egui::Vec2,
    monitor_size: Option<(f32, f32)>,
    #[cfg(target_os = "windows")]
    window_drag: Option<WindowDragState>,
}

impl NescaApp {
    pub fn new(ctx: &egui::Context, state: AppState) -> Self {
        configure_fonts(ctx);
        Self {
            state,
            frame_texture: None,
            last_frame_seq: u64::MAX,
            picker_manual_path: String::new(),
            job_scroll: 0,
            map_scroll: 0,
            map_zoom: 1.0,
            map_pan: egui::Vec2::ZERO,
            ftp_scroll: 0,
            ftp_texture: None,
            ftp_uploaded_seq: u64::MAX,
            net_graph: None,
            net_signature: (usize::MAX, 0, 0, 0, 0),
            net_zoom: 1.0,
            net_pan: egui::Vec2::ZERO,
            net_selected: None,
            net_labels: true,
            ui_zoom: 1.0,
            ui_zoom_ready: false,
            ui_zoom_fit: 1.0,
            ui_pan: egui::Vec2::ZERO,
            monitor_size: detect_display_size(),
            #[cfg(target_os = "windows")]
            window_drag: None,
        }
    }

    /// Largest zoom whose scaled 500x800 layout fits the current monitor,
    /// leaving room for the window manager bar/margins.
    fn monitor_fit_zoom(monitor: Option<(f32, f32)>, native_scale: f32) -> f32 {
        let Some((width, height)) = monitor else {
            return 1.0;
        };
        let fit_w = width * 0.94 / (WIN_W * native_scale);
        let fit_h = ((height - 60.0).max(320.0)) / (WIN_H * native_scale);
        fit_w.min(fit_h).clamp(MIN_UI_ZOOM, MAX_UI_ZOOM)
    }

    fn apply_ui_zoom(&mut self, ctx: &egui::Context, requested: f32) {
        let zoom = requested.clamp(MIN_UI_ZOOM, MAX_UI_ZOOM);
        if (zoom - self.ui_zoom).abs() < 0.005 {
            return;
        }
        self.ui_zoom = zoom;
        if zoom <= self.ui_zoom_fit + 0.001 {
            self.ui_pan = egui::Vec2::ZERO;
        }
        ctx.set_zoom_factor(zoom);
        // The software backend forwards InnerSize as winit logical pixels. Keep
        // the physical window within the monitor fit; above that, panning
        // exposes the enlarged layout inside the same window.
        let window_zoom = zoom.min(self.ui_zoom_fit.max(MIN_UI_ZOOM));
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(
            WIN_W * window_zoom,
            WIN_H * window_zoom,
        )));
        ctx.request_repaint();
    }

    fn update_ui_zoom(&mut self, ctx: &egui::Context) {
        if !self.ui_zoom_ready {
            let native = ctx
                .input(|i| i.viewport().native_pixels_per_point)
                .unwrap_or(1.0)
                .max(0.25);
            let fit = Self::monitor_fit_zoom(self.monitor_size, native);
            self.ui_zoom_fit = fit;
            self.ui_zoom_ready = true;
            // Start at the best fit for the current monitor; the header
            // +/- buttons (and Ctrl +/-/0) are available afterwards.
            self.ui_zoom = fit;
            ctx.set_zoom_factor(fit);
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(
                WIN_W * fit,
                WIN_H * fit,
            )));
            ctx.request_repaint();
        }
        let (zoom_in, zoom_out, reset) = ctx.input(|i| {
            if self.state.map_window || self.state.net_window {
                (false, false, false)
            } else if i.modifiers.ctrl || i.modifiers.command {
                (
                    i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals),
                    i.key_pressed(egui::Key::Minus),
                    i.key_pressed(egui::Key::Num0) || i.key_pressed(egui::Key::Z),
                )
            } else {
                (false, false, false)
            }
        });
        if zoom_in {
            self.apply_ui_zoom(ctx, self.ui_zoom + UI_ZOOM_STEP);
        } else if zoom_out {
            self.apply_ui_zoom(ctx, self.ui_zoom - UI_ZOOM_STEP);
        } else if reset && self.ui_zoom_ready {
            self.apply_ui_zoom(ctx, self.ui_zoom_fit);
        }
    }
}

fn parse_dimensions(spec: &str) -> Option<(f32, f32)> {
    let (w, h) = spec.trim().split_once(['x', 'X'])?;
    let w = w.trim().parse::<f32>().ok()?;
    let h = h.trim().parse::<f32>().ok()?;
    (w >= 320.0 && h >= 200.0).then_some((w, h))
}

fn env_display_size() -> Option<(f32, f32)> {
    std::env::var("NESCA_UI_SCREEN")
        .ok()
        .and_then(|spec| parse_dimensions(&spec))
}

#[cfg(target_os = "windows")]
fn detect_display_size() -> Option<(f32, f32)> {
    if let Some(size) = env_display_size() {
        return Some(size);
    }
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};
    let width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let height = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    if width >= 320 && height >= 200 {
        Some((width as f32, height as f32))
    } else {
        None
    }
}

#[cfg(not(target_os = "windows"))]
fn detect_display_size() -> Option<(f32, f32)> {
    if let Some(size) = env_display_size() {
        return Some(size);
    }
    let output = std::process::Command::new("xrandr")
        .arg("--current")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let Some(pos) = line.find("current ") else {
            continue;
        };
        let rest = &line[pos + "current ".len()..];
        let mut nums = rest
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .filter_map(|s| s.parse::<f32>().ok());
        let w = nums.next()?;
        let h = nums.next()?;
        if w >= 320.0 && h >= 200.0 {
            return Some((w, h));
        }
    }
    None
}

fn open_external_url(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();
    #[cfg(not(target_os = "windows"))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "terminal_font".to_owned(),
        Arc::new(egui::FontData::from_static(include_bytes!("../assets/terminal_font.ttf"))),
    );
    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        if let Some(list) = fonts.families.get_mut(&family) {
            list.insert(0, "terminal_font".to_owned());
        }
    }
    ctx.set_fonts(fonts);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = Color32::from_rgb(8, 8, 8);
    visuals.window_fill = PANEL_BG;
    visuals.extreme_bg_color = INPUT_BG;
    visuals.override_text_color = Some(TEXT);
    visuals.selection.bg_fill = Color32::from_rgb(60, 90, 60);
    ctx.set_visuals(visuals);
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.spacing.item_spacing = egui::vec2(0.0, 0.0);
    });
}

const FONT_SCALE: f32 = 1.08;

fn font(size: f32) -> FontId {
    FontId::new(size * FONT_SCALE, FontFamily::Proportional)
}

fn category_color(category: Category) -> Color32 {
    match category {
        Category::Camera => Color32::from_rgb(255, 60, 60),
        Category::BasicAuth => Color32::from_rgb(120, 170, 255),
        Category::Other => ORANGE,
        Category::Ftp => VIOLET,
        Category::Ssh => DARK_RED_BRIGHT,
        Category::Telnet => GREEN,
    }
}

fn log_color(line: &LogLine) -> Color32 {
    if let Some(cat) = line.category {
        return match cat {
            Category::Camera => Color32::from_rgb(255, 130, 80),
            Category::BasicAuth => TEXT,
            Category::Other => Color32::from_rgb(190, 190, 190),
            Category::Ftp => SKY,
            Category::Ssh => Color32::from_rgb(255, 100, 100),
            Category::Telnet => GREEN,
        };
    }
    match line.level {
        LogLevel::Default => Color32::from_rgb(161, 161, 161),
        LogLevel::Ok => Color32::from_rgb(6, 255, 0),
        LogLevel::Notify => Color32::from_rgb(239, 225, 0),
        LogLevel::Error => RED,
        LogLevel::Found => TEXT,
        LogLevel::Debug => Color32::from_rgb(0, 132, 255),
    }
}

fn paint_gradient(painter: &egui::Painter, rect: Rect, top: Color32, bottom: Color32, bands: usize) {
    let bands = bands.max(1);
    let h = rect.height() / bands as f32;
    for i in 0..bands {
        let t = i as f32 / (bands - 1).max(1) as f32;
        let color = lerp_color(top, bottom, t);
        painter.rect_filled(
            Rect::from_min_size(
                Pos2::new(rect.min.x, rect.min.y + i as f32 * h),
                Vec2::new(rect.width(), h + 0.5),
            ),
            CornerRadius::ZERO,
            color,
        );
    }
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t) as u8;
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

fn text(
    painter: &egui::Painter,
    x: f32,
    y: f32,
    anchor: Align2,
    value: impl ToString,
    size: f32,
    color: Color32,
) -> Rect {
    painter.text(Pos2::new(x, y), anchor, value.to_string(), font(size), color)
}

fn human_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn truncated(value: &str, max_chars: usize) -> String {
    let mut chars = value.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn button(
    ui: &egui::Ui,
    rect: Rect,
    label: &str,
    color: Color32,
    enabled: bool,
    active: bool,
    font_size: f32,
) -> Response {
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let resp = ui.interact(
        rect,
        Id::new(("nesca_btn", label, rect.min.x as i32, rect.min.y as i32)),
        sense,
    );
    let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
    let hovered = enabled && resp.hovered();
    let bottom = if hovered {
        Color32::from_rgb(96, 96, 96)
    } else {
        Color32::from_rgb(62, 62, 62)
    };
    paint_gradient(painter, rect, Color32::from_rgb(0, 0, 0), bottom, 6);
    let border = if active {
        Color32::from_rgb(0, 214, 0)
    } else if hovered {
        Color32::from_rgb(180, 180, 180)
    } else {
        Color32::from_rgb(100, 100, 100)
    };
    painter.rect_stroke(
        rect,
        CornerRadius::ZERO,
        Stroke::new(0.7_f32, border),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        font(font_size),
        if enabled { color } else { MUTED },
    );
    if hovered {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    }
}

fn input_field(
    ui: &mut egui::Ui,
    rect: Rect,
    value: &mut String,
    font_size: f32,
    password: bool,
) -> Response {
    ui.painter()
        .rect_filled(rect, CornerRadius::ZERO, INPUT_BG);
    let inner = rect.shrink2(Vec2::new(5.0, 1.5));
    let mut edit = egui::TextEdit::singleline(value)
        .frame(egui::Frame::NONE)
        .font(font(font_size))
        .text_color(TEXT)
        .background_color(INPUT_BG)
        .desired_width(inner.width());
    if password {
        edit = edit.password(true);
    }
    ui.put(inner, edit)
}

fn checkbox_row(ui: &egui::Ui, x: f32, y: f32, checked: bool, label: &str, id_salt: &str) -> Response {
    let box_rect = Rect::from_min_size(Pos2::new(x, y), Vec2::splat(10.0));
    let text_rect = Rect::from_min_size(Pos2::new(x + 14.0, y - 1.0), Vec2::new(220.0, 14.0));
    let resp = ui.interact(
        box_rect.union(text_rect),
        Id::new(("nesca_cb", id_salt, x as i32, y as i32)),
        Sense::click(),
    );
    let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
    painter.rect_filled(box_rect, CornerRadius::ZERO, Color32::from_rgb(0, 0, 0));
    painter.rect_stroke(
        box_rect,
        CornerRadius::ZERO,
        Stroke::new(1.0_f32, Color32::from_rgb(49, 49, 49)),
        StrokeKind::Inside,
    );
    if checked {
        painter.circle_filled(box_rect.center(), 3.0, Color32::WHITE);
    }
    painter.text(
        Pos2::new(x + 14.0, y + 5.0),
        Align2::LEFT_CENTER,
        label,
        font(8.0),
        TEXT,
    );
    if resp.hovered() {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    }
}

fn clip_painter(ui: &egui::Ui, rect: Rect) -> egui::Painter {
    ui.painter().with_clip_rect(rect)
}

fn overlay_panel_rect(origin: Pos2) -> Rect {
    rect_at(origin, 2.0, 54.0, 496.0, 718.0)
}

fn paint_overlay_backdrop(ui: &egui::Ui, origin: Pos2) -> Rect {
    let rect = overlay_panel_rect(origin);
    let painter = ui.painter();
    paint_gradient(
        painter,
        rect,
        Color32::from_rgb(16, 16, 16),
        Color32::BLACK,
        24,
    );
    painter.rect_stroke(
        rect,
        CornerRadius::ZERO,
        Stroke::new(1.0_f32, Color32::from_rgb(97, 97, 97)),
        StrokeKind::Inside,
    );
    rect
}

impl NescaApp {
    fn ensure_frame_texture(&mut self, ctx: &egui::Context) {
        if self.last_frame_seq == self.state.frame_seq {
            return;
        }
        if let Some(frame) = &self.state.latest_frame {
            let image = egui::ColorImage::from_rgba_unmultiplied(
                [frame.width, frame.height],
                &frame.pixels,
            );
            self.frame_texture =
                Some(ctx.load_texture("nesca_camera_frame", image, egui::TextureOptions::LINEAR));
            self.last_frame_seq = self.state.frame_seq;
        }
    }

    fn draw_header(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let _header_rect = Rect::from_min_size(origin, Vec2::new(WIN_W, 30.0));
        let drag = ui
            .interact(
                Rect::from_min_size(Pos2::new(origin.x + 34.0, origin.y), Vec2::new(360.0, 28.0)),
                Id::new("nesca_header_drag"),
                Sense::drag(),
            )
            .on_hover_cursor(CursorIcon::Grab);
        #[cfg(target_os = "windows")]
        {
            if drag.drag_started() {
                self.window_drag = WindowDragState::start();
            }
            if drag.dragged() {
                if let Some(window_drag) = &self.window_drag {
                    window_drag.update();
                }
            }
            if !drag.dragged() && !drag.drag_started() {
                self.window_drag = None;
            }
        }
        #[cfg(not(target_os = "windows"))]
        if drag.drag_started() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }

        // Neon logo.
        let logo_rect = Rect::from_min_size(Pos2::new(origin.x + 10.0, origin.y + 6.0), Vec2::new(21.0, 20.0));
        let logo_resp = ui.interact(logo_rect, Id::new("nesca_logo"), Sense::click());
        let lp = painter;
        lp.rect_filled(logo_rect, CornerRadius::ZERO, Color32::BLACK);
        lp.circle_filled(logo_rect.center(), 7.0, Color32::from_rgb(40, 0, 0));
        lp.circle_filled(logo_rect.center(), 4.0, Color32::from_rgb(255, 50, 30));
        lp.circle_filled(logo_rect.center(), 1.6, Color32::BLACK);
        if logo_resp.clicked() {
            self.state.log(
                LogLevel::Notify,
                format!(
                    "NESCA-rs v{} :: port of the original NESCA 3 to Rust",
                    self.state.version
                ),
            );
        }
        let logo_resp = logo_resp.on_hover_text(format!(
            "nesca-rs v{} — port of original NESCA 3 to Rust",
            self.state.version
        ));

        let _ = text(
            painter,
            origin.x + WIN_W / 2.0 - 35.0,
            origin.y + 16.0,
            Align2::CENTER_CENTER,
            "NESCA 3 :: Revealing the Unseen Horizon",
            10.5,
            TEXT,
        );
        let _ = logo_resp;

        // UI zoom controls.
        let can_zoom_out = self.ui_zoom > MIN_UI_ZOOM + 0.001;
        let can_zoom_in = self.ui_zoom + 0.001 < MAX_UI_ZOOM;
        if button(
            ui,
            rect_at(origin, 345.0, 4.0, 16.0, 20.0),
            "-",
            if can_zoom_out { TEXT } else { MUTED },
            can_zoom_out,
            false,
            9.0,
        )
        .on_hover_text("Zoom out (Ctrl+-)")
        .clicked()
        {
            let ctx = ui.ctx().clone();
            self.apply_ui_zoom(&ctx, self.ui_zoom - UI_ZOOM_STEP);
        }
        ui.interact(
            rect_at(origin, 362.0, 4.0, 24.0, 20.0),
            Id::new("nesca_zoom_label"),
            Sense::hover(),
        )
        .on_hover_text("UI zoom — use +/- or Ctrl +/-; scroll or middle-drag to pan when zoomed in");
        let _ = text(
            painter,
            origin.x + 373.5,
            origin.y + 15.0,
            Align2::CENTER_CENTER,
            format!("{:.0}%", self.ui_zoom * 100.0),
            6.0,
            MUTED,
        );
        if button(
            ui,
            rect_at(origin, 386.0, 4.0, 16.0, 20.0),
            "+",
            if can_zoom_in { TEXT } else { MUTED },
            can_zoom_in,
            false,
            9.0,
        )
        .on_hover_text("Zoom in (Ctrl++)")
        .clicked()
        {
            let ctx = ui.ctx().clone();
            self.apply_ui_zoom(&ctx, self.ui_zoom + UI_ZOOM_STEP);
        }

        // Secret gradient LEDs (8).
        for i in 0..8 {
            let rect = Rect::from_min_size(
                Pos2::new(origin.x + 415.0 + i as f32 * 5.0, origin.y + 3.0),
                Vec2::new(5.0, 8.0),
            );
            let resp = ui
                .interact(rect, Id::new(("nesca_secret", i)), Sense::click())
                .on_hover_text(format!(
                    "Secret bit {} (original NESCA easter egg) — click to toggle.\nCombinations enable hidden modes:\nbits 1+3: tags in chat; bits 7+8: negative-hit debug;\nbits 2-8: HTML debug; all 8: full debug.",
                    i + 1
                ));
            let on = self.state.secret_bits[i];
            let top = if on {
                Color32::from_rgb(0, 120, 0)
            } else {
                Color32::from_rgb(90, 0, 0)
            };
            let bottom = if on {
                Color32::from_rgb(80, 255, 80)
            } else {
                Color32::from_rgb(255, 0, 0)
            };
            paint_gradient(painter, rect, top, bottom, 4);
            painter.rect_stroke(
                rect,
                CornerRadius::ZERO,
                Stroke::new(0.5_f32, Color32::from_rgb(49, 49, 49)),
                StrokeKind::Inside,
            );
            if resp.clicked() {
                self.state.secret_click(i);
            }
        }

        // NS-Track upload status indicator (click opens the NS/Track tab).
        let status_rect = Rect::from_min_size(Pos2::new(origin.x + 456.0, origin.y + 6.0), Vec2::splat(10.0));
        let status = ui
            .interact(status_rect, Id::new("nesca_tracker_status"), Sense::click())
            .on_hover_cursor(CursorIcon::PointingHand)
            .on_hover_text(if self.state.tracker_ok {
                "NS-Track status: last upload OK (green). Click to open the NS/Track tab."
            } else {
                "NS-Track status: inactive / not uploaded (black). Click to open the NS/Track tab to configure it."
            });
        let status_fill = if self.state.tracker_ok {
            Color32::from_rgb(0, 180, 0)
        } else if status.hovered() {
            Color32::from_rgb(60, 60, 60)
        } else {
            Color32::from_rgb(24, 24, 24)
        };
        painter.rect_filled(status_rect, CornerRadius::ZERO, status_fill);
        painter.rect_stroke(
            status_rect,
            CornerRadius::ZERO,
            Stroke::new(
                1.0_f32,
                if status.hovered() {
                    TEXT
                } else {
                    Color32::from_rgb(110, 110, 110)
                },
            ),
            StrokeKind::Inside,
        );
        text(
            painter,
            status_rect.center().x,
            status_rect.center().y,
            Align2::CENTER_CENTER,
            "T",
            6.5,
            if self.state.tracker_ok { Color32::BLACK } else { MUTED },
        );
        if status.clicked() {
            self.state.switch_tab(3);
            if !self.state.is_running() {
                self.state.log(
                    LogLevel::Notify,
                    "[NS-Track] Opened tracker tab (black = inactive, green = last upload OK).",
                );
            }
        }

        // Tray / exit buttons.
        let tray_rect = Rect::from_min_size(Pos2::new(origin.x + 474.0, origin.y + 4.0), Vec2::new(12.0, 20.0));
        let tray = ui
            .interact(tray_rect, Id::new("nesca_tray"), Sense::click())
            .on_hover_text("Minimize window");
        let tray_color = if tray.hovered() {
            Color32::from_rgb(255, 80, 80)
        } else {
            Color32::from_rgb(82, 82, 82)
        };
        text(painter, tray_rect.center().x, tray_rect.center().y, Align2::CENTER_CENTER, "_", 11.0, tray_color);
        if tray.clicked() {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }

        let exit_rect = Rect::from_min_size(Pos2::new(origin.x + 486.0, origin.y + 4.0), Vec2::new(12.0, 20.0));
        let exit = ui
            .interact(exit_rect, Id::new("nesca_exit"), Sense::click())
            .on_hover_text("Close nesca-rs");
        let exit_color = if exit.hovered() {
            Color32::from_rgb(255, 60, 60)
        } else {
            Color32::from_rgb(110, 110, 110)
        };
        text(painter, exit_rect.center().x, exit_rect.center().y, Align2::CENTER_CENTER, "X", 10.0, exit_color);
        if exit.clicked() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn draw_tabs(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let tabs = [(0usize, "Scan"), (2usize, "Import"), (3usize, "NS/Track")];
        let running = self.state.is_running();
        let current = self.state.session.tab;
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        for (pos, (tab_id, name)) in tabs.iter().enumerate() {
            let rect = Rect::from_min_size(
                Pos2::new(origin.x + 12.0 + pos as f32 * 70.0, origin.y + 32.0),
                Vec2::new(68.0, 18.0),
            );
            let enabled = !running || *tab_id == current || *tab_id == 3;
            let resp = button(
                ui,
                rect,
                name,
                if *tab_id == current { Color32::WHITE } else { TEXT },
                enabled,
                *tab_id == current,
                7.5,
            );
            if resp.clicked() {
                self.state.switch_tab(*tab_id);
            }
        }
        // Divider line under header.
        painter.line_segment(
            [Pos2::new(origin.x + 10.0, origin.y + 30.0), Pos2::new(origin.x + 490.0, origin.y + 30.0)],
            Stroke::new(0.6_f32, Color32::from_rgb(120, 120, 120)),
        );

        // Top-right mode buttons.
        let specs: [(&str, f32, bool, &str); 5] = [
            (":Edit", 288.0, self.state.edit_filter_open, "Edit negative-response filter"),
            (":Brute", 328.0, self.state.wordlist_import_open, "Import brute-force wordlists"),
            (":Jobs", 368.0, self.state.job_window, "Scan job contracts"),
            (":Flow", 408.0, self.state.dataflow_window, "Raw request/response dataflow"),
            (":Map", 448.0, self.state.map_window, "World service-frequency map"),
        ];
        let mut click_action: Option<&str> = None;
        for (label, x, active, tip) in specs {
            let rect = Rect::from_min_size(
                Pos2::new(origin.x + x, origin.y + 32.0),
                Vec2::new(38.0, 18.0),
            );
            let resp = button(ui, rect, label, TEXT, true, active, 5.8)
                .on_hover_text(tip);
            if resp.clicked() {
                click_action = Some(label);
            }
        }
        match click_action {
            Some(":Edit") => self.state.open_edit_filter(),
            Some(":Brute") => self.state.open_wordlist_import(),
            Some(":Jobs") => self.state.toggle_job_window(),
            Some(":Flow") => self.state.toggle_dataflow_window(),
            Some(":Map") => self.state.open_map(),
            _ => {}
        }
    }

    fn draw_scan_tabs(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let box_rect = Rect::from_min_size(
            Pos2::new(origin.x + 10.0, origin.y + 52.0),
            Vec2::new(480.0, 160.0),
        );
        painter.rect_stroke(
            box_rect,
            CornerRadius::ZERO,
            Stroke::new(0.6_f32, Color32::from_rgb(129, 129, 129)),
            StrokeKind::Inside,
        );
        let tab = self.state.session.tab;
        let running = self.state.is_running();
        let stopping = self.state.status == ScanStatus::Stopping;
        // Labels and inputs layout coordinates relative to window origin.
        match tab {
            0 => {
                let mut start_clicked = false;
                {
                    let session = &mut self.state.session;
                    let mut mode_clicked: Option<ScanInputMode> = None;
                    for (label_txt, target_mode, x, w) in [
                        ("IP", ScanInputMode::Ip, 30.0, 34.0),
                        ("DNS", ScanInputMode::Dns, 66.0, 38.0),
                    ] {
                        let active = session.scan_mode == target_mode;
                        if button(
                            ui,
                            rect_at(origin, x, 58.0, w, 18.0),
                            label_txt,
                            if active { Color32::WHITE } else { TEXT },
                            !running,
                            active,
                            6.8,
                        )
                        .on_hover_text(match target_mode {
                            ScanInputMode::Ip => "IP / IP range / CIDR / comma-separated list",
                            ScanInputMode::Dns => "DNS mask + TLD / hostname prefix",
                        })
                        .clicked()
                        {
                            mode_clicked = Some(target_mode);
                        }
                    }
                    if let Some(target_mode) = mode_clicked {
                        if session.scan_mode != target_mode {
                            session.scan_mode = target_mode;
                            apply_selected_port_presets(session);
                        }
                    }
                    match session.scan_mode {
                        ScanInputMode::Ip => {
                            input_field_ui(
                                ui,
                                origin,
                                110.0,
                                58.0,
                                331.0,
                                18.0,
                                &mut session.ip_input,
                                7.8,
                                false,
                            )
                            .on_hover_text("IP, range, CIDR or comma-separated list (e.g. 1.2.3.4, 5.6.7.0/24)");
                        }
                        ScanInputMode::Dns => {
                            input_field_ui(
                                ui,
                                origin,
                                110.0,
                                58.0,
                                221.0,
                                18.0,
                                &mut session.dns_mask,
                                7.8,
                                false,
                            )
                            .on_hover_text("DNS mask or hostname prefix (e.g. [09][az], \\d\\l, scanme)");
                            input_field_ui(
                                ui,
                                origin,
                                337.0,
                                58.0,
                                104.0,
                                18.0,
                                &mut session.dns_tld,
                                7.8,
                                false,
                            )
                            .on_hover_text("TLD suffix (e.g. .mobi or .nmap.org)");
                        }
                    }

                    // Service presets: toggles merge their ports into PORTS.
                    let chip_rects = [
                        (30.0, 32.0),
                        (66.0, 52.0),
                        (122.0, 32.0),
                        (158.0, 32.0),
                        (194.0, 44.0),
                        (242.0, 40.0),
                        (286.0, 40.0),
                    ];
                    let mut toggled: Option<&'static str> = None;
                    for (preset, &(x, w)) in crate::ports::SERVICE_PRESETS
                        .iter()
                        .zip(chip_rects.iter())
                    {
                        let active = session.port_presets.iter().any(|p| p == preset.id);
                        if button(
                            ui,
                            rect_at(origin, x, 84.0, w, 16.0),
                            preset.label,
                            if active { Color32::WHITE } else { MUTED },
                            true,
                            active,
                            6.0,
                        )
                        .on_hover_text(format!(
                            "{} ports: {} (fills PORTS, multi-select)",
                            preset.label, preset.ports
                        ))
                        .clicked()
                        {
                            toggled = Some(preset.id);
                        }
                    }
                    if let Some(id) = toggled {
                        if id == "all" {
                            session.port_presets = vec!["all".to_string()];
                            apply_selected_port_presets(session);
                        } else {
                            session.port_presets.retain(|p| p != "all");
                            if let Some(pos) = session.port_presets.iter().position(|p| p == id) {
                                session.port_presets.remove(pos);
                            } else {
                                session.port_presets.push(id.to_string());
                            }
                            if !session.port_presets.is_empty() {
                                apply_selected_port_presets(session);
                            }
                        }
                    }

                    let tls_rect = rect_at(origin, 379.0, 84.0, 62.0, 16.0);
                    if button(
                        ui,
                        tls_rect,
                        if session.tls_verify { "TLS:ON" } else { "TLS:OFF" },
                        if session.tls_verify { GREEN } else { TEXT },
                        true,
                        session.tls_verify,
                        5.8,
                    )
                    .on_hover_text("Verify HTTPS certificates; off for self-signed scanner targets")
                    .clicked()
                    {
                        session.tls_verify = !session.tls_verify;
                    }

                    label(painter, origin, 30.0, 113.0, "PORTS");
                    let mut ports_changed = false;
                    {
                        let ports_field = match session.scan_mode {
                            ScanInputMode::Ip => &mut session.ports_ip,
                            ScanInputMode::Dns => &mut session.ports_dns,
                        };
                        let before = ports_field.clone();
                        let _ = input_field_ui(
                            ui,
                            origin,
                            62.0,
                            104.0,
                            220.0,
                            18.0,
                            ports_field,
                            7.5,
                            false,
                        )
                        .on_hover_text("Comma-separated TCP ports");
                        if *ports_field != before {
                            ports_changed = true;
                        }
                    }
                    if button(
                        ui,
                        rect_at(origin, 286.0, 105.0, 78.0, 16.0),
                        ":Default ports",
                        TEXT,
                        true,
                        false,
                        5.8,
                    )
                    .clicked()
                    {
                        match session.scan_mode {
                            ScanInputMode::Ip => session.ports_ip = crate::ports::DEFAULT_PORTS.to_string(),
                            ScanInputMode::Dns => session.ports_dns = crate::ports::DEFAULT_PORTS.to_string(),
                        }
                        session.port_presets = vec!["all".to_string()];
                    } else if ports_changed {
                        session.port_presets.clear();
                    }

                    label(painter, origin, 30.0, 137.0, "THREADS");
                    label(painter, origin, 200.0, 137.0, "TIMEOUT");
                    match session.scan_mode {
                        ScanInputMode::Ip => {
                            input_field_ui(ui, origin, 110.0, 128.0, 51.0, 18.0, &mut session.threads_ip, 8.0, false);
                            input_field_ui(ui, origin, 260.0, 128.0, 51.0, 18.0, &mut session.timeout_ip, 8.0, false);
                        }
                        ScanInputMode::Dns => {
                            input_field_ui(ui, origin, 110.0, 128.0, 51.0, 18.0, &mut session.threads_dns, 8.0, false);
                            input_field_ui(ui, origin, 260.0, 128.0, 51.0, 18.0, &mut session.timeout_dns, 8.0, false);
                        }
                    }
                    let start_rect = rect_at(origin, 190.0, 160.0, 75.0, 23.0);
                    let (text_color, label_txt) = if stopping {
                        (YELLOW, "Wait...")
                    } else if running {
                        (RED, "Stop")
                    } else {
                        (Color32::from_rgb(145, 145, 145), "Start")
                    };
                    if button(ui, start_rect, label_txt, text_color, true, false, 8.0).clicked() {
                        start_clicked = true;
                    }
                }
                if start_clicked {
                    if running {
                        self.state.stop_scan();
                    } else {
                        let _ = self.state.start_scan();
                    }
                }
            }
            2 => {
                let mut open_picker = false;
                let mut scan_clicked = false;
                {
                    let session = &mut self.state.session;
                    let _ = text(
                        painter,
                        origin.x + 30.0,
                        origin.y + 64.0,
                        Align2::LEFT_CENTER,
                        "One IP/range/CIDR/hostname per line.",
                        6.2,
                        YELLOW,
                    );
                    let import_rect = rect_at(origin, 178.0, 55.0, 92.0, 18.0);
                    if button(
                        ui,
                        import_rect,
                        "Import file",
                        if running { MUTED } else { GREEN },
                        !running,
                        false,
                        6.5,
                    )
                    .on_hover_text("Choose a .txt target list from the data directory")
                    .clicked()
                    {
                        open_picker = true;
                    }
                    let shown = if session.import_path.is_empty() {
                        "(no file selected)".to_string()
                    } else {
                        truncated(&session.import_path, 64)
                    };
                    let _ = text(
                        painter,
                        origin.x + 30.0,
                        origin.y + 82.0,
                        Align2::LEFT_CENTER,
                        shown,
                        7.5,
                        MUTED,
                    );
                    label(painter, origin, 54.0, 108.0, "PORTS");
                    input_field_ui(ui, origin, 110.0, 100.0, 221.0, 20.0, &mut session.ports_import, 8.0, false);
                    let restore_rect = rect_at(origin, 337.0, 102.0, 67.0, 16.0);
                    let _ = button(ui, restore_rect, ":Default ports", TEXT, true, false, 6.0);
                    if ui.interact(restore_rect, Id::new("restore_ports_import"), Sense::click()).clicked() {
                        session.ports_import = crate::ports::DEFAULT_PORTS.to_string();
                    }
                    label(painter, origin, 40.0, 138.0, "THREADS");
                    input_field_ui(ui, origin, 110.0, 130.0, 51.0, 20.0, &mut session.threads_import, 8.5, false);
                    label(painter, origin, 220.0, 138.0, "TIMEOUT");
                    input_field_ui(ui, origin, 280.0, 130.0, 51.0, 20.0, &mut session.timeout_import, 8.5, false);
                    let start_rect = rect_at(origin, 190.0, 160.0, 75.0, 23.0);
                    let (text_color, label_txt) = if stopping {
                        (YELLOW, "Wait...")
                    } else if running {
                        (RED, "Stop")
                    } else {
                        (Color32::from_rgb(145, 145, 145), "Start")
                    };
                    if button(ui, start_rect, label_txt, text_color, true, false, 8.0).clicked() {
                        scan_clicked = true;
                    }
                }
                if open_picker {
                    self.state.open_file_picker();
                }
                if scan_clicked {
                    if running {
                        self.state.stop_scan();
                    } else {
                        let _ = self.state.start_scan();
                    }
                }
            }
            3 => self.draw_track_settings(ui, origin),
            _ => {}
        }
        let _ = self.state.session.tab;
    }

    fn draw_track_settings(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let session = &mut self.state.session;

        input_field_ui(ui, origin, 30.0, 58.0, 211.0, 16.0, &mut session.tracker_server, 7.5, false)
            .on_hover_text("Tracker server");
        input_field_ui(ui, origin, 250.0, 58.0, 121.0, 16.0, &mut session.tracker_script, 7.5, false)
            .on_hover_text("Tracker script path");
        input_field_ui(ui, origin, 379.0, 58.0, 62.0, 16.0, &mut session.tracker_port, 7.5, false)
            .on_hover_text("Tracker port");
        input_field_ui(ui, origin, 30.0, 78.0, 341.0, 16.0, &mut session.personal_key, 7.5, true)
            .on_hover_text("Personal tracker key");
        let check_rect = rect_at(origin, 379.0, 78.0, 62.0, 16.0);
        let _ = button(ui, check_rect, "Check key", GREEN, true, false, 6.5)
            .on_hover_text("Validate the personal key format");
        input_field_ui(ui, origin, 30.0, 98.0, 341.0, 16.0, &mut session.proxy_ip, 7.5, false)
            .on_hover_text("Proxy IP");
        input_field_ui(ui, origin, 379.0, 98.0, 62.0, 16.0, &mut session.proxy_port, 7.5, false)
            .on_hover_text("Proxy port");

        let shuffle_clicked = checkbox_row(ui, origin.x + 30.0, origin.y + 122.0, session.shuffle, "Shuffle ip ranges", "shuffle")
            .on_hover_text("Randomize target order")
            .clicked();
        let _ = text(painter, origin.x + 250.0, origin.y + 127.0, Align2::LEFT_CENTER, "Ping timeout:", 7.0, TEXT);
        input_field_ui(ui, origin, 330.0, 119.0, 51.0, 16.0, &mut session.ping_timeout, 7.5, false)
            .on_hover_text("Ping timeout in seconds");
        let _ = text(painter, origin.x + 386.0, origin.y + 127.0, Align2::LEFT_CENTER, "sec", 7.0, MUTED);

        let ping_clicked = checkbox_row(ui, origin.x + 30.0, origin.y + 143.0, session.ping, "Ping hosts", "ping")
            .on_hover_text("Send ICMP probes before port scanning")
            .clicked();
        let _ = text(painter, origin.x + 250.0, origin.y + 148.0, Align2::LEFT_CENTER, "Thread delay:", 7.0, TEXT);
        input_field_ui(ui, origin, 330.0, 140.0, 51.0, 16.0, &mut session.thread_delay, 7.5, false)
            .on_hover_text("Delay between targets in milliseconds");
        let _ = text(painter, origin.x + 386.0, origin.y + 148.0, Align2::LEFT_CENTER, "ms", 7.0, MUTED);

        let tracker_clicked = checkbox_row(
            ui,
            origin.x + 30.0,
            origin.y + 163.0,
            session.tracker_enabled,
            "Send results to public NescaDatabase",
            "tracker",
        )
        .on_hover_text("Upload scan summary after completion")
        .clicked();
        let geo_clicked = checkbox_row(ui, origin.x + 250.0, origin.y + 163.0, session.geo_lookup, "Geo lookup", "geo")
            .on_hover_text("Resolve IP geolocation")
            .clicked();
        if shuffle_clicked {
            session.shuffle = !session.shuffle;
        }
        if ping_clicked {
            session.ping = !session.ping;
        }
        if tracker_clicked {
            session.tracker_enabled = !session.tracker_enabled;
        }
        if geo_clicked {
            session.geo_lookup = !session.geo_lookup;
        }
        let _ = text(painter, origin.x + 30.0, origin.y + 190.0, Align2::LEFT_CENTER, "GEO API", 7.0, MUTED);
        input_field_ui(ui, origin, 80.0, 182.0, 361.0, 16.0, &mut session.geo_api_base, 7.5, false)
            .on_hover_text("Geo lookup API base URL");
        let _ = session;

        if ui
            .interact(check_rect, Id::new("check_key_btn"), Sense::click())
            .clicked()
        {
            self.state.check_key();
        }
    }

    fn draw_stats(&self, ui: &egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let stats = &self.state.stats;
        let x_label = origin.x + 28.0;
        let x_val = origin.x + 124.0;
        let mut y = origin.y + 238.0;
        let remaining = stats.total_targets.saturating_sub(stats.processed_targets);
        let brute_mode = if self
            .state
            .ssh_service_window
            .as_ref()
            .is_some_and(|v| v.busy)
        {
            "manual (running)"
        } else {
            "manual only"
        };
        let rows: Vec<(String, String)> = vec![
            (
                "Current IP:".to_string(),
                truncated(
                    if stats.current_ip.is_empty() {
                        &self.state.session.ip_input
                    } else {
                        &stats.current_ip
                    },
                    18,
                ),
            ),
            ("IPs left:".to_string(), remaining.to_string()),
            (
                "Threads:".to_string(),
                format!("{}/{}", stats.running_threads, stats.max_threads),
            ),
            ("Brute force:".to_string(), brute_mode.to_string()),
            (
                "Targets:".to_string(),
                format!(
                    "{} ({:.1}%)",
                    stats.processed_targets,
                    stats.progress_percent()
                ),
            ),
            (
                "IP/s:".to_string(),
                format!(
                    "{:.0}/s ({})",
                    stats.ips_per_sec,
                    stats
                        .eta_seconds()
                        .map(|s| format!("{:.1}m", s / 60.0))
                        .unwrap_or_else(|| "--".to_string())
                ),
            ),
            (
                "Saved/Parsed:".to_string(),
                format!("{}/{}", stats.saved, stats.found),
            ),
            ("Offline:".to_string(), stats.offline.to_string()),
            (
                "Alive:".to_string(),
                format!("{}  Cam:{} BA:{}", stats.alive, stats.cameras, stats.basic_auth),
            ),
        ];
        // Subtle cyberpunk arc gauge behind the numbers.
        let gauge_center = Pos2::new(origin.x + 112.0, origin.y + 470.0);
        for (idx, color) in [
            (0, Color32::from_rgb(40, 40, 40)),
            (1, Color32::from_rgba_unmultiplied(82, 180, 229, 90)),
        ] {
            let radius = 90.0 - idx as f32 * 8.0;
            painter.circle_stroke(
                gauge_center,
                radius,
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(82, 180, 229, 40 + color.a())),
            );
        }
        for (label, value) in rows {
            let _ = text(painter, x_label, y, Align2::LEFT_CENTER, label, 8.5, TEXT);
            let _ = text(painter, x_val, y, Align2::LEFT_CENTER, value, 8.5, TEXT);
            y += 20.0;
        }
    }

    fn draw_visualizer(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        // Mode buttons.
        let modes = [
            (VisualMode::Me2, ":ME2", 220.0, "ME2 live activity graph"),
            (VisualMode::Qos, ":QoS", 265.0, "QoS signal bars"),
            (VisualMode::Voice, ":Voice", 310.0, "Voice multi-line graph"),
            (VisualMode::Pie, ":Pie", 355.0, "Pie statistics"),
        ];
        let mut clicked_mode = None;
        for (mode, label, x, tip) in modes {
            let rect = rect_at(origin, x, 250.0, 43.0, 12.0);
            let active = self.state.visual_mode == mode;
            if button(ui, rect, label, if active { Color32::WHITE } else { MUTED }, true, active, 6.0)
                .on_hover_text(tip)
                .clicked()
            {
                clicked_mode = Some(mode);
            }
        }
        let map_rect = rect_at(origin, 400.0, 250.0, 43.0, 12.0);
        if button(
            ui,
            map_rect,
            ":Map",
            if self.state.map_window { GREEN } else { MUTED },
            true,
            self.state.map_window,
            6.0,
        )
        .on_hover_text("World map of service frequency by country")
        .clicked()
        {
            self.state.open_map();
        }
        let net_rect = rect_at(origin, 445.0, 250.0, 43.0, 12.0);
        if button(
            ui,
            net_rect,
            ":Net",
            if self.state.net_window { GREEN } else { MUTED },
            true,
            self.state.net_window,
            6.0,
        )
        .on_hover_text("Live spiderweb topology map of the scanned internet")
        .clicked()
        {
            self.state.toggle_net_window();
        }
        if let Some(mode) = clicked_mode {
            self.state.toggle_visual_mode(mode);
        }

        let graph_rect = rect_at(origin, 220.0, 265.0, 270.0, 100.0);
        painter.rect_filled(graph_rect, CornerRadius::ZERO, PANEL_BG);
        painter.rect_stroke(
            graph_rect,
            CornerRadius::ZERO,
            Stroke::new(1.0_f32, Color32::WHITE),
            StrokeKind::Inside,
        );
        // Grid.
        let grid_painter = clip_painter(ui, graph_rect);
        for i in 1..10 {
            let x = graph_rect.min.x + i as f32 * graph_rect.width() / 10.0;
            grid_painter.line_segment(
                [Pos2::new(x, graph_rect.min.y), Pos2::new(x, graph_rect.max.y)],
                Stroke::new(0.4_f32, Color32::from_rgb(32, 32, 32)),
            );
        }
        for i in 1..5 {
            let y = graph_rect.min.y + i as f32 * graph_rect.height() / 5.0;
            grid_painter.line_segment(
                [Pos2::new(graph_rect.min.x, y), Pos2::new(graph_rect.max.x, y)],
                Stroke::new(0.4_f32, Color32::from_rgb(32, 32, 32)),
            );
        }
        match self.state.visual_mode {
            VisualMode::Me2 => draw_me2_graph(&grid_painter, graph_rect, &self.state.history),
            VisualMode::Qos => draw_qos_graph(&grid_painter, graph_rect, &self.state.history),
            VisualMode::Voice => draw_voice_graph(&grid_painter, graph_rect, &self.state.history),
            VisualMode::Pie => draw_pie_graph(&grid_painter, graph_rect, &self.state.stats),
        }

        // Legend with live counts.
        let stats = &self.state.stats;
        let items: [(&str, Color32, u64); 8] = [
            ("Cameras", category_color(Category::Camera), stats.cameras),
            ("Basic Auth", category_color(Category::BasicAuth), stats.basic_auth),
            ("Other", category_color(Category::Other), stats.other),
            ("Overloads", SKY, stats.overloads),
            ("SSH", category_color(Category::Ssh), stats.ssh),
            ("Telnet", category_color(Category::Telnet), stats.telnet),
            ("FTP", category_color(Category::Ftp), stats.ftp),
            ("Alive", Color32::WHITE, stats.alive),
        ];
        for (idx, (label, color, count)) in items.iter().enumerate() {
            let col = idx % 2;
            let row = idx / 2;
            let x = origin.x + if col == 0 { 230.0 } else { 362.0 };
            let y = origin.y + 375.0 + row as f32 * 15.0;
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(x, y - 3.0), Vec2::new(8.0, 6.0)),
                CornerRadius::ZERO,
                *color,
            );
            let _ = text(
                painter,
                x + 12.0,
                y,
                Align2::LEFT_CENTER,
                format!("{label} ({count})"),
                7.5,
                Color32::from_rgb(200, 200, 200),
            );
        }
    }

    fn draw_log_panel(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let rect = rect_at(origin, 20.0, 445.0, 453.0, 326.0);
        painter.rect_filled(rect, CornerRadius::ZERO, PANEL_BG);
        painter.rect_stroke(
            rect,
            CornerRadius::ZERO,
            Stroke::new(1.0_f32, Color32::WHITE),
            StrokeKind::Inside,
        );
        let mut open_record: Option<FoundRecord> = None;
        if self.state.show_brute_table {
            let p = clip_painter(ui, rect);
            let line_h = 12.5;
            let header_y = rect.min.y + 9.0;
            let _ = text(&p, rect.min.x + 8.0, header_y, Align2::LEFT_CENTER, "TARGET", 7.0, MUTED);
            let _ = text(&p, rect.min.x + 165.0, header_y, Align2::LEFT_CENTER, "LOGIN:PASS", 7.0, MUTED);
            let _ = text(&p, rect.min.x + 340.0, header_y, Align2::LEFT_CENTER, "STATUS", 7.0, MUTED);
            let rows = ((rect.height() - 22.0) / line_h).floor() as usize;
            let start = self.state.brute_rows.len().saturating_sub(rows);
            for (i, row) in self.state.brute_rows[start..].iter().enumerate() {
                let y = rect.min.y + 20.0 + i as f32 * line_h;
                let color = if row.result.contains("OK") { GREEN } else { RED };
                let _ = text(&p, rect.min.x + 8.0, y, Align2::LEFT_CENTER, truncated(&format!("{}:{}", row.target, row.port), 27), 7.5, TEXT);
                let _ = text(&p, rect.min.x + 165.0, y, Align2::LEFT_CENTER, truncated(&row.credentials, 30), 7.5, TEXT);
                let _ = text(&p, rect.min.x + 340.0, y, Align2::LEFT_CENTER, truncated(&row.result, 12), 7.5, color);
            }
        } else {
            let p = clip_painter(ui, rect);
            let line_h = 12.5;
            let rows = ((rect.height() - 10.0) / line_h).floor() as usize;
            let start = self.state.logs.len().saturating_sub(rows);
            let mut open_rects: Vec<(Rect, FoundRecord)> = Vec::new();
            for (i, line) in self.state.logs[start..].iter().enumerate() {
                let y = rect.min.y + 7.0 + i as f32 * line_h;
                let text_line = format_log_line(line);
                let color = log_color(line);
                let rect_line = Rect::from_min_size(
                    Pos2::new(rect.min.x + 3.0, y - 6.0),
                    Vec2::new(rect.width() - 6.0, line_h),
                );
                if line.record.is_some() {
                    p.rect_filled(
                        rect_line,
                        CornerRadius::ZERO,
                        Color32::from_rgba_unmultiplied(255, 255, 255, 8),
                    );
                }
                let _ = text(&p, rect.min.x + 7.0, y, Align2::LEFT_CENTER, text_line, 7.5, color);
                if let Some(record) = &line.record {
                    open_rects.push((rect_line, record.clone()));
                }
            }
            if self.state.logs.is_empty() {
                let _ = text(&p, rect.min.x + 8.0, rect.min.y + 16.0, Align2::LEFT_CENTER, "Log is empty.", 8.0, MUTED);
            }
            // Handle clicks on clickable finding lines.
            let pointer = ui.ctx().input(|i| i.pointer.interact_pos().filter(|_| i.pointer.primary_clicked()));
            if let Some(pos) = pointer {
                if rect.contains(pos) {
                    if let Some((_, rec)) = open_rects.iter().rev().find(|(r, _)| r.contains(pos)) {
                        open_record = Some(rec.clone());
                    }
                }
            }
        }
        // Clear button.
        let clear_rect = rect_at(origin, 475.0, 445.0, 16.0, 21.0);
        if button(ui, clear_rect, "X", TEXT, true, false, 8.0)
            .on_hover_text("Clear logs")
            .clicked()
        {
            self.state.clear_logs();
            self.state.brute_rows.clear();
        }
        // Switcher button.
        let switch_rect = rect_at(origin, 475.0, 467.0, 16.0, 21.0);
        let switch_label = if self.state.show_brute_table { ">" } else { "<" };
        if button(ui, switch_rect, switch_label, TEXT, true, false, 9.0)
            .on_hover_text("Brute activity")
            .clicked()
        {
            self.state.toggle_data_fields();
        }
        if let Some(record) = open_record {
            self.state.open_record(&record);
        }
    }

    fn draw_bottom_bar(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let path = self.state.current_dir_display();
        let dir_rect = rect_at(origin, 20.0, 777.0, 351.0, 14.0);
        let dir_resp = ui.interact(dir_rect, Id::new("dir_path"), Sense::click());
        let _ = text(
            painter,
            dir_rect.min.x + 2.0,
            dir_rect.center().y,
            Align2::LEFT_CENTER,
            truncated(&path, 58),
            7.0,
            TEXT,
        );
        if dir_resp.clicked() {
            ui.ctx().copy_text(path.clone());
            self.state.log(LogLevel::Notify, format!("Path copied: {path}"));
        }
        let dir_resp = dir_resp.on_hover_text("Click to copy working directory");

        let status_text = format!("Status: {}", self.state.status_text());
        let _ = text(
            painter,
            origin.x + 20.0,
            origin.y + 792.0,
            Align2::LEFT_CENTER,
            status_text,
            7.5,
            if self.state.status == ScanStatus::Stopping { YELLOW } else { TEXT },
        );
        let activity_text = format!("Activity: {}b", self.state.stats.activity);
        let _ = text(
            painter,
            origin.x + 190.0,
            origin.y + 792.0,
            Align2::LEFT_CENTER,
            activity_text,
            7.5,
            TEXT,
        );
        let _ = text(
            painter,
            origin.x + 300.0,
            origin.y + 792.0,
            Align2::LEFT_CENTER,
            format!("v3-{}", self.state.version),
            7.0,
            MUTED,
        );
        // Activity grid bottom-right.
        let grid_rect = rect_at(origin, 373.0, 780.0, 100.0, 16.0);
        painter.rect_filled(grid_rect, CornerRadius::ZERO, PANEL_BG);
        painter.rect_stroke(
            grid_rect,
            CornerRadius::ZERO,
            Stroke::new(1.0_f32, Color32::WHITE),
            StrokeKind::Inside,
        );
        let cells = 20;
        let cell_w = grid_rect.width() / cells as f32;
        let running = self.state.stats.running_threads;
        let max_threads = self.state.stats.max_threads.max(1);
        let active_cells = ((running as f32 / max_threads as f32) * cells as f32).round() as usize;
        let brute_cells = if self.state.stats.bruting_threads > 0 { 2 } else { 0 };
        for i in 0..cells {
            let cell = Rect::from_min_size(
                Pos2::new(grid_rect.min.x + i as f32 * cell_w + 1.0, grid_rect.min.y + 2.0),
                Vec2::new((cell_w - 1.5).max(1.0), grid_rect.height() - 4.0),
            );
            let color = if i < active_cells {
                SKY
            } else if i < active_cells + brute_cells {
                ORANGE
            } else {
                Color32::from_rgb(35, 35, 35)
            };
            painter.rect_filled(cell, CornerRadius::ZERO, color);
        }
        let _ = dir_resp;
    }

    fn draw_job_overlay(&mut self, ui: &mut egui::Ui, origin: Pos2) -> Option<FoundRecord> {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let _rect = paint_overlay_backdrop(ui, origin);
        let _ = text(painter, origin.x + 16.0, origin.y + 70.0, Align2::LEFT_CENTER, "JOBS :: IP RANGE DISTRIBUTION", 8.5, TEXT);
        let close_rect = rect_at(origin, 480.0, 64.0, 14.0, 14.0);
        if button(ui, close_rect, "X", TEXT, true, false, 7.0).clicked() {
            self.state.toggle_job_window();
        }

        // Progress visual.
        let bar = rect_at(origin, 12.0, 86.0, 476.0, 36.0);
        painter.rect_filled(bar, CornerRadius::ZERO, Color32::from_rgb(20, 20, 20));
        painter.rect_stroke(bar, CornerRadius::ZERO, Stroke::new(1.0_f32, Color32::from_rgb(120, 120, 120)), StrokeKind::Inside);
        let total = self.state.stats.total_targets.max(1);
        let mut cumulative = 0u64;
        for job in &self.state.jobs {
            let segment_start = cumulative as f32 / total as f32;
            let segment_end = (cumulative + job.count).min(total) as f32 / total as f32;
            cumulative += job.count;
            let x0 = bar.min.x + segment_start * bar.width();
            let x1 = bar.min.x + segment_end * bar.width();
            let color = match job.status.as_str() {
                "DONE" => GREEN,
                "ACTIVE" => SKY,
                _ => Color32::from_rgb(70, 70, 70),
            };
            if x1 > x0 {
                painter.rect_filled(
                    Rect::from_min_max(Pos2::new(x0, bar.min.y + 2.0), Pos2::new(x1, bar.max.y - 2.0)),
                    CornerRadius::ZERO,
                    color,
                );
            }
        }
        let _ = text(
            painter,
            bar.min.x + 4.0,
            bar.center().y,
            Align2::LEFT_CENTER,
            format!(
                "{}/{} targets ({:.1}%)",
                self.state.stats.processed_targets,
                self.state.stats.total_targets,
                self.state.stats.progress_percent()
            ),
            7.5,
            Color32::BLACK,
        );

        // Contracts table.
        let contracts_rect = rect_at(origin, 12.0, 132.0, 476.0, 280.0);
        Self::draw_table(
            ui,
            contracts_rect,
            &["#", "START", "END", "COUNT", "STATUS"],
            &[30.0, 165.0, 300.0, 390.0, 440.0],
            &self
                .state
                .jobs
                .iter()
                .map(|j| {
                    vec![
                        j.index.to_string(),
                        truncated(&j.start_ip, 34),
                        truncated(&j.end_ip, 34),
                        j.count.to_string(),
                        j.status.clone(),
                    ]
                })
                .collect::<Vec<_>>(),
            &mut self.job_scroll,
            None,
            false,
        );

        // Findings table (clickable camera/ssh/telnet rows).
        let wanted_rect = rect_at(origin, 12.0, 420.0, 476.0, 342.0);
        let mut open_record = None;
        let rows: Vec<Vec<String>> = self
            .state
            .found
            .iter()
            .map(|r| {
                vec![
                    format!("{}", r.category.label()),
                    format!("{}:{}", r.target, r.port),
                    if r.country_code.is_empty() {
                        "-".to_string()
                    } else {
                        format!("{} {}", r.country_code, r.country_name)
                    },
                    r.creds().unwrap_or_else(|| "-".to_string()),
                ]
            })
            .collect();
        let clicked = Self::draw_table(
            ui,
            wanted_rect,
            &["SERVICE", "TARGET", "COUNTRY", "CREDENTIALS"],
            &[8.0, 100.0, 250.0, 360.0],
            &rows,
            &mut self.job_scroll,
            Some(("FINDINGS", 8.0)),
            true,
        );
        if let Some(row_idx) = clicked {
            if let Some(record) = self.state.found.get(row_idx) {
                if matches!(record.category, Category::Camera | Category::Ssh | Category::Telnet | Category::Ftp) {
                    open_record = Some(record.clone());
                }
            }
        }
        open_record
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_table(
        ui: &egui::Ui,
        rect: Rect,
        headers: &[&str],
        columns: &[f32],
        rows: &[Vec<String>],
        scroll: &mut usize,
        title: Option<(&str, f32)>,
        clickable: bool,
    ) -> Option<usize> {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        painter.rect_filled(rect, CornerRadius::ZERO, PANEL_BG);
        painter.rect_stroke(
            rect,
            CornerRadius::ZERO,
            Stroke::new(1.0_f32, Color32::WHITE),
            StrokeKind::Inside,
        );
        let p = clip_painter(ui, rect);
        let line_h = 13.5;
        let mut y = rect.min.y + 10.0;
        if let Some((title_text, x)) = title {
            let _ = text(&p, rect.min.x + x, y, Align2::LEFT_CENTER, title_text, 8.0, YELLOW);
            y += 16.0;
        }
        for (idx, header) in headers.iter().enumerate() {
            let _ = text(&p, rect.min.x + columns[idx], y, Align2::LEFT_CENTER, *header, 7.0, MUTED);
        }
        let list_top = y + 10.0;
        painter.line_segment(
            [Pos2::new(rect.min.x + 4.0, list_top - 4.0), Pos2::new(rect.max.x - 4.0, list_top - 4.0)],
            Stroke::new(0.5_f32, Color32::from_rgb(80, 80, 80)),
        );
        let visible_rows = ((rect.max.y - list_top - 4.0) / line_h).floor().max(0.0) as usize;
        // Mouse wheel scrolling.
        if ui.rect_contains_pointer(rect) {
            let delta = ui.ctx().input(|i| i.smooth_scroll_delta.y);
            if delta > 0.0 && *scroll > 0 {
                *scroll = scroll.saturating_sub(1);
            } else if delta < 0.0 && *scroll + 1 < rows.len() {
                *scroll += 1;
            }
        }
        *scroll = (*scroll).min(rows.len().saturating_sub(visible_rows));
        let mut clicked_row = None;
        let pointer_click = ui.ctx().input(|i| i.pointer.interact_pos().filter(|_| i.pointer.primary_clicked()));
        for (i, row) in rows.iter().skip(*scroll).take(visible_rows).enumerate() {
            let y = list_top + i as f32 * line_h + line_h / 2.0;
            let row_rect = Rect::from_min_size(
                Pos2::new(rect.min.x + 2.0, y - line_h / 2.0),
                Vec2::new(rect.width() - 4.0, line_h),
            );
            if clickable && ui.rect_contains_pointer(rect) && ui.rect_contains_pointer(row_rect) {
                painter.rect_filled(
                    row_rect,
                    CornerRadius::ZERO,
                    Color32::from_rgba_unmultiplied(255, 255, 255, 10),
                );
            }
            for (c, value) in row.iter().enumerate() {
                if c < columns.len() {
                    let color = if c == row.len().saturating_sub(1) && clickable && matches!(value.as_str(), "OK" | "FAIL") {
                        if value == "OK" { GREEN } else { RED }
                    } else {
                        TEXT
                    };
                    let max_chars = (((columns.get(c + 1).copied().unwrap_or(rect.width() - columns[c]) - columns[c]) / 4.6) as usize).max(6);
                    let _ = text(&p, rect.min.x + columns[c], y, Align2::LEFT_CENTER, truncated(value, max_chars), 7.5, color);
                }
            }
            if clickable {
                if let Some(pos) = pointer_click {
                    if row_rect.contains(pos) {
                        clicked_row = Some(*scroll + i);
                    }
                }
            }
        }
        if rows.is_empty() {
            let _ = text(&p, rect.min.x + 8.0, list_top + 8.0, Align2::LEFT_CENTER, "No rows.", 7.5, MUTED);
        }
        // Scroll indicator.
        if rows.len() > visible_rows && visible_rows > 0 {
            let frac = *scroll as f32 / rows.len().max(1) as f32;
            let bar_h = (visible_rows as f32 / rows.len() as f32 * (rect.height() - 24.0)).max(8.0);
            let y = list_top + frac * (rect.height() - 24.0 - bar_h);
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(rect.max.x - 5.0, y), Vec2::new(3.0, bar_h)),
                CornerRadius::ZERO,
                Color32::from_rgb(120, 120, 120),
            );
        }
        clicked_row
    }

    fn draw_map_overlay(&mut self, ui: &mut egui::Ui, origin: Pos2) -> Option<FoundRecord> {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let _rect = paint_overlay_backdrop(ui, origin);
        let _ = text(
            painter,
            origin.x + 16.0,
            origin.y + 68.0,
            Align2::LEFT_CENTER,
            "MAP :: SERVICE FREQUENCY BY COUNTRY",
            8.5,
            TEXT,
        );
        let close_rect = rect_at(origin, 480.0, 62.0, 14.0, 14.0);
        if button(ui, close_rect, "X", TEXT, true, false, 7.0).clicked() {
            self.state.open_map();
        }
        let map_rect = rect_at(origin, 12.0, 98.0, 476.0, 284.0);
        let mut map_zoom = self.map_zoom;
        let mut map_pan = self.map_pan;
        let can_clear = !self.state.is_running() && !self.state.found.is_empty();
        let clear_rect = rect_at(origin, 330.0, 60.0, 50.0, 16.0);
        if button(
            ui,
            clear_rect,
            "Clear",
            if can_clear { YELLOW } else { MUTED },
            can_clear,
            false,
            6.2,
        )
        .on_hover_text("Clear accumulated findings, stats, logs and map filters")
        .clicked()
        {
            self.state.clear_results();
            self.map_scroll = 0;
            map_zoom = 1.0;
            map_pan = egui::Vec2::ZERO;
            self.net_graph = None;
            self.net_signature = (usize::MAX, 0, 0, 0, 0);
            self.net_zoom = 1.0;
            self.net_pan = egui::Vec2::ZERO;
            self.net_selected = None;
        }
        if button(
            ui,
            rect_at(origin, 384.0, 60.0, 16.0, 16.0),
            "-",
            TEXT,
            true,
            false,
            8.0,
        )
        .on_hover_text("Zoom map out (wheel / Ctrl+-)")
        .clicked()
        {
            apply_map_zoom(&mut map_zoom, &mut map_pan, map_rect, map_rect.center(), 1.0 / 1.25);
        }
        if button(
            ui,
            rect_at(origin, 402.0, 60.0, 16.0, 16.0),
            "+",
            TEXT,
            true,
            false,
            8.0,
        )
        .on_hover_text("Zoom map in (wheel / Ctrl++)")
        .clicked()
        {
            apply_map_zoom(&mut map_zoom, &mut map_pan, map_rect, map_rect.center(), 1.25);
        }
        if button(
            ui,
            rect_at(origin, 420.0, 60.0, 46.0, 16.0),
            "Fit",
            TEXT,
            true,
            false,
            6.2,
        )
        .on_hover_text("Reset map zoom and pan")
        .clicked()
        {
            map_zoom = 1.0;
            map_pan = egui::Vec2::ZERO;
        }
        let ctrl = ui.ctx().input(|i| i.modifiers.ctrl || i.modifiers.command);
        let (key_in, key_out, key_reset) = ui.ctx().input(|i| {
            if ctrl {
                (
                    i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals),
                    i.key_pressed(egui::Key::Minus),
                    i.key_pressed(egui::Key::Num0),
                )
            } else {
                (false, false, false)
            }
        });
        if key_in {
            apply_map_zoom(&mut map_zoom, &mut map_pan, map_rect, map_rect.center(), 1.25);
        } else if key_out {
            apply_map_zoom(&mut map_zoom, &mut map_pan, map_rect, map_rect.center(), 1.0 / 1.25);
        } else if key_reset {
            map_zoom = 1.0;
            map_pan = egui::Vec2::ZERO;
        }

        // Service selector buttons.
        let mut new_service = None;
        for (i, service) in MapService::ALL.iter().enumerate() {
            let x = 10.0 + i as f32 * 69.0;
            let btn = rect_at(origin, x, 78.0, 67.0, 14.0);
            let active = self.state.map_service == *service;
            if button(
                ui,
                btn,
                service.label(),
                if active { Color32::WHITE } else { MUTED },
                true,
                active,
                6.5,
            )
            .clicked()
            {
                new_service = Some(*service);
            }
        }
        if let Some(service) = new_service {
            self.state.select_map_service(service);
        }

        let counts_map = analytics::country_count_map(&self.state.found, self.state.map_service);
        let counts_sorted = analytics::country_counts(&self.state.found, self.state.map_service);
        let max_count = counts_sorted.iter().map(|c| c.count).max().unwrap_or(0).max(1);
        let mut click_country: Option<Option<String>> = None;
        draw_world_map(
            ui,
            map_rect,
            &counts_map,
            max_count,
            self.state.map_selected_country.as_deref(),
            &mut click_country,
            &mut map_zoom,
            &mut map_pan,
        );
        self.map_zoom = map_zoom;
        self.map_pan = map_pan;
        if let Some(sel) = click_country {
            self.state.select_map_country(sel);
        }
        let selected_name = self
            .state
            .map_selected_country
            .as_deref()
            .and_then(|code| {
                counts_sorted
                    .iter()
                    .find(|c| c.code.eq_ignore_ascii_case(code))
                    .map(|c| format!("{} ({})", c.name, c.count))
            })
            .unwrap_or_else(|| "All countries".to_string());
        let _ = text(
            painter,
            origin.x + 14.0,
            origin.y + 392.0,
            Align2::LEFT_CENTER,
            format!(
                "Service: {} | Selected: {} | drag=pan wheel=zoom Ctrl+/- | click country",
                self.state.map_service.label(),
                truncated(&selected_name, 30)
            ),
            7.0,
            MUTED,
        );

        // Country frequency table (left) and findings (right).
        let countries_rect = rect_at(origin, 12.0, 404.0, 190.0, 358.0);
        let rows: Vec<Vec<String>> = counts_sorted
            .iter()
            .map(|c| vec![truncated(&c.name, 16), c.count.to_string()])
            .collect();
        let clicked_country = Self::draw_table(
            ui,
            countries_rect,
            &["COUNTRY", "N"],
            &[8.0, 160.0],
            &rows,
            &mut self.map_scroll,
            Some(("COUNTRIES", 8.0)),
            true,
        );
        if ui.rect_contains_pointer(countries_rect) {
            // handled by scroll in draw_table
        }
        if let Some(idx) = clicked_country {
            if let Some(c) = counts_sorted.get(idx) {
                let same = self
                    .state
                    .map_selected_country
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&c.code));
                if same {
                    self.state.select_map_country(None);
                } else {
                    self.state.select_map_country(Some(c.code.clone()));
                }
            }
        }

        let details: Vec<FoundRecord> = analytics::filter_records(
            &self.state.found,
            self.state.map_service,
            self.state.map_selected_country.as_deref(),
        )
        .into_iter()
        .cloned()
        .collect();
        let details_rect = rect_at(origin, 206.0, 404.0, 282.0, 358.0);
        let detail_rows: Vec<Vec<String>> = details
            .iter()
            .map(|r| {
                vec![
                    format!("{}", r.category.label()),
                    format!("{}:{}", r.target, r.port),
                    r.country_code.clone(),
                    r.creds().unwrap_or_else(|| "-".to_string()),
                ]
            })
            .collect();
        let clicked_detail = Self::draw_table(
            ui,
            details_rect,
            &["SERVICE", "TARGET", "CC", "CREDS"],
            &[8.0, 68.0, 166.0, 196.0],
            &detail_rows,
            &mut self.map_scroll,
            Some(("FINDINGS", 8.0)),
            true,
        );
        let mut open = None;
        if let Some(idx) = clicked_detail {
            if let Some(record) = details.get(idx) {
                if matches!(record.category, Category::Camera | Category::Ssh | Category::Telnet | Category::Ftp) {
                    open = Some(record.clone());
                }
            }
        }
        open
    }

    fn draw_camera_window(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        self.ensure_frame_texture(ui.ctx());
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let _ = paint_overlay_backdrop(ui, origin);
        let rect = rect_at(origin, 28.0, 70.0, 444.0, 660.0);
        paint_gradient(painter, rect, Color32::from_rgb(16, 16, 16), Color32::BLACK, 20);
        painter.rect_stroke(
            rect,
            CornerRadius::ZERO,
            Stroke::new(1.0_f32, Color32::from_rgb(120, 120, 120)),
            StrokeKind::Inside,
        );
        let (mut play, mut stop, mut copy, mut close, mut clicked_candidate) =
            (false, false, false, false, None::<String>);
        {
            let Some(view) = &mut self.state.camera_window else {
                return;
            };
            let host = crate::ip::bracket_host(&view.record.target);
            let _ = text(
                painter,
                origin.x + 40.0,
                origin.y + 86.0,
                Align2::LEFT_CENTER,
                format!("CAMERA STREAM :: {host}:{}", view.record.port),
                8.5,
                TEXT,
            );
            let _ = text(
                painter,
                origin.x + 40.0,
                origin.y + 103.0,
                Align2::LEFT_CENTER,
                truncated(
                    &format!(
                        "Vendor/title: {} | Country: {} ({}) | Credentials: {}",
                        if view.record.title.is_empty() { "unknown" } else { &view.record.title },
                        view.record.country_name,
                        view.record.country_code,
                        view.record.creds().unwrap_or_else(|| "none".to_string())
                    ),
                    92,
                ),
                7.5,
                TEXT,
            );
            if button(ui, rect_at(origin, 462.0, 78.0, 14.0, 14.0), "X", TEXT, true, false, 7.0).clicked() {
                close = true;
            }
            // Video canvas.
            let video_rect = rect_at(origin, 40.0, 116.0, 420.0, 236.0);
            painter.rect_filled(video_rect, CornerRadius::ZERO, Color32::BLACK);
            painter.rect_stroke(video_rect, CornerRadius::ZERO, Stroke::new(1.0_f32, Color32::WHITE), StrokeKind::Inside);
            if let Some(texture) = &self.frame_texture {
                let size = texture.size_vec2();
                let scale = (video_rect.width() / size.x).min(video_rect.height() / size.y);
                let dest = Rect::from_center_size(video_rect.center(), size * scale);
                painter.image(
                    texture.id(),
                    dest,
                    Rect::from_min_max(Pos2::new(0.0, 0.0), Pos2::new(1.0, 1.0)),
                    Color32::WHITE,
                );
            } else {
                let msg = if let Some(err) = &self.state.player_error {
                    format!("NO SIGNAL :: {err}")
                } else if self.state.player.is_some() {
                    "CONNECTING STREAM...".to_string()
                } else {
                    "NO SIGNAL".to_string()
                };
                let _ = text(painter, video_rect.center().x, video_rect.center().y, Align2::CENTER_CENTER, truncated(&msg, 54), 9.0, Color32::from_rgb(150, 150, 150));
                if let Some(err) = &self.state.player_error {
                    ui.interact(video_rect, Id::new("camera_video_canvas"), Sense::hover())
                        .on_hover_text(err.clone());
                }
            }
            // Controls.
            if button(ui, rect_at(origin, 40.0, 358.0, 86.0, 20.0), "Play stream", GREEN, true, self.state.player.is_some(), 7.5).clicked() {
                play = true;
            }
            if button(ui, rect_at(origin, 130.0, 358.0, 62.0, 20.0), "Stop", TEXT, true, false, 7.5).clicked() {
                stop = true;
            }
            if button(ui, rect_at(origin, 196.0, 358.0, 94.0, 20.0), "Copy URL", TEXT, true, false, 7.5).clicked() {
                copy = true;
            }
            if button(ui, rect_at(origin, 294.0, 358.0, 120.0, 20.0), "Open external", TEXT, true, false, 7.5)
                .on_hover_text("Open selected stream URL; a still-image candidate opens the camera web page")
                .clicked()
            {
                if let Some(url) = &view.selected_stream {
                    let target = if is_still_image_url(url) {
                        view.record.url.as_deref().unwrap_or(url.as_str())
                    } else {
                        url.as_str()
                    };
                    open_external_url(target);
                    ui.ctx().copy_text(target.to_string());
                    view.message = Some(format!("URL copied / opening externally: {target}"));
                }
            }
            if view.probing {
                let _ = text(painter, origin.x + 340.0, origin.y + 368.0, Align2::LEFT_CENTER, "probing streams...", 7.0, YELLOW);
            }
            if let Some(msg) = &view.message {
                let msg_rect = text(painter, origin.x + 40.0, origin.y + 388.0, Align2::LEFT_CENTER, truncated(msg, 80), 7.0, YELLOW);
                ui.interact(msg_rect.expand(6.0), Id::new("camera_message"), Sense::hover())
                    .on_hover_text(msg.as_str());
            }
            if let Some(url) = &view.selected_stream {
                let url_rect = text(painter, origin.x + 40.0, origin.y + 401.0, Align2::LEFT_CENTER, truncated(&format!("Selected: {url}"), 86), 7.0, SKY);
                ui.interact(url_rect.expand(6.0), Id::new("camera_selected_url"), Sense::hover())
                    .on_hover_text(url.as_str());
            }
            // Candidate list.
            let list_rect = rect_at(origin, 40.0, 410.0, 420.0, 308.0);
            painter.rect_filled(list_rect, CornerRadius::ZERO, PANEL_BG);
            painter.rect_stroke(list_rect, CornerRadius::ZERO, Stroke::new(1.0_f32, Color32::WHITE), StrokeKind::Inside);
            let _ = text(painter, list_rect.min.x + 6.0, list_rect.min.y + 9.0, Align2::LEFT_CENTER, "STREAM CANDIDATES", 7.0, MUTED);
            let p = clip_painter(ui, list_rect);
            let mut y = list_rect.min.y + 24.0;
            for candidate in &view.candidates {
                if y > list_rect.max.y - 8.0 {
                    break;
                }
                let probe = view
                    .probe_rows
                    .iter()
                    .find(|r| r.url == candidate.url);
                let (status, status_full) = match probe {
                    Some(row) if row.error.is_none() => {
                        let codec = row.codec.clone().unwrap_or_default();
                        let short = match row.status {
                            Some(200) => format!("200 {codec}"),
                            Some(code) => format!("{code}"),
                            None => "?".to_string(),
                        };
                        (short, format!("RTSP status {} {}", row.status.unwrap_or(0), codec))
                    }
                    Some(row) => (
                        "ERR".to_string(),
                        format!("RTSP probe error: {}", row.error.as_deref().unwrap_or("unknown error")),
                    ),
                    None if view.probing && candidate.url.starts_with("rtsp://") => {
                        ("...".to_string(), "probing RTSP candidate...".to_string())
                    }
                    None if candidate.url.starts_with("http://") || candidate.url.starts_with("https://") => (
                        "-".to_string(),
                        "HTTP candidate (Play stream opens it natively)".to_string(),
                    ),
                    None => ("-".to_string(), "not probed".to_string()),
                };
                let is_selected = view.selected_stream.as_deref() == Some(candidate.url.as_str());
                let row_rect = Rect::from_min_size(
                    Pos2::new(list_rect.min.x + 4.0, y - 6.0),
                    Vec2::new(list_rect.width() - 8.0, 14.0),
                );
                if is_selected {
                    p.rect_filled(row_rect, CornerRadius::ZERO, Color32::from_rgba_unmultiplied(82, 180, 229, 40));
                }
                let color = if probe.is_some_and(|r| r.status == Some(200)) {
                    GREEN
                } else if probe.is_some_and(|r| r.error.is_some() || r.status == Some(401)) {
                    ORANGE
                } else {
                    TEXT
                };
                let _ = text(
                    &p,
                    row_rect.min.x + 2.0,
                    y,
                    Align2::LEFT_CENTER,
                    truncated(&format!("{} :: {}", candidate.label, candidate.url), 72),
                    7.2,
                    color,
                );
                let _ = text(
                    &p,
                    list_rect.max.x - 8.0,
                    y,
                    Align2::RIGHT_CENTER,
                    status,
                    7.0,
                    color,
                );
                let tooltip = format!("{}\n{}\n{}", candidate.label, candidate.url, status_full);
                let row_resp = ui
                    .interact(
                        row_rect,
                        Id::new(("camera_candidate", candidate.url.as_str())),
                        Sense::click(),
                    )
                    .on_hover_text(tooltip)
                    .on_hover_cursor(CursorIcon::PointingHand);
                if row_resp.clicked() {
                    clicked_candidate = Some(candidate.url.clone());
                }
                y += 16.0;
            }
            if view.candidates.is_empty() {
                let _ = text(&p, list_rect.min.x + 8.0, list_rect.min.y + 32.0, Align2::LEFT_CENTER, "No candidate URLs.", 7.5, MUTED);
            }
        }
        if let Some(url) = clicked_candidate {
            if let Some(view) = &mut self.state.camera_window {
                view.selected_stream = Some(url);
            }
        }
        if play {
            self.state.play_selected_stream();
        }
        if stop {
            self.state.stop_player();
        }
        if copy {
            if let Some(url) = self
                .state
                .camera_window
                .as_ref()
                .and_then(|view| view.selected_stream.clone())
            {
                ui.ctx().copy_text(url.clone());
                self.state.log(LogLevel::Notify, format!("Stream URL copied: {url}"));
            }
        }
        if close {
            self.state.close_record_window();
        }
    }

    fn draw_ssh_service_window(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let _ = paint_overlay_backdrop(ui, origin);
        let rect = rect_at(origin, 30.0, 115.0, 440.0, 470.0);
        paint_gradient(painter, rect, Color32::from_rgb(16, 16, 16), Color32::BLACK, 20);
        painter.rect_stroke(
            rect,
            CornerRadius::ZERO,
            Stroke::new(1.0_f32, Color32::from_rgb(140, 140, 140)),
            StrokeKind::Inside,
        );
        let mut brute = false;
        let mut close = false;
        let mut console_record: Option<FoundRecord> = None;
        {
            let Some(view) = &mut self.state.ssh_service_window else {
                return;
            };
            let host = crate::ip::bracket_host(&view.record.target);
            let _ = text(
                painter,
                rect.min.x + 14.0,
                rect.min.y + 18.0,
                Align2::LEFT_CENTER,
                format!(
                    "SSH FINDING :: {}:{}  [{}]",
                    host, view.record.port, view.record.country_code
                ),
                8.5,
                TEXT,
            );
            if button(
                ui,
                Rect::from_min_size(
                    Pos2::new(rect.max.x - 26.0, rect.min.y + 8.0),
                    Vec2::new(16.0, 16.0),
                ),
                "X",
                TEXT,
                true,
                false,
                7.0,
            )
            .clicked()
            {
                close = true;
            }
            let banner_rect = Rect::from_min_size(
                Pos2::new(rect.min.x + 14.0, rect.min.y + 38.0),
                Vec2::new(rect.width() - 28.0, 160.0),
            );
            painter.rect_filled(banner_rect, CornerRadius::ZERO, Color32::BLACK);
            painter.rect_stroke(
                banner_rect,
                CornerRadius::ZERO,
                Stroke::new(0.7_f32, Color32::from_rgb(100, 100, 100)),
                StrokeKind::Inside,
            );
            let bp = clip_painter(ui, banner_rect);
            let _ = text(
                &bp,
                banner_rect.min.x + 8.0,
                banner_rect.min.y + 14.0,
                Align2::LEFT_CENTER,
                "SERVICE BANNER",
                7.0,
                MUTED,
            );
            let banner = if view.record.detail.trim().is_empty() {
                view.record.title.as_str()
            } else {
                view.record.detail.as_str()
            };
            let mut line_y = banner_rect.min.y + 32.0;
            for line in banner.lines().take(9) {
                let _ = text(
                    &bp,
                    banner_rect.min.x + 8.0,
                    line_y,
                    Align2::LEFT_CENTER,
                    truncated(line, 84),
                    7.5,
                    Color32::from_rgb(190, 230, 190),
                );
                line_y += 12.0;
            }
            if banner.trim().is_empty() {
                let _ = text(
                    &bp,
                    banner_rect.min.x + 8.0,
                    banner_rect.min.y + 34.0,
                    Align2::LEFT_CENTER,
                    "(no banner text recorded)",
                    7.5,
                    MUTED,
                );
            }
            let has_creds = view.record.login.is_some() && view.record.password.is_some();
            let creds_text = view
                .record
                .creds()
                .map(|c| format!("Credentials: {c}"))
                .unwrap_or_else(|| "Credentials: not found".to_string());
            let _ = text(
                painter,
                rect.min.x + 14.0,
                rect.min.y + 218.0,
                Align2::LEFT_CENTER,
                creds_text,
                8.0,
                if has_creds { GREEN } else { ORANGE },
            );
            let _ = text(
                painter,
                rect.min.x + 14.0,
                rect.min.y + 242.0,
                Align2::LEFT_CENTER,
                truncated(&view.status, 78),
                7.5,
                YELLOW,
            );
            let progress = if view.busy || view.attempts > 0 {
                format!("Attempts: {}/{}", view.attempts, view.total)
            } else {
                format!("Wordlist entries: {}", view.total)
            };
            let _ = text(
                painter,
                rect.min.x + 14.0,
                rect.min.y + 262.0,
                Align2::LEFT_CENTER,
                progress,
                7.2,
                MUTED,
            );
            let _ = text(
                painter,
                rect.min.x + 14.0,
                rect.min.y + 286.0,
                Align2::LEFT_CENTER,
                "Scanning is discovery-only; no automatic brute force. Brute runs only on click.",
                6.7,
                MUTED,
            );
            if button(
                ui,
                Rect::from_min_size(
                    Pos2::new(rect.min.x + 14.0, rect.max.y - 38.0),
                    Vec2::new(112.0, 24.0),
                ),
                "Brute SSH",
                RED,
                !view.busy && !has_creds,
                false,
                7.5,
            )
            .on_hover_text("Try the loaded SSH wordlist against this service only")
            .clicked()
            {
                brute = true;
            }
            if button(
                ui,
                Rect::from_min_size(
                    Pos2::new(rect.min.x + 132.0, rect.max.y - 38.0),
                    Vec2::new(138.0, 24.0),
                ),
                "Open SSH console",
                GREEN,
                has_creds && !view.busy,
                false,
                7.5,
            )
            .clicked()
            {
                console_record = Some(view.record.clone());
            }
            if button(
                ui,
                Rect::from_min_size(
                    Pos2::new(rect.max.x - 88.0, rect.max.y - 38.0),
                    Vec2::new(74.0, 24.0),
                ),
                "Close",
                TEXT,
                true,
                false,
                7.5,
            )
            .clicked()
            {
                close = true;
            }
        }
        if brute {
            self.state.start_manual_ssh_brute();
        }
        if let Some(record) = console_record {
            self.state.open_ssh_console(record);
        }
        if close {
            self.state.close_record_window();
        }
    }

    fn draw_ssh_window(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let _ = paint_overlay_backdrop(ui, origin);
        let rect = rect_at(origin, 28.0, 80.0, 444.0, 600.0);
        paint_gradient(painter, rect, Color32::from_rgb(16, 16, 16), Color32::BLACK, 20);
        painter.rect_stroke(rect, CornerRadius::ZERO, Stroke::new(1.0_f32, Color32::from_rgb(120, 120, 120)), StrokeKind::Inside);
        let (mut run, mut close, mut command) = (false, false, None::<String>);
        {
            let Some(view) = &mut self.state.ssh_window else {
                return;
            };
            let host = crate::ip::bracket_host(&view.record.target);
            let _ = text(
                painter,
                origin.x + 40.0,
                origin.y + 96.0,
                Align2::LEFT_CENTER,
                format!(
                    "SSH CONSOLE :: {}@{}:{}  [{}]",
                    view.record.login.as_deref().unwrap_or("?"),
                    host,
                    view.record.port,
                    view.record.country_code
                ),
                8.5,
                TEXT,
            );
            if button(ui, rect_at(origin, 462.0, 88.0, 14.0, 14.0), "X", TEXT, true, false, 7.0).clicked() {
                close = true;
            }
            let out_rect = rect_at(origin, 40.0, 112.0, 420.0, 392.0);
            painter.rect_filled(out_rect, CornerRadius::ZERO, Color32::BLACK);
            painter.rect_stroke(out_rect, CornerRadius::ZERO, Stroke::new(1.0_f32, Color32::WHITE), StrokeKind::Inside);
            let p = clip_painter(ui, out_rect);
            let line_h = 12.0;
            let max_lines = ((out_rect.height() - 10.0) / line_h) as usize;
            let all_lines: Vec<&str> = view.output.lines().collect();
            let start = all_lines.len().saturating_sub(max_lines);
            for (i, line) in all_lines[start..].iter().enumerate() {
                let y = out_rect.min.y + 8.0 + i as f32 * line_h;
                let color = if line.starts_with('$') {
                    YELLOW
                } else if line.contains("[error]") || line.contains("error") {
                    RED
                } else {
                    Color32::from_rgb(176, 255, 176)
                };
                let _ = text(&p, out_rect.min.x + 6.0, y, Align2::LEFT_CENTER, truncated(line, 92), 7.5, color);
            }
            if view.busy {
                let _ = text(&p, out_rect.max.x - 10.0, out_rect.max.y - 8.0, Align2::RIGHT_CENTER, "...", 9.0, YELLOW);
            }
            input_field_ui(ui, origin, 40.0, 516.0, 320.0, 22.0, &mut view.command, 8.0, false);
            let can_run = !view.busy && view.record.login.is_some() && view.record.password.is_some();
            if button(ui, rect_at(origin, 366.0, 516.0, 94.0, 22.0), "Run", GREEN, can_run, false, 8.0).clicked() {
                run = true;
            }
            let _ = text(
                painter,
                origin.x + 40.0,
                origin.y + 556.0,
                Align2::LEFT_CENTER,
                "One-click authenticated SSH console (auto-runs `id` on found credentials).",
                7.0,
                MUTED,
            );
            let _ = text(
                painter,
                origin.x + 40.0,
                origin.y + 572.0,
                Align2::LEFT_CENTER,
                format!("Command history: {}", truncated(&view.history.join(" | "), 78)),
                7.0,
                MUTED,
            );
            if run {
                command = Some(view.command.clone());
            }
        }
        if run {
            if let Some(cmd) = command {
                if let Some(view) = &mut self.state.ssh_window {
                    view.command = String::new();
                }
                self.state.run_ssh_command(&cmd);
            }
        }
        if close {
            self.state.close_record_window();
        }
    }

    fn draw_telnet_window(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let _ = paint_overlay_backdrop(ui, origin);
        let rect = rect_at(origin, 28.0, 90.0, 444.0, 540.0);
        paint_gradient(painter, rect, Color32::from_rgb(16, 16, 16), Color32::BLACK, 20);
        painter.rect_stroke(rect, CornerRadius::ZERO, Stroke::new(1.0_f32, Color32::from_rgb(120, 120, 120)), StrokeKind::Inside);
        let (mut send, mut close, mut line) = (false, false, None::<String>);
        {
            let Some(view) = &mut self.state.telnet_window else {
                return;
            };
            let host = crate::ip::bracket_host(&view.record.target);
            let _ = text(
                painter,
                origin.x + 40.0,
                origin.y + 106.0,
                Align2::LEFT_CENTER,
                format!(
                    "TELNET CONSOLE :: {}:{}  [{}]",
                    host, view.record.port, view.record.country_code
                ),
                8.5,
                TEXT,
            );
            if button(ui, rect_at(origin, 462.0, 98.0, 14.0, 14.0), "X", TEXT, true, false, 7.0).clicked() {
                close = true;
            }
            let out_rect = rect_at(origin, 40.0, 122.0, 420.0, 410.0);
            painter.rect_filled(out_rect, CornerRadius::ZERO, Color32::BLACK);
            painter.rect_stroke(out_rect, CornerRadius::ZERO, Stroke::new(1.0_f32, Color32::WHITE), StrokeKind::Inside);
            let p = clip_painter(ui, out_rect);
            let line_h = 12.0;
            let max_lines = ((out_rect.height() - 10.0) / line_h) as usize;
            let all_lines: Vec<&str> = view.output.lines().collect();
            let start = all_lines.len().saturating_sub(max_lines);
            for (i, l) in all_lines[start..].iter().enumerate() {
                let y = out_rect.min.y + 8.0 + i as f32 * line_h;
                let _ = text(&p, out_rect.min.x + 6.0, y, Align2::LEFT_CENTER, truncated(l, 92), 7.5, Color32::from_rgb(176, 255, 176));
            }
            input_field_ui(ui, origin, 40.0, 544.0, 320.0, 22.0, &mut view.input, 8.0, false);
            if button(ui, rect_at(origin, 366.0, 544.0, 94.0, 22.0), "Send", GREEN, true, false, 8.0).clicked() {
                send = true;
            }
            let _ = text(painter, origin.x + 40.0, origin.y + 584.0, Align2::LEFT_CENTER, "Auto-login uses the found credentials; type commands below.", 7.0, MUTED);
            if send {
                line = Some(view.input.clone());
            }
        }
        if send {
            if let Some(line) = line {
                if let Some(view) = &mut self.state.telnet_window {
                    view.input.clear();
                }
                self.state.send_telnet_line(&line);
            }
        }
        if close {
            self.state.close_record_window();
        }
    }

    fn draw_ftp_window(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        // Upload a freshly downloaded image preview (if any) before borrowing the view.
        if let Some(view) = &self.state.ftp_window {
            if view.preview_seq != self.ftp_uploaded_seq {
                self.ftp_uploaded_seq = view.preview_seq;
                self.ftp_texture = match &view.preview {
                    Some(FtpPreview::Image { data, .. }) => crate::image_decode::decode_image_limited(data, None).ok().map(|img| {
                        let rgba = img.to_rgba8();
                        let (w, h) = rgba.dimensions();
                        let color = egui::ColorImage::from_rgba_unmultiplied(
                            [w as usize, h as usize],
                            rgba.as_raw(),
                        );
                        ui.ctx().load_texture(
                            "nesca_ftp_preview",
                            color,
                            egui::TextureOptions::LINEAR,
                        )
                    }),
                    _ => None,
                };
            }
        }
        let ftp_tex = self
            .ftp_texture
            .as_ref()
            .map(|tex| (tex.id(), tex.size_vec2()));
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let _ = paint_overlay_backdrop(ui, origin);
        let rect = rect_at(origin, 18.0, 74.0, 464.0, 680.0);
        paint_gradient(painter, rect, Color32::from_rgb(16, 16, 16), Color32::BLACK, 24);
        painter.rect_stroke(
            rect,
            CornerRadius::ZERO,
            Stroke::new(1.0_f32, Color32::from_rgb(120, 120, 120)),
            StrokeKind::Inside,
        );
        let (mut up, mut refresh, mut open, mut download, mut close, mut connect) =
            (false, false, false, false, false, false);
        let mut select_idx: Option<usize> = None;
        {
            let Some(view) = &mut self.state.ftp_window else {
                return;
            };
            let host = crate::ip::bracket_host(&view.record.target);
            let _ = text(
                painter,
                rect.min.x + 12.0,
                rect.min.y + 16.0,
                Align2::LEFT_CENTER,
                format!(
                    "FTP BROWSER :: {}:{}  [{}]",
                    host, view.record.port, view.record.country_code
                ),
                8.5,
                TEXT,
            );
            input_field_ui(ui, origin, 250.0, 82.0, 66.0, 16.0, &mut view.user_input, 6.5, false)
                .on_hover_text("FTP username (default anonymous)");
            input_field_ui(ui, origin, 318.0, 82.0, 66.0, 16.0, &mut view.password_input, 6.5, false)
                .on_hover_text("FTP password");
            if button(ui, rect_at(origin, 386.0, 81.0, 62.0, 18.0), "Connect", GREEN, true, false, 6.0)
                .on_hover_text("Apply credentials and list /")
                .clicked()
            {
                connect = true;
            }
            if button(ui, rect_at(origin, 456.0, 82.0, 16.0, 16.0), "X", TEXT, true, false, 7.0).clicked() {
                close = true;
            }
            let _ = text(
                painter,
                rect.min.x + 12.0,
                rect.min.y + 34.0,
                Align2::LEFT_CENTER,
                format!("Path: {}", view.cwd),
                8.0,
                YELLOW,
            );
            if let Some(msg) = &view.message {
                let color = if msg.to_ascii_lowercase().contains("failed") || msg.to_ascii_lowercase().contains("[ftp]") {
                    ORANGE
                } else {
                    MUTED
                };
                let _ = text(
                    painter,
                    rect.min.x + 12.0,
                    rect.min.y + 48.0,
                    Align2::LEFT_CENTER,
                    truncated(msg, 88),
                    7.5,
                    color,
                );
            }
            let enabled = !view.busy;
            let btn_y = rect.min.y + 58.0;
            if button(ui, Rect::from_min_size(Pos2::new(rect.min.x + 10.0, btn_y), Vec2::new(48.0, 20.0)), "Up", TEXT, enabled, false, 7.5)
                .on_hover_text("Parent directory")
                .clicked()
            {
                up = true;
            }
            if button(ui, Rect::from_min_size(Pos2::new(rect.min.x + 62.0, btn_y), Vec2::new(66.0, 20.0)), "Refresh", TEXT, enabled, false, 7.5)
                .on_hover_text("Reload current directory")
                .clicked()
            {
                refresh = true;
            }
            if button(ui, Rect::from_min_size(Pos2::new(rect.min.x + 132.0, btn_y), Vec2::new(96.0, 20.0)), "Open / Preview", GREEN, enabled, false, 7.5)
                .on_hover_text("Enter directory or preview selected file")
                .clicked()
            {
                open = true;
            }
            if button(ui, Rect::from_min_size(Pos2::new(rect.min.x + 232.0, btn_y), Vec2::new(84.0, 20.0)), "Download", SKY, enabled, false, 7.5)
                .on_hover_text("Save selected file into the downloads folder")
                .clicked()
            {
                download = true;
            }
            if view.busy {
                let _ = text(
                    painter,
                    rect.min.x + 324.0,
                    btn_y + 10.0,
                    Align2::LEFT_CENTER,
                    "working...",
                    7.5,
                    YELLOW,
                );
            }

            // File list.
            let list_rect = Rect::from_min_size(
                Pos2::new(rect.min.x + 10.0, rect.min.y + 86.0),
                Vec2::new(rect.width() - 20.0, 198.0),
            );
            painter.rect_filled(list_rect, CornerRadius::ZERO, Color32::BLACK);
            painter.rect_stroke(
                list_rect,
                CornerRadius::ZERO,
                Stroke::new(1.0_f32, Color32::WHITE),
                StrokeKind::Inside,
            );
            let p = clip_painter(ui, list_rect);
            let line_h = 13.5;
            let _ = text(&p, list_rect.min.x + 8.0, list_rect.min.y + 9.0, Align2::LEFT_CENTER, "NAME", 7.0, MUTED);
            let _ = text(&p, list_rect.max.x - 80.0, list_rect.min.y + 9.0, Align2::LEFT_CENTER, "SIZE", 7.0, MUTED);
            let visible_rows = ((list_rect.height() - 24.0) / line_h).floor().max(0.0) as usize;
            if ui.rect_contains_pointer(list_rect) {
                let delta = ui.ctx().input(|i| i.smooth_scroll_delta.y);
                if delta > 0.0 && self.ftp_scroll > 0 {
                    self.ftp_scroll -= 1;
                } else if delta < 0.0 && self.ftp_scroll + 1 < view.entries.len() {
                    self.ftp_scroll += 1;
                }
            }
            self.ftp_scroll = self
                .ftp_scroll
                .min(view.entries.len().saturating_sub(visible_rows));
            let list_top = list_rect.min.y + 20.0;
            for (row, entry) in view.entries.iter().skip(self.ftp_scroll).take(visible_rows).enumerate() {
                let idx = self.ftp_scroll + row;
                let y = list_top + row as f32 * line_h + line_h / 2.0;
                let row_rect = Rect::from_min_size(
                    Pos2::new(list_rect.min.x + 2.0, y - line_h / 2.0),
                    Vec2::new(list_rect.width() - 4.0, line_h),
                );
                let selected = view.selected == Some(idx);
                if selected {
                    painter.rect_filled(row_rect, CornerRadius::ZERO, Color32::from_rgb(50, 70, 50));
                }
                let name_color = if entry.is_dir { VIOLET } else { TEXT };
                let prefix = if entry.is_dir { "DIR  " } else { "FILE " };
                let _ = text(
                    &p,
                    list_rect.min.x + 8.0,
                    y,
                    Align2::LEFT_CENTER,
                    format!("{prefix}{}", truncated(&entry.name, 46)),
                    7.5,
                    name_color,
                );
                if let Some(size) = entry.size {
                    let _ = text(
                        &p,
                        list_rect.max.x - 80.0,
                        y,
                        Align2::LEFT_CENTER,
                        human_size(size),
                        7.2,
                        MUTED,
                    );
                }
                let resp = ui.interact(
                    row_rect,
                    Id::new(("ftp_row", idx, list_rect.min.x as i32)),
                    Sense::click(),
                );
                if resp.clicked() {
                    select_idx = Some(idx);
                }
                if resp.double_clicked() {
                    select_idx = Some(idx);
                    open = true;
                }
            }
            if view.entries.is_empty() && !view.busy {
                let _ = text(
                    &p,
                    list_rect.min.x + 8.0,
                    list_rect.min.y + 26.0,
                    Align2::LEFT_CENTER,
                    "Directory is empty.",
                    7.5,
                    MUTED,
                );
            } else if view.entries.is_empty() && view.busy {
                let _ = text(
                    &p,
                    list_rect.min.x + 8.0,
                    list_rect.min.y + 26.0,
                    Align2::LEFT_CENTER,
                    "Loading...",
                    7.5,
                    YELLOW,
                );
            }

            // Preview pane.
            let preview_rect = Rect::from_min_size(
                Pos2::new(rect.min.x + 10.0, rect.min.y + 294.0),
                Vec2::new(rect.width() - 20.0, 356.0),
            );
            painter.rect_filled(preview_rect, CornerRadius::ZERO, Color32::BLACK);
            painter.rect_stroke(
                preview_rect,
                CornerRadius::ZERO,
                Stroke::new(1.0_f32, Color32::WHITE),
                StrokeKind::Inside,
            );
            let pp = clip_painter(ui, preview_rect);
            let _ = text(
                &pp,
                preview_rect.min.x + 8.0,
                preview_rect.min.y + 9.0,
                Align2::LEFT_CENTER,
                "PREVIEW",
                7.0,
                MUTED,
            );
            let body_rect = Rect::from_min_size(
                Pos2::new(preview_rect.min.x + 6.0, preview_rect.min.y + 20.0),
                Vec2::new(preview_rect.width() - 12.0, preview_rect.height() - 26.0),
            );
            match &view.preview {
                Some(FtpPreview::Text(text_body)) => {
                    let max_lines = ((body_rect.height() - 4.0) / 11.0).max(1.0) as usize;
                    for (i, line) in text_body.lines().take(max_lines).enumerate() {
                        let y = body_rect.min.y + 5.0 + i as f32 * 11.0;
                        let _ = text(
                            &pp,
                            body_rect.min.x + 4.0,
                            y,
                            Align2::LEFT_CENTER,
                            truncated(line, 96),
                            7.2,
                            Color32::from_rgb(176, 255, 176),
                        );
                    }
                }
                Some(FtpPreview::Image { name, data }) => {
                    if let Some((id, size)) = ftp_tex {
                        let avail = body_rect.shrink(6.0);
                        let scale = (avail.width() / size.x.max(1.0))
                            .min(avail.height() / size.y.max(1.0))
                            .min(1.0);
                        let draw_size = size * scale;
                        let img_rect = Rect::from_center_size(avail.center(), draw_size);
                        painter.image(
                            id,
                            img_rect,
                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    } else {
                        let _ = text(
                            &pp,
                            body_rect.min.x + 6.0,
                            body_rect.min.y + 14.0,
                            Align2::LEFT_CENTER,
                            format!("Cannot decode image '{}' ({} bytes)", name, data.len()),
                            8.0,
                            ORANGE,
                        );
                    }
                }
                Some(FtpPreview::Info(info)) => {
                    let _ = text(
                        &pp,
                        body_rect.min.x + 6.0,
                        body_rect.min.y + 14.0,
                        Align2::LEFT_CENTER,
                        truncated(info, 88),
                        8.0,
                        TEXT,
                    );
                }
                None => {
                    let _ = text(
                        &pp,
                        body_rect.min.x + 6.0,
                        body_rect.min.y + 14.0,
                        Align2::LEFT_CENTER,
                        "Select a file and click Open / Preview.",
                        8.0,
                        MUTED,
                    );
                }
            }
        }
        if let Some(idx) = select_idx {
            if let Some(view) = &mut self.state.ftp_window {
                view.selected = Some(idx);
            }
        }
        if connect {
            self.state.ftp_connect();
        } else if up {
            self.state.ftp_up();
        }
        if refresh {
            self.state.ftp_refresh();
        }
        if open {
            self.state.ftp_open_selected();
        }
        if download {
            self.state.ftp_download_selected();
        }
        if close {
            self.state.close_record_window();
        }
    }

    fn draw_network_window(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let signature = (
            self.state.found.len(),
            self.state.jobs.len(),
            self.state.stats.found,
            self.state.stats.total_targets,
            self.state.jobs.iter().filter(|j| j.status == "DONE").count(),
        );
        if self.net_graph.is_none() || self.net_signature != signature {
            let graph = netmap::build_network_graph(
                &self.state.found,
                &self.state.jobs,
                &self.state.stats,
                180,
            );
            self.net_graph = Some(graph);
            self.net_signature = signature;
            self.net_selected = None;
        }

        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let rect = paint_overlay_backdrop(ui, origin);
        let _ = text(
            painter,
            rect.min.x + 12.0,
            rect.min.y + 16.0,
            Align2::LEFT_CENTER,
            "NETWORK WEB :: SPIDERWEB TOPOLOGY OF THE SCANNED INTERNET",
            8.0,
            Color32::from_rgb(0, 235, 210),
        );

        let mut close = false;
        let mut fit_view = false;
        let mut reset_layout = false;
        let mut toggle_labels = false;
        let canvas_rect = rect_at(origin, 12.0, 108.0, 476.0, 450.0);
        let info_rect = rect_at(origin, 12.0, 568.0, 476.0, 180.0);

        {
            let Some(graph) = self.net_graph.as_mut() else {
                return;
            };
            if let Some(root) = graph.nodes.first_mut() {
                root.label = if self.state.stats.total_targets > 0 {
                    format!(
                        "INTERNET :: {}/{} scanned",
                        self.state.stats.processed_targets, self.state.stats.total_targets
                    )
                } else {
                    "INTERNET".to_string()
                };
                root.count = self.state.stats.total_targets.max(self.state.found.len() as u64);
            }
            let (node_count, edge_count) = (graph.nodes.len(), graph.edges.len());
            if button(ui, rect_at(origin, 336.0, 80.0, 56.0, 16.0), "Fit", YELLOW, true, false, 6.8)
                .on_hover_text("Fit the web to the canvas")
                .clicked()
            {
                fit_view = true;
            }
            if button(ui, rect_at(origin, 396.0, 80.0, 38.0, 16.0), "Reset", TEXT, true, false, 6.8)
                .on_hover_text("Re-layout the web")
                .clicked()
            {
                reset_layout = true;
            }
            if button(ui, rect_at(origin, 438.0, 80.0, 24.0, 16.0), if self.net_labels { "A" } else { "a" }, GREEN, true, self.net_labels, 6.8)
                .on_hover_text("Toggle node labels")
                .clicked()
            {
                toggle_labels = true;
            }
            if button(ui, rect_at(origin, 480.0, 80.0, 14.0, 14.0), "X", TEXT, true, false, 7.0).clicked() {
                close = true;
            }
            let _ = text(
                painter,
                origin.x + 16.0,
                origin.y + 100.0,
                Align2::LEFT_CENTER,
                format!("nodes: {node_count}  edges: {edge_count}  concentric web  drag/middle=pan wheel=zoom click=inspect"),
                6.8,
                MUTED,
            );

            // Canvas.
            painter.rect_filled(canvas_rect, CornerRadius::ZERO, Color32::from_rgb(2, 4, 5));
            painter.rect_stroke(
                canvas_rect,
                CornerRadius::ZERO,
                Stroke::new(1.0_f32, Color32::from_rgb(60, 110, 110)),
                StrokeKind::Inside,
            );
            let cp = clip_painter(ui, canvas_rect);
            let center = canvas_rect.center();
            let mut zoom = self.net_zoom;
            let mut pan = self.net_pan;
            let mut selected = self.net_selected;
            let pointer_pos = ui.ctx().input(|i| i.pointer.interact_pos());
            let canvas_hovered =
                canvas_rect.contains(pointer_pos.unwrap_or(Pos2::new(-1.0, -1.0)));
            if canvas_hovered {
                let scroll = ui.ctx().input(|i| i.smooth_scroll_delta.y);
                if scroll.abs() > 0.01 {
                    zoom = (zoom * (1.0 + scroll * 0.0012)).clamp(0.25, 5.0);
                }
            }
            let ctrl = ui.ctx().input(|i| i.modifiers.ctrl || i.modifiers.command);
            let (key_in, key_out, key_reset) = ui.ctx().input(|i| {
                if ctrl {
                    (
                        i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals),
                        i.key_pressed(egui::Key::Minus),
                        i.key_pressed(egui::Key::Num0),
                    )
                } else {
                    (false, false, false)
                }
            });
            if key_in {
                zoom = (zoom * 1.25).clamp(0.25, 5.0);
            } else if key_out {
                zoom = (zoom / 1.25).clamp(0.25, 5.0);
            } else if key_reset {
                zoom = 1.0;
                pan = egui::Vec2::ZERO;
            }
            let resp = ui.interact(canvas_rect, Id::new("nesca_network_canvas"), Sense::click_and_drag());
            if resp.dragged() {
                let delta = ui.ctx().input(|i| {
                    if i.pointer.button_down(egui::PointerButton::Primary)
                        || i.pointer.button_down(egui::PointerButton::Middle)
                    {
                        i.pointer.delta()
                    } else {
                        Vec2::ZERO
                    }
                });
                pan += delta;
            } else if canvas_hovered {
                let middle_delta = ui.ctx().input(|i| {
                    if i.pointer.button_down(egui::PointerButton::Middle) {
                        i.pointer.delta()
                    } else {
                        Vec2::ZERO
                    }
                });
                if middle_delta != Vec2::ZERO {
                    pan += middle_delta;
                }
            }

            let root_screen = Pos2::new(center.x + pan.x, center.y + pan.y);
            // Concentric layer guides: services, countries, subnets, hosts.
            for (radius, alpha) in [
                (netmap::SERVICE_RADIUS, 55u8),
                (netmap::COUNTRY_RADIUS, 45),
                (netmap::SUBNET_RADIUS, 38),
                (netmap::HOST_RADIUS, 30),
            ] {
                cp.circle_stroke(
                    root_screen,
                    radius * zoom,
                    Stroke::new(
                        0.55_f32,
                        Color32::from_rgba_unmultiplied(0, 170, 150, alpha),
                    ),
                );
            }

            let project = |node: &netmap::GraphNode| -> Pos2 {
                Pos2::new(
                    center.x + pan.x + node.x * zoom,
                    center.y + pan.y + node.y * zoom,
                )
            };

            // Hover the closest node under the cursor.
            let mut hovered: Option<usize> = None;
            if let Some(p) = pointer_pos.filter(|p| canvas_rect.contains(*p)) {
                let mut best = f32::INFINITY;
                for (idx, node) in graph.nodes.iter().enumerate() {
                    let sp = project(node);
                    let r = (5.0 + node.weight * 2.3).max(5.0) + 4.0;
                    let d = sp.distance(p);
                    if d <= r && d < best {
                        best = d;
                        hovered = Some(idx);
                    }
                }
            }
            if resp.clicked() {
                selected = hovered;
            }
            let focus = selected.or(hovered);
            let mut focus_neighbors: Vec<usize> = focus.map(|i| graph.neighbors(i)).unwrap_or_default();
            if let Some(fi) = focus {
                if !focus_neighbors.contains(&fi) {
                    focus_neighbors.push(fi);
                }
            }

            // Edges: curved neon web strands; a slight clockwise bow reads as a
            // real spiderweb instead of straight radial hedgehog needles.
            for edge in &graph.edges {
                let (Some(a), Some(b)) = (graph.nodes.get(edge.from), graph.nodes.get(edge.to)) else {
                    continue;
                };
                let pa = project(a);
                let pb = project(b);
                if !canvas_rect.expand(40.0).contains(pa) && !canvas_rect.expand(40.0).contains(pb) {
                    continue;
                }
                let active = focus.is_some_and(|fi| edge.from == fi || edge.to == fi);
                // Long cross-ring chords (host->service and non-dominant
                // service<->country links) are shown only for focused nodes so
                // the default web stays a clean radial tree of short strands.
                if edge.kind == GraphEdgeKind::Service && !active {
                    continue;
                }
                let service_country = matches!(
                    (a.kind, b.kind),
                    (GraphNodeKind::Service, GraphNodeKind::Country)
                        | (GraphNodeKind::Country, GraphNodeKind::Service)
                );
                if service_country && !edge.primary && !active {
                    continue;
                }
                let base = match edge.kind {
                    GraphEdgeKind::Backbone => Color32::from_rgb(0, 170, 255),
                    GraphEdgeKind::Geo => Color32::from_rgb(255, 50, 210),
                    GraphEdgeKind::Service => Color32::from_rgb(0, 220, 130),
                    GraphEdgeKind::Host => Color32::from_rgb(150, 150, 255),
                };
                let core_w = (0.55 + edge.weight.sqrt() * 0.25).clamp(0.5, 2.2) * if active { 1.8 } else { 1.0 };
                let core_a = if active { 220 } else { if focus.is_some() { 35 } else { 95 } } as u8;
                let pts = curved_edge_points(pa, pb);
                if active || focus.is_none() {
                    cp.add(egui::Shape::line(
                        pts.clone(),
                        Stroke::new(core_w * 3.2, Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), 24)),
                    ));
                }
                cp.add(egui::Shape::line(
                    pts,
                    Stroke::new(core_w, Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), core_a)),
                ));
            }

            // Nodes: glow + core + label.
            let node_color = |node: &netmap::GraphNode| -> Color32 {
                match node.kind {
                    GraphNodeKind::Internet => Color32::from_rgb(0, 255, 180),
                    GraphNodeKind::Service => node
                        .category
                        .map(category_color)
                        .unwrap_or(Color32::from_rgb(0, 220, 130)),
                    GraphNodeKind::Country => Color32::from_rgb(255, 225, 0),
                    GraphNodeKind::Subnet => Color32::from_rgb(0, 190, 255),
                    GraphNodeKind::Host => Color32::from_rgb(210, 150, 255),
                }
            };
            // Draw unfocused first, focused nodes on top.
            let mut order: Vec<usize> = (0..graph.nodes.len()).collect();
            order.sort_by_key(|i| usize::from(Some(*i) == focus));
            for idx in order {
                let node = &graph.nodes[idx];
                let sp = project(node);
                if !canvas_rect.expand(20.0).contains(sp) {
                    continue;
                }
                let color = node_color(node);
                let r = ((3.0 + node.weight * 2.1) * zoom.sqrt()).clamp(3.0, 11.0)
                    * if node.kind == GraphNodeKind::Internet { 1.45 } else { 1.0 };
                let active = focus == Some(idx) || (selected == Some(idx));
                cp.circle_filled(sp, r + 4.0, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), if active { 80 } else { 30 }));
                cp.circle_filled(sp, r, color);
                cp.circle_stroke(
                    sp,
                    r,
                    Stroke::new(if active { 1.6 } else { 0.8_f32 }, if active { Color32::WHITE } else { Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 150) }),
                );
                if active {
                    cp.circle_stroke(sp, r + 3.0, Stroke::new(0.8_f32, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 180)));
                }
                if self.net_labels || active || node.kind == GraphNodeKind::Internet {
                    let label = truncated(&node.label, if active { 36 } else { 26 });
                    let on_right = sp.x > canvas_rect.center().x + 90.0;
                    let label_pos = Pos2::new(
                        if on_right { sp.x - r - 4.0 } else { sp.x + r + 4.0 },
                        sp.y - 1.0,
                    );
                    let _ = text(
                        &cp,
                        label_pos.x,
                        label_pos.y,
                        if on_right { Align2::RIGHT_CENTER } else { Align2::LEFT_CENTER },
                        label,
                        if active { 7.0 } else { 6.1 },
                        if active { Color32::WHITE } else { Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 190) },
                    );
                }
            }
            // Hover ring for pointer target.
            if let Some(h) = hovered {
                let sp = project(&graph.nodes[h]);
                cp.circle_stroke(sp, 12.0, Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 160)));
            }

            // Info / legend panel.
            let ip = clip_painter(ui, info_rect);
            painter.rect_filled(info_rect, CornerRadius::ZERO, Color32::from_rgb(6, 10, 12));
            painter.rect_stroke(
                info_rect,
                CornerRadius::ZERO,
                Stroke::new(1.0_f32, Color32::from_rgb(50, 100, 100)),
                StrokeKind::Inside,
            );
            if let Some(sel) = selected {
                let node = &graph.nodes[sel];
                let _ = text(
                    &ip,
                    info_rect.min.x + 8.0,
                    info_rect.min.y + 12.0,
                    Align2::LEFT_CENTER,
                    format!("{} :: {}   count={}  weight={:.1}", node.kind.label(), node.label, node.count, node.weight),
                    7.6,
                    Color32::from_rgb(0, 235, 210),
                );
                let neighbors = graph.neighbors(sel);
                let names: Vec<String> = neighbors
                    .iter()
                    .take(7)
                    .map(|i| truncated(&graph.nodes[*i].label, 24))
                    .collect();
                let _ = text(
                    &ip,
                    info_rect.min.x + 8.0,
                    info_rect.min.y + 28.0,
                    Align2::LEFT_CENTER,
                    format!("links ({}): {}", neighbors.len(), if names.is_empty() { "-".to_string() } else { names.join(" | ") }),
                    6.7,
                    TEXT,
                );
                let mut detail_lines: Vec<String> = Vec::new();
                match node.kind {
                    GraphNodeKind::Host => {
                        let matches: Vec<&FoundRecord> = self
                            .state
                            .found
                            .iter()
                            .filter(|r| r.target == node.label)
                            .take(4)
                            .collect();
                        for r in matches {
                            detail_lines.push(format!(
                                "{} {}:{} {} {}",
                                r.category.label(),
                                r.target,
                                r.port,
                                r.creds().unwrap_or_else(|| "-".to_string()),
                                r.country_code
                            ));
                        }
                    }
                    GraphNodeKind::Country => {
                        let code = node.id.strip_prefix("cc:").unwrap_or("");
                        let matches: Vec<&FoundRecord> = self
                            .state
                            .found
                            .iter()
                            .filter(|r| r.country_code.eq_ignore_ascii_case(code))
                            .take(4)
                            .collect();
                        for r in matches {
                            detail_lines.push(format!(
                                "{} {}:{} {}",
                                r.category.label(),
                                r.target,
                                r.port,
                                r.creds().unwrap_or_else(|| "-".to_string())
                            ));
                        }
                    }
                    GraphNodeKind::Service => {
                        detail_lines.push(format!(
                            "Findings in this service: {}; connected countries/subnets/hosts shown as links.",
                            node.count
                        ));
                    }
                    GraphNodeKind::Internet => {
                        detail_lines.push(format!(
                            "Scanned {}/{} targets; {} nodes / {} edges in the web.",
                            self.state.stats.processed_targets,
                            self.state.stats.total_targets,
                            graph.nodes.len(),
                            graph.edges.len()
                        ));
                    }
                    GraphNodeKind::Subnet => {
                        detail_lines.push(format!("Addresses in this bucket: {}", node.count));
                    }
                }
                for (i, line) in detail_lines.iter().take(4).enumerate() {
                    let _ = text(
                        &ip,
                        info_rect.min.x + 8.0,
                        info_rect.min.y + 46.0 + i as f32 * 13.0,
                        Align2::LEFT_CENTER,
                        truncated(line, 92),
                        6.8,
                        MUTED,
                    );
                }
            } else {
                let _ = text(
                    &ip,
                    info_rect.min.x + 8.0,
                    info_rect.min.y + 12.0,
                    Align2::LEFT_CENTER,
                    "NETWORK WEB LEGEND (click any node to inspect its links and findings)",
                    7.2,
                    Color32::from_rgb(0, 235, 210),
                );
                let legend = [
                    ("INTERNET root", Color32::from_rgb(0, 255, 180)),
                    ("SERVICES", Color32::from_rgb(0, 220, 130)),
                    ("COUNTRIES", Color32::from_rgb(255, 225, 0)),
                    ("SUBNETS /24 /48", Color32::from_rgb(0, 190, 255)),
                    ("HOSTS", Color32::from_rgb(210, 150, 255)),
                    ("Backbone", Color32::from_rgb(0, 170, 255)),
                    ("Service links (focus)", Color32::from_rgb(0, 220, 130)),
                    ("Geo web", Color32::from_rgb(255, 50, 210)),
                ];
                for (i, (label, color)) in legend.iter().enumerate() {
                    let col = i % 2;
                    let row = i / 2;
                    let x = info_rect.min.x + 10.0 + col as f32 * 232.0;
                    let y = info_rect.min.y + 30.0 + row as f32 * 18.0;
                    ip.circle_filled(Pos2::new(x + 4.0, y), 3.5, *color);
                    let _ = text(&ip, x + 12.0, y, Align2::LEFT_CENTER, *label, 7.2, TEXT);
                }
                let _ = text(
                    &ip,
                    info_rect.min.x + 8.0,
                    info_rect.min.y + 112.0,
                    Align2::LEFT_CENTER,
                    "Layers from the center: INTERNET -> SERVICES -> COUNTRIES -> SUBNETS -> HOSTS.",
                    6.6,
                    MUTED,
                );
                let _ = text(
                    &ip,
                    info_rect.min.x + 8.0,
                    info_rect.min.y + 126.0,
                    Align2::LEFT_CENTER,
                    "Each country links to its dominant service; hover/click shows secondary links and host services.",
                    6.6,
                    MUTED,
                );
                let _ = text(
                    &ip,
                    info_rect.min.x + 8.0,
                    info_rect.min.y + 146.0,
                    Align2::LEFT_CENTER,
                    "Drag/middle=pan, wheel=zoom, click=inspect, Fit=reset view.",
                    6.6,
                    MUTED,
                );
            }
            let _ = ip;
            self.net_zoom = zoom;
            self.net_pan = pan;
            self.net_selected = selected;
        }
        if fit_view {
            self.net_zoom = 1.0;
            self.net_pan = egui::Vec2::ZERO;
        }
        if toggle_labels {
            self.net_labels = !self.net_labels;
        }
        if reset_layout {
            self.net_graph = None;
            self.net_pan = egui::Vec2::ZERO;
            self.net_zoom = 1.0;
            self.net_selected = None;
        }
        if close {
            self.state.toggle_net_window();
        }
    }

    fn draw_edit_filter(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let rect = paint_overlay_backdrop(ui, origin);
        let _ = text(
            painter,
            rect.min.x + 14.0,
            rect.min.y + 18.0,
            Align2::LEFT_CENTER,
            "EDIT NEGATIVES FILTER (pwd_lists/negatives.txt)",
            8.5,
            TEXT,
        );
        let mut save = false;
        let mut cancel = false;
        if button(
            ui,
            Rect::from_min_size(
                Pos2::new(rect.max.x - 28.0, rect.min.y + 8.0),
                Vec2::new(16.0, 16.0),
            ),
            "X",
            TEXT,
            true,
            false,
            7.0,
        )
        .clicked()
        {
            cancel = true;
        }
        let text_rect = Rect::from_min_size(
            Pos2::new(rect.min.x + 14.0, rect.min.y + 40.0),
            Vec2::new(rect.width() - 28.0, rect.height() - 108.0),
        );
        painter.rect_filled(text_rect, CornerRadius::ZERO, INPUT_BG);
        painter.rect_stroke(
            text_rect,
            CornerRadius::ZERO,
            Stroke::new(0.7_f32, Color32::from_rgb(90, 90, 90)),
            StrokeKind::Inside,
        );
        ui.scope_builder(egui::UiBuilder::new().max_rect(text_rect.shrink(4.0)), |ui| {
            egui::ScrollArea::vertical()
                .id_salt("nesca_filter_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut self.state.filter_text)
                            .frame(egui::Frame::NONE)
                            .font(font(8.5))
                            .text_color(TEXT)
                            .background_color(INPUT_BG)
                            .desired_width(ui.available_width())
                            .desired_rows(36),
                    );
                });
        });
        if button(
            ui,
            Rect::from_min_size(
                Pos2::new(rect.min.x + 14.0, rect.max.y - 38.0),
                Vec2::new(100.0, 24.0),
            ),
            "Save",
            GREEN,
            true,
            false,
            8.0,
        )
        .clicked()
        {
            save = true;
        }
        if button(
            ui,
            Rect::from_min_size(
                Pos2::new(rect.min.x + 122.0, rect.max.y - 38.0),
                Vec2::new(100.0, 24.0),
            ),
            "Cancel",
            TEXT,
            true,
            false,
            8.0,
        )
        .clicked()
        {
            cancel = true;
        }
        let _ = text(
            painter,
            rect.min.x + 236.0,
            rect.max.y - 26.0,
            Align2::LEFT_CENTER,
            "One entry per line; wheel scrolls the list.",
            7.0,
            MUTED,
        );
        if save {
            let _ = self.state.save_filter();
        }
        if cancel {
            self.state.cancel_edit_filter();
        }
    }

    fn draw_wordlist_import(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let rect = paint_overlay_backdrop(ui, origin);
        let _ = text(
            painter,
            rect.min.x + 14.0,
            rect.min.y + 18.0,
            Align2::LEFT_CENTER,
            "IMPORT BRUTE WORDLISTS (pwd_lists/*.txt)",
            8.5,
            TEXT,
        );
        let mut close = false;
        if button(
            ui,
            Rect::from_min_size(
                Pos2::new(rect.max.x - 28.0, rect.min.y + 8.0),
                Vec2::new(16.0, 16.0),
            ),
            "X",
            TEXT,
            true,
            false,
            7.0,
        )
        .clicked()
        {
            close = true;
        }
        let slots = 7usize.min(crate::wordlists::WORDLIST_KINDS.len());
        let mut chosen_slot: Option<usize> = None;
        for i in 0..slots {
            let kind = &crate::wordlists::WORDLIST_KINDS[i];
            let btn = Rect::from_min_size(
                Pos2::new(rect.min.x + 14.0 + i as f32 * 67.0, rect.min.y + 48.0),
                Vec2::new(63.0, 20.0),
            );
            let active = self.state.wordlist_import_target == i;
            if button(
                ui,
                btn,
                kind.label,
                if active { Color32::WHITE } else { TEXT },
                true,
                active,
                6.2,
            )
            .on_hover_text(kind.hint)
            .clicked()
            {
                chosen_slot = Some(i);
            }
        }
        if let Some(slot) = chosen_slot {
            self.state.wordlist_import_target = slot.min(slots.saturating_sub(1));
            self.state.wordlist_import_status = None;
        }
        let slot = self.state.wordlist_import_target.min(slots.saturating_sub(1));
        let kind = &crate::wordlists::WORDLIST_KINDS[slot];
        let _ = text(
            painter,
            rect.min.x + 14.0,
            rect.min.y + 86.0,
            Align2::LEFT_CENTER,
            format!("Target: pwd_lists/{}  -  {}", kind.file, kind.hint),
            7.6,
            SKY,
        );
        let counts = format!(
            "Loaded: login {} | pass {} | FTP {}/{} | WF {}/{} | SSH {}",
            self.state.wordlists.count_kind(0),
            self.state.wordlists.count_kind(1),
            self.state.wordlists.count_kind(2),
            self.state.wordlists.count_kind(3),
            self.state.wordlists.count_kind(4),
            self.state.wordlists.count_kind(5),
            self.state.wordlists.count_kind(6),
        );
        let _ = text(
            painter,
            rect.min.x + 14.0,
            rect.min.y + 106.0,
            Align2::LEFT_CENTER,
            counts,
            7.0,
            MUTED,
        );
        if let Some((ok, message)) = &self.state.wordlist_import_status {
            let _ = text(
                painter,
                rect.min.x + 14.0,
                rect.min.y + 132.0,
                Align2::LEFT_CENTER,
                truncated(message, 96),
                7.2,
                if *ok { GREEN } else { Color32::from_rgb(255, 80, 80) },
            );
        }
        let _ = text(
            painter,
            rect.min.x + 14.0,
            rect.min.y + 162.0,
            Align2::LEFT_CENTER,
            "Source file path (absolute, or relative to the data directory):",
            7.2,
            MUTED,
        );
        input_field_ui(
            ui,
            origin,
            rect.min.x - origin.x + 14.0,
            rect.min.y - origin.y + 174.0,
            rect.width() - 28.0,
            22.0,
            &mut self.state.wordlist_import_path,
            7.5,
            false,
        );
        let _ = text(
            painter,
            rect.min.x + 14.0,
            rect.min.y + 214.0,
            Align2::LEFT_CENTER,
            "UTF-8 text, one entry per line (SSH: user:pass). Existing list is overwritten and reloaded.",
            6.8,
            MUTED,
        );
        let _ = text(
            painter,
            rect.min.x + 14.0,
            rect.min.y + 230.0,
            Align2::LEFT_CENTER,
            "Files land in <data_dir>/pwd_lists/ with private 0600 permissions (Unix); max 64 MiB.",
            6.8,
            MUTED,
        );
        let mut do_import = false;
        if button(
            ui,
            Rect::from_min_size(
                Pos2::new(rect.min.x + 14.0, rect.max.y - 42.0),
                Vec2::new(100.0, 24.0),
            ),
            "Import",
            GREEN,
            true,
            false,
            8.0,
        )
        .clicked()
        {
            do_import = true;
        }
        if button(
            ui,
            Rect::from_min_size(
                Pos2::new(rect.min.x + 122.0, rect.max.y - 42.0),
                Vec2::new(100.0, 24.0),
            ),
            "Close",
            TEXT,
            true,
            false,
            8.0,
        )
        .clicked()
        {
            close = true;
        }
        let _ = text(
            painter,
            rect.min.x + 236.0,
            rect.max.y - 30.0,
            Align2::LEFT_CENTER,
            "Select a slot above, paste the file path, then Import.",
            7.0,
            MUTED,
        );
        if do_import {
            let _ = self.state.import_wordlist_from_path();
            ui.ctx().request_repaint();
        }
        if close {
            self.state.close_wordlist_import();
        }
    }

    fn draw_file_picker(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let rect = paint_overlay_backdrop(ui, origin);
        let _ = text(
            painter,
            rect.min.x + 14.0,
            rect.min.y + 18.0,
            Align2::LEFT_CENTER,
            "IMPORT :: SELECT .TXT TARGET LIST",
            8.5,
            TEXT,
        );
        let list_top = rect.min.y + 42.0;
        let bottom_top = rect.max.y - 98.0;
        let mut chosen: Option<String> = None;
        let p = clip_painter(ui, rect);
        let mut y = list_top;
        let files = self.state.import_files.clone();
        if files.is_empty() {
            let _ = text(&p, rect.min.x + 16.0, y + 8.0, Align2::LEFT_CENTER, "No .txt files in data directory.", 7.5, MUTED);
            y += 20.0;
        }
        let visible_rows = ((bottom_top - list_top) / 16.0).floor().max(1.0) as usize;
        for file in files.iter().take(visible_rows) {
            let row = Rect::from_min_size(Pos2::new(rect.min.x + 12.0, y), Vec2::new(rect.width() - 24.0, 15.0));
            let resp = ui.interact(row, Id::new(("picker_file", file.as_str())), Sense::click());
            if resp.hovered() {
                painter.rect_filled(row, CornerRadius::ZERO, Color32::from_rgba_unmultiplied(82, 180, 229, 35));
            }
            let _ = text(&p, row.min.x + 4.0, row.center().y, Align2::LEFT_CENTER, truncated(file, 76), 7.5, TEXT);
            if resp.clicked() {
                chosen = Some(file.clone());
            }
            y += 16.0;
        }
        let _ = text(painter, rect.min.x + 14.0, rect.max.y - 86.0, Align2::LEFT_CENTER, "Or type a path:", 7.0, MUTED);
        input_field_ui(
            ui,
            origin,
            rect.min.x - origin.x + 14.0,
            rect.max.y - origin.y - 76.0,
            rect.width() - 28.0,
            18.0,
            &mut self.picker_manual_path,
            7.5,
            false,
        );
        let mut open_manual = false;
        let mut cancel = false;
        if button(ui, Rect::from_min_size(Pos2::new(rect.min.x + 14.0, rect.max.y - 42.0), Vec2::new(100.0, 24.0)), "Open", GREEN, true, false, 8.0).clicked() {
            open_manual = true;
        }
        if button(ui, Rect::from_min_size(Pos2::new(rect.min.x + 122.0, rect.max.y - 42.0), Vec2::new(100.0, 24.0)), "Cancel", TEXT, true, false, 8.0).clicked() {
            cancel = true;
        }
        if open_manual && !self.picker_manual_path.trim().is_empty() {
            chosen = Some(self.picker_manual_path.trim().to_string());
        }
        if cancel {
            self.state.close_file_picker();
        }
        if let Some(path) = chosen {
            self.state.choose_import_file(&path);
            self.picker_manual_path.clear();
        }
    }
}

fn rect_at(origin: Pos2, x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect::from_min_size(Pos2::new(origin.x + x, origin.y + y), Vec2::new(w, h))
}

fn label(painter: &egui::Painter, origin: Pos2, x: f32, y: f32, value: &str) {
    text(
        painter,
        origin.x + x,
        origin.y + y,
        Align2::LEFT_CENTER,
        value,
        8.5,
        TEXT,
    );
}

#[allow(clippy::too_many_arguments)]
fn input_field_ui(
    ui: &mut egui::Ui,
    origin: Pos2,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    value: &mut String,
    size: f32,
    password: bool,
) -> Response {
    input_field(ui, rect_at(origin, x, y, w, h), value, size, password)
}

fn format_log_line(line: &LogLine) -> String {
    match line.level {
        LogLevel::Default => format!("[{}] {}", line.time, line.text),
        LogLevel::Ok => format!("[{}][OK] {}", line.time, line.text),
        LogLevel::Notify => format!("[{}][*] {}", line.time, line.text),
        LogLevel::Error => format!("[{}]{}", line.time, line.text),
        LogLevel::Found => format!("[{}] {}", line.time, line.text),
        LogLevel::Debug => format!("[DEBUG] {}", line.text),
    }
}

fn series_points(
    graph: Rect,
    samples: &[crate::model::StatSample],
    value: impl Fn(&crate::model::StatSample) -> u64,
    max_val: f32,
) -> Vec<Pos2> {
    if samples.is_empty() {
        return vec![Pos2::new(graph.min.x, graph.max.y - 2.0), Pos2::new(graph.max.x, graph.max.y - 2.0)];
    }
    let n = samples.len();
    let mut points = Vec::with_capacity(n);
    for (i, sample) in samples.iter().enumerate() {
        let x = if n == 1 {
            graph.max.x
        } else {
            graph.min.x + i as f32 / (n - 1) as f32 * graph.width()
        };
        let v = value(sample) as f32;
        let norm = (v / max_val).clamp(0.0, 1.0);
        let y = graph.max.y - 3.0 - norm * (graph.height() - 8.0);
        points.push(Pos2::new(x, y));
    }
    points
}

fn draw_polyline(painter: &egui::Painter, points: &[Pos2], color: Color32) {
    for pair in points.windows(2) {
        painter.line_segment([pair[0], pair[1]], Stroke::new(1.2_f32, color));
    }
}

fn draw_me2_graph(painter: &egui::Painter, graph: Rect, history: &crate::model::StatsHistory) {
    let samples: Vec<_> = history.samples.iter().collect();
    let max_val = history.max_value().max(1) as f32;
    let owned: Vec<crate::model::StatSample> = samples.into_iter().cloned().collect();
    let points = series_points(graph, &owned, |s| s.cameras + s.basic_auth + s.other + s.ssh + s.alive, max_val);
    draw_polyline(painter, &points, Color32::from_rgb(250, 60, 40));
    let points2 = series_points(graph, &owned, |s| s.alive, max_val);
    draw_polyline(painter, &points2, Color32::from_rgb(82, 180, 229));
    let points3 = series_points(graph, &owned, |s| s.activity, max_val);
    draw_polyline(painter, &points3, Color32::from_rgb(80, 230, 120));
    let center_x = graph.center().x;
    painter.line_segment(
        [Pos2::new(center_x, graph.min.y), Pos2::new(center_x, graph.max.y)],
        Stroke::new(0.5_f32, Color32::from_rgba_unmultiplied(255, 0, 0, 120)),
    );
}

fn draw_qos_graph(painter: &egui::Painter, graph: Rect, history: &crate::model::StatsHistory) {
    let max_val = history.max_value().max(1) as f32;
    let n = history.samples.len();
    if n == 0 {
        return;
    }
    let colors = [
        (Category::Camera, Color32::from_rgb(255, 60, 60)),
        (Category::BasicAuth, Color32::from_rgb(120, 170, 255)),
        (Category::Other, ORANGE),
        (Category::Ssh, Color32::from_rgb(200, 40, 40)),
    ];
    for (cat, color) in colors {
        let val = |s: &crate::model::StatSample| match cat {
            Category::Camera => s.cameras,
            Category::BasicAuth => s.basic_auth,
            Category::Other => s.other,
            _ => s.ssh,
        };
        for (i, sample) in history.samples.iter().enumerate() {
            let v = val(sample) as f32;
            if v <= 0.0 {
                continue;
            }
            let x = graph.min.x + i as f32 / n.max(1) as f32 * graph.width();
            let h = (v / max_val).clamp(0.0, 1.0) * (graph.height() - 6.0);
            painter.line_segment(
                [Pos2::new(x, graph.max.y - 2.0), Pos2::new(x, graph.max.y - 2.0 - h)],
                Stroke::new(1.4_f32, color),
            );
        }
    }
}

fn draw_voice_graph(painter: &egui::Painter, graph: Rect, history: &crate::model::StatsHistory) {
    let max_val = history.max_value().max(1) as f32;
    let samples: Vec<crate::model::StatSample> = history.samples.iter().cloned().collect();
    let series: [(&dyn Fn(&crate::model::StatSample) -> u64, Color32); 5] = [
        (&|s| s.alive, Color32::WHITE),
        (&|s| s.cameras, Color32::from_rgb(255, 60, 60)),
        (&|s| s.basic_auth, Color32::from_rgb(120, 170, 255)),
        (&|s| s.other, ORANGE),
        (&|s| s.ssh, Color32::from_rgb(200, 40, 40)),
    ];
    for (f, color) in series {
        let pts = series_points(graph, &samples, f, max_val);
        draw_polyline(painter, &pts, color);
    }
}

fn draw_pie_graph(painter: &egui::Painter, graph: Rect, stats: &ScanStats) {
    let slices = [
        (stats.cameras, Color32::from_rgb(255, 60, 60)),
        (stats.basic_auth, Color32::from_rgb(120, 170, 255)),
        (stats.other, ORANGE),
        (stats.ssh, Color32::from_rgb(200, 40, 40)),
        (stats.telnet, GREEN),
        (stats.ftp, VIOLET),
        (stats.alive.saturating_sub(stats.found), SKY),
    ];
    let total: u64 = slices.iter().map(|(v, _)| *v).sum();
    let radius = (graph.height() * 0.42).min(42.0);
    let center = graph.center();
    if total == 0 {
        painter.circle_stroke(center, radius, Stroke::new(1.0_f32, Color32::from_rgb(70, 70, 70)));
        text(painter, center.x, center.y, Align2::CENTER_CENTER, "0", 9.0, MUTED);
        return;
    }
    let mut angle = -std::f32::consts::FRAC_PI_2;
    for (value, color) in slices {
        if value == 0 {
            continue;
        }
        let sweep = value as f32 / total as f32 * std::f32::consts::TAU;
        let steps = ((sweep / std::f32::consts::TAU) * 48.0).ceil().max(2.0) as usize;
        let mut points = vec![center];
        for i in 0..=steps {
            let a = angle + sweep * i as f32 / steps as f32;
            points.push(Pos2::new(center.x + a.cos() * radius, center.y + a.sin() * radius));
        }
        for pair in points.windows(2) {
            // Each triangle center->arc points.
            painter.add(egui::Shape::convex_polygon(
                vec![pair[0], pair[1], points[0]],
                color,
                Stroke::NONE,
            ));
        }
        angle += sweep;
    }
    painter.circle_filled(center, radius * 0.55, PANEL_BG);
    text(painter, center.x, center.y, Align2::CENTER_CENTER, total.to_string(), 9.0, Color32::WHITE);
}

#[allow(clippy::too_many_arguments)]
fn draw_world_map(
    ui: &egui::Ui,
    rect: Rect,
    counts: &HashMap<String, usize>,
    max_count: usize,
    selected: Option<&str>,
    clicked: &mut Option<Option<String>>,
    zoom: &mut f32,
    pan: &mut egui::Vec2,
) {
    let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
    painter.rect_filled(rect, CornerRadius::ZERO, Color32::BLACK);
    painter.rect_stroke(
        rect,
        CornerRadius::ZERO,
        Stroke::new(1.0_f32, Color32::WHITE),
        StrokeKind::Inside,
    );
    let p = clip_painter(ui, rect);
    let base = rect.shrink(2.0);
    let center = rect.center();
    let ctx = ui.ctx().clone();
    let pointer_pos = ctx.input(|i| i.pointer.interact_pos());
    let hovered = pointer_pos.is_some_and(|pos| rect.contains(pos));
    let resp = ui.interact(rect, Id::new("nesca_world_map_canvas"), Sense::click_and_drag());
    let mut map_zoom = *zoom;
    let mut map_pan = *pan;
    if let Some(cursor) = pointer_pos.filter(|pos| rect.contains(*pos)) {
        let scroll = ctx.input(|i| i.smooth_scroll_delta.y);
        if scroll.abs() > 0.01 {
            let factor = (1.0 + scroll * 0.0015).clamp(0.5, 2.0);
            apply_map_zoom(&mut map_zoom, &mut map_pan, rect, cursor, factor);
        }
    }
    if resp.dragged() {
        let delta = ctx.input(|i| {
            if i.pointer.button_down(egui::PointerButton::Primary)
                || i.pointer.button_down(egui::PointerButton::Middle)
            {
                i.pointer.delta()
            } else {
                Vec2::ZERO
            }
        });
        map_pan += delta;
        clamp_map_pan(rect, map_zoom, &mut map_pan);
    } else if hovered {
        let middle_delta = ctx.input(|i| {
            if i.pointer.button_down(egui::PointerButton::Middle) {
                i.pointer.delta()
            } else {
                Vec2::ZERO
            }
        });
        if middle_delta != Vec2::ZERO {
            map_pan += middle_delta;
            clamp_map_pan(rect, map_zoom, &mut map_pan);
        }
    }
    *zoom = map_zoom;
    *pan = map_pan;
    let project = |lon: f32, lat: f32| -> Pos2 {
        let bx = base.min.x + (lon + 180.0) / 360.0 * base.width();
        let by = base.min.y + (90.0 - lat) / 180.0 * base.height();
        Pos2::new(
            center.x + (bx - center.x) * map_zoom + map_pan.x,
            center.y + (by - center.y) * map_zoom + map_pan.y,
        )
    };
    // Ocean grid.
    for i in 1..6 {
        let x = rect.min.x + i as f32 * rect.width() / 6.0;
        p.line_segment(
            [Pos2::new(x, rect.min.y), Pos2::new(x, rect.max.y)],
            Stroke::new(0.3_f32, Color32::from_rgb(22, 32, 32)),
        );
    }
    for i in 1..3 {
        let y = rect.min.y + i as f32 * rect.height() / 3.0;
        p.line_segment(
            [Pos2::new(rect.min.x, y), Pos2::new(rect.max.x, y)],
            Stroke::new(0.3_f32, Color32::from_rgb(22, 32, 32)),
        );
    }
    let map = analytics::world_map();
    let border_color = Color32::from_rgb(60, 60, 60);
    for country in &map.countries {
        let count = counts.get(&country.code).copied().unwrap_or(0);
        let is_selected = selected.is_some_and(|s| s.eq_ignore_ascii_case(&country.code));
        let fill = if count > 0 {
            let intensity = (count as f32 / max_count.max(1) as f32).clamp(0.0, 1.0);
            let color = lerp_color(
                Color32::from_rgb(60, 30, 10),
                Color32::from_rgb(255, 95, 20),
                intensity,
            );
            Some(color)
        } else {
            None
        };
        for polygon in &country.polygons {
            if let Some(fill_color) = fill {
                // Simple centroid fan fill (works on concave shapes with minor artifacts).
                let mut cx = 0.0;
                let mut cy = 0.0;
                let mut projected: Vec<Pos2> = Vec::with_capacity(polygon.len());
                for &(lon, lat) in polygon {
                    let pt = project(lon, lat);
                    cx += pt.x;
                    cy += pt.y;
                    projected.push(pt);
                }
                if projected.len() >= 3 {
                    let center = Pos2::new(cx / projected.len() as f32, cy / projected.len() as f32);
                    for pair in projected.windows(2) {
                        p.add(egui::Shape::convex_polygon(
                            vec![center, pair[0], pair[1]],
                            fill_color,
                            Stroke::NONE,
                        ));
                    }
                    p.add(egui::Shape::convex_polygon(
                        vec![center, *projected.last().unwrap(), projected[0]],
                        fill_color,
                        Stroke::NONE,
                    ));
                }
            }
            let stroke = if is_selected {
                Stroke::new(1.2_f32, Color32::WHITE)
            } else if count > 0 {
                Stroke::new(0.6_f32, Color32::from_rgb(255, 140, 60))
            } else {
                Stroke::new(0.4_f32, border_color)
            };
            let mut prev: Option<Pos2> = None;
            for &(lon, lat) in polygon {
                let pt = project(lon, lat);
                if let Some(prev) = prev {
                    p.line_segment([prev, pt], stroke);
                }
                prev = Some(pt);
            }
            if let (Some(last), Some(first)) = (prev, polygon.first().map(|&(lon, lat)| project(lon, lat))) {
                p.line_segment([last, first], stroke);
            }
        }
        if is_selected || (count > 0 && max_count > 0 && count * 3 >= max_count) {
            let centroid = project(country.centroid_lon, country.centroid_lat);
            if count > 0 {
                let label = text(&p, centroid.x, centroid.y, Align2::CENTER_CENTER, count.to_string(), 7.0, Color32::WHITE);
                let _ = label;
            }
        }
    }
    if let Some(selected) = selected {
        if let Some(country) = map.by_code(selected) {
            let centroid = project(country.centroid_lon, country.centroid_lat);
            let _ = text(&p, centroid.x, centroid.y + 10.0, Align2::CENTER_CENTER, &country.name, 7.5, Color32::WHITE);
        }
    }
    if resp.clicked() {
        if let Some(pos) = pointer_pos.filter(|pos| rect.contains(*pos)) {
            let bx = center.x + (pos.x - center.x - map_pan.x) / map_zoom.max(0.01);
            let by = center.y + (pos.y - center.y - map_pan.y) / map_zoom.max(0.01);
            let lon = (bx - base.min.x) / base.width().max(f32::EPSILON) * 360.0 - 180.0;
            let lat = 90.0 - (by - base.min.y) / base.height().max(f32::EPSILON) * 180.0;
            *clicked = Some(map.country_at(lon, lat).map(|c| c.code.clone()));
        }
    }
}

fn is_still_image_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let path = lower.split('?').next().unwrap_or(lower.as_str());
    path.contains("image.cgi")
        || path.contains("/jpg/")
        || path.contains("/picture")
        || path.contains("snapshot")
        || path.ends_with(".jpg")
        || path.ends_with(".jpeg")
}

fn apply_selected_port_presets(session: &mut SessionData) {
    if session.port_presets.is_empty() {
        return;
    }
    let ports = crate::ports::ports_for_presets(&session.port_presets);
    match session.scan_mode {
        ScanInputMode::Ip => session.ports_ip = ports,
        ScanInputMode::Dns => session.ports_dns = ports,
    }
}

fn clamp_map_pan(rect: Rect, zoom: f32, pan: &mut Vec2) {
    let max_x = rect.width() * zoom.max(1.0) * 0.75;
    let max_y = rect.height() * zoom.max(1.0) * 0.75;
    pan.x = pan.x.clamp(-max_x, max_x);
    pan.y = pan.y.clamp(-max_y, max_y);
}

fn curved_edge_points(a: Pos2, b: Pos2) -> Vec<Pos2> {
    let delta = b - a;
    let len = delta.length().max(1.0);
    let normal = Vec2::new(-delta.y, delta.x) / len;
    let ctrl = a + delta * 0.5 + normal * len * 0.11;
    (0..=10)
        .map(|i| {
            let t = i as f32 / 10.0;
            let one = 1.0 - t;
            (a.to_vec2() * (one * one)
                + ctrl.to_vec2() * (2.0 * one * t)
                + b.to_vec2() * (t * t))
                .to_pos2()
        })
        .collect()
}

fn apply_map_zoom(zoom: &mut f32, pan: &mut Vec2, rect: Rect, anchor: Pos2, factor: f32) {
    let old_zoom = *zoom;
    let new_zoom = (old_zoom * factor).clamp(0.75, 12.0);
    if (new_zoom - old_zoom).abs() < 0.001 {
        return;
    }
    let offset = anchor - rect.center() - *pan;
    *pan = anchor - rect.center() - offset * (new_zoom / old_zoom);
    *zoom = new_zoom;
    clamp_map_pan(rect, *zoom, pan);
}

impl egui_software_backend::App for NescaApp {
    fn ui(&mut self, ui: &mut egui::Ui, _backend: &mut egui_software_backend::SoftwareBackend) {
        let ctx = ui.ctx().clone();
        self.update_ui_zoom(&ctx);
        self.state.poll_events();
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(Color32::from_rgb(6, 6, 6)).inner_margin(0.0))
            .show_inside(ui, |ui| {
                let available = ui.available_rect_before_wrap();
                let content_over = available.width() < WIN_W || available.height() < WIN_H;
                let overlay_open = self.state.job_window
                    || self.state.map_window
                    || self.state.net_window
                    || self.state.camera_window.is_some()
                    || self.state.ssh_window.is_some()
                    || self.state.ssh_service_window.is_some()
                    || self.state.telnet_window.is_some()
                    || self.state.ftp_window.is_some()
                    || self.state.edit_filter_open
                    || self.state.wordlist_import_open
                    || self.state.file_picker_open
                    || self.state.dataflow_window;
                if content_over && !overlay_open {
                    let (sx, sy) =
                        ui.ctx().input(|i| (i.smooth_scroll_delta.x, i.smooth_scroll_delta.y));
                    self.ui_pan.x -= sx;
                    self.ui_pan.y -= sy;
                }
                if content_over {
                    let delta = ui.ctx().input(|i| {
                        if i.pointer.button_down(egui::PointerButton::Middle) {
                            i.pointer.delta()
                        } else {
                            egui::Vec2::ZERO
                        }
                    });
                    self.ui_pan -= delta;
                }
                let max_pan_x = (WIN_W - available.width()).max(0.0);
                let max_pan_y = (WIN_H - available.height()).max(0.0);
                self.ui_pan.x = self.ui_pan.x.clamp(0.0, max_pan_x);
                self.ui_pan.y = self.ui_pan.y.clamp(0.0, max_pan_y);
                let offset_x = if available.width() > WIN_W {
                    (available.width() - WIN_W) / 2.0
                } else {
                    -self.ui_pan.x
                };
                let offset_y = if available.height() > WIN_H {
                    (available.height() - WIN_H) / 2.0
                } else {
                    -self.ui_pan.y
                };
                let origin = available.min + Vec2::new(offset_x, offset_y);
                let win_rect = Rect::from_min_size(origin, Vec2::new(WIN_W, WIN_H));
                ui.set_clip_rect(available);
                ui.painter().rect_filled(available, CornerRadius::ZERO, Color32::BLACK);
                paint_gradient(
                    ui.painter(),
                    win_rect,
                    Color32::from_rgb(16, 16, 16),
                    Color32::BLACK,
                    32,
                );
                ui.painter().rect_stroke(
                    win_rect,
                    CornerRadius::ZERO,
                    Stroke::new(1.0_f32, Color32::from_rgb(82, 82, 82)),
                    StrokeKind::Inside,
                );

                self.draw_header(ui, origin);
                self.draw_tabs(ui, origin);
                ui.add_enabled_ui(!overlay_open, |ui| {
                    self.draw_scan_tabs(ui, origin);
                    ui.painter().line_segment(
                        [Pos2::new(origin.x + 10.0, origin.y + 214.0), Pos2::new(origin.x + 490.0, origin.y + 214.0)],
                        Stroke::new(0.6_f32, Color32::WHITE),
                    );
                    self.draw_stats(ui, origin);
                    self.draw_visualizer(ui, origin);
                    self.draw_log_panel(ui, origin);
                    self.draw_bottom_bar(ui, origin);
                });

                let mut open_from_overlay: Option<FoundRecord> = None;
                if self.state.job_window {
                    open_from_overlay = self.draw_job_overlay(ui, origin);
                }
                if self.state.map_window {
                    if let Some(record) = self.draw_map_overlay(ui, origin) {
                        open_from_overlay = Some(record);
                    }
                }
                if self.state.net_window {
                    self.draw_network_window(ui, origin);
                }
                if let Some(record) = open_from_overlay {
                    self.state.open_record(&record);
                }
                if self.state.camera_window.is_some() {
                    self.draw_camera_window(ui, origin);
                } else {
                    self.frame_texture = None;
                }
                if self.state.ssh_window.is_some() {
                    self.draw_ssh_window(ui, origin);
                }
                if self.state.ssh_service_window.is_some() {
                    self.draw_ssh_service_window(ui, origin);
                }
                if self.state.telnet_window.is_some() {
                    self.draw_telnet_window(ui, origin);
                }
                if self.state.ftp_window.is_some() {
                    self.draw_ftp_window(ui, origin);
                } else {
                    self.ftp_texture = None;
                    self.ftp_uploaded_seq = u64::MAX;
                }
                if self.state.edit_filter_open {
                    self.draw_edit_filter(ui, origin);
                }
                if self.state.wordlist_import_open {
                    self.draw_wordlist_import(ui, origin);
                }
                if self.state.file_picker_open {
                    self.draw_file_picker(ui, origin);
                }
                if self.state.dataflow_window {
                    self.draw_dataflow_window(ui, origin);
                }
            });
        if self.state.is_running()
            || self.state.camera_window.as_ref().is_some_and(|v| v.probing)
            || self.state.player.is_some()
            || self.state.ssh_window.is_some()
            || self
                .state
                .ssh_service_window
                .as_ref()
                .is_some_and(|v| v.busy)
            || self.state.telnet_window.is_some()
            || self.state.ftp_window.as_ref().is_some_and(|v| v.busy)
        {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
        if self.state.latest_frame.is_some() {
            ui.ctx().request_repaint();
        }
    }
}

impl NescaApp {
    fn draw_dataflow_window(&mut self, ui: &mut egui::Ui, origin: Pos2) {
        let painter_owned = ui.painter().clone();
        let painter = &painter_owned;
        let rect = paint_overlay_backdrop(ui, origin);
        let _ = text(
            painter,
            rect.min.x + 14.0,
            rect.min.y + 18.0,
            Align2::LEFT_CENTER,
            "DATAFLOW :: SEND / RECV",
            8.5,
            TEXT,
        );
        if button(
            ui,
            Rect::from_min_size(
                Pos2::new(rect.max.x - 28.0, rect.min.y + 8.0),
                Vec2::new(16.0, 16.0),
            ),
            "X",
            TEXT,
            true,
            false,
            7.0,
        )
        .clicked()
        {
            self.state.toggle_dataflow_window();
        }
        let pane_h = ((rect.height() - 40.0 - 10.0 - 14.0) / 2.0).max(80.0);
        let send_rect = Rect::from_min_size(
            Pos2::new(rect.min.x + 14.0, rect.min.y + 40.0),
            Vec2::new(rect.width() - 28.0, pane_h),
        );
        let recv_rect = Rect::from_min_size(
            Pos2::new(rect.min.x + 14.0, send_rect.max.y + 10.0),
            Vec2::new(rect.width() - 28.0, pane_h),
        );
        for (r, title, content) in [
            (send_rect, ">>> SENT", &self.state.dataflow_send),
            (recv_rect, "<<< RECEIVED", &self.state.dataflow_recv),
        ] {
            painter.rect_filled(r, CornerRadius::ZERO, Color32::BLACK);
            painter.rect_stroke(
                r,
                CornerRadius::ZERO,
                Stroke::new(1.0_f32, Color32::from_rgb(90, 90, 90)),
                StrokeKind::Inside,
            );
            let p = clip_painter(ui, r);
            let _ = text(&p, r.min.x + 8.0, r.min.y + 12.0, Align2::LEFT_CENTER, title, 7.2, MUTED);
            if content.is_empty() {
                let _ = text(&p, r.min.x + 10.0, r.min.y + 30.0, Align2::LEFT_CENTER, "No traffic captured yet.", 7.5, MUTED);
                continue;
            }
            let line_h = 11.5;
            let max_lines = ((r.height() - 24.0) / line_h).max(1.0) as usize;
            let all_lines: Vec<&str> = content.lines().collect();
            let start = all_lines.len().saturating_sub(max_lines);
            for (i, line) in all_lines[start..].iter().enumerate() {
                let y = r.min.y + 24.0 + i as f32 * line_h;
                let color = if line.starts_with('>') {
                    SKY
                } else if line.starts_with('<') {
                    ORANGE
                } else {
                    TEXT
                };
                let _ = text(&p, r.min.x + 8.0, y, Align2::LEFT_CENTER, truncated(line, 112), 7.2, color);
            }
        }
    }
}

#[cfg(test)]
mod map_view_tests {
    use super::*;

    #[test]
    fn still_image_urls_are_recognized() {
        assert!(is_still_image_url("http://93.87.72.254:8082/axis-cgi/jpg/image.cgi"));
        assert!(is_still_image_url("http://x/snapshot.jpg?x=1"));
        assert!(!is_still_image_url("http://93.87.72.254:8082/mjpg/video.mjpg"));
        assert!(!is_still_image_url("http://89.56.225.46:80/videostream.cgi?user=admin&pwd="));
    }

    #[test]
    fn map_zoom_keeps_cursor_anchor_stable() {
        let rect = Rect::from_min_size(Pos2::new(10.0, 20.0), Vec2::new(476.0, 284.0));
        let center = rect.center();
        let mut zoom = 1.0f32;
        let mut pan = Vec2::ZERO;
        let anchor = Pos2::new(center.x + 80.0, center.y - 40.0);
        let world_before = (anchor - center - pan) / zoom;
        apply_map_zoom(&mut zoom, &mut pan, rect, anchor, 1.5);
        let world_after = (anchor - center - pan) / zoom;
        assert!((world_before - world_after).length() < 0.01);
        assert!((zoom - 1.5).abs() < 0.001);
    }

    #[test]
    fn service_presets_fill_active_scan_mode_ports() {
        let mut session = SessionData::default();
        session.scan_mode = ScanInputMode::Ip;
        session.port_presets = vec!["cameras".to_string(), "ssh".to_string()];
        apply_selected_port_presets(&mut session);
        assert!(session.ports_ip.split(',').any(|p| p == "554"));
        assert!(session.ports_ip.split(',').any(|p| p == "8000"));
        assert!(session.ports_ip.split(',').any(|p| p == "22"));

        session.scan_mode = ScanInputMode::Dns;
        apply_selected_port_presets(&mut session);
        assert_eq!(session.ports_dns, session.ports_ip);
        session.port_presets = vec!["all".to_string()];
        apply_selected_port_presets(&mut session);
        assert_eq!(session.ports_dns, crate::ports::DEFAULT_PORTS);
    }

    #[test]
    fn map_zoom_and_pan_are_clamped() {
        let rect = Rect::from_min_size(Pos2::new(0.0, 0.0), Vec2::new(476.0, 284.0));
        let mut zoom = 1.0f32;
        let mut pan = Vec2::new(5000.0, -5000.0);
        apply_map_zoom(&mut zoom, &mut pan, rect, rect.center(), 100.0);
        assert!(zoom <= 12.0);
        apply_map_zoom(&mut zoom, &mut pan, rect, rect.center(), 0.001);
        assert!(zoom >= 0.75);
        clamp_map_pan(rect, 1.0, &mut pan);
        assert!(pan.x.abs() <= rect.width() * 0.75 + 0.01);
        assert!(pan.y.abs() <= rect.height() * 0.75 + 0.01);
    }
}

pub fn run(state: AppState) -> Result<(), String> {
    let icon_rgba = image::load_from_memory(include_bytes!("../assets/icon.png"))
        .map_err(|e| format!("cannot decode app icon: {e}"))?
        .to_rgba8();
    let (icon_w, icon_h) = icon_rgba.dimensions();
    let icon = egui::IconData {
        rgba: icon_rgba.into_raw(),
        width: icon_w,
        height: icon_h,
    };
    let viewport = egui::ViewportBuilder::default()
        .with_title("nesca-rs — port of original NESCA 3 to Rust")
        .with_inner_size([WIN_W, WIN_H])
        .with_min_inner_size([WIN_W, WIN_H])
        .with_resizable(false)
        .with_decorations(false)
        .with_icon(icon);
    let settings = egui_software_backend::SoftwareBackendAppConfiguration::new()
        .viewport_builder(viewport);
    let state = std::cell::RefCell::new(Some(state));
    egui_software_backend::run_app_with_software_backend(settings, move |ctx| {
        let state = state.borrow_mut().take().expect("app factory called once");
        NescaApp::new(&ctx, state)
    })
    .map_err(|e| e.to_string())
}
