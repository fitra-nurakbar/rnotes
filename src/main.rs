mod config;
mod crypto;
mod domain;
mod error;
mod services;
mod storage;
mod ui_bridge;

use std::cell::RefCell;
use std::error::Error;
use std::rc::Rc;

use config::AppConfig;
use services::attachments::AttachmentStore;
use services::note_service::NoteService;
use storage::paths::resolve_database_path;
use storage::sqlite::SqliteRepository;
use ui_bridge::{AppController, attach_callbacks, start_background_timers};

slint::include_modules!();

fn main() -> Result<(), Box<dyn Error>> {
    let db_path = resolve_database_path()?;
    let repo = SqliteRepository::open(&db_path)?;
    let service = NoteService::new(Box::new(repo))?;
    let attachments = AttachmentStore::new_default()?;
    let config = AppConfig::load_or_default();

    let app = AppWindow::new()?;
    let _ = slint::set_xdg_app_id("rnotes");
    let controller = Rc::new(RefCell::new(AppController::new(
        service,
        attachments,
        config,
    )?));

    {
        let mut state = controller.borrow_mut();
        state.apply_initial_config(&app);
        state.sync_all(&app);
    }
    attach_callbacks(&app, Rc::clone(&controller));
    let _housekeeping_timer = start_background_timers(&app, Rc::clone(&controller));

    let run_res = app.run();
    // Guarantee any in-flight debounced edit is flushed before process exit
    controller.borrow_mut().flush_dirty(None);
    run_res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::platform::{Platform, WindowAdapter, WindowEvent};
    use slint::{LogicalPosition, ModelRc, PhysicalSize, Rgb8Pixel, SharedString, VecModel};
    use std::cell::Cell;
    use std::time::Duration;

    struct HeadlessPlatform {
        window: Rc<MinimalSoftwareWindow>,
        clock: Rc<Cell<Duration>>,
    }

    impl Platform for HeadlessPlatform {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
            Ok(self.window.clone())
        }

        fn duration_since_start(&self) -> Duration {
            self.clock.get()
        }
    }

    #[test]
    fn maximized_window_expands_editor_pane_across_full_width() {
        const WIDTH: usize = 1920;
        const HEIGHT: usize = 1080;
        const BORDER: Rgb8Pixel = Rgb8Pixel {
            r: 229,
            g: 231,
            b: 235,
        };
        const EDITOR_BG: Rgb8Pixel = Rgb8Pixel {
            r: 255,
            g: 255,
            b: 255,
        };
        const SIDEBAR_BG: Rgb8Pixel = Rgb8Pixel {
            r: 244,
            g: 245,
            b: 247,
        };

        let clock = Rc::new(Cell::new(Duration::ZERO));
        let sw_window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        sw_window.set_size(PhysicalSize::new(WIDTH as u32, HEIGHT as u32));
        slint::platform::set_platform(Box::new(HeadlessPlatform {
            window: sw_window.clone(),
            clock: Rc::clone(&clock),
        }))
        .expect("headless Slint platform should register cleanly");

        let app = AppWindow::new().expect("AppWindow should instantiate");
        app.set_window_maximized(true);
        app.set_sidebar_width_px(170);
        app.set_note_list_width_px(460);
        app.set_has_note(true);
        app.set_note_content(SharedString::from("Hello maximized workspace"));

        let render_step = |buf: &mut Vec<Rgb8Pixel>, advance: Duration| {
            clock.set(clock.get() + advance);
            app.window().request_redraw();
            slint::platform::update_timers_and_animations();
            let rendered = sw_window.draw_if_needed(|renderer| {
                renderer.render(buf, WIDTH);
            });
            assert!(rendered, "expected MinimalSoftwareWindow to render frame");
        };

        let render_frame = |buf: &mut Vec<Rgb8Pixel>| {
            render_step(buf, Duration::from_millis(250));
        };

        let mut buf = vec![Rgb8Pixel::default(); WIDTH * HEIGHT];

        let cases = [
            (
                "Markdown Edit",
                NoteKind::Markdown,
                EditorMode::Edit,
                false,
                false,
            ),
            (
                "Collapsed Rail",
                NoteKind::Markdown,
                EditorMode::Edit,
                false,
                true,
            ),
            (
                "Markdown Split",
                NoteKind::Markdown,
                EditorMode::Split,
                false,
                false,
            ),
            (
                "Markdown Preview",
                NoteKind::Markdown,
                EditorMode::Preview,
                false,
                false,
            ),
            ("Plain", NoteKind::Plain, EditorMode::Edit, false, false),
            ("Code", NoteKind::Code, EditorMode::Edit, false, false),
            (
                "Focus Mode",
                NoteKind::Markdown,
                EditorMode::Split,
                true,
                false,
            ),
        ];

        for (label, kind, mode, focus, collapsed) in cases {
            app.set_note_kind(kind);
            app.set_editor_mode(mode);
            app.set_focus_mode(focus);
            app.set_sidebar_collapsed(collapsed);
            render_frame(&mut buf);

            // Integrated 30px Standard Notes titlebar (`y = 0..30`) + hairline divider (`y = 30`).
            assert_eq!(
                buf[10 * WIDTH + 500],
                SIDEBAR_BG,
                "{label}: expected integrated titlebar background at x=500, y=10"
            );
            assert_eq!(
                buf[30 * WIDTH + 500],
                BORDER,
                "{label}: expected titlebar divider at x=500, y=30"
            );

            // Full-width bottom status bar divider at `y = HEIGHT - 29` (`1051`) spans `x = 0..1919`.
            let status_divider_y = HEIGHT - 29;
            assert_eq!(
                buf[status_divider_y * WIDTH],
                BORDER,
                "{label}: expected bottom status bar divider at x=0, y={status_divider_y}"
            );
            assert_eq!(
                buf[status_divider_y * WIDTH + WIDTH - 1],
                BORDER,
                "{label}: expected bottom status bar divider to reach right edge x={}",
                WIDTH - 1
            );
            assert_eq!(
                buf[(HEIGHT - 10) * WIDTH + WIDTH - 1],
                SIDEBAR_BG,
                "{label}: expected unified bottom status bar background at bottom-right"
            );

            // EditorPane right edge (`y = 500, x = 1919`) should be filled (no half-screen truncation).
            if matches!(kind, NoteKind::Markdown | NoteKind::Plain) {
                assert_eq!(
                    buf[500 * WIDTH + WIDTH - 1],
                    EDITOR_BG,
                    "{label}: expected editor background at right edge x={}, y=500",
                    WIDTH - 1
                );
            } else {
                // Code editor uses Theme.code-bg (#f5f6f8)
                assert_eq!(
                    buf[500 * WIDTH + WIDTH - 1],
                    Rgb8Pixel {
                        r: 245,
                        g: 246,
                        b: 248,
                    },
                    "{label}: expected code editor background at right edge x={}, y=500",
                    WIDTH - 1
                );
            }

            // In Split mode (non-focus, expanded sidebar), verify 1px vertical split divider near EditorPane midpoint.
            if mode == EditorMode::Split && kind == NoteKind::Markdown && !focus && !collapsed {
                let editor_x_start = 170 + 5 + 460 + 5;
                let expected_mid = editor_x_start + (WIDTH - editor_x_start) / 2;
                let has_split_divider = ((expected_mid - 3)..=(expected_mid + 3))
                    .any(|x| buf[300 * WIDTH + x] == BORDER);
                assert!(
                    has_split_divider,
                    "{label}: expected 1px split divider near x={expected_mid} at y=300"
                );
            }
        }

        // Dynamic 3-pane resize / collapse / maximize checks
        app.set_note_kind(NoteKind::Markdown);
        app.set_editor_mode(EditorMode::Edit);
        app.set_focus_mode(false);
        app.set_sidebar_collapsed(false);
        app.set_sidebar_width_px(170);

        // 1. Narrow NoteList (150px)
        app.set_note_list_width_px(150);
        render_frame(&mut buf);
        assert_eq!(buf[500 * WIDTH + 170 + 5 + 150 + 2], BORDER);
        assert_eq!(buf[500 * WIDTH + WIDTH - 1], EDITOR_BG);

        // 2. Wide NoteList (1500px) leaving narrow 240px EditorPane
        app.set_note_list_width_px(1500);
        render_frame(&mut buf);
        assert_eq!(buf[500 * WIDTH + 170 + 5 + 1500 + 2], BORDER);
        assert_eq!(buf[500 * WIDTH + WIDTH - 1], EDITOR_BG);

        // 3. Collapsed EditorPane (NoteList fills up to right-edge splitter at x = 1915..1919)
        app.set_editor_collapsed(true);
        render_frame(&mut buf);
        assert_eq!(buf[500 * WIDTH + WIDTH - 6], EDITOR_BG);
        assert_eq!(buf[500 * WIDTH + WIDTH - 3], BORDER);

        // 4. Full-width Sidebar (Sidebar fills x = 0..1914 with Splitter 1 at x = 1915..1919)
        app.set_editor_collapsed(false);
        app.set_sidebar_maximized(true);
        render_frame(&mut buf);
        assert_eq!(buf[500 * WIDTH + WIDTH - 6], SIDEBAR_BG);
        assert_eq!(buf[500 * WIDTH + WIDTH - 3], BORDER);

        // 5. Custom Top-Z-Order Tooltip Overlay checks (unoccluded, edge-clamped, flip-above, dark theme)
        app.set_sidebar_maximized(false);
        app.set_sidebar_collapsed(false);
        app.set_editor_collapsed(false);
        let tip = app.global::<TooltipState>();
        let theme = app.global::<Theme>();
        theme.set_palette_index(1); // Clean Daylight

        const LIGHT_TIP_BORDER: Rgb8Pixel = Rgb8Pixel {
            r: 203,
            g: 213,
            b: 225,
        };
        const LIGHT_ACCENT: Rgb8Pixel = Rgb8Pixel {
            r: 8,
            g: 109,
            b: 214,
        };
        const DARK_TIP_BG: Rgb8Pixel = Rgb8Pixel {
            r: 39,
            g: 45,
            b: 56,
        };
        const DARK_TIP_BORDER: Rgb8Pixel = Rgb8Pixel {
            r: 63,
            g: 72,
            b: 89,
        };
        const DARK_SIDEBAR_BG: Rgb8Pixel = Rgb8Pixel {
            r: 22,
            g: 24,
            b: 29,
        };

        // 5a. Editor header tooltip renders on top of Tag Bar (`y = 82..112`) without occlusion.
        tip.invoke_show(
            SharedString::from("Attach file"),
            SharedString::from(""),
            1700.0,
            42.0,
            32.0,
            32.0,
            0,
        );
        render_frame(&mut buf);
        let has_editor_tip_border =
            (80..=114).any(|y| (1620..1800).any(|x| buf[y * WIDTH + x] == LIGHT_TIP_BORDER));
        let has_editor_tip_accent =
            (80..=114).any(|y| (1620..1800).any(|x| buf[y * WIDTH + x] == LIGHT_ACCENT));
        assert!(
            has_editor_tip_border && has_editor_tip_accent,
            "expected unoccluded custom tooltip above EditorPane Tag Bar"
        );

        // 5b. Right-edge clamping keeps tooltip border inside `WIDTH - 8px` (only soft shadow fades outside).
        tip.invoke_show(
            SharedString::from("Note options"),
            SharedString::from(""),
            1880.0,
            42.0,
            32.0,
            32.0,
            0,
        );
        render_frame(&mut buf);
        let right_border_clamped = (80..=114)
            .any(|y| ((WIDTH - 12)..=(WIDTH - 8)).any(|x| buf[y * WIDTH + x] == LIGHT_TIP_BORDER));
        let border_outside_margin = (80..=114)
            .any(|y| ((WIDTH - 7)..WIDTH).any(|x| buf[y * WIDTH + x] == LIGHT_TIP_BORDER));
        assert!(
            right_border_clamped && !border_outside_margin,
            "expected right-edge tooltip clamping inside WIDTH - 8px margin"
        );

        // 5c. Bottom status bar button automatically flips tooltip above (`y = 1014..1046`).
        tip.invoke_show(
            SharedString::from("Preferences"),
            SharedString::from("Ctrl+,"),
            8.0,
            1054.0,
            22.0,
            22.0,
            0,
        );
        render_frame(&mut buf);
        let has_flipped_tip_border =
            (1014..=1048).any(|y| (8..220).any(|x| buf[y * WIDTH + x] == LIGHT_TIP_BORDER));
        assert!(
            has_flipped_tip_border,
            "expected bottom-bar tooltip to flip cleanly above the button"
        );

        // 5d. Dark theme updates tooltip surface and border colors.
        theme.set_palette_index(0); // Dark Charcoal
        render_frame(&mut buf);
        let has_dark_tip = (1014..=1048).any(|y| {
            (8..220).any(|x| {
                let px = buf[y * WIDTH + x];
                px == DARK_TIP_BG || px == DARK_TIP_BORDER
            })
        });
        assert!(
            has_dark_tip,
            "expected dark theme tooltip surface/border colors"
        );

        // 5e. Hiding tooltip removes overlay pixels cleanly.
        tip.invoke_hide();
        render_frame(&mut buf);
        assert_eq!(
            buf[1024 * WIDTH + 20],
            DARK_SIDEBAR_BG,
            "expected sidebar background after hiding tooltip"
        );

        // 6. Smooth Sidebar collapse animation (`180ms` ease-in-out between `170px` and `44px`)
        theme.set_palette_index(1);
        app.set_sidebar_width_px(170);
        app.set_sidebar_collapsed(false);
        render_frame(&mut buf);
        assert_eq!(buf[500 * WIDTH + 170 + 2], BORDER);

        // Start collapse animation and sample mid-flight (+90ms)
        app.set_sidebar_collapsed(true);
        render_step(&mut buf, Duration::from_millis(90));
        let mid_divider_x = (47..=168).find(|&x| buf[500 * WIDTH + x] == BORDER);
        assert!(
            mid_divider_x.is_some(),
            "expected animated sidebar splitter strictly between 47 and 168 at t=90ms"
        );

        // Settle animation (+200ms) -> rests at 44px rail (`splitter center = 46`)
        render_step(&mut buf, Duration::from_millis(200));
        assert_eq!(
            buf[500 * WIDTH + 44 + 2],
            BORDER,
            "expected sidebar splitter to settle at 44px rail"
        );

        // 7a. Long Plain Text note vertical scrolling & full-width wrapping
        app.set_sidebar_collapsed(false);
        app.set_sidebar_width_px(200);
        app.set_note_list_width_px(320);
        app.set_editor_collapsed(false);
        app.set_focus_mode(false);
        app.set_note_kind(NoteKind::Plain);
        app.set_selected_note_id(SharedString::from("long-note"));
        let long_body = (1..=120)
            .map(|i| {
                format!(
                    "• Line {i}: Migrasi Google Workspace — investigasi rekonsiliasi email yang panjang."
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        app.set_note_content(SharedString::from(long_body));
        render_step(&mut buf, Duration::from_millis(220));
        assert!(
            app.get_editor_input_width() > 1000.0,
            "expected editor TextInput to span pane width minus padding, got {}",
            app.get_editor_input_width()
        );
        assert!(
            app.get_editor_content_height() > app.get_editor_visible_height() + 300.0,
            "expected long note content height ({}) to exceed visible height ({}) by >300px",
            app.get_editor_content_height(),
            app.get_editor_visible_height()
        );

        // Verify custom slim theme-matched scrollbar (4px thumb at WIDTH-6..WIDTH-2, transparent track at WIDTH-12)
        const LIGHT_THUMB: Rgb8Pixel = Rgb8Pixel {
            r: 203,
            g: 213,
            b: 225,
        };
        const DARK_THUMB: Rgb8Pixel = Rgb8Pixel {
            r: 60,
            g: 67,
            b: 82,
        };
        theme.set_palette_index(1);
        render_frame(&mut buf);
        let has_light_slim_thumb = (140..900)
            .any(|y| ((WIDTH - 6)..(WIDTH - 2)).any(|x| buf[y * WIDTH + x] == LIGHT_THUMB));
        let clean_idle_margin_at_12px =
            (140..900).all(|y| buf[y * WIDTH + (WIDTH - 12)] == EDITOR_BG);
        assert!(
            has_light_slim_thumb && clean_idle_margin_at_12px,
            "expected 4px Clean Daylight scrollbar thumb near right edge with clean inner margin"
        );

        theme.set_palette_index(0); // Dark Charcoal
        render_frame(&mut buf);
        let has_dark_slim_thumb = (140..900)
            .any(|y| ((WIDTH - 6)..(WIDTH - 2)).any(|x| buf[y * WIDTH + x] == DARK_THUMB));
        assert!(
            has_dark_slim_thumb,
            "expected slim scrollbar thumb to adapt to Dark Charcoal theme"
        );
        theme.set_palette_index(1);

        sw_window.dispatch_event(WindowEvent::PointerScrolled {
            position: LogicalPosition::new(1200.0, 500.0),
            delta_x: 0.0,
            delta_y: -300.0,
        });
        render_frame(&mut buf);
        assert!(
            app.get_editor_scroll_y() < -50.0,
            "expected mouse wheel scroll down to change editor scroll y, got {}",
            app.get_editor_scroll_y()
        );

        app.set_selected_note_id(SharedString::from("other-note"));
        render_frame(&mut buf);
        assert!(
            app.get_editor_scroll_y().abs() < 0.5,
            "expected editor scroll y to reset to 0 on note switch, got {}",
            app.get_editor_scroll_y()
        );

        // 7b. Long NoteList vertical scrolling with 30 notes
        let many_notes: Vec<NoteItem> = (1..=30)
            .map(|i| NoteItem {
                id: SharedString::from(format!("n-{i}")),
                title: SharedString::from(format!("Note #{i}")),
                preview: SharedString::from("Preview summary text"),
                updated_label: SharedString::from("Just now"),
                pinned: false,
                starred: false,
                archived: false,
                trashed: false,
                locked: false,
                protected: false,
                multi_selected: false,
                kind_badge: SharedString::from("markdown"),
                tag_summary: SharedString::default(),
                checklist_summary: SharedString::default(),
                tags: ModelRc::new(VecModel::from(Vec::<SharedString>::new())),
            })
            .collect();
        app.set_notes(ModelRc::new(VecModel::from(many_notes)));
        render_frame(&mut buf);
        assert!(
            app.get_note_list_content_height() > app.get_note_list_visible_height() + 300.0,
            "expected 30 notes content height ({}) to exceed visible height ({}) by >300px",
            app.get_note_list_content_height(),
            app.get_note_list_visible_height()
        );

        sw_window.dispatch_event(WindowEvent::PointerScrolled {
            position: LogicalPosition::new(320.0, 500.0),
            delta_x: 0.0,
            delta_y: -300.0,
        });
        render_frame(&mut buf);
        assert!(
            app.get_note_list_scroll_y() < -50.0,
            "expected mouse wheel scroll down to change NoteList scroll y, got {}",
            app.get_note_list_scroll_y()
        );
    }
}
