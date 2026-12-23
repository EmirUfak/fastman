#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chain_sheet;
mod command_palette;
mod explorer;
mod import_view;
mod kv_editor;
mod persistence;
mod request_editor;
mod response_body_view;
mod response_view;
mod streaming;
mod theme;
mod variables_sheet;
mod workspace;

use gpui_kit::*;
use workspace::WorkspaceView;

gpui_kit::actions!(
    fastman,
    [
        SendRequest,
        SaveRequest,
        NewRequest,
        CloseActiveTab,
        FocusUrl,
        FocusSearch,
        ToggleTheme,
        OpenVariables,
        OpenImport,
        OpenCommandPalette,
    ]
);

fn bind_shortcuts(cx: &mut App) {
    #[cfg(target_os = "macos")]
    let bindings = [
        KeyBinding::new("cmd-k", OpenCommandPalette, None),
        KeyBinding::new("cmd-enter", SendRequest, None),
        KeyBinding::new("cmd-s", SaveRequest, None),
        KeyBinding::new("cmd-n", NewRequest, None),
        KeyBinding::new("cmd-w", CloseActiveTab, None),
        KeyBinding::new("cmd-l", FocusUrl, None),
        KeyBinding::new("cmd-f", FocusSearch, None),
        KeyBinding::new("cmd-shift-t", ToggleTheme, None),
    ];
    #[cfg(not(target_os = "macos"))]
    let bindings = [
        KeyBinding::new("ctrl-k", OpenCommandPalette, None),
        KeyBinding::new("ctrl-enter", SendRequest, None),
        KeyBinding::new("ctrl-s", SaveRequest, None),
        KeyBinding::new("ctrl-n", NewRequest, None),
        KeyBinding::new("ctrl-w", CloseActiveTab, None),
        KeyBinding::new("ctrl-l", FocusUrl, None),
        KeyBinding::new("ctrl-f", FocusSearch, None),
        KeyBinding::new("ctrl-shift-t", ToggleTheme, None),
    ];
    cx.bind_keys(bindings);
}

fn main() {
    application().with_assets(assets::AllAssets).run(|cx| {
        init(cx);
        bind_shortcuts(cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        gpui_kit::component::Theme::change(gpui_kit::component::ThemeMode::Dark, None, cx);
        theme::apply_crisp_motion(cx);

        let visible = cx
            .primary_display()
            .or_else(|| cx.displays().into_iter().next())
            .map(|display| display.visible_bounds())
            .unwrap_or_else(|| Bounds::new(point(px(0.), px(0.)), size(px(1080.), px(720.))));
        let window_bounds = {
            let width = (visible.size.width * 0.84)
                .max(px(1080.))
                .min(visible.size.width);
            let height = (visible.size.height * 0.84)
                .max(px(720.))
                .min(visible.size.height);
            let center = visible.center();
            WindowBounds::Windowed(Bounds::new(
                point(center.x - width / 2., center.y - height / 2.),
                size(width, height),
            ))
        };

        open_window(
            WindowOptions {
                window_bounds: Some(window_bounds),
                titlebar: Some(TitlebarOptions {
                    title: Some("Fastman".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            cx,
            |window, cx| {
                cx.new(|cx| WorkspaceView::new(window, cx).expect("Initialize Fastman workspace"))
            },
        )
        .expect("Open Fastman window");
    });
}
