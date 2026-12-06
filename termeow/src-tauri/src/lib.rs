//! App host Termeow (Tauri 2).
//!
//! - UI (WebView) hanya memanggil command bertipe di sini; tidak ada akses fs/net/process.
//! - Rahasia TIDAK pernah dikirim ke WebView (lihat `dto.rs`).
//! - Sesi dijalankan oleh `termeow-core`: sidecar (desktop) atau in-process (fallback).

mod clip;
mod commands;
mod crash;
mod deeplink;
mod dto;
mod error;
mod kit;
mod m2;
mod oslock;
mod supervisor;
mod updater;

use std::sync::Arc;
use tauri::Manager;

pub use error::{AppError, AppResult};

pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("TERMEOW_LOG").unwrap_or_else(|_| "info".into()))
        .try_init();

    let builder = tauri::Builder::default();
    // Satu instance: link yang dibuka saat app berjalan diteruskan ke jendela yang ada.
    #[cfg(any(windows, target_os = "linux"))]
    let builder =
        builder.plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| match deeplink::from_args(argv) {
            Some(url) => deeplink::deliver(app, url),
            None => {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.unminimize();
                    let _ = w.set_focus();
                }
            }
        }));
    builder
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let data_dir = commands::data_dir(app.handle())?;
            crash::init(data_dir.clone());
            let _ = supervisor::CRASH_DIR.set(crash::crash_dir(&data_dir));
            let state = Arc::new(commands::AppState::new(data_dir));
            app.manage(state.clone());
            app.manage(m2::PendingImport(Default::default()));
            app.manage(deeplink::PendingLink(std::sync::Mutex::new(deeplink::from_args(std::env::args()))));
            {
                use tauri_plugin_deep_link::DeepLinkExt;
                // Flatpak: handler sudah dideklarasikan di .desktop (xdg-mime tidak ada di sandbox)
                if !std::path::Path::new("/.flatpak-info").exists() {
                    let _ = app.deep_link().register("termeow");
                }
            }
            app.manage(m2::PendingRestore(Default::default()));
            supervisor::start(app.handle().clone(), state.clone());
            commands::start_autolock(app.handle().clone(), state);
            updater::start(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::vault_status,
            commands::vault_create,
            commands::vault_confirm_recovery,
            commands::vault_unlock,
            commands::vault_unlock_recovery,
            commands::vault_unlock_os,
            commands::vault_set_mode,
            commands::recovery_qr,
            commands::save_emergency_kit,
            commands::secret_copy,
            commands::vault_lock,
            commands::vault_touch,
            commands::vault_change_password,
            commands::vault_regenerate_recovery,
            commands::list_all,
            commands::save_host,
            commands::delete_host,
            commands::save_group,
            commands::delete_group,
            commands::save_tag,
            commands::delete_tag,
            commands::save_identity,
            commands::delete_identity,
            commands::generate_key,
            commands::import_key,
            commands::delete_key,
            commands::public_key,
            commands::delete_known_host,
            commands::get_settings,
            commands::save_settings,
            commands::session_open_host,
            commands::session_open_local,
            commands::session_quick_connect,
            commands::session_write,
            commands::session_resize,
            commands::session_close,
            commands::prompt_answer,
            commands::secret_reveal,
            deeplink::deeplink_take,
            updater::update_status,
            updater::update_check,
            updater::update_install,
            updater::update_on_exit,
            crash::crash_status,
            crash::crash_send_now,
            crash::crash_clear,
            crash::crash_validate_dsn,
            deeplink::ssh_handler_status,
            deeplink::ssh_handler_set,
            m2::sftp_open,
            m2::sftp_op,
            m2::transfer_cancel,
            m2::local_list,
            m2::local_parent,
            m2::pf_list,
            m2::pf_save,
            m2::pf_delete,
            m2::pf_start,
            m2::snippet_list,
            m2::snippet_save,
            m2::snippet_delete,
            m2::snippet_render,
            m2::snippet_run,
            m2::snippet_package_list,
            m2::snippet_package_save,
            m2::snippet_package_delete,
            m2::snippet_move,
            m2::key_install,
            m2::import_pick,
            m2::import_commit,
            m2::backup_export,
            m2::backup_open,
            m2::backup_restore,
        ])
        .build(tauri::generate_context!())
        .expect("gagal menjalankan Termeow")
        .run(|app, ev| {
            if let tauri::RunEvent::Exit = ev {
                updater::on_app_exit(app);
            }
        });
}
