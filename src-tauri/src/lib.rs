//! Tauri 2 builder and command registration for **USB Guardian**.

pub mod commands;
pub mod state;

use state::AppState;

/// Configures and runs the Tauri desktop shell.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = AppState::initialize();

    let result = tauri::Builder::default()
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            commands::get_snapshot,
            commands::refresh_host_devices,
            commands::simulate_connect,
            commands::simulate_disconnect,
            commands::apply_permission,
            commands::revoke_rule,
            commands::update_settings,
        ])
        .run(tauri::generate_context!());

    if let Err(err) = result {
        eprintln!("USB Guardian desktop shell failed to start: {err}");
    }
}
