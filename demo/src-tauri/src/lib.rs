//! The aeacus demo as an app: one window on the demo server's pages (`tauri.conf.json`), so the pages
//! and aeacus's API keep their one origin, and the session its cookies. The app adds no command: the
//! pages are the website's, unchanged.

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Err(error) = tauri::Builder::default().run(tauri::generate_context!()) {
        eprintln!("the app stopped: {error}");
        std::process::exit(1);
    }
}
