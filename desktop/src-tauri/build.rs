fn main() {
    // Creating a network adapter needs administrator rights.
    let w = tauri_build::WindowsAttributes::new().app_manifest(include_str!("app.manifest"));
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(w)).expect("tauri build");
}
