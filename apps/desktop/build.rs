//! Build script compiling the static `org.linuxdoctor.desktop` QML module when `--features qt` is enabled.

fn main() {
    #[cfg(feature = "qt")]
    build_qt();
}

#[cfg(feature = "qt")]
fn build_qt() {
    use cxx_qt_build::{CxxQtBuilder, QmlModule};
    use std::fs;
    use std::path::{Path, PathBuf};

    fn collect_qml_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_qml_files(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("qml") {
                out.push(path);
            }
        }
    }

    println!("cargo::rerun-if-changed=qml");
    println!("cargo::rerun-if-changed=src/qt_bridge.rs");

    let mut qml_files = Vec::new();
    collect_qml_files(Path::new("qml"), &mut qml_files);
    qml_files.sort();

    let qml_paths: Vec<String> = qml_files
        .into_iter()
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .collect();

    CxxQtBuilder::new_qml_module(
        QmlModule::new("org.linuxdoctor.desktop")
            .version(1, 0)
            .qml_files(qml_paths),
    )
    .file("src/qt_bridge.rs")
    .build();
}
