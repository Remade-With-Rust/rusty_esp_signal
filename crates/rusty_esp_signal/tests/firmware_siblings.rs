//! The firmwares take the family's crates from where this repo's own crates
//! take them: crates.io. A firmware that names one by git URL holds two
//! `rusty_esp_core`s, and a `Micros` from one is not a `Micros` of the other
//! (E0308 and E0271 in five firmware builds, 2026-12).

use std::path::Path;

#[test]
fn no_firmware_names_a_family_crate_by_git_url() {
    let firmware = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../firmware");
    // a published crate has no firmware beside it
    let Ok(projects) = std::fs::read_dir(&firmware) else {
        return;
    };
    let mut read = 0;
    for project in projects {
        let manifest = project
            .expect("a directory entry")
            .path()
            .join("Cargo.toml");
        let Ok(text) = std::fs::read_to_string(&manifest) else {
            continue;
        };
        read += 1;
        for line in text.lines() {
            assert!(
                !(line.starts_with("rusty_esp_") && line.contains("git =")),
                "{}: {line}",
                manifest.display()
            );
        }
    }
    assert!(read > 0, "no firmware manifest read");
}
