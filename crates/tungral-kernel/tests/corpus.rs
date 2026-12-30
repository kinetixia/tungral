// SPDX-License-Identifier: MPL-2.0
// Replays the fuzz seeds through the checks of the fuzz targets, without cargo-fuzz.
#[path = "../../../tests/fuzz/checks/attachments.rs"]
mod attachments;
#[path = "../../../tests/fuzz/checks/visible.rs"]
mod visible;

fn replay(name: &str, check: fn(&[u8]) -> bool) {
    let seeds = format!(
        "{}/../../tests/fuzz/seeds/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    for entry in std::fs::read_dir(seeds).unwrap() {
        let path = entry.unwrap().path();
        let data = std::fs::read(&path).unwrap();
        assert!(check(&data), "{} has no effect", path.display());
    }
}

#[test]
fn apparmor_seeds() {
    replay("attachments", attachments::check);
}

#[test]
fn terminal_seeds() {
    replay("visible", visible::check);
}
