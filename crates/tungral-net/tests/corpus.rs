// SPDX-License-Identifier: MPL-2.0
// Replays the fuzz seeds through the check of the fuzz target, without cargo-fuzz.
#[path = "../../../tests/fuzz/checks/observations.rs"]
mod observations;

#[test]
fn observation_seeds() {
    let seeds = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fuzz/seeds/observations"
    );
    for entry in std::fs::read_dir(seeds).unwrap() {
        let path = entry.unwrap().path();
        let data = std::fs::read_to_string(&path).unwrap();
        assert!(
            observations::check(&data),
            "{} has no effect",
            path.display()
        );
    }
}
