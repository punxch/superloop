//! Test-only pilot executable. No replay entry point exists in the release CLI.
#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]

#[path = "../src/desk/mod.rs"]
mod desk;
#[path = "../src/pilot/mod.rs"]
mod pilot;
#[path = "../src/projects/mod.rs"]
mod projects;
#[path = "../src/trial/mod.rs"]
mod trial;

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("pilot") {
        return Ok(());
    }
    anyhow::ensure!(std::path::Path::new("offline-only").is_file());
    anyhow::ensure!(std::path::Path::new("offline-first.json").is_file());
    anyhow::ensure!(
        include_bytes!("../../../tests/pilot/offline_direct.py").as_slice()
            == std::fs::read("extensions/pilot/direct.py")?
    );
    for script in ["editor", "scope_actor"] {
        anyhow::ensure!(
            include_bytes!("../../../tests/pilot/offline_writer.py").as_slice()
                == std::fs::read(format!("extensions/pilot/{script}.py"))?
        );
    }
    pilot::execute(&args[1..])
}
