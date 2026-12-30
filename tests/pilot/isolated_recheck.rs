// Test-only adapter driver built inside an extracted source tag. No worker entry point.
#![forbid(unsafe_code)]
use anyhow::ensure;

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let root = std::env::current_dir()?;
    ensure!(root.ends_with("isolated") && root.join("offline-only").is_file());
    ensure!(
        std::fs::read("extensions/pilot/project_git.py")?
            == include_bytes!("../../../extensions/pilot/project_git.py")
    );
    match args.as_slice() {
        [action] if action == "isolation" => {}
        [action, id] if action == "recheck" => {
            ensure!(
                id.len() == 11
                    && id.starts_with('C')
                    && id.bytes().all(|c| c.is_ascii_alphanumeric())
            );
        }
        _ => anyhow::bail!("offline controls and sealed replay only"),
    }
    superloop_adapters::projects::execute(&args)
}
