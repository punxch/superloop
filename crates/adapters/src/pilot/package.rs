use super::*;
use std::collections::BTreeMap;
const DEPS: &str = include_str!("../../../../packaging/assets.txt");
pub(super) const PROJECTS: [&str; 5] = ["pure", "multi", "database", "web", "modules"];
pub(crate) fn project_ready(alias: &str) -> bool {
    if !matches!(alias, "modules" | "web") {
        return PROJECTS.contains(&alias);
    }
    let Some(home) = std::env::home_dir().filter(|p| p.is_absolute()) else {
        return false;
    };
    let runtime = home.join(".cache/codex-runtimes/codex-primary-runtime/dependencies/node");
    if !runtime.join("bin/node").is_file() {
        return false;
    }
    if alias == "web" {
        let modules = runtime.join("node_modules");
        let Ok(registry) = read(&modules.join("playwright-core/browsers.json")) else {
            return false;
        };
        let revision = registry["browsers"]
            .as_array()
            .and_then(|a| a.iter().find(|b| b["name"] == "chromium-headless-shell"))
            .and_then(|b| b["revision"].as_str());
        return modules.join("playwright/package.json").is_file()
            && revision.is_some_and(|r| {
                r.bytes().all(|b| b.is_ascii_digit())
                    && home
                        .join("Library/Caches/ms-playwright")
                        .join(format!("chromium_headless_shell-{r}"))
                        .join("chrome-headless-shell-mac-arm64/chrome-headless-shell")
                        .is_file()
            });
    }
    true
}
const REQUIRED: [&str; 5] = [
    "/usr/bin/git",
    "/usr/bin/sandbox-exec",
    "/opt/homebrew/bin/python3.14",
    "/opt/homebrew/bin/codex",
    "~/.codex/auth.json",
];
const OPTIONAL: [&str; 5] = [
    "/opt/homebrew/bin/node",
    "/opt/homebrew/bin/codebuddy",
    "releases/0.3.4/vendor/bridge/mcp-server/dist/src/server.js",
    "releases/0.3.4/vendor/rack/bin/agent-rack.js",
    "var/phase3-6/session/worker/Library/Application Support/CodeBuddyExtension/Data/Public/auth/Tencent-Cloud.coding-copilot.info",
];

fn missing(paths: &[&str]) -> Vec<String> {
    paths
        .iter()
        .filter(|p| match p.strip_prefix("~/") {
            Some(rel) => !std::env::home_dir()
                .is_some_and(|home| home.is_absolute() && home.join(rel).is_file()),
            None => !Path::new(p).is_file(),
        })
        .map(|p| {
            if p.ends_with("auth.json") || p.ends_with(".info") {
                "登录文件".to_owned()
            } else {
                p.to_string()
            }
        })
        .collect()
}
pub(crate) fn buddy_ready() -> bool {
    missing(&OPTIONAL).is_empty()
}

#[derive(Deserialize)]
struct Manifest {
    version: String,
    schema: u8,
    target: String,
    project: String,
    projects: Vec<String>,
    previous_compatible: Vec<String>,
    files: BTreeMap<String, String>,
}
pub(super) fn check(binary: bool) -> Result<String> {
    let dir = Path::new("releases").join(VERSION);
    let bin = dir.join("superloop");
    let manifest = raw(&dir.join("manifest.json")).context("试用版未安装，须从工作区根目录运行")?;
    let index: Manifest = serde_json::from_slice(&manifest)?;
    ensure!(
        index.version == VERSION
            && index.schema == 1
            && index.target == "aarch64-apple-darwin"
            && index.project == "units"
            && index.projects == PROJECTS
            && index.previous_compatible == [switch::OLD],
        "清单版本或工程不兼容"
    );
    ensure!(
        cfg!(all(target_os = "macos", target_arch = "aarch64")),
        "仅限本机 Apple 芯片 Mac"
    );
    let verify = |p: &Path| -> Result<()> {
        ensure!(
            index.files.get(p.to_str().context("路径无效")?) == Some(&sha(&raw(p)?)),
            "版本文件变化 {}",
            p.display()
        );
        Ok(())
    };
    for dep in DEPS.lines() {
        verify(Path::new(dep))?;
    }
    ensure!(index.files.len() == DEPS.lines().count() + 2);
    if binary {
        ensure!(
            std::env::current_exe()?.canonicalize()? == std::path::absolute(&bin)?,
            "请运行已安装版本 {}",
            bin.display()
        );
        verify(&bin)?;
        verify(&dir.join("README.md"))?;
        let absent = missing(&REQUIRED);
        ensure!(absent.is_empty(), "缺少 A 模式运行条件 {absent:?}");
    }
    Ok(sha(&manifest))
}

pub(super) fn doctor() -> Value {
    let checked = check(true);
    let state = home().and_then(|b| control(&b)).ok();
    let selected = home().and_then(|b| read(&b.join("control.json"))).ok();
    let projects: BTreeMap<_, _> = PROJECTS
        .map(|a| (a, project_ready(a)))
        .into_iter()
        .collect();
    let bad_a = missing(&REQUIRED);
    let bad_b = missing(&OPTIONAL);
    let mounted = volume_identity();
    let volume = mounted.is_ok();
    let problem = checked.as_ref().err().or(mounted.as_ref().err());
    let verified = checked.is_ok()
        && volume
        && state
            .as_ref()
            .is_none_or(|s| Some(&s.manifest) == checked.as_ref().ok());
    json!({"version":VERSION,"schema":1,"project":"units","real_projects":false,"desktop":false,"projects":projects,"selected":selected.map(|s|s["version"].clone()),
        "volume":volume,"verified":verified,"manifest":checked.as_ref().ok(),"problem":problem.map(|e|format!("{e:#}")),
        "A":verified && bad_a.is_empty(),"B":verified && bad_a.is_empty() && bad_b.is_empty(),
        "required_missing":bad_a,"additional_B_missing":bad_b,
        "phase":state.as_ref().map(|s|s.phase),"window":state.as_ref().and_then(|s|s.window.clone()),
        "login":"只检查本地文件是否存在，登录状态由用户管理"})
}
