#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use std::io::{self, BufRead, Write};
use superloop_adapters::replay;
use superloop_contracts::Replay;

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("superloop {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.first().is_some_and(|arg| arg == "pilot") {
        return superloop_adapters::pilot::execute(&args[1..]);
    }
    if !cfg!(debug_assertions) {
        ensure!(
            args == ["--help"] || args.is_empty(),
            "试用版只开放 pilot，运行 superloop --help 查看命令"
        );
        println!("{}", superloop_adapters::pilot::HELP);
        return Ok(());
    }
    if args.first().is_some_and(|arg| arg == "reliability") {
        return superloop_adapters::reliability::execute(&args[1..]);
    }
    if args == ["--help"] {
        println!("{}", superloop_adapters::pilot::HELP);
        println!("{}", superloop_adapters::reliability::HELP);
        println!("superloop projects direct  隔离桌面窗口，仅复验 3.25 封存的纯函数 A 和 B 补丁");
        println!("{}", superloop_adapters::projects::HELP);
        println!(
            "superloop replay  从标准输入逐行读取离线脚本，输出模拟任务卡。不会连接任何执行器。\nsuperloop qualify preflight  检查临时工程权限，不调用模型\nsuperloop desk  打开临时工作空间的单次联调窗口，接单会消耗模型额度\nsuperloop qualify A 或 superloop qualify B  仅在登记的合成工程试用真实执行器，会消耗模型额度"
        );
        return Ok(());
    }
    if args == ["projects", "direct"] {
        return superloop_adapters::direct::serve();
    }
    if args.first().is_some_and(|a| a == "projects") {
        return superloop_adapters::projects::execute(&args[1..]);
    }
    if args == ["desk"] {
        return superloop_adapters::desk::serve();
    }
    if let [cmd, mode] = args.as_slice()
        && cmd == "qualify"
    {
        return superloop_adapters::trial::qualify(mode);
    }
    ensure!(args == ["replay"], "请使用 superloop --help 查看命令");
    let mut out = io::stdout().lock();
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        count += 1;
        let line = line?;
        ensure!(line.len() <= 1024 * 1024, "第 {count} 行超过 1 MiB");
        let script: Replay =
            serde_json::from_str(&line).with_context(|| format!("第 {count} 行的离线协议无效"))?;
        let cards = replay(script).with_context(|| format!("第 {count} 行回放失败"))?;
        serde_json::to_writer(&mut out, &cards)?;
        writeln!(out)?;
    }
    ensure!(count > 0, "没有输入");
    Ok(())
}
