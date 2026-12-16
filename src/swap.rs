//! Compressed swap in memory (zram), set up at boot by vsfw-swap.service.
//!
//! A firewall needs little memory, except for rare jobs such as unpacking a kernel
//! update, which on a 256 MB machine ran out of memory. Swap on zram compresses idle
//! memory (typically 3:1) instead of writing it to the small disk: half the RAM as swap
//! space, used only when memory runs short. A machine with swap of its own is left alone.

use anyhow::{Context, Result, bail};
use std::process::Command;

const DEV: &str = "/dev/zram0";
const SYS: &str = "/sys/block/zram0";

/// The swap space: half the memory, in bytes.
pub fn size_bytes(mem_total_kb: u64) -> u64 {
    mem_total_kb * 1024 / 2
}

/// The swap areas in use, from /proc/swaps (its header left out).
pub fn active(proc_swaps: &str) -> Vec<String> {
    proc_swaps.lines().skip(1).filter_map(|l| l.split_whitespace().next()).map(str::to_string).collect()
}

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let st = Command::new(cmd).args(args).status().with_context(|| format!("running {cmd}"))?;
    if !st.success() {
        bail!("{cmd} {} failed ({st})", args.join(" "));
    }
    Ok(())
}

pub fn start() -> Result<()> {
    let swaps = active(&std::fs::read_to_string("/proc/swaps").unwrap_or_default());
    if !swaps.is_empty() {
        println!("Swap already in use ({}): no zram swap added.", swaps.join(", "));
        return Ok(());
    }
    let mem = std::fs::read_to_string("/proc/meminfo")?
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.split_whitespace().next().and_then(|x| x.parse::<u64>().ok()))
        .context("no MemTotal in /proc/meminfo")?;
    run("/usr/sbin/modprobe", &["zram", "num_devices=1"])?;
    // zstd compresses best; the kernel's default (lzo-rle) when zstd is missing.
    let _ = std::fs::write(format!("{SYS}/comp_algorithm"), "zstd");
    std::fs::write(format!("{SYS}/disksize"), size_bytes(mem).to_string()).context("setting the zram size")?;
    run("/usr/sbin/mkswap", &["-q", DEV])?;
    run("/usr/sbin/swapon", &["-p", "100", DEV])?;
    let algo = std::fs::read_to_string(format!("{SYS}/comp_algorithm")).unwrap_or_default();
    let algo = algo.split_whitespace().find(|a| a.starts_with('[')).unwrap_or("").trim_matches(['[', ']']);
    println!("Compressed swap in memory: {} MiB on {DEV} ({algo}).", size_bytes(mem) >> 20);
    Ok(())
}

pub fn stop() -> Result<()> {
    if active(&std::fs::read_to_string("/proc/swaps").unwrap_or_default()).iter().any(|d| d == DEV) {
        run("/usr/sbin/swapoff", &[DEV])?;
    }
    if std::path::Path::new(SYS).exists() {
        let _ = std::fs::write(format!("{SYS}/reset"), "1");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swaps() {
        assert_eq!(size_bytes(213_756), 109_443_072);
        assert!(active("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n").is_empty());
        assert_eq!(active("Filename Type Size Used Priority\n/dev/zram0 partition 106876 0 100\n"), vec!["/dev/zram0"]);
    }
}
