use crate::preferences::App;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const DIRECT_LEAF: &str = "spodpi-direct";
const RELEASE_LEAF: &str = "spodpi-released";

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DirectVpnSyncSummary {
    pub per_app_pids: Vec<usize>,
    pub migrated_in: usize,
    pub migrated_out: usize,
}

#[derive(Clone, Debug)]
struct AppMatcher {
    canonical_exes: BTreeSet<PathBuf>,
    flatpak_cgroup_needle: Option<String>,
    script_target: Option<PathBuf>,
}

impl AppMatcher {
    fn from_app(app: &App) -> Self {
        let mut canonical_exes = BTreeSet::new();
        let flatpak_cgroup_needle = extract_flatpak_app_id(&app.executable, &app.arguments)
            .map(|id| format!("app-flatpak-{}", systemd_escape_unit_fragment(&id)));

        let script_target = if flatpak_cgroup_needle.is_none() {
            extract_interpreter_script_target(&app.executable, &app.arguments)
        } else {
            None
        };

        if flatpak_cgroup_needle.is_none() && script_target.is_none() {
            canonical_exes.insert(app.executable.clone());
            if let Ok(canon) = fs::canonicalize(&app.executable) {
                canonical_exes.insert(canon);
            }
            if let Some(target) = extract_wrapper_exec_target(&app.executable) {
                canonical_exes.insert(target.clone());
                if let Ok(canon) = fs::canonicalize(&target) {
                    canonical_exes.insert(canon);
                }
            }
        }

        Self {
            canonical_exes,
            flatpak_cgroup_needle,
            script_target,
        }
    }

    fn matches(&self, proc_exe: Option<&Path>, cmdline: &[String], cgroup_text: &str) -> bool {
        if let Some(needle) = &self.flatpak_cgroup_needle {
            return cgroup_text.contains(needle);
        }
        if let Some(target) = &self.script_target {
            for arg in cmdline.iter().skip(1) {
                if arg.starts_with('-') {
                    continue;
                }
                let candidate = Path::new(arg);
                if candidate == target
                    || fs::canonicalize(candidate)
                        .ok()
                        .is_some_and(|c| c == *target)
                {
                    return true;
                }
                break;
            }
            return false;
        }
        if let Some(exe) = proc_exe
            && self.canonical_exes.contains(exe)
        {
            return true;
        }
        if let Some(arg0) = cmdline.first() {
            let p = Path::new(arg0);
            if p.is_absolute() && self.canonical_exes.contains(p) {
                return true;
            }
        }
        false
    }
}

/// Seçili uygulamaların çalışan süreçlerini (ve alt süreçlerini) `spodpi-app.slice/spodpi-direct`
/// cgroup2 yaprağına otomatik bağlar; listeden çıkarılan veya VPN kapandığında kalan süreçleri serbest bırakır.
pub fn sync_direct_vpn_apps(apps: &[App], active: bool) -> DirectVpnSyncSummary {
    let uid = unsafe { libc::geteuid() };
    let my_pid = std::process::id();
    let user_service_dir = PathBuf::from(CGROUP_ROOT)
        .join("user.slice")
        .join(format!("user-{uid}.slice"))
        .join(format!("user@{uid}.service"));
    let app_slice_dir = user_service_dir
        .join("spodpi.slice")
        .join("spodpi-app.slice");
    let direct_dir = app_slice_dir.join(DIRECT_LEAF);
    let release_dir = user_service_dir.join("app.slice").join(RELEASE_LEAF);

    let mut summary = DirectVpnSyncSummary {
        per_app_pids: vec![0; apps.len()],
        migrated_in: 0,
        migrated_out: 0,
    };

    if !active {
        let existing = read_cgroup_pids(&direct_dir);
        if !existing.is_empty() && fs::create_dir_all(&release_dir).is_ok() {
            for pid in existing {
                if pid != my_pid && write_cgroup_pid(&release_dir, pid) {
                    summary.migrated_out += 1;
                }
            }
        }
        let _ = fs::remove_dir(&direct_dir);
        return summary;
    }

    if !app_slice_dir.is_dir() || fs::create_dir_all(&direct_dir).is_err() {
        return summary;
    }

    let matchers: Vec<Option<AppMatcher>> = apps
        .iter()
        .map(|app| app.selected.then(|| AppMatcher::from_app(app)))
        .collect();

    let mut children_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut proc_cgroups: BTreeMap<u32, String> = BTreeMap::new();
    let mut app_seeds: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); apps.len()];

    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return summary;
    };

    for entry in proc_entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid) = file_name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        let pid_dir = entry.path();
        let Ok(meta) = fs::metadata(&pid_dir) else {
            continue;
        };
        if meta.uid() != uid {
            continue;
        }

        if let Ok(stat) = fs::read_to_string(pid_dir.join("stat"))
            && let Some(ppid) = parse_stat_ppid(&stat)
        {
            children_map.entry(ppid).or_default().push(pid);
        }

        let cgroup_text = fs::read_to_string(pid_dir.join("cgroup")).unwrap_or_default();
        let proc_exe = fs::read_link(pid_dir.join("exe")).ok();
        let cmdline = read_cmdline(&pid_dir.join("cmdline"));

        for (idx, matcher) in matchers.iter().enumerate() {
            if let Some(m) = matcher
                && m.matches(proc_exe.as_deref(), &cmdline, &cgroup_text)
            {
                app_seeds[idx].insert(pid);
            }
        }
        proc_cgroups.insert(pid, cgroup_text);
    }

    let mut all_matched = BTreeSet::new();
    for (idx, seeds) in app_seeds.into_iter().enumerate() {
        if seeds.is_empty() {
            continue;
        }
        let expanded = expand_descendants(&seeds, &children_map, my_pid);
        let mut attached_count = 0usize;
        for pid in expanded {
            all_matched.insert(pid);
            let already_in_slice = proc_cgroups
                .get(&pid)
                .is_some_and(|cg| cgroup_is_in_app_slice(cg));
            if already_in_slice {
                attached_count += 1;
            } else if write_cgroup_pid(&direct_dir, pid) {
                summary.migrated_in += 1;
                attached_count += 1;
            }
        }
        summary.per_app_pids[idx] = attached_count;
    }

    // Listeden çıkarılan/seçimi kaldırılan uygulamaların süreçlerini spodpi-direct dışına al
    let existing = read_cgroup_pids(&direct_dir);
    let to_release: Vec<u32> = existing
        .into_iter()
        .filter(|pid| *pid != my_pid && !all_matched.contains(pid))
        .collect();
    if !to_release.is_empty() && fs::create_dir_all(&release_dir).is_ok() {
        for pid in to_release {
            if write_cgroup_pid(&release_dir, pid) {
                summary.migrated_out += 1;
            }
        }
    }

    summary
}

fn read_cmdline(path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn read_cgroup_pids(dir: &Path) -> Vec<u32> {
    let Ok(text) = fs::read_to_string(dir.join("cgroup.procs")) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect()
}

fn write_cgroup_pid(dir: &Path, pid: u32) -> bool {
    fs::write(dir.join("cgroup.procs"), format!("{pid}\n")).is_ok()
}

pub(crate) fn parse_stat_ppid(stat: &str) -> Option<u32> {
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 1..)?.trim_start();
    // Fields after ')': state (0), ppid (1)
    after.split_whitespace().nth(1)?.parse::<u32>().ok()
}

pub(crate) fn cgroup_is_in_app_slice(cgroup_text: &str) -> bool {
    cgroup_text
        .lines()
        .any(|line| line.contains("/spodpi-app.slice/") || line.ends_with("/spodpi-app.slice"))
}

pub(crate) fn expand_descendants(
    seeds: &BTreeSet<u32>,
    children_map: &BTreeMap<u32, Vec<u32>>,
    exclude_pid: u32,
) -> BTreeSet<u32> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for &seed in seeds {
        if seed != exclude_pid && visited.insert(seed) {
            queue.push_back(seed);
        }
    }
    while let Some(pid) = queue.pop_front() {
        if let Some(children) = children_map.get(&pid) {
            for &child in children {
                if child != exclude_pid && visited.insert(child) {
                    queue.push_back(child);
                }
            }
        }
    }
    visited
}

pub(crate) fn extract_flatpak_app_id(executable: &Path, arguments: &[String]) -> Option<String> {
    let bin = executable.file_name()?.to_str()?;
    if bin != "flatpak" {
        return None;
    }
    let run_pos = arguments.iter().position(|arg| arg == "run")?;
    for arg in &arguments[run_pos + 1..] {
        if arg.starts_with('-') {
            continue;
        }
        if arg.contains('.') && !arg.contains('/') {
            return Some(arg.clone());
        }
        break;
    }
    None
}

fn systemd_escape_unit_fragment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':') {
            out.push(ch);
        } else {
            for byte in ch.to_string().as_bytes() {
                use std::fmt::Write as _;
                let _ = write!(out, "\\x{:02x}", byte);
            }
        }
    }
    out
}

fn extract_interpreter_script_target(executable: &Path, arguments: &[String]) -> Option<PathBuf> {
    let bin = executable.file_name()?.to_str()?.to_ascii_lowercase();
    let is_interp = bin == "sh"
        || bin == "bash"
        || bin == "dash"
        || bin == "zsh"
        || bin == "env"
        || bin == "node"
        || bin.starts_with("python");
    if !is_interp {
        return None;
    }
    for arg in arguments {
        if arg.starts_with('-') {
            continue;
        }
        let path = Path::new(arg);
        if path.is_absolute() && path.is_file() {
            return Some(fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
        }
        break;
    }
    None
}

/// Küçük kabuk sarıcı betiklerinden (ör. `/usr/bin/firefox` -> `exec /usr/lib/firefox/firefox "$@"`)
/// gerçek ikili dosya yolunu çıkarır.
pub(crate) fn extract_wrapper_exec_target(path: &Path) -> Option<PathBuf> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 8192 {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if !bytes.starts_with(b"#!") {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("exec ") {
            let token = rest
                .split_whitespace()
                .find(|t| !t.starts_with('-'))?
                .trim_matches('"')
                .trim_matches('\'');
            let target = Path::new(token);
            if target.is_absolute() && target.is_file() {
                return Some(target.to_path_buf());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_ppid_even_with_spaces_and_parens_in_comm() {
        assert_eq!(
            parse_stat_ppid("1234 (Web Content (1)) S 5678 1234 1234 0 -1"),
            Some(5678)
        );
        assert_eq!(parse_stat_ppid("42 (firefox) R 1 42 42"), Some(1));
        assert_eq!(parse_stat_ppid("malformed"), None);
    }

    #[test]
    fn expands_descendant_tree_and_excludes_self_pid() {
        let mut seeds = BTreeSet::new();
        seeds.insert(100);
        let mut children = BTreeMap::new();
        children.insert(100, vec![101, 102]);
        children.insert(101, vec![103, 999]);
        children.insert(102, vec![104]);
        let all = expand_descendants(&seeds, &children, 999);
        assert_eq!(all, BTreeSet::from([100, 101, 102, 103, 104]));
    }

    #[test]
    fn detects_flatpak_app_id_and_app_slice_membership() {
        let id = extract_flatpak_app_id(
            Path::new("/usr/bin/flatpak"),
            &[
                "run".into(),
                "--branch=stable".into(),
                "com.discordapp.Discord".into(),
            ],
        );
        assert_eq!(id.as_deref(), Some("com.discordapp.Discord"));
        assert_eq!(
            extract_flatpak_app_id(Path::new("/usr/lib/firefox/firefox"), &[]),
            None
        );

        assert!(cgroup_is_in_app_slice(
            "0::/user.slice/user-1000.slice/user@1000.service/spodpi.slice/spodpi-app.slice/spodpi-direct\n"
        ));
        assert!(cgroup_is_in_app_slice(
            "0::/user.slice/user-1000.slice/user@1000.service/spodpi.slice/spodpi-app.slice/run-p123.service\n"
        ));
        assert!(!cgroup_is_in_app_slice(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-p44582.scope\n"
        ));
    }

    #[test]
    fn extracts_target_from_shell_wrapper_script() {
        let dir = tempfile::tempdir().unwrap();
        let real_bin = dir.path().join("real-browser");
        fs::write(&real_bin, b"\x7fELFfake").unwrap();
        let wrapper = dir.path().join("browser-wrapper");
        fs::write(
            &wrapper,
            format!("#!/bin/sh\nexec \"{}\" \"$@\"\n", real_bin.display()),
        )
        .unwrap();
        assert_eq!(extract_wrapper_exec_target(&wrapper), Some(real_bin));
    }
}
