use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredApp {
    pub desktop_id: String,
    pub name: String,
    pub executable: PathBuf,
    pub exec_args: Vec<String>,
    pub suggested_args: Vec<String>,
}

impl DiscoveredApp {
    /// Orijinal sabit başlatma argümanlarını ve varsa önerilen proxy argümanlarını birleştirir.
    #[allow(dead_code)]
    pub fn launch_args(&self) -> Vec<String> {
        let mut args = self.exec_args.clone();
        for suggested in &self.suggested_args {
            if !args.contains(suggested) {
                args.push(suggested.clone());
            }
        }
        args
    }
}

pub fn scan_desktop_apps() -> Vec<DiscoveredApp> {
    let dirs = desktop_application_dirs();
    scan_desktop_apps_in_dirs(&dirs)
}

fn desktop_application_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_unique = |path: PathBuf| {
        if seen.insert(path.clone()) {
            dirs.push(path);
        }
    };

    // User-level directories first so user overrides shadow system desktop entries.
    if let Some(data_home) = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        push_unique(data_home.join("applications"));
    } else if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        push_unique(home.join(".local/share/applications"));
    }

    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        push_unique(home.join(".local/share/flatpak/exports/share/applications"));
    }

    if let Some(xdg_dirs) = env::var_os("XDG_DATA_DIRS").filter(|v| !v.is_empty()) {
        for base in env::split_paths(&xdg_dirs) {
            if base.is_absolute() {
                push_unique(base.join("applications"));
            }
        }
    } else {
        push_unique(PathBuf::from("/usr/local/share/applications"));
        push_unique(PathBuf::from("/usr/share/applications"));
    }

    // Always include system Flatpak exports even if not in XDG_DATA_DIRS.
    push_unique(PathBuf::from("/var/lib/flatpak/exports/share/applications"));

    dirs
}

pub fn scan_desktop_apps_in_dirs(dirs: &[PathBuf]) -> Vec<DiscoveredApp> {
    let path_var = env::var_os("PATH");
    scan_desktop_apps_in_dirs_with_path(dirs, path_var.as_deref())
}

fn scan_desktop_apps_in_dirs_with_path(
    dirs: &[PathBuf],
    path_var: Option<&std::ffi::OsStr>,
) -> Vec<DiscoveredApp> {
    // Track desktop_ids seen in higher-priority directories (including Hidden/NoDisplay overrides).
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut by_command: BTreeMap<(PathBuf, Vec<String>), DiscoveredApp> = BTreeMap::new();

    for dir in dirs {
        let mut files = Vec::new();
        collect_desktop_files(dir, dir, 0, &mut files);
        files.sort();
        for (desktop_id, path) in files {
            if !seen_ids.insert(desktop_id.clone()) {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            if let Some(app) = parse_desktop_entry_with_path(&desktop_id, &text, path_var) {
                let key = (app.executable.clone(), app.exec_args.clone());
                by_command.entry(key).or_insert(app);
            }
        }
    }

    let mut apps: Vec<DiscoveredApp> = by_command.into_values().collect();
    apps.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.desktop_id.cmp(&b.desktop_id))
    });
    apps
}

fn collect_desktop_files(root: &Path, dir: &Path, depth: usize, out: &mut Vec<(String, PathBuf)>) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            collect_desktop_files(root, &path, depth + 1, out);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let desktop_id = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("-");
        if !desktop_id.is_empty() {
            out.push((desktop_id, path));
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
struct ParsedExec {
    executable: PathBuf,
    exec_args: Vec<String>,
    target_for_hints: PathBuf,
}

fn parse_desktop_entry_with_path(
    desktop_id: &str,
    text: &str,
    path_var: Option<&std::ffi::OsStr>,
) -> Option<DiscoveredApp> {
    let mut in_entry = false;
    let mut name = None;
    let mut exec = None;
    let mut try_exec = None;
    let mut no_display = false;
    let mut entry_type = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "Type" => entry_type = Some(val.trim().to_owned()),
            "NoDisplay" | "Hidden" => {
                if val.trim().eq_ignore_ascii_case("true") {
                    no_display = true;
                }
            }
            "Name" if name.is_none() => name = Some(val.trim().to_owned()),
            "Exec" if exec.is_none() => exec = Some(val.trim().to_owned()),
            "TryExec" if try_exec.is_none() => try_exec = Some(val.trim().to_owned()),
            _ => (),
        }
    }

    if no_display || entry_type.as_deref() != Some("Application") {
        return None;
    }
    if let Some(try_bin) = try_exec.as_deref().filter(|s| !s.is_empty()) {
        resolve_executable_with_path(try_bin, path_var)?;
    }
    let name = name.filter(|n| !n.is_empty())?;
    let exec_raw = exec?;
    let parsed = parse_exec_command(&exec_raw, path_var)?;
    let proxy_args = suggest_proxy_args(&name, &parsed.target_for_hints, &parsed.exec_args);
    let mut suggested_args = parsed.exec_args.clone();
    for proxy_arg in proxy_args {
        if !suggested_args.contains(&proxy_arg) {
            suggested_args.push(proxy_arg);
        }
    }

    Some(DiscoveredApp {
        desktop_id: desktop_id.to_owned(),
        name,
        executable: parsed.executable,
        exec_args: parsed.exec_args,
        suggested_args,
    })
}

/// Freedesktop Desktop Entry `Exec=` belirtecini güvenli biçimde tokenlaştırır.
/// Kabuk yönlendirmesi (`sh -c`, `;`, `|`, `$(...)`, `` `...` ``) ve bozuk alıntıları reddeder.
fn tokenize_exec(exec: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = exec.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\n' | '\r' => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(qc) = chars.next() {
                    if qc == '"' {
                        closed = true;
                        break;
                    }
                    if qc == '\\' {
                        let escaped = chars.next()?;
                        current.push(escaped);
                    } else {
                        current.push(qc);
                    }
                }
                if !closed {
                    return None;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                for qc in chars.by_ref() {
                    if qc == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(qc);
                }
                if !closed {
                    return None;
                }
            }
            '\\' => {
                in_token = true;
                let escaped = chars.next()?;
                current.push(escaped);
            }
            // Reject unquoted shell metacharacters / indirection
            ';' | '|' | '&' | '>' | '<' | '`' => {
                return None;
            }
            '$' if chars.peek() == Some(&'(') => {
                return None;
            }
            other => {
                in_token = true;
                current.push(other);
            }
        }
    }

    if in_token {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return None;
    }
    Some(tokens)
}

fn strip_field_codes(tokens: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if is_standalone_field_code(&tok) {
            continue;
        }
        if let Some(cleaned) = expand_percent_escapes(&tok)
            && !cleaned.is_empty()
        {
            out.push(cleaned);
        }
    }
    out
}

fn is_standalone_field_code(tok: &str) -> bool {
    matches!(
        tok,
        "%f" | "%F" | "%u" | "%U" | "%d" | "%D" | "%n" | "%N" | "%i" | "%c" | "%k" | "%v" | "%m"
    )
}

/// `%%` -> `%` çevirir; gömülü `%f/%F/%u/%U/%i/%c/%k/...` içeren argümanları güvenli biçimde düşürür.
fn expand_percent_escapes(tok: &str) -> Option<String> {
    if !tok.contains('%') {
        return Some(tok.to_owned());
    }
    let mut out = String::with_capacity(tok.len());
    let mut chars = tok.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => out.push('%'),
                Some(
                    'f' | 'F' | 'u' | 'U' | 'd' | 'D' | 'n' | 'N' | 'i' | 'c' | 'k' | 'v' | 'm',
                ) => {
                    return None;
                }
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn is_shell_binary(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    matches!(
        name,
        "sh" | "bash" | "dash" | "zsh" | "fish" | "csh" | "tcsh" | "ksh" | "ash" | "busybox"
    )
}

fn is_env_token(tok: &str) -> bool {
    tok == "env" || Path::new(tok).file_name().and_then(|n| n.to_str()) == Some("env")
}

fn is_valid_env_assignment(tok: &str) -> bool {
    let Some((key, _)) = tok.split_once('=') else {
        return false;
    };
    !key.is_empty()
        && !key.starts_with(|c: char| c.is_ascii_digit())
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_exec_command(exec: &str, path_var: Option<&std::ffi::OsStr>) -> Option<ParsedExec> {
    let raw_tokens = tokenize_exec(exec)?;
    let (cmd_tok, rest_raw) = raw_tokens.split_first()?;
    let rest_args = strip_field_codes(rest_raw.to_vec());

    if is_env_token(cmd_tok) {
        let mut env_args = Vec::new();
        let mut idx = 0;
        while idx < rest_args.len() {
            let tok = &rest_args[idx];
            if tok == "--" {
                idx += 1;
                break;
            }
            if tok == "-u" {
                // `env -u VAR`
                let var_name = rest_args.get(idx + 1)?;
                if var_name.is_empty()
                    || !var_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return None;
                }
                env_args.push("-u".to_owned());
                env_args.push(var_name.clone());
                idx += 2;
                continue;
            }
            if tok.starts_with('-') {
                // Reject `env -S` or unsupported env flags that re-parse strings.
                return None;
            }
            if is_valid_env_assignment(tok) {
                env_args.push(tok.clone());
                idx += 1;
                continue;
            }
            break;
        }
        let target_tok = rest_args.get(idx)?;
        let resolved_target = resolve_executable_with_path(target_tok, path_var)?;
        if is_shell_binary(&resolved_target) {
            return None;
        }
        let target_args = rest_args[idx + 1..].to_vec();
        if env_args.is_empty() {
            return Some(ParsedExec {
                executable: resolved_target.clone(),
                exec_args: target_args,
                target_for_hints: resolved_target,
            });
        }
        let env_bin = resolve_executable_with_path(cmd_tok, path_var).or_else(|| {
            let p = PathBuf::from("/usr/bin/env");
            p.is_file().then_some(p)
        })?;
        let mut full_args = env_args;
        full_args.push(resolved_target.to_string_lossy().into_owned());
        full_args.extend(target_args);
        return Some(ParsedExec {
            executable: env_bin,
            exec_args: full_args,
            target_for_hints: resolved_target,
        });
    }

    let resolved = resolve_executable_with_path(cmd_tok, path_var)?;
    if is_shell_binary(&resolved) {
        return None;
    }

    Some(ParsedExec {
        executable: resolved.clone(),
        exec_args: rest_args,
        target_for_hints: resolved,
    })
}

fn resolve_executable_with_path(
    token: &str,
    path_var: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if token.is_empty() {
        return None;
    }
    let path = Path::new(token);
    if path.is_absolute() {
        return path.is_file().then(|| path.to_path_buf());
    }
    if token.contains('/') {
        return None;
    }
    let path_var = path_var?;
    for dir in env::split_paths(path_var) {
        let candidate = dir.join(token);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn suggest_proxy_args(name: &str, executable: &Path, exec_args: &[String]) -> Vec<String> {
    let lower_name = name.to_ascii_lowercase();
    let bin = executable
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let args_lower: Vec<String> = exec_args.iter().map(|a| a.to_ascii_lowercase()).collect();

    let is_chromium_or_electron = [
        "discord", "vesktop", "armcord", "chromium", "chrome", "brave", "vivaldi", "opera", "edge",
        "element", "slack", "spotify", "electron", "code",
    ]
    .iter()
    .any(|kw| {
        lower_name.contains(kw) || bin.contains(kw) || args_lower.iter().any(|a| a.contains(kw))
    });

    if is_chromium_or_electron {
        vec!["--proxy-server={proxy_dns}".to_owned()]
    } else {
        Vec::new()
    }
}

pub fn known_domains_for_app(name: &str, executable: &Path) -> Vec<String> {
    let lower_name = name.to_ascii_lowercase();
    let bin = executable
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let matches_any = |keys: &[&str]| {
        keys.iter()
            .any(|k| lower_name.contains(k) || bin.contains(k))
    };

    let list: &[&str] = if matches_any(&["discord", "vesktop", "armcord", "legcord"]) {
        &[
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discord.media",
            "discordcdn.com",
            "discordstatus.com",
        ]
    } else if matches_any(&["roblox", "sober", "vinegar"]) {
        &["roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"]
    } else if matches_any(&["steam"]) {
        &[
            "steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "steamcontent.com",
            "steamgames.com",
        ]
    } else if matches_any(&["spotify"]) {
        &[
            "spotify.com",
            "scdn.co",
            "spotifycdn.com",
            "audio-ak-spotify-com.akamaized.net",
        ]
    } else if matches_any(&["telegram"]) {
        &["telegram.org", "t.me", "tdesktop.com", "telesco.pe"]
    } else if matches_any(&["whatsapp"]) {
        &["whatsapp.com", "whatsapp.net", "wa.me"]
    } else if matches_any(&["twitch"]) {
        &["twitch.tv", "ttvnw.net", "jtvnw.net"]
    } else if matches_any(&["youtube", "freetube"]) {
        &[
            "youtube.com",
            "youtu.be",
            "googlevideo.com",
            "ytimg.com",
            "ggpht.com",
        ]
    } else if matches_any(&["epic", "heroic", "lutris"]) {
        &["epicgames.com", "unrealengine.com", "gog.com", "lutris.net"]
    } else if matches_any(&["riot", "league", "valorant"]) {
        &["riotgames.com", "leagueoflegends.com", "playvalorant.com"]
    } else if matches_any(&["minecraft", "prismlauncher", "modrinth"]) {
        &[
            "minecraft.net",
            "mojang.com",
            "modrinth.com",
            "curseforge.com",
        ]
    } else if matches_any(&["slack"]) {
        &["slack.com", "slack-edge.com", "slack-imgs.com"]
    } else if matches_any(&["element", "matrix"]) {
        &["matrix.org", "element.io"]
    } else if matches_any(&["signal"]) {
        &["signal.org", "whispersystems.org"]
    } else if matches_any(&["zoom"]) {
        &["zoom.us", "zoom.com", "zoomgov.com"]
    } else if matches_any(&["code", "vscode", "codium", "cursor", "github"]) {
        &[
            "github.com",
            "githubusercontent.com",
            "visualstudio.com",
            "vscode.dev",
        ]
    } else if matches_any(&["chatgpt", "openai"]) {
        &[
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
        ]
    } else if matches_any(&["claude"]) {
        &["claude.ai", "anthropic.com"]
    } else if matches_any(&["notion"]) {
        &["notion.so", "notion.site"]
    } else if matches_any(&["instagram"]) {
        &["instagram.com", "cdninstagram.com"]
    } else if matches_any(&["reddit"]) {
        &[
            "reddit.com",
            "redd.it",
            "redditmedia.com",
            "redditstatic.com",
        ]
    } else if matches_any(&["firefox", "zen", "librewolf"]) {
        &["mozilla.org", "mozilla.com", "firefox.com"]
    } else if matches_any(&["brave"]) {
        &["brave.com", "bravesoftware.com"]
    } else {
        &[]
    };
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// Scans live TCP/UDP connections of a running process (matching binary name)
/// via `ss -tunp` and reverse-resolves remote IPs to domains when possible.
pub async fn discover_live_app_endpoints(executable: &Path) -> (Vec<String>, Vec<String>) {
    let bin = executable
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if bin.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let Ok(out) = tokio::process::Command::new("ss")
        .args(["-tunp", "-H"])
        .output()
        .await
    else {
        return (Vec::new(), Vec::new());
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut ips = BTreeSet::new();
    for line in text.lines() {
        if !line.to_ascii_lowercase().contains(&bin) {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let peer = cols[5];
        let ip_str = if let Some(rest) = peer.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            peer.rsplit_once(':').map(|(h, _)| h).unwrap_or(peer)
        };
        if let Ok(ip) = ip_str.parse::<std::net::IpAddr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            ips.insert(ip.to_string());
        }
    }
    let mut domains = BTreeSet::new();
    for ip in ips.iter().take(12) {
        if let Ok(Ok(res)) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            tokio::process::Command::new("getent")
                .args(["hosts", ip])
                .output(),
        )
        .await
            && res.status.success()
        {
            let line = String::from_utf8_lossy(&res.stdout);
            if let Some(host) = line.split_whitespace().nth(1) {
                let clean = host.trim_end_matches('.').to_ascii_lowercase();
                if clean.contains('.') && !clean.ends_with(".local") && !clean.ends_with(".arpa") {
                    domains.insert(clean);
                }
            }
        }
    }
    (domains.into_iter().collect(), ips.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn make_fake_bin(dir: &Path, name: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn parses_quoted_paths_escapes_and_field_codes() {
        let tmp = tempfile::tempdir().unwrap();
        let spaced_dir = tmp.path().join("My Apps");
        fs::create_dir_all(&spaced_dir).unwrap();
        let exe = make_fake_bin(&spaced_dir, "cool app");

        let desktop = format!(
            "[Desktop Entry]\nType=Application\nName=Cool App\nExec=\"{}\" --profile \"my \\\"main\\\"\" --percent=100%% %U --url=%u %f\n",
            exe.display()
        );
        let parsed = parse_desktop_entry_with_path("cool.desktop", &desktop, None).unwrap();
        assert_eq!(parsed.desktop_id, "cool.desktop");
        assert_eq!(parsed.executable, exe);
        assert_eq!(
            parsed.exec_args,
            vec!["--profile", "my \"main\"", "--percent=100%"]
        );
        assert_eq!(parsed.launch_args(), parsed.exec_args);
    }

    #[test]
    fn preserves_env_vars_and_rejects_shell_indirection() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = make_fake_bin(tmp.path(), "mygame");
        let path_env = env::join_paths([tmp.path(), Path::new("/usr/bin")]).unwrap();

        let desktop = format!(
            "[Desktop Entry]\nType=Application\nName=My Game\nExec=env SDL_VIDEODRIVER=wayland {} --fullscreen %F\n",
            bin.display()
        );
        let parsed =
            parse_desktop_entry_with_path("mygame.desktop", &desktop, Some(&path_env)).unwrap();
        assert_eq!(
            parsed.executable.file_name().and_then(|s| s.to_str()),
            Some("env")
        );
        assert_eq!(
            parsed.exec_args,
            vec![
                "SDL_VIDEODRIVER=wayland".to_owned(),
                bin.to_string_lossy().into_owned(),
                "--fullscreen".to_owned()
            ]
        );

        // Shell indirection must be rejected cleanly
        let sh_desktop =
            "[Desktop Entry]\nType=Application\nName=Bad\nExec=/bin/sh -c \"echo hi\"\n";
        assert!(
            parse_desktop_entry_with_path("bad.desktop", sh_desktop, Some(&path_env)).is_none()
        );

        let pipe_desktop = format!(
            "[Desktop Entry]\nType=Application\nName=Pipe\nExec={} --ok; rm -rf /\n",
            bin.display()
        );
        assert!(
            parse_desktop_entry_with_path("pipe.desktop", &pipe_desktop, Some(&path_env)).is_none()
        );

        let env_s = format!(
            "[Desktop Entry]\nType=Application\nName=EnvS\nExec=env -S \"{} --a\"\n",
            bin.display()
        );
        assert!(parse_desktop_entry_with_path("envs.desktop", &env_s, Some(&path_env)).is_none());
    }

    #[test]
    fn keeps_two_flatpak_apps_and_duplicate_display_names_distinct_and_skips_hidden() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        let apps_dir = tmp.path().join("applications");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&apps_dir).unwrap();

        let flatpak = make_fake_bin(&bin_dir, "flatpak");
        let browser_a = make_fake_bin(&bin_dir, "browser-a");
        let browser_b = make_fake_bin(&bin_dir, "browser-b");

        fs::write(
            apps_dir.join("com.discordapp.Discord.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Discord\nExec={} run --branch=stable com.discordapp.Discord %U\n",
                flatpak.display()
            ),
        )
        .unwrap();
        fs::write(
            apps_dir.join("com.spotify.Client.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Spotify\nExec={} run --branch=stable com.spotify.Client %U\n",
                flatpak.display()
            ),
        )
        .unwrap();
        // Same display name, different desktop files & binaries
        fs::write(
            apps_dir.join("org.example.BrowserA.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Browser\nExec={} --profile=a\n",
                browser_a.display()
            ),
        )
        .unwrap();
        fs::write(
            apps_dir.join("org.example.BrowserB.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Browser\nExec={} --profile=b\n",
                browser_b.display()
            ),
        )
        .unwrap();
        // Hidden & NoDisplay entries must be skipped
        fs::write(
            apps_dir.join("hidden.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Hidden\nHidden=true\nExec={}\n",
                browser_a.display()
            ),
        )
        .unwrap();
        fs::write(
            apps_dir.join("nodisplay.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=NoDisplay\nNoDisplay=true\nExec={}\n",
                browser_b.display()
            ),
        )
        .unwrap();

        let path_env = env::join_paths([&bin_dir]).unwrap();
        let apps = scan_desktop_apps_in_dirs_with_path(&[apps_dir], Some(&path_env));
        assert_eq!(apps.len(), 4, "got apps: {apps:#?}");

        let discord = apps
            .iter()
            .find(|a| a.desktop_id == "com.discordapp.Discord.desktop")
            .unwrap();
        assert_eq!(discord.executable, flatpak);
        assert_eq!(
            discord.exec_args,
            vec!["run", "--branch=stable", "com.discordapp.Discord"]
        );
        assert!(
            discord
                .suggested_args
                .contains(&"--proxy-server={proxy_dns}".to_owned())
        );

        let spotify = apps
            .iter()
            .find(|a| a.desktop_id == "com.spotify.Client.desktop")
            .unwrap();
        assert_eq!(spotify.executable, flatpak);
        assert_eq!(
            spotify.exec_args,
            vec!["run", "--branch=stable", "com.spotify.Client"]
        );

        let browsers: Vec<&DiscoveredApp> = apps.iter().filter(|a| a.name == "Browser").collect();
        assert_eq!(browsers.len(), 2);
    }
}
