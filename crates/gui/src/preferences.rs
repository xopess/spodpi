use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use spodpi_core::config::Profile;
use spodpi_updater::releases::Channel;
use std::{
    env, fs,
    io::{ErrorKind, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub profile: Profile,
    pub theme: Theme,
    pub auto_check: bool,
    pub update_interval_hours: u32,
    pub channel: Channel,
    pub apps: Vec<App>,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            profile: Profile::default(),
            theme: Theme::System,
            auto_check: true,
            update_interval_hours: 24,
            channel: Channel::Stable,
            apps: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub name: String,
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    #[serde(default = "selected_by_default")]
    pub selected: bool,
}

fn selected_by_default() -> bool {
    true
}

impl App {
    pub fn launch(&self, port: u16) -> Result<()> {
        ensure!(
            self.executable.is_absolute() && self.executable.is_file(),
            "Tam çalıştırılabilir dosya yolu gerekli"
        );
        let proxy = format!("socks5://127.0.0.1:{port}");
        let proxy_remote_dns = format!("socks5h://127.0.0.1:{port}");
        let arguments = self.arguments.iter().map(|arg| {
            arg.replace("{proxy}", &proxy)
                .replace("{proxy_dns}", &proxy_remote_dns)
        });
        let mut child = std::process::Command::new(&self.executable)
            .args(arguments)
            .env("ALL_PROXY", &proxy_remote_dns)
            .env("all_proxy", &proxy_remote_dns)
            .spawn()?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

impl Preferences {
    pub fn load() -> Result<Self> {
        match fs::read_to_string(config_home()?.join("spodpi/settings.toml")) {
            Ok(contents) => {
                let mut preferences: Self = toml::from_str(&contents)?;
                preferences.update_interval_hours = preferences.update_interval_hours.clamp(1, 168);
                Ok(preferences)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn save(&self) -> Result<()> {
        let path = config_home()?.join("spodpi/settings.toml");
        write(&path, toml::to_string_pretty(self)?.as_bytes(), 0o600)
    }
}

pub fn remove_legacy_autostart() -> Result<()> {
    let path = config_home()?.join("autostart/io.github.spodpi.Spodpi.desktop");
    if let Err(error) = fs::remove_file(&path)
        && error.kind() != ErrorKind::NotFound
    {
        return Err(error.into());
    }
    Ok(())
}

fn config_home() -> Result<PathBuf> {
    if let Some(path) = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        return Ok(path);
    }
    Ok(PathBuf::from(env::var_os("HOME").context("HOME değişkeni eksik")?).join(".config"))
}

fn write(path: &Path, value: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().context("Ayar dizini eksik")?;
    fs::create_dir_all(parent)?;
    let mut temporary = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(mode))
        .tempfile_in(parent)?;
    temporary.write_all(value)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_temporary_file_does_not_prevent_private_settings_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        fs::write(path.with_extension("tmp"), b"stale").unwrap();
        write(&path, b"new", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
