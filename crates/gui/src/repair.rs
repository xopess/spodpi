use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::process::Command;

use crate::backend::Backend;

const DAEMON_BIN: &str = match option_env!("SPODPI_DAEMON_BIN") {
    Some(path) => path,
    None => "/usr/lib/spodpi/spodpi-daemon",
};
const DAEMON_UNIT_FILE: &str = match option_env!("SPODPI_DAEMON_UNIT_FILE") {
    Some(path) => path,
    None => "/usr/lib/systemd/system/spodpi-daemon.service",
};
const DBUS_SERVICE_FILE: &str = match option_env!("SPODPI_DBUS_SERVICE_FILE") {
    Some(path) => path,
    None => "/usr/share/dbus-1/system-services/io.github.spodpi.Spodpi.service",
};
const BOOT_PROFILE_FILE: &str = "/var/lib/spodpi/boot-profile.json";

#[derive(Debug, Clone)]
pub struct RepairReport {
    pub healthy: bool,
    pub summary: String,
    pub details: Vec<String>,
}

impl RepairReport {
    pub fn format_details(&self) -> String {
        self.details.join("\n")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct UnitStatus {
    load_state: String,
    active_state: String,
    sub_state: String,
    result: String,
}

impl UnitStatus {
    fn is_active(&self) -> bool {
        self.active_state == "active"
    }

    fn is_failed(&self) -> bool {
        self.active_state == "failed" || self.result == "start-limit-hit"
    }

    fn is_loaded(&self) -> bool {
        self.load_state == "loaded"
    }

    fn describe(&self) -> String {
        if self.active_state.is_empty() {
            return "bilinmiyor".to_string();
        }
        let mut extras = Vec::new();
        if !self.sub_state.is_empty() && self.sub_state != self.active_state {
            extras.push(self.sub_state.as_str());
        }
        if !self.result.is_empty() && self.result != "success" && self.result != self.active_state {
            extras.push(self.result.as_str());
        }
        if extras.is_empty() {
            self.active_state.clone()
        } else {
            format!("{} ({})", self.active_state, extras.join(", "))
        }
    }
}

fn evaluate_diagnose_report(
    daemon_bin_path: &str,
    daemon_bin_exists: bool,
    missing_libs: &[String],
    dbus_unit: &UnitStatus,
    daemon_unit: &UnitStatus,
    boot_unit: &UnitStatus,
    dbus_reachable: bool,
) -> RepairReport {
    let mut details = Vec::new();
    let mut healthy = true;

    if !daemon_bin_exists {
        details.push(format!("✗ Servis dosyası eksik: {daemon_bin_path}"));
        healthy = false;
    } else {
        details.push("✓ spodpi-daemon ikili dosyası mevcut.".to_string());
        if !missing_libs.is_empty() {
            details.push(format!(
                "✗ Eksik paylaşılan kitaplık(lar): {}",
                missing_libs.join(", ")
            ));
            healthy = false;
        }
    }

    details.push(format!(
        "{} dbus.service: {}",
        if dbus_unit.is_active() { "✓" } else { "✗" },
        dbus_unit.describe()
    ));
    details.push(format!(
        "{} spodpi-daemon.service: {}",
        if daemon_unit.is_active() {
            "✓"
        } else {
            "✗"
        },
        daemon_unit.describe()
    ));
    details.push(format!(
        "{} spodpi-boot.service: {}",
        if !boot_unit.is_failed() { "✓" } else { "✗" },
        boot_unit.describe()
    ));
    details.push(if dbus_reachable {
        "✓ D-Bus üzerinden sistem servisine erişiliyor.".to_string()
    } else {
        "✗ D-Bus üzerinden sistem servisine erişilemiyor.".to_string()
    });

    if !dbus_unit.is_active()
        || !daemon_unit.is_active()
        || boot_unit.is_failed()
        || !dbus_reachable
    {
        healthy = false;
    }

    let summary = if healthy {
        "Sistem servisleri sağlıklı görünüyor.".to_string()
    } else {
        "Bazı servis kontrollerinde sorun tespit edildi.".to_string()
    };
    RepairReport {
        healthy,
        summary,
        details,
    }
}

pub async fn diagnose() -> RepairReport {
    let daemon_bin_exists = Path::new(DAEMON_BIN).is_file();
    let missing_libs = if daemon_bin_exists {
        check_missing_shared_libs(DAEMON_BIN).await
    } else {
        Vec::new()
    };

    let dbus_unit = query_unit("dbus.service").await;
    let daemon_unit = query_unit("spodpi-daemon.service").await;
    let boot_unit = query_unit("spodpi-boot.service").await;

    let backend = Backend::default();
    let dbus_reachable = backend.call::<_, String>("Status", &()).await.is_ok();

    evaluate_diagnose_report(
        DAEMON_BIN,
        daemon_bin_exists,
        &missing_libs,
        &dbus_unit,
        &daemon_unit,
        &boot_unit,
        dbus_reachable,
    )
}

pub async fn diagnose_and_repair(backend: Arc<Backend>) -> Result<RepairReport> {
    let mut details = Vec::new();
    let mut fatal_install_issue = false;

    if !Path::new(DAEMON_BIN).is_file() {
        details.push(format!("✗ Servis dosyası eksik: {DAEMON_BIN}"));
        fatal_install_issue = true;
    } else {
        details.push("✓ spodpi-daemon ikili dosyası mevcut.".to_string());
        let missing_libs = check_missing_shared_libs(DAEMON_BIN).await;
        if !missing_libs.is_empty() {
            details.push(format!(
                "✗ Eksik paylaşılan kitaplık(lar): {} — Spodpi yeniden derlenip kurulmalı.",
                missing_libs.join(", ")
            ));
            fatal_install_issue = true;
        }
    }

    if !Path::new(DAEMON_UNIT_FILE).is_file() {
        details.push(format!("✗ Systemd servis tanımı eksik: {DAEMON_UNIT_FILE}"));
        fatal_install_issue = true;
    }

    if !Path::new(DBUS_SERVICE_FILE).is_file() {
        details.push(format!("✗ D-Bus servis tanımı eksik: {DBUS_SERVICE_FILE}"));
        fatal_install_issue = true;
    }

    if fatal_install_issue {
        return Ok(RepairReport {
            healthy: false,
            summary: "Kurulum dosyalarında eksik veya bozuk bağımlılık var.".to_string(),
            details,
        });
    }

    let dbus_unit = query_unit("dbus.service").await;
    let daemon_unit = query_unit("spodpi-daemon.service").await;
    let boot_unit = query_unit("spodpi-boot.service").await;
    let boot_configured = Path::new(BOOT_PROFILE_FILE).is_file();

    details.push(format!(
        "{} dbus.service: {}",
        if dbus_unit.is_active() { "✓" } else { "✗" },
        dbus_unit.describe()
    ));
    details.push(format!(
        "{} spodpi-daemon.service: {}",
        if daemon_unit.is_active() {
            "✓"
        } else {
            "✗"
        },
        daemon_unit.describe()
    ));
    if boot_configured || boot_unit.is_failed() {
        details.push(format!(
            "{} spodpi-boot.service: {}",
            if !boot_unit.is_failed() { "✓" } else { "!" },
            boot_unit.describe()
        ));
    }

    backend.reset().await;
    let dbus_ok = backend.call::<_, String>("Status", &()).await.is_ok();
    details.push(if dbus_ok {
        "✓ D-Bus üzerinden sistem servisine erişiliyor.".to_string()
    } else {
        "✗ D-Bus üzerinden sistem servisine erişilemiyor.".to_string()
    });

    let needs_repair = !dbus_unit.is_active()
        || !daemon_unit.is_loaded()
        || !daemon_unit.is_active()
        || boot_unit.is_failed()
        || !dbus_ok;

    if !needs_repair {
        return Ok(RepairReport {
            healthy: true,
            summary: "Tüm servisler normal çalışıyor, sorun bulunmadı.".to_string(),
            details,
        });
    }

    details.push("→ Servisler onarılıyor ve yeniden başlatılıyor…".to_string());

    let repair_script = "\
systemctl daemon-reload
systemctl reset-failed spodpi-daemon.service spodpi-boot.service 2>/dev/null || true
if ! systemctl is-active --quiet dbus.service; then
    systemctl start dbus.service
fi
systemctl reload dbus.service 2>/dev/null || true
systemctl restart spodpi-daemon.service
";

    let output = Command::new("pkexec")
        .arg("/bin/sh")
        .arg("-c")
        .arg(repair_script)
        .output()
        .await;

    match output {
        Err(error) => {
            details.push(format!("✗ pkexec çalıştırılamadı: {error}"));
            return Ok(RepairReport {
                healthy: false,
                summary: "Yönetici yetkilendirme aracı (pkexec) çalıştırılamadı.".to_string(),
                details,
            });
        }
        Ok(out) if !out.status.success() => {
            let code = out.status.code().unwrap_or(-1);
            if code == 126 || code == 127 {
                details.push("✗ Yönetici yetkilendirmesi iptal edildi.".to_string());
                return Ok(RepairReport {
                    healthy: false,
                    summary: "Onarım iptal edildi (yönetici izni verilmedi).".to_string(),
                    details,
                });
            }
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !stderr.is_empty() {
                details.push(format!("✗ Onarım komutu hatası: {stderr}"));
            }
        }
        Ok(_) => {}
    }

    // Re-verify service health with short retries while D-Bus name registers.
    let mut recovered = false;
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        backend.reset().await;
        if backend.call::<_, String>("Status", &()).await.is_ok() {
            recovered = true;
            break;
        }
    }

    let daemon_after = query_unit("spodpi-daemon.service").await;
    if recovered && daemon_after.is_active() {
        details.push(format!(
            "✓ Onarım tamamlandı: spodpi-daemon.service {}",
            daemon_after.describe()
        ));
        Ok(RepairReport {
            healthy: true,
            summary: "Servis sorunları düzeltildi ve bağlantı sağlandı.".to_string(),
            details,
        })
    } else {
        details.push(format!(
            "✗ Onarım sonrası spodpi-daemon.service: {}",
            daemon_after.describe()
        ));
        let journal = recent_daemon_errors().await;
        if !journal.is_empty() {
            details.push("Son servis günlükleri:".to_string());
            details.extend(journal);
        }
        Ok(RepairReport {
            healthy: false,
            summary: "Servis başlatılamadı. Ayrıntıları aşağıda inceleyin.".to_string(),
            details,
        })
    }
}

async fn query_unit(unit: &str) -> UnitStatus {
    let output = Command::new("systemctl")
        .args([
            "show",
            "--no-pager",
            "--property=LoadState,ActiveState,SubState,Result",
            unit,
        ])
        .output()
        .await;
    let Ok(out) = output else {
        return UnitStatus::default();
    };
    parse_unit_status(&String::from_utf8_lossy(&out.stdout))
}

fn parse_unit_status(output: &str) -> UnitStatus {
    let mut status = UnitStatus::default();
    for line in output.lines() {
        if let Some((key, value)) = line.split_once('=') {
            match key.trim() {
                "LoadState" => status.load_state = value.trim().to_string(),
                "ActiveState" => status.active_state = value.trim().to_string(),
                "SubState" => status.sub_state = value.trim().to_string(),
                "Result" => status.result = value.trim().to_string(),
                _ => {}
            }
        }
    }
    status
}

async fn check_missing_shared_libs(binary: &str) -> Vec<String> {
    let output = Command::new("ldd").arg(binary).output().await;
    let Ok(out) = output else {
        return Vec::new();
    };
    parse_missing_libs(&String::from_utf8_lossy(&out.stdout))
}

fn parse_missing_libs(ldd_output: &str) -> Vec<String> {
    ldd_output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let (lib, rest) = trimmed.split_once("=>")?;
            if rest.trim() == "not found" {
                Some(lib.trim().to_string())
            } else {
                None
            }
        })
        .collect()
}

async fn recent_daemon_errors() -> Vec<String> {
    let output = Command::new("journalctl")
        .args([
            "-u",
            "spodpi-daemon.service",
            "-n",
            "5",
            "--no-pager",
            "-o",
            "cat",
        ])
        .output()
        .await;
    let Ok(out) = output else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| format!("  {line}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_systemctl_show_output() {
        let sample = "\
LoadState=loaded
ActiveState=failed
SubState=failed
Result=start-limit-hit
";
        let status = parse_unit_status(sample);
        assert!(status.is_loaded());
        assert!(!status.is_active());
        assert!(status.is_failed());
        assert_eq!(status.describe(), "failed (start-limit-hit)");
    }

    #[test]
    fn parses_missing_ldd_libraries() {
        let sample = "\
\tlinux-vdso.so.1 (0x00007f6483ea8000)
\tlibcrypto-awslc.so.1 => not found
\tlibgcc_s.so.1 => /usr/lib/libgcc_s.so.1 (0x00007f6483e38000)
\tlibc.so.6 => /usr/lib/libc.so.6 (0x00007f6482e00000)
";
        assert_eq!(parse_missing_libs(sample), vec!["libcrypto-awslc.so.1"]);
    }

    #[test]
    fn diagnose_marks_unhealthy_when_dbus_unit_inactive_or_unreachable() {
        let active = UnitStatus {
            load_state: "loaded".into(),
            active_state: "active".into(),
            sub_state: "running".into(),
            result: "success".into(),
        };
        let inactive = UnitStatus {
            load_state: "loaded".into(),
            active_state: "inactive".into(),
            sub_state: "dead".into(),
            result: "success".into(),
        };
        let ok_report =
            evaluate_diagnose_report(DAEMON_BIN, true, &[], &active, &active, &inactive, true);
        assert!(ok_report.healthy);

        // Inactive dbus.service must mark diagnose unhealthy (O23)
        let bad_dbus_unit =
            evaluate_diagnose_report(DAEMON_BIN, true, &[], &inactive, &active, &inactive, true);
        assert!(!bad_dbus_unit.healthy);

        // Unreachable D-Bus endpoint must mark diagnose unhealthy (O23)
        let bad_dbus_ipc =
            evaluate_diagnose_report(DAEMON_BIN, true, &[], &active, &active, &inactive, false);
        assert!(!bad_dbus_ipc.healthy);

        // Inactive daemon unit must mark diagnose unhealthy
        let bad_daemon =
            evaluate_diagnose_report(DAEMON_BIN, true, &[], &active, &inactive, &inactive, true);
        assert!(!bad_daemon.healthy);

        // Failed boot unit must mark diagnose unhealthy
        let failed_boot = UnitStatus {
            load_state: "loaded".into(),
            active_state: "failed".into(),
            sub_state: "failed".into(),
            result: "exit-code".into(),
        };
        let bad_boot =
            evaluate_diagnose_report(DAEMON_BIN, true, &[], &active, &active, &failed_boot, true);
        assert!(!bad_boot.healthy);
    }
}
