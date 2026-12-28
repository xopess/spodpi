mod apps_scanner;
mod backend;
mod backup_crypto;
mod cgroup_attach;
mod cli;
mod desktop;
mod i18n;
mod preferences;
mod repair;
mod speedtest_ui;
mod tray;
mod updates_ui;

fn main() -> anyhow::Result<()> {
    if let Some(result) = cli::try_run() {
        return result;
    }
    anyhow::ensure!(
        unsafe { libc::geteuid() } != 0,
        "Grafik arayüz root olarak çalıştırılamaz"
    );
    tracing_subscriber::fmt().with_target(false).init();
    desktop::run()
}
