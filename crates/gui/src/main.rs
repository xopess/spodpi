mod backend;
mod desktop;
mod i18n;
mod preferences;
mod repair;
mod tray;
mod updates_ui;

fn main() -> anyhow::Result<()> {
    anyhow::ensure!(
        unsafe { libc::geteuid() } != 0,
        "Grafik arayüz root olarak çalıştırılamaz"
    );
    tracing_subscriber::fmt().with_target(false).init();
    desktop::run()
}
