use crate::{
    backend::Backend,
    i18n::Strings,
    preferences::{self, App, Preferences, Theme},
    tray, updates_ui,
};
use adw::{
    glib,
    gtk::{self, prelude::*},
    prelude::*,
};
use anyhow::{Result, ensure};
use spodpi_core::{
    config::{DnsMode, DnsProvider, EngineKind, Strategy},
    domain::Domain,
    ipc::{DnsEnvironment, Status},
    profiles::Catalog,
};
use std::{
    cell::{Cell, RefCell},
    future::Future,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

pub const APP_ID: &str = "io.github.spodpi.Spodpi";

pub fn run() -> Result<()> {
    let auto = std::env::args().any(|arg| arg == "--autostart");
    if std::env::args().any(|arg| arg == "--spodpi-health") {
        gtk::init()?;
        let _ = Strings::new();
        Preferences::load()?;
        println!(
            "spodpi-health:{}:{}",
            env!("CARGO_PKG_VERSION"),
            spodpi_core::ipc::PROTOCOL_VERSION
        );
        return Ok(());
    }
    if let Some(image) = spodpi_updater::appimage::current()
        && spodpi_updater::appimage::recover(&image)?
    {
        use std::os::unix::process::CommandExt;
        return Err(std::process::Command::new(image)
            .args(std::env::args_os().skip(1))
            .env_remove("APPIMAGE")
            .env_remove("APPDIR")
            .exec()
            .into());
    }
    let preferences = Preferences::load()?;
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?,
    );
    let application = adw::Application::builder().application_id(APP_ID).build();
    let desktop = RefCell::<Option<Rc<Desktop>>>::new(None);
    application.connect_activate(move |application| {
        if let Some(window) = desktop.borrow().as_ref() {
            window.window.present();
            return;
        }
        let ui = Desktop::build(application, preferences.clone(), runtime.clone());
        Desktop::start(&ui, auto);
        ui.window.present();
        desktop.replace(Some(ui));
    });
    let exit = application.run_with_args::<&str>(&[]);
    ensure!(
        exit == glib::ExitCode::SUCCESS,
        "Masaüstü oturumu başlatılamadı"
    );
    Ok(())
}

pub struct Desktop {
    pub window: adw::ApplicationWindow,
    pub strings: Strings,
    pub backend: Arc<Backend>,
    pub runtime: Arc<tokio::runtime::Runtime>,
    pub preferences: RefCell<Preferences>,
    catalog: RefCell<Catalog>,
    status: RefCell<Status>,
    ready: Cell<bool>,
    polling: Cell<bool>,
    acting: Cell<bool>,
    strategy_pending: Cell<bool>,
    tray_available: Cell<bool>,
    tray_task: RefCell<Option<tokio::task::JoinHandle<()>>>,
    toast: adw::ToastOverlay,
    state_label: gtk::Label,
    status_detail: gtk::Label,
    window_lifecycle: gtk::Label,
    toggle: gtk::Button,
    service_list: gtk::ListBox,
    domain_list: gtk::ListBox,
    apps_list: gtk::ListBox,
    strategy_choice: gtk::DropDown,
    isp_choice: gtk::DropDown,
    find: gtk::Button,
    cancel: gtk::Button,
    progress: gtk::Label,
    restore: gtk::Button,
    dns_choice: gtk::DropDown,
    dns_notice: gtk::Label,
    autostart: gtk::CheckButton,
    autostart_save: gtk::Button,
    autostart_dirty: Cell<bool>,
    filling_autostart: Cell<bool>,
    logs: gtk::Label,
}

impl Desktop {
    fn build(
        application: &adw::Application,
        preferences: Preferences,
        runtime: Arc<tokio::runtime::Runtime>,
    ) -> Rc<Self> {
        let strings = Strings::new();
        let window = adw::ApplicationWindow::builder()
            .application(application)
            .title(strings.get("window"))
            .default_width(920)
            .default_height(640)
            .build();
        let header = adw::HeaderBar::new();
        let title = adw::WindowTitle::new(&strings.get("window"), "");
        header.set_title_widget(Some(&title));
        let quit = gtk::Button::with_label(&strings.get("quit"));
        let app = application.clone();
        quit.connect_clicked(move |_| app.quit());
        header.pack_end(&quit);
        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        outer.append(&header);
        let toast = adw::ToastOverlay::new();
        let stack = gtk::Stack::builder()
            .hexpand(true)
            .transition_type(gtk::StackTransitionType::Crossfade)
            .build();
        let sidebar = gtk::StackSidebar::builder()
            .stack(&stack)
            .width_request(200)
            .build();
        let body = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        body.set_vexpand(true);
        body.append(&sidebar);
        body.append(&gtk::Separator::new(gtk::Orientation::Vertical));
        body.append(&stack);
        toast.set_child(Some(&body));
        outer.append(&toast);
        window.set_content(Some(&outer));

        let status_page = page(&stack, &strings, "status");
        let state_label = label(&strings.get("starting"));
        state_label.add_css_class("title-1");
        let status_detail = label("");
        status_detail.add_css_class("dim-label");
        let toggle = button(&strings, "enable");
        toggle.set_sensitive(false);
        toggle.add_css_class("suggested-action");
        status_page.append(&state_label);
        status_page.append(&status_detail);
        status_page.append(&toggle);
        let window_lifecycle = label("");
        window_lifecycle.add_css_class("dim-label");
        status_page.append(&window_lifecycle);

        let domains = page(&stack, &strings, "domains");
        let service_list = list();
        domains.append(&service_list);
        let domain_input = gtk::Entry::builder()
            .placeholder_text(strings.get("domain-example"))
            .hexpand(true)
            .build();
        let domain_add = button(&strings, "add");
        let field = row(&strings.get("custom"), &domain_input);
        field.append(&domain_add);
        domains.append(&field);
        let domain_list = list();
        domains.append(&domain_list);

        let apps = page(&stack, &strings, "apps");
        apps.append(&label(&strings.get("apps-detail")));
        apps.append(&label(&strings.get("apps-udp-detail")));
        let apps_list = list();
        apps.append(&apps_list);
        let app_name = gtk::Entry::builder()
            .placeholder_text(strings.get("app-name"))
            .build();
        let app_path = gtk::Entry::builder()
            .placeholder_text(strings.get("app-path"))
            .build();
        let arguments = gtk::TextView::builder()
            .monospace(true)
            .height_request(75)
            .build();
        let app_add = button(&strings, "add");
        apps.append(&app_name);
        apps.append(&app_path);
        apps.append(&label(&strings.get("app-args")));
        apps.append(&arguments);
        apps.append(&app_add);

        let strategy = page(&stack, &strings, "strategy");
        let engine = dropdown(
            &strings,
            &["engine-zapret", "engine-bye"],
            preferences.profile.engine as u32,
        );
        let isp_choice = gtk::DropDown::from_strings(&[]);
        let strategy_choice = dropdown(
            &strings,
            &["strategy-split", "strategy-disorder"],
            preferences.profile.strategy as u32,
        );
        strategy.append(&row(&strings.get("engine"), &engine));
        strategy.append(&row(&strings.get("isp"), &isp_choice));
        strategy.append(&row(&strings.get("strategy-mode"), &strategy_choice));
        let find = button(&strings, "discover");
        let cancel = button(&strings, "cancel");
        cancel.set_sensitive(false);
        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        actions.append(&find);
        actions.append(&cancel);
        strategy.append(&actions);
        let progress = label("");
        strategy.append(&progress);
        strategy.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        let wireguard = gtk::CheckButton::with_label(&strings.get("wireguard"));
        wireguard.set_active(preferences.profile.wireguard);
        strategy.append(&wireguard);
        strategy.append(&label(&strings.get("wireguard-detail")));

        let dns = page(&stack, &strings, "dns");
        let dns_choice = dropdown(
            &strings,
            &["dns-off", "dns-doh", "dns-dot"],
            preferences.profile.dns as u32,
        );
        let provider = gtk::DropDown::from_strings(&["Cloudflare", "Quad9"]);
        provider.set_selected(preferences.profile.dns_provider as u32);
        dns.append(&row(&strings.get("dns-mode"), &dns_choice));
        dns.append(&row(&strings.get("provider"), &provider));
        let dns_notice = label(&strings.get("dns-environment-unknown"));
        dns.append(&dns_notice);
        let restore = button(&strings, "restore-dns");
        restore.set_sensitive(false);
        dns.append(&restore);

        let log_page = page(&stack, &strings, "logs");
        let refresh = button(&strings, "refresh");
        log_page.append(&refresh);
        let logs = label("");
        logs.set_selectable(true);
        logs.add_css_class("monospace");
        log_page.append(&logs);

        let update = page(&stack, &strings, "updates");
        let settings = page(&stack, &strings, "settings");
        let theme = dropdown(
            &strings,
            &["theme-system", "theme-light", "theme-dark"],
            preferences.theme as u32,
        );
        settings.append(&row(&strings.get("theme"), &theme));
        let autostart = gtk::CheckButton::with_label(&strings.get("autostart"));
        autostart.set_sensitive(false);
        settings.append(&autostart);
        settings.append(&label(&strings.get("autostart-detail")));
        let autostart_save = button(&strings, "save-autostart");
        autostart_save.set_sensitive(false);
        settings.append(&autostart_save);
        set_theme(preferences.theme);

        let ui = Rc::new(Self {
            window,
            strings,
            backend: Arc::new(Backend::default()),
            runtime,
            preferences: RefCell::new(preferences),
            catalog: RefCell::new(Catalog::built_in()),
            status: RefCell::new(Status::default()),
            ready: Cell::new(false),
            polling: Cell::new(false),
            acting: Cell::new(false),
            strategy_pending: Cell::new(false),
            tray_available: Cell::new(false),
            tray_task: RefCell::new(None),
            toast,
            state_label,
            status_detail,
            window_lifecycle,
            toggle,
            service_list,
            domain_list,
            apps_list,
            strategy_choice,
            isp_choice,
            find,
            cancel,
            progress,
            restore,
            dns_choice,
            dns_notice,
            autostart,
            autostart_save,
            autostart_dirty: Cell::new(false),
            filling_autostart: Cell::new(false),
            logs,
        });
        ui.draw_catalog();
        ui.draw_domains();
        ui.draw_apps();

        let weak = Rc::downgrade(&ui);
        ui.toggle.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.toggle();
            }
        });
        let weak = Rc::downgrade(&ui);
        let input = domain_input.clone();
        domain_add.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.add_domain(&input);
            }
        });
        let weak = Rc::downgrade(&ui);
        domain_input.connect_activate(move |input| {
            if let Some(ui) = weak.upgrade() {
                ui.add_domain(input);
            }
        });

        let weak = Rc::downgrade(&ui);
        app_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let name = app_name.text().trim().to_owned();
            let executable = std::path::PathBuf::from(app_path.text().as_str());
            if name.is_empty() || !executable.is_absolute() {
                ui.notify("Uygulama adı ve tam dosya yolu gerekli.");
                return;
            }
            let buffer = arguments.buffer();
            let args = buffer.text(&buffer.start_iter(), &buffer.end_iter(), false);
            ui.preferences.borrow_mut().apps.push(App {
                name,
                executable,
                arguments: args
                    .lines()
                    .filter(|line| !line.is_empty())
                    .map(ToOwned::to_owned)
                    .collect(),
            });
            ui.save();
            ui.draw_apps();
            app_name.set_text("");
            app_path.set_text("");
            buffer.set_text("");
        });

        let weak = Rc::downgrade(&ui);
        engine.connect_selected_notify(move |choice| {
            if let Some(ui) = weak.upgrade() {
                ui.preferences.borrow_mut().profile.engine = if choice.selected() == 0 {
                    EngineKind::Zapret
                } else {
                    EngineKind::ByeDpi
                };
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.isp_choice.connect_selected_notify(move |choice| {
            if let Some(ui) = weak.upgrade() {
                let id = ui
                    .catalog
                    .borrow()
                    .isps
                    .keys()
                    .nth(choice.selected() as usize)
                    .cloned();
                if let Some(id) = id {
                    ui.preferences.borrow_mut().profile.isp = id;
                    ui.save();
                }
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.strategy_choice.connect_selected_notify(move |choice| {
            if let Some(ui) = weak.upgrade() {
                ui.preferences.borrow_mut().profile.strategy = if choice.selected() == 0 {
                    Strategy::Split
                } else {
                    Strategy::Disorder
                };
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.find.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.action(UiAction::Find);
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.cancel.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.action(UiAction::Cancel);
            }
        });
        let weak = Rc::downgrade(&ui);
        wireguard.connect_toggled(move |check| {
            if let Some(ui) = weak.upgrade() {
                ui.preferences.borrow_mut().profile.wireguard = check.is_active();
                ui.save();
            }
        });

        let weak = Rc::downgrade(&ui);
        ui.dns_choice.connect_selected_notify(move |choice| {
            if let Some(ui) = weak.upgrade() {
                ui.preferences.borrow_mut().profile.dns = match choice.selected() {
                    1 => DnsMode::Doh,
                    2 => DnsMode::Dot,
                    _ => DnsMode::Off,
                };
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        provider.connect_selected_notify(move |choice| {
            if let Some(ui) = weak.upgrade() {
                ui.preferences.borrow_mut().profile.dns_provider = if choice.selected() == 0 {
                    DnsProvider::Cloudflare
                } else {
                    DnsProvider::Quad9
                };
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.restore.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.action(UiAction::RestoreDns);
            }
        });
        let weak = Rc::downgrade(&ui);
        refresh.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.refresh_logs();
            }
        });

        let weak = Rc::downgrade(&ui);
        theme.connect_selected_notify(move |choice| {
            if let Some(ui) = weak.upgrade() {
                let theme = match choice.selected() {
                    1 => Theme::Light,
                    2 => Theme::Dark,
                    _ => Theme::System,
                };
                set_theme(theme);
                ui.preferences.borrow_mut().theme = theme;
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.autostart.connect_toggled(move |_| {
            if let Some(ui) = weak.upgrade()
                && !ui.filling_autostart.get()
            {
                ui.autostart_dirty.set(true);
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.autostart_save.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.action(UiAction::Auto(ui.autostart.is_active()));
            }
        });
        updates_ui::mount(&ui, &update);
        ui
    }

    fn start(ui: &Rc<Self>, auto: bool) {
        ui.poll();
        ui.refresh_catalog();
        ui.refresh_logs();
        if auto {
            ui.action(UiAction::StartSaved);
        }
        let weak = Rc::downgrade(ui);
        glib::timeout_add_local(Duration::from_secs(1), move || {
            let Some(ui) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            ui.poll();
            glib::ControlFlow::Continue
        });
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        ui.tray_task.replace(Some(ui.runtime.spawn(async move {
            if let Err(error) = tray::serve(sender).await {
                tracing::debug!(%error, "Tepsi simgesi kaydedilemedi");
            }
        })));
        let weak = Rc::downgrade(ui);
        ui.window.connect_close_request(move |window| {
            if weak.upgrade().is_some_and(|ui| ui.tray_available.get()) {
                window.set_visible(false);
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        let weak = Rc::downgrade(ui);
        glib::spawn_future_local(async move {
            while let Some(event) = receiver.recv().await {
                let Some(ui) = weak.upgrade() else { break };
                match event {
                    tray::Event::Open => ui.window.present(),
                    tray::Event::Toggle => ui.toggle(),
                    tray::Event::Availability(available) => {
                        ui.tray_available.set(available);
                        ui.render_window_lifecycle(ui.status.borrow().boot_autostart.is_some());
                        if !available && !ui.window.is_visible() {
                            ui.window.present();
                        }
                    }
                }
            }
        });
    }

    pub fn work<T: Send + 'static>(
        self: &Rc<Self>,
        task: impl Future<Output = Result<T>> + Send + 'static,
        done: impl FnOnce(&Rc<Self>, Result<T>) + 'static,
    ) {
        let handle = self.runtime.spawn(task);
        let ui = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let result = handle
                .await
                .map_err(anyhow::Error::from)
                .and_then(|result| result);
            if let Some(ui) = ui.upgrade() {
                done(&ui, result);
            }
        });
    }

    fn poll(self: &Rc<Self>) {
        if self.polling.replace(true) {
            return;
        }
        let backend = self.backend.clone();
        self.work(
            async move {
                let json: String = backend.proxy().await?.call("Status", &()).await?;
                Ok(serde_json::from_str::<Status>(&json)?)
            },
            |ui, result| {
                ui.polling.set(false);
                let was_ready = ui.ready.replace(result.is_ok());
                match result {
                    Ok(status) => {
                        if !was_ready {
                            ui.refresh_catalog();
                        }
                        ui.render_status(status);
                    }
                    Err(error) => {
                        ui.state_label.set_label(&ui.strings.get("offline"));
                        ui.status_detail.set_label(&error.to_string());
                        ui.toggle.set_sensitive(false);
                        ui.find.set_sensitive(false);
                        ui.cancel.set_sensitive(false);
                        ui.restore.set_sensitive(false);
                        ui.autostart.set_sensitive(false);
                        ui.autostart_save.set_sensitive(false);
                        ui.window_lifecycle.set_label("");
                        ui.dns_notice
                            .set_label(&ui.strings.get("dns-environment-unknown"));
                        ui.status.replace(Status::default());
                    }
                }
            },
        );
    }

    fn render_window_lifecycle(&self, supports_background: bool) {
        let key = if !supports_background {
            "window-legacy"
        } else if self.tray_available.get() {
            "window-hides"
        } else {
            "window-closes"
        };
        self.window_lifecycle.set_label(&self.strings.get(key));
    }

    fn render_status(&self, status: Status) {
        let dns_key = match status.dns_environment {
            DnsEnvironment::Unknown => "dns-environment-unknown",
            DnsEnvironment::ResolvedStub => "dns-resolved-stub",
            DnsEnvironment::ResolvedNssOnly => "dns-resolved-nss-only",
            DnsEnvironment::ResolvedBypassed => "dns-resolved-bypassed",
            DnsEnvironment::NetworkManagerOnly => "dns-networkmanager-only",
            DnsEnvironment::PlainResolvConf => "dns-plain-resolv-conf",
        };
        self.dns_notice.set_label(&self.strings.get(dns_key));
        let text = if status.active { "on" } else { "off" };
        self.state_label.set_label(&self.strings.get(text));
        let mut details = Vec::new();
        if let Some(port) = status.proxy_port {
            details.push(format!("SOCKS5 · 127.0.0.1:{port}"));
        }
        if status.dns_active {
            details.push("Şifreli DNS etkin".to_owned());
        }
        if status.wireguard_active {
            details.push("WireGuard etkin".to_owned());
        }
        if status.active && !status.can_stop {
            details.push(self.strings.get("other-session"));
        }
        if let Some(error) = &status.last_error {
            details.push(error.clone());
        }
        self.status_detail.set_label(&details.join("\n"));
        self.toggle.set_label(
            &self
                .strings
                .get(if status.active { "disable" } else { "enable" }),
        );
        self.toggle.set_sensitive(
            !self.acting.get()
                && (!status.active || status.can_stop)
                && (!status.testing || status.active),
        );
        self.restore
            .set_sensitive(status.dns_active && status.can_stop && !self.acting.get());
        self.find
            .set_sensitive(!status.testing && !self.acting.get());
        self.cancel
            .set_sensitive(status.testing && !self.acting.get());
        self.render_window_lifecycle(status.boot_autostart.is_some());
        self.autostart
            .set_sensitive(status.boot_autostart.is_some());
        self.autostart_save
            .set_sensitive(status.boot_autostart.is_some());
        if let Some(enabled) = status.boot_autostart
            && !self.autostart_dirty.get()
        {
            self.filling_autostart.set(true);
            self.autostart.set_active(enabled);
            self.filling_autostart.set(false);
        }
        if status.testing {
            self.progress.set_label(&format!(
                "HTTPS denemesi · {} / {}",
                status.tested, status.candidate_count
            ));
        } else if self.strategy_pending.replace(false) {
            if let Some(strategy) = status.recommendation {
                self.preferences.borrow_mut().profile.strategy = strategy;
                self.strategy_choice.set_selected(strategy as u32);
                self.save();
                self.progress.set_label(&self.strings.get("recommendation"));
            } else {
                self.progress.set_label(
                    status
                        .last_error
                        .as_deref()
                        .unwrap_or("Önceki strateji korundu."),
                );
            }
        }
        self.status.replace(status);
    }

    fn toggle(self: &Rc<Self>) {
        if self.ready.get() {
            let action = if self.status.borrow().active {
                UiAction::Stop
            } else {
                UiAction::Start
            };
            self.action(action);
        }
    }

    fn action(self: &Rc<Self>, action: UiAction) {
        if self.acting.replace(true) {
            return;
        }
        self.toggle.set_sensitive(false);
        let backend = self.backend.clone();
        let profile = self.preferences.borrow().profile.clone();
        self.work(
            async move {
                let proxy = backend.proxy().await?;
                let json = serde_json::to_string(&profile)?;
                match action {
                    UiAction::Start => proxy.call::<_, _, ()>("Start", &(json,)).await?,
                    UiAction::Stop => proxy.call::<_, _, ()>("Stop", &()).await?,
                    UiAction::StartSaved => proxy.call::<_, _, ()>("StartSaved", &()).await?,
                    UiAction::Find => proxy.call::<_, _, ()>("FindStrategy", &(json,)).await?,
                    UiAction::Cancel => proxy.call::<_, _, ()>("CancelStrategy", &()).await?,
                    UiAction::RestoreDns => proxy.call::<_, _, ()>("RestoreDns", &()).await?,
                    UiAction::Auto(enabled) => {
                        proxy
                            .call::<_, _, ()>("SetBootProfile", &(enabled, json))
                            .await?;
                    }
                }
                Ok(())
            },
            move |ui, result| {
                ui.acting.set(false);
                if let Err(error) = result {
                    ui.notify(&error.to_string());
                } else {
                    match action {
                        UiAction::Find => ui.strategy_pending.set(true),
                        UiAction::Auto(_) => {
                            ui.autostart_dirty.set(false);
                            if let Err(error) = preferences::remove_legacy_autostart() {
                                ui.notify(&error.to_string());
                            }
                        }
                        UiAction::RestoreDns => ui.dns_choice.set_selected(0),
                        _ => (),
                    }
                }
                ui.poll();
                ui.refresh_logs();
            },
        );
    }

    pub fn refresh_catalog(self: &Rc<Self>) {
        let backend = self.backend.clone();
        self.work(
            async move {
                let json: String = backend.proxy().await?.call("Catalog", &()).await?;
                Ok(serde_json::from_str::<Catalog>(&json)?)
            },
            |ui, result| {
                if let Ok(catalog) = result {
                    ui.catalog.replace(catalog);
                    ui.draw_catalog();
                }
            },
        );
    }

    fn refresh_logs(self: &Rc<Self>) {
        let backend = self.backend.clone();
        self.work(
            async move {
                let json: String = backend.proxy().await?.call("Logs", &()).await?;
                Ok(serde_json::from_str::<Vec<spodpi_core::ipc::LogEntry>>(
                    &json,
                )?)
            },
            |ui, result| {
                if let Ok(logs) = result {
                    let content = logs
                        .into_iter()
                        .map(|entry| {
                            let time = glib::DateTime::from_unix_local(entry.time_unix as i64)
                                .and_then(|time| time.format("%d.%m %H:%M:%S"))
                                .map(|text| text.to_string())
                                .unwrap_or_default();
                            format!("{time}  {}", entry.message)
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.logs.set_label(&content);
                }
            },
        );
    }

    fn draw_catalog(self: &Rc<Self>) {
        clear(&self.service_list);
        let catalog = self.catalog.borrow();
        let isp = self.preferences.borrow().profile.isp.clone();
        let position = catalog
            .isps
            .keys()
            .position(|key| key == &isp)
            .or_else(|| catalog.isps.keys().position(|key| key == "other"))
            .unwrap_or_default();
        let names: Vec<_> = catalog.isps.values().map(|isp| isp.name.as_str()).collect();
        // Update the model outside the catalog borrow. GTK can notify selected synchronously.
        let model = gtk::StringList::new(&names);
        let services = catalog.services.clone();
        drop(catalog);
        self.isp_choice.set_model(Some(&model));
        self.isp_choice.set_selected(position as u32);
        for (id, service) in services {
            let check = gtk::CheckButton::with_label(&service.name);
            check.set_active(self.preferences.borrow().profile.services.contains(&id));
            check.set_margin_start(12);
            check.set_margin_top(8);
            check.set_margin_bottom(8);
            let weak = Rc::downgrade(self);
            check.connect_toggled(move |check| {
                if let Some(ui) = weak.upgrade() {
                    let mut preferences = ui.preferences.borrow_mut();
                    if check.is_active() {
                        preferences.profile.services.insert(id.clone());
                    } else {
                        preferences.profile.services.remove(&id);
                    }
                    drop(preferences);
                    ui.save();
                }
            });
            self.service_list.append(&check);
        }
    }

    fn add_domain(self: &Rc<Self>, entry: &gtk::Entry) {
        match entry.text().parse::<Domain>() {
            Ok(domain) => {
                self.preferences.borrow_mut().profile.domains.insert(domain);
                entry.set_text("");
                self.save();
                self.draw_domains();
            }
            Err(error) => self.notify(&error.to_string()),
        }
    }

    fn draw_domains(self: &Rc<Self>) {
        clear(&self.domain_list);
        for domain in &self.preferences.borrow().profile.domains {
            let domain = domain.clone();
            let remove = button(&self.strings, "remove");
            let content = row(domain.as_str(), &remove);
            let weak = Rc::downgrade(self);
            remove.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.preferences.borrow_mut().profile.domains.remove(&domain);
                    ui.save();
                    ui.draw_domains();
                }
            });
            self.domain_list.append(&content);
        }
    }

    fn draw_apps(self: &Rc<Self>) {
        clear(&self.apps_list);
        for (index, app) in self.preferences.borrow().apps.iter().enumerate() {
            let launch = button(&self.strings, "launch");
            let remove = button(&self.strings, "remove");
            let content = row(&app.name, &launch);
            content.append(&remove);
            let weak = Rc::downgrade(self);
            let app = app.clone();
            launch.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    match ui.status.borrow().proxy_port {
                        Some(port) => {
                            if let Err(error) = app.launch(port) {
                                ui.notify(&error.to_string());
                            }
                        }
                        None => ui.notify(&ui.strings.get("proxy-off")),
                    }
                }
            });
            let weak = Rc::downgrade(self);
            remove.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    if index < ui.preferences.borrow().apps.len() {
                        ui.preferences.borrow_mut().apps.remove(index);
                    }
                    ui.save();
                    ui.draw_apps();
                }
            });
            self.apps_list.append(&content);
        }
    }

    pub fn notify(&self, text: &str) {
        self.toast.add_toast(adw::Toast::new(text));
    }

    pub fn save(&self) {
        if let Err(error) = self.preferences.borrow().save() {
            self.notify(&error.to_string());
        }
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        if let Some(task) = self.tray_task.get_mut().take() {
            task.abort();
        }
    }
}

#[derive(Clone, Copy)]
enum UiAction {
    Start,
    Stop,
    RestoreDns,
    Find,
    Cancel,
    Auto(bool),
    StartSaved,
}

fn set_theme(theme: Theme) {
    adw::StyleManager::default().set_color_scheme(match theme {
        Theme::System => adw::ColorScheme::Default,
        Theme::Light => adw::ColorScheme::ForceLight,
        Theme::Dark => adw::ColorScheme::ForceDark,
    });
}

fn page(stack: &gtk::Stack, strings: &Strings, name: &str) -> gtk::Box {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 16);
    content.set_margin_top(28);
    content.set_margin_bottom(28);
    content.set_margin_start(28);
    content.set_margin_end(28);
    let heading = label(&strings.get(name));
    heading.add_css_class("title-1");
    content.append(&heading);
    let scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&content)
        .build();
    stack.add_titled(&scroll, Some(name), &strings.get(name));
    content
}

fn list() -> gtk::ListBox {
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .build();
    list.add_css_class("boxed-list");
    list
}

fn clear(list: &gtk::ListBox) {
    while let Some(child) = list.first_child() {
        list.remove(&child);
    }
}

pub fn label(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.set_xalign(0.0);
    label.set_wrap(true);
    label
}

pub fn row(text: &str, widget: &impl IsA<gtk::Widget>) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let text = label(text);
    text.set_hexpand(true);
    row.append(&text);
    row.append(widget);
    row
}

pub fn button(strings: &Strings, id: &str) -> gtk::Button {
    gtk::Button::with_label(&strings.get(id))
}

pub fn dropdown(strings: &Strings, items: &[&str], current: u32) -> gtk::DropDown {
    let strings: Vec<_> = items.iter().map(|id| strings.get(id)).collect();
    let labels: Vec<_> = strings.iter().map(String::as_str).collect();
    let choice = gtk::DropDown::from_strings(&labels);
    choice.set_selected(current);
    choice
}
