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
use anyhow::{Context, Result, ensure};
use spodpi_core::{
    config::{DnsMode, DnsProvider, DpiMethod, QuicMode, Strategy, TrafficMode},
    domain::Domain,
    ipc::{DnsEnvironment, OpenvpnConfigRequest, Status},
    profiles::Catalog,
};
use std::{
    cell::{Cell, RefCell},
    future::Future,
    path::Path,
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
    filling_catalog: Cell<bool>,
    filling_methods: Cell<bool>,
    filling_vpn: Cell<bool>,
    toast: adw::ToastOverlay,
    state_label: gtk::Label,
    status_detail: gtk::Label,
    window_lifecycle: gtk::Label,
    toggle: gtk::Button,
    split_switch: gtk::Switch,
    split_notice: gtk::Label,
    split_apply: gtk::Button,
    apps_section: gtk::Box,
    service_list: gtk::ListBox,
    domain_list: gtk::ListBox,
    apps_list: gtk::ListBox,
    strategy_choice: gtk::DropDown,
    dpi_method_choice: gtk::DropDown,
    quic_choice: gtk::DropDown,
    strategy_apply: gtk::Button,
    isp_choice: gtk::DropDown,
    find: gtk::Button,
    cancel: gtk::Button,
    progress: gtk::Label,
    wireguard_check: gtk::CheckButton,
    openvpn_check: gtk::CheckButton,
    openvpn_status: gtk::Label,
    openvpn_save: gtk::Button,
    openvpn_remove: gtk::Button,
    restore: gtk::Button,
    dns_choice: gtk::DropDown,
    dns_apply: gtk::Button,
    dns_notice: gtk::Label,
    dns_system_warning: gtk::Label,
    autostart: gtk::CheckButton,
    autostart_save: gtk::Button,
    autostart_dirty: Cell<bool>,
    filling_autostart: Cell<bool>,
    logs: gtk::Label,
}

impl Desktop {
    fn build(
        application: &adw::Application,
        mut preferences: Preferences,
        runtime: Arc<tokio::runtime::Runtime>,
    ) -> Rc<Self> {
        let strings = Strings::new();
        if preferences.profile.traffic_mode == TrafficMode::Legacy {
            preferences.profile.traffic_mode = TrafficMode::Split;
        }
        if preferences.profile.wireguard && preferences.profile.openvpn {
            preferences.profile.openvpn = false;
        }
        let window = adw::ApplicationWindow::builder()
            .application(application)
            .title(strings.get("window"))
            .default_width(960)
            .default_height(680)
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
            .width_request(210)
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

        let split = page(&stack, &strings, "split-tunnel");
        let split_switch = gtk::Switch::builder()
            .valign(gtk::Align::Center)
            .active(preferences.profile.traffic_mode == TrafficMode::Split)
            .sensitive(false)
            .build();
        split.append(&row(&strings.get("split-enabled"), &split_switch));
        let split_notice = label("");
        split.append(&split_notice);
        let split_apply = button(&strings, "split-apply");
        split_apply.set_sensitive(false);
        split_apply.set_visible(false);
        split.append(&split_apply);
        let domain_heading = label(&strings.get("domains"));
        domain_heading.add_css_class("title-3");
        split.append(&domain_heading);
        let service_list = list();
        split.append(&service_list);
        let domain_input = gtk::Entry::builder()
            .placeholder_text(strings.get("domain-example"))
            .hexpand(true)
            .build();
        let domain_add = button(&strings, "add");
        let field = row(&strings.get("custom"), &domain_input);
        field.append(&domain_add);
        split.append(&field);
        let domain_list = list();
        split.append(&domain_list);

        let apps = gtk::Box::new(gtk::Orientation::Vertical, 12);
        let apps_heading = label(&strings.get("apps"));
        apps_heading.add_css_class("title-3");
        apps.append(&apps_heading);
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
        split.append(&apps);

        let strategy = page(&stack, &strings, "strategy");
        let isp_choice = gtk::DropDown::from_strings(&[]);
        let strategy_choice = dropdown(
            &strings,
            &["strategy-split", "strategy-disorder"],
            preferences.profile.strategy as u32,
        );
        let dpi_method_choice = gtk::DropDown::from_strings(&[]);
        let quic_choice = dropdown(
            &strings,
            &["quic-block", "quic-desync", "quic-off"],
            preferences.profile.quic_mode as u32,
        );
        strategy.append(&row(&strings.get("isp"), &isp_choice));
        strategy.append(&row(&strings.get("dpi-method"), &dpi_method_choice));
        let method_hint = label(&strings.get("dpi-method-hint"));
        method_hint.add_css_class("dim-label");
        strategy.append(&method_hint);
        strategy.append(&row(&strings.get("strategy-mode"), &strategy_choice));
        strategy.append(&row(&strings.get("quic-mode"), &quic_choice));
        let quic_hint = label(&strings.get("quic-detail"));
        quic_hint.add_css_class("dim-label");
        strategy.append(&quic_hint);
        let strategy_apply = button(&strings, "strategy-apply");
        strategy_apply.add_css_class("suggested-action");
        strategy_apply.set_visible(false);
        strategy_apply.set_sensitive(false);
        strategy.append(&strategy_apply);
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
        let wireguard_check = gtk::CheckButton::with_label(&strings.get("wireguard"));
        wireguard_check.set_active(preferences.profile.wireguard);
        strategy.append(&wireguard_check);
        strategy.append(&label(&strings.get("wireguard-detail")));

        let openvpn_page = page(&stack, &strings, "openvpn");
        let openvpn_check = gtk::CheckButton::with_label(&strings.get("openvpn-enable"));
        openvpn_check.set_active(preferences.profile.openvpn);
        openvpn_page.append(&openvpn_check);
        openvpn_page.append(&label(&strings.get("openvpn-detail")));
        let openvpn_status = label(&strings.get("openvpn-none"));
        openvpn_status.add_css_class("dim-label");
        openvpn_page.append(&openvpn_status);
        openvpn_page.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        let ovpn_path = gtk::Entry::builder()
            .placeholder_text(strings.get("openvpn-file-placeholder"))
            .hexpand(true)
            .build();
        let ovpn_browse = button(&strings, "openvpn-browse");
        let ovpn_file_row = row(&strings.get("openvpn-file"), &ovpn_path);
        ovpn_file_row.append(&ovpn_browse);
        openvpn_page.append(&ovpn_file_row);
        let ovpn_user = gtk::Entry::builder()
            .placeholder_text(strings.get("openvpn-username"))
            .hexpand(true)
            .build();
        openvpn_page.append(&row(&strings.get("openvpn-username"), &ovpn_user));
        let ovpn_pass = gtk::PasswordEntry::builder()
            .placeholder_text(strings.get("openvpn-password"))
            .show_peek_icon(true)
            .hexpand(true)
            .build();
        openvpn_page.append(&row(&strings.get("openvpn-password"), &ovpn_pass));
        let ovpn_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let openvpn_save = button(&strings, "openvpn-save");
        openvpn_save.add_css_class("suggested-action");
        let openvpn_remove = button(&strings, "openvpn-remove");
        openvpn_remove.set_sensitive(false);
        ovpn_actions.append(&openvpn_save);
        ovpn_actions.append(&openvpn_remove);
        openvpn_page.append(&ovpn_actions);
        let ovpn_security = label(&strings.get("openvpn-security"));
        ovpn_security.add_css_class("dim-label");
        openvpn_page.append(&ovpn_security);

        let dns = page(&stack, &strings, "dns");
        let dns_choice = dropdown(
            &strings,
            &["dns-off", "dns-doh", "dns-dot"],
            preferences.profile.dns as u32,
        );
        let provider = gtk::DropDown::from_strings(&[
            "Cloudflare (1.1.1.1)",
            "Quad9 (9.9.9.9)",
            "Google (8.8.8.8)",
            "AdGuard (94.140.14.14)",
        ]);
        provider.set_selected(preferences.profile.dns_provider as u32);
        dns.append(&row(&strings.get("dns-mode"), &dns_choice));
        dns.append(&row(&strings.get("provider"), &provider));
        let dns_system_warning = label(&strings.get("dns-off-system-warning"));
        dns_system_warning.set_visible(
            preferences.profile.traffic_mode == TrafficMode::System
                && preferences.profile.dns == DnsMode::Off,
        );
        dns.append(&dns_system_warning);
        let dns_notice = label(&strings.get("dns-environment-unknown"));
        dns.append(&dns_notice);
        let dns_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let dns_apply = button(&strings, "dns-apply");
        dns_apply.add_css_class("suggested-action");
        dns_apply.set_visible(false);
        dns_apply.set_sensitive(false);
        let restore = button(&strings, "restore-dns");
        restore.set_sensitive(false);
        dns_actions.append(&dns_apply);
        dns_actions.append(&restore);
        dns.append(&dns_actions);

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
            filling_catalog: Cell::new(false),
            filling_methods: Cell::new(false),
            filling_vpn: Cell::new(false),
            toast,
            state_label,
            status_detail,
            window_lifecycle,
            toggle,
            split_switch,
            split_notice,
            split_apply,
            apps_section: apps,
            service_list,
            domain_list,
            apps_list,
            strategy_choice,
            dpi_method_choice,
            quic_choice,
            strategy_apply,
            isp_choice,
            find,
            cancel,
            progress,
            wireguard_check,
            openvpn_check,
            openvpn_status,
            openvpn_save,
            openvpn_remove,
            restore,
            dns_choice,
            dns_apply,
            dns_notice,
            dns_system_warning,
            autostart,
            autostart_save,
            autostart_dirty: Cell::new(false),
            filling_autostart: Cell::new(false),
            logs,
        });
        ui.draw_catalog();
        ui.draw_domains();
        ui.draw_apps();
        ui.render_split(&Status::default());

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
                selected: true,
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
        ui.split_switch.connect_active_notify(move |switch| {
            let Some(ui) = weak.upgrade() else { return };
            let mode = if switch.is_active() {
                TrafficMode::Split
            } else {
                TrafficMode::System
            };
            let previous = ui.preferences.borrow().profile.traffic_mode;
            if previous == mode {
                return;
            }
            ui.set_traffic_mode(mode);
            ui.update_dns_warning();
            if ui.status.borrow().active {
                ui.action(UiAction::ChangeTrafficMode(previous));
            } else {
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.split_apply.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.action(UiAction::Start);
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.strategy_apply.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.action(UiAction::Start);
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.dns_apply.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.action(UiAction::Start);
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.isp_choice.connect_selected_notify(move |choice| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.filling_catalog.get() {
                return;
            }
            let selected_isp = {
                let catalog = ui.catalog.borrow();
                catalog
                    .isps
                    .iter()
                    .nth(choice.selected() as usize)
                    .map(|(id, isp)| {
                        (
                            id.clone(),
                            isp.available_methods().first().copied(),
                            isp.available_methods().to_vec(),
                        )
                    })
            };
            if let Some((id, recommended, methods)) = selected_isp {
                {
                    let mut prefs = ui.preferences.borrow_mut();
                    prefs.profile.isp = id;
                    let keep = prefs
                        .profile
                        .dpi_method
                        .is_some_and(|current| methods.contains(&current));
                    if !keep {
                        prefs.profile.dpi_method = recommended;
                    }
                    if let Some(method) = prefs.profile.dpi_method {
                        prefs.profile.strategy = method.fallback_strategy();
                    }
                }
                let strategy_idx = ui.preferences.borrow().profile.strategy as u32;
                ui.strategy_choice.set_selected(strategy_idx);
                ui.refresh_dpi_methods();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.dpi_method_choice.connect_selected_notify(move |choice| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.filling_methods.get() {
                return;
            }
            let selected = choice.selected() as usize;
            let method = if selected == 0 {
                None
            } else {
                let isp_id = ui.preferences.borrow().profile.isp.clone();
                let catalog = ui.catalog.borrow();
                catalog
                    .isps
                    .get(&isp_id)
                    .or_else(|| catalog.isps.get("other"))
                    .and_then(|isp| isp.available_methods().get(selected - 1).copied())
            };
            let mut prefs = ui.preferences.borrow_mut();
            prefs.profile.dpi_method = method;
            if let Some(method) = method {
                prefs.profile.strategy = method.fallback_strategy();
            }
            let strategy_idx = prefs.profile.strategy as u32;
            drop(prefs);
            ui.strategy_choice.set_selected(strategy_idx);
            ui.save();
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
        ui.quic_choice.connect_selected_notify(move |choice| {
            if let Some(ui) = weak.upgrade() {
                ui.preferences.borrow_mut().profile.quic_mode = match choice.selected() {
                    1 => QuicMode::Desync,
                    2 => QuicMode::Off,
                    _ => QuicMode::Block,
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
        ui.wireguard_check.connect_toggled(move |check| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.filling_vpn.get() {
                return;
            }
            let active = check.is_active();
            if active && ui.openvpn_check.is_active() {
                ui.filling_vpn.set(true);
                ui.openvpn_check.set_active(false);
                ui.filling_vpn.set(false);
                ui.preferences.borrow_mut().profile.openvpn = false;
            }
            ui.preferences.borrow_mut().profile.wireguard = active;
            ui.save();
        });
        let weak = Rc::downgrade(&ui);
        ui.openvpn_check.connect_toggled(move |check| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.filling_vpn.get() {
                return;
            }
            let active = check.is_active();
            if active && ui.wireguard_check.is_active() {
                ui.filling_vpn.set(true);
                ui.wireguard_check.set_active(false);
                ui.filling_vpn.set(false);
                ui.preferences.borrow_mut().profile.wireguard = false;
            }
            ui.preferences.borrow_mut().profile.openvpn = active;
            ui.save();
        });

        let weak = Rc::downgrade(&ui);
        let path_entry = ovpn_path.clone();
        ovpn_browse.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let filter = gtk::FileFilter::new();
            filter.set_name(Some("OpenVPN (*.ovpn, *.conf)"));
            filter.add_pattern("*.ovpn");
            filter.add_pattern("*.conf");
            let chooser = gtk::FileChooserNative::new(
                Some(&ui.strings.get("openvpn-file")),
                Some(&ui.window),
                gtk::FileChooserAction::Open,
                None,
                None,
            );
            chooser.add_filter(&filter);
            let entry = path_entry.clone();
            chooser.connect_response(move |dialog, response| {
                if response == gtk::ResponseType::Accept
                    && let Some(file) = dialog.file()
                    && let Some(path) = file.path()
                {
                    entry.set_text(&path.to_string_lossy());
                }
                dialog.destroy();
            });
            chooser.show();
        });

        let weak = Rc::downgrade(&ui);
        let path_entry = ovpn_path;
        let user_entry = ovpn_user;
        let pass_entry = ovpn_pass;
        ui.openvpn_save.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let raw_path = path_entry.text().trim().to_owned();
            if raw_path.is_empty() {
                ui.notify("Lütfen bir .ovpn profil dosyası seçin.");
                return;
            }
            let path = Path::new(&raw_path);
            let contents = match std::fs::read_to_string(path)
                .with_context(|| format!("{} okunamadı", path.display()))
            {
                Ok(data) => data,
                Err(error) => {
                    ui.notify(&error.to_string());
                    return;
                }
            };
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("profil.ovpn")
                .to_owned();
            let request = OpenvpnConfigRequest {
                name,
                config: contents,
                username: user_entry.text().trim().to_owned(),
                password: pass_entry.text().to_string(),
            };
            pass_entry.set_text("");
            ui.save_openvpn(request);
        });

        let weak = Rc::downgrade(&ui);
        ui.openvpn_remove.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.action(UiAction::RemoveOpenvpn);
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
                ui.update_dns_warning();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        provider.connect_selected_notify(move |choice| {
            if let Some(ui) = weak.upgrade() {
                ui.preferences.borrow_mut().profile.dns_provider = match choice.selected() {
                    1 => DnsProvider::Quad9,
                    2 => DnsProvider::Google,
                    3 => DnsProvider::AdGuard,
                    _ => DnsProvider::Cloudflare,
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
                            if status.active
                                && status.can_stop
                                && let Some(mode @ (TrafficMode::Split | TrafficMode::System)) =
                                    status.traffic_mode
                            {
                                ui.set_traffic_mode(mode);
                            }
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
                        ui.strategy_apply.set_visible(false);
                        ui.dns_apply.set_visible(false);
                        ui.openvpn_save.set_sensitive(false);
                        ui.openvpn_remove.set_sensitive(false);
                        ui.autostart.set_sensitive(false);
                        ui.autostart_save.set_sensitive(false);
                        ui.window_lifecycle.set_label("");
                        ui.dns_notice
                            .set_label(&ui.strings.get("dns-environment-unknown"));
                        ui.status.replace(Status::default());
                        ui.render_split(&ui.status.borrow());
                    }
                }
            },
        );
    }

    fn update_dns_warning(&self) {
        let prefs = self.preferences.borrow();
        self.dns_system_warning.set_visible(
            prefs.profile.traffic_mode == TrafficMode::System && prefs.profile.dns == DnsMode::Off,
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
        self.render_split(&status);
        self.update_dns_warning();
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
        if status.active {
            match status.traffic_mode {
                Some(TrafficMode::Split) => details.push(self.strings.get("split-active")),
                Some(TrafficMode::System) => details.push(self.strings.get("system-active")),
                _ => (),
            }
            if let Some(method) = self.preferences.borrow().profile.dpi_method {
                details.push(format!("DPI yöntemi · {}", method.label()));
            }
        }
        if let Some(port) = status.proxy_port {
            details.push(format!("SOCKS5 · 127.0.0.1:{port}"));
        }
        if status.dns_active {
            details.push(if status.traffic_mode == Some(TrafficMode::System) {
                "Şifreli DNS etkin · Sistem geneli".to_owned()
            } else {
                "Şifreli DNS etkin · Seçili alanlar".to_owned()
            });
        }
        if status.wireguard_active {
            details.push("WireGuard etkin".to_owned());
        }
        if status.openvpn_active {
            details.push("OpenVPN etkin".to_owned());
        }
        if status.active && !status.can_stop {
            details.push(self.strings.get("other-session"));
        }
        if let Some(error) = &status.last_error {
            details.push(error.clone());
        }
        self.status_detail.set_label(&details.join("\n"));

        match &status.openvpn_profile {
            Some(name) => {
                let auth_note = if status.openvpn_has_auth {
                    " · Kimlik bilgisi kayıtlı"
                } else {
                    ""
                };
                let active_note = if status.openvpn_active {
                    " · Bağlı"
                } else {
                    ""
                };
                self.openvpn_status
                    .set_label(&format!("Kayıtlı profil: {name}{auth_note}{active_note}"));
            }
            None => self.openvpn_status.set_label(&self.strings.get("openvpn-none")),
        }
        self.openvpn_save.set_sensitive(!self.acting.get());
        self.openvpn_remove.set_sensitive(
            status.openvpn_profile.is_some() && !status.openvpn_active && !self.acting.get(),
        );

        let can_reapply =
            status.active && status.can_stop && !status.testing && !self.acting.get();
        self.strategy_apply.set_visible(status.active && status.can_stop);
        self.strategy_apply.set_sensitive(can_reapply);
        self.dns_apply.set_visible(status.active && status.can_stop);
        self.dns_apply.set_sensitive(can_reapply);

        self.toggle.set_label(
            &self
                .strings
                .get(if status.active { "disable" } else { "enable" }),
        );
        self.toggle.set_sensitive(
            !self.acting.get()
                && (if status.active {
                    status.can_stop
                } else {
                    status.traffic_mode.is_some()
                })
                && (!status.testing || status.active),
        );
        self.restore
            .set_sensitive(status.dns_active && status.can_stop && !self.acting.get());
        self.find
            .set_sensitive(status.traffic_mode.is_some() && !status.testing && !self.acting.get());
        self.cancel
            .set_sensitive(status.testing && !self.acting.get());
        self.render_window_lifecycle(status.boot_autostart.is_some());
        self.autostart
            .set_sensitive(status.boot_autostart.is_some());
        self.autostart_save
            .set_sensitive(status.boot_autostart.is_some() && status.traffic_mode.is_some());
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
            if let Some(method) = status.recommended_method {
                self.apply_recommended_method(method);
                self.progress.set_label(&format!(
                    "{}: {}",
                    self.strings.get("recommendation"),
                    method.label()
                ));
            } else if let Some(strategy) = status.recommendation {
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

    fn apply_recommended_method(&self, method: DpiMethod) {
        {
            let mut prefs = self.preferences.borrow_mut();
            prefs.profile.dpi_method = Some(method);
            prefs.profile.strategy = method.fallback_strategy();
        }
        let strategy_idx = method.fallback_strategy() as u32;
        self.strategy_choice.set_selected(strategy_idx);
        self.refresh_dpi_methods();
        self.save();
    }

    fn refresh_dpi_methods(&self) {
        let (labels, selected_index) = {
            let prefs = self.preferences.borrow();
            let catalog = self.catalog.borrow();
            let methods = catalog
                .isps
                .get(&prefs.profile.isp)
                .or_else(|| catalog.isps.get("other"))
                .map(|isp| isp.available_methods())
                .unwrap_or(&DpiMethod::ALL);
            let mut items = Vec::with_capacity(methods.len() + 1);
            items.push(self.strings.get("dpi-method-default"));
            let mut selected = 0u32;
            for (index, &method) in methods.iter().enumerate() {
                if prefs.profile.dpi_method == Some(method) {
                    selected = (index + 1) as u32;
                }
                items.push(format!("{}. {}", index + 1, method.label()));
            }
            (items, selected)
        };
        let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
        let model = gtk::StringList::new(&refs);
        self.filling_methods.set(true);
        self.dpi_method_choice.set_model(Some(&model));
        self.dpi_method_choice.set_selected(selected_index);
        self.filling_methods.set(false);
    }

    fn set_traffic_mode(&self, mode: TrafficMode) {
        self.preferences.borrow_mut().profile.traffic_mode = mode;
        self.split_switch.set_active(mode == TrafficMode::Split);
        self.render_split(&self.status.borrow());
    }

    fn render_split(&self, status: &Status) {
        let split = self.split_switch.is_active();
        let can_apply = status.traffic_mode.is_some()
            && (!status.active || status.can_stop)
            && !status.testing
            && !self.acting.get();
        self.split_switch.set_sensitive(can_apply);
        self.split_apply
            .set_visible(split && status.active && status.can_stop);
        self.split_apply.set_sensitive(can_apply);
        self.apps_section.set_visible(split);
        let key = if self.ready.get() && status.traffic_mode.is_none() {
            "split-update-service"
        } else if split {
            "split-description"
        } else {
            "split-system"
        };
        self.split_notice.set_label(&self.strings.get(key));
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

    fn save_openvpn(self: &Rc<Self>, request: OpenvpnConfigRequest) {
        if self.acting.replace(true) {
            return;
        }
        self.openvpn_save.set_sensitive(false);
        self.openvpn_remove.set_sensitive(false);
        let backend = self.backend.clone();
        self.work(
            async move {
                let payload = serde_json::to_string(&request)?;
                backend
                    .proxy()
                    .await?
                    .call::<_, _, ()>("SaveOpenvpnConfig", &(payload,))
                    .await?;
                Ok(())
            },
            |ui, result| {
                ui.acting.set(false);
                match result {
                    Ok(()) => ui.notify(&ui.strings.get("openvpn-saved")),
                    Err(error) => ui.notify(&error.to_string()),
                }
                ui.poll();
                ui.refresh_logs();
            },
        );
    }

    fn action(self: &Rc<Self>, action: UiAction) {
        if self.acting.replace(true) {
            return;
        }
        self.toggle.set_sensitive(false);
        self.render_split(&self.status.borrow());
        let backend = self.backend.clone();
        let mut profile = self.preferences.borrow().profile.clone();
        profile.applications = self
            .preferences
            .borrow()
            .apps
            .iter()
            .any(|app| app.selected);
        self.work(
            async move {
                let proxy = backend.proxy().await?;
                let json = serde_json::to_string(&profile)?;
                match action {
                    UiAction::Start | UiAction::ChangeTrafficMode(_) => {
                        proxy.call::<_, _, ()>("Start", &(json,)).await?;
                    }
                    UiAction::Stop => proxy.call::<_, _, ()>("Stop", &()).await?,
                    UiAction::StartSaved => proxy.call::<_, _, ()>("StartSaved", &()).await?,
                    UiAction::Find => proxy.call::<_, _, ()>("FindStrategy", &(json,)).await?,
                    UiAction::Cancel => proxy.call::<_, _, ()>("CancelStrategy", &()).await?,
                    UiAction::RestoreDns => proxy.call::<_, _, ()>("RestoreDns", &()).await?,
                    UiAction::RemoveOpenvpn => {
                        proxy.call::<_, _, ()>("RemoveOpenvpnConfig", &()).await?;
                    }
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
                    if let UiAction::ChangeTrafficMode(previous) = action {
                        ui.set_traffic_mode(previous);
                    }
                    ui.notify(&error.to_string());
                } else {
                    match action {
                        UiAction::ChangeTrafficMode(_) => ui.save(),
                        UiAction::Find => ui.strategy_pending.set(true),
                        UiAction::RemoveOpenvpn => ui.notify(&ui.strings.get("openvpn-removed")),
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
        self.filling_catalog.set(true);
        self.isp_choice.set_model(Some(&model));
        self.isp_choice.set_selected(position as u32);
        self.filling_catalog.set(false);
        self.refresh_dpi_methods();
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
        for (index, app) in self.preferences.borrow().apps.iter().cloned().enumerate() {
            let selected = gtk::CheckButton::with_label(&app.name);
            selected.set_active(app.selected);
            selected.set_hexpand(true);
            let launch = button(&self.strings, "launch");
            launch.set_sensitive(app.selected);
            let remove = button(&self.strings, "remove");
            let content = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            content.append(&selected);
            content.append(&launch);
            content.append(&remove);
            let weak = Rc::downgrade(self);
            let launch_button = launch.clone();
            selected.connect_toggled(move |choice| {
                if let Some(ui) = weak.upgrade() {
                    if let Some(app) = ui.preferences.borrow_mut().apps.get_mut(index) {
                        app.selected = choice.is_active();
                    }
                    launch_button.set_sensitive(choice.is_active());
                    ui.save();
                }
            });
            let weak = Rc::downgrade(self);
            launch.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    let status = ui.status.borrow();
                    match (status.traffic_mode, status.proxy_port) {
                        (Some(TrafficMode::Split), Some(port)) if !ui.acting.get() => {
                            if let Err(error) = app.launch(port) {
                                ui.notify(&error.to_string());
                            }
                        }
                        _ => ui.notify(&ui.strings.get("proxy-off")),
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
    ChangeTrafficMode(TrafficMode),
    Stop,
    RestoreDns,
    RemoveOpenvpn,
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
