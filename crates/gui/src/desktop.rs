use crate::{
    backend::Backend,
    i18n::Strings,
    preferences::{self, App, Preferences, Theme},
    repair, tray, updates_ui,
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
    public_ip: RefCell<Option<String>>,
    public_location: RefCell<Option<String>>,
    ip_hovered: Cell<bool>,
    ip_fetching: Cell<bool>,
    last_conn_key: Cell<Option<(bool, bool, bool)>>,
    thumb_pos: Rc<Cell<f64>>,
    thumb_target: Cell<f64>,
    thumb_anim_gen: Rc<Cell<u32>>,
    mode_island_open: Cell<bool>,
    mode_island_width: Rc<Cell<f64>>,
    mode_island_collapsed_w: Cell<f64>,
    mode_island_anim_gen: Rc<Cell<u32>>,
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
    mode_island: gtk::Box,
    mode_island_header: gtk::Button,
    mode_island_label: gtk::Label,
    mode_revealer: gtk::Revealer,
    mode_panel: gtk::Box,
    mode_dpi_btn: gtk::Button,
    mode_dns_btn: gtk::Button,
    mode_openvpn_btn: gtk::Button,
    mode_wireguard_btn: gtk::Button,
    state_label: gtk::Label,
    status_detail: gtk::Label,
    status_error: gtk::Label,
    location_value: gtk::Label,
    ip_button: gtk::Button,
    window_lifecycle: gtk::Label,
    toggle: gtk::Button,
    toggle_thumb: gtk::Box,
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
    wireguard_status: gtk::Label,
    wireguard_import: gtk::Button,
    wireguard_remove: gtk::Button,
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
    repair_button: gtk::Button,
    repair_status: gtk::Label,
    repairing: Cell<bool>,
    logs: gtk::Label,
}

impl Desktop {
    fn build(
        application: &adw::Application,
        mut preferences: Preferences,
        runtime: Arc<tokio::runtime::Runtime>,
    ) -> Rc<Self> {
        install_css();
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
            .icon_name(APP_ID)
            .default_width(960)
            .default_height(680)
            .build();
        window.set_size_request(560, 580);
        window.add_css_class("spodpi-window");
        let header = adw::HeaderBar::new();
        header.add_css_class("spodpi-header");
        let sidebar_toggle = gtk::ToggleButton::builder()
            .icon_name("sidebar-show-symbolic")
            .active(true)
            .tooltip_text("Menüyü gizle / göster")
            .build();
        header.pack_start(&sidebar_toggle);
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
        sidebar.add_css_class("spodpi-sidebar");
        let sidebar_wrap = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        sidebar_wrap.append(&sidebar);
        sidebar_wrap.append(&gtk::Separator::new(gtk::Orientation::Vertical));
        let sidebar_revealer = gtk::Revealer::builder()
            .transition_type(gtk::RevealerTransitionType::SlideRight)
            .transition_duration(220)
            .reveal_child(true)
            .child(&sidebar_wrap)
            .build();
        let revealer_ref = sidebar_revealer.clone();
        sidebar_toggle.connect_toggled(move |button| {
            revealer_ref.set_reveal_child(button.is_active());
        });
        let body = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        body.set_vexpand(true);
        body.append(&sidebar_revealer);
        body.append(&stack);
        toast.set_child(Some(&body));
        outer.append(&toast);
        window.set_content(Some(&outer));

        let status_scroll_content = gtk::Box::new(gtk::Orientation::Vertical, 14);
        status_scroll_content.set_margin_top(24);
        status_scroll_content.set_margin_bottom(20);
        status_scroll_content.set_margin_start(28);
        status_scroll_content.set_margin_end(28);
        status_scroll_content.set_vexpand(true);
        status_scroll_content.set_hexpand(true);

        let top_spacer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        top_spacer.set_vexpand(true);
        status_scroll_content.append(&top_spacer);

        let hero = gtk::Box::new(gtk::Orientation::Vertical, 14);
        hero.set_halign(gtk::Align::Center);

        if let Ok(pixbuf) = gtk::gdk_pixbuf::Pixbuf::from_read(std::io::Cursor::new(
            include_bytes!("../../../assets/spodpi-wordmark.png"),
        )) {
            let texture = gtk::gdk::Texture::for_pixbuf(&pixbuf);
            let wordmark = gtk::Picture::for_paintable(&texture);
            wordmark.set_can_shrink(true);
            wordmark.set_size_request(156, 48);
            wordmark.set_hexpand(false);
            wordmark.set_vexpand(false);
            wordmark.set_halign(gtk::Align::Center);
            wordmark.set_valign(gtk::Align::Center);
            hero.append(&wordmark);
        } else {
            let brand = gtk::Label::new(Some("Spodpi"));
            brand.add_css_class("warp-brand");
            brand.set_halign(gtk::Align::Center);
            hero.append(&brand);
        }

        let mode_island = gtk::Box::new(gtk::Orientation::Vertical, 0);
        mode_island.set_halign(gtk::Align::Center);
        mode_island.set_overflow(gtk::Overflow::Hidden);
        mode_island.add_css_class("mode-island");

        let mode_island_label = gtk::Label::new(Some("DPI Aşımı"));
        mode_island_label.add_css_class("mode-island-title");
        mode_island_label.set_halign(gtk::Align::Center);

        let mode_island_header = gtk::Button::builder()
            .child(&mode_island_label)
            .hexpand(true)
            .tooltip_text("Bağlantı modunu değiştir")
            .build();
        mode_island_header.add_css_class("flat");
        mode_island_header.add_css_class("mode-island-header");
        mode_island.append(&mode_island_header);

        let mode_panel = gtk::Box::new(gtk::Orientation::Vertical, 2);
        mode_panel.add_css_class("mode-island-panel");
        mode_panel.set_visible(false);
        let mode_sep = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        mode_sep.add_css_class("mode-island-sep");
        mode_panel.append(&mode_sep);

        let mode_dpi_btn = mode_menu_item("DPI Aşımı");
        let mode_dns_btn = mode_menu_item("Sadece DNS");
        let mode_openvpn_btn = mode_menu_item("OpenVPN");
        let mode_wireguard_btn = mode_menu_item("WireGuard");
        for btn in [
            &mode_dpi_btn,
            &mode_dns_btn,
            &mode_openvpn_btn,
            &mode_wireguard_btn,
        ] {
            mode_panel.append(btn);
        }
        mode_openvpn_btn.set_sensitive(false);
        mode_wireguard_btn.set_sensitive(false);

        let mode_panel_clip = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::External)
            .vscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .propagate_natural_width(false)
            .child(&mode_panel)
            .build();
        mode_panel_clip.add_css_class("mode-island-clip");

        let mode_revealer = gtk::Revealer::builder()
            .transition_type(gtk::RevealerTransitionType::SlideDown)
            .transition_duration(200)
            .reveal_child(false)
            .child(&mode_panel_clip)
            .build();
        mode_island.append(&mode_revealer);
        hero.append(&mode_island);

        let toggle_track = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        toggle_track.set_size_request(186, 44);
        toggle_track.set_halign(gtk::Align::Center);
        toggle_track.set_valign(gtk::Align::Center);
        let toggle_thumb = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        toggle_thumb.add_css_class("warp-thumb");
        toggle_thumb.set_halign(gtk::Align::Start);
        toggle_thumb.set_valign(gtk::Align::Center);
        toggle_track.append(&toggle_thumb);

        let toggle = gtk::Button::builder()
            .child(&toggle_track)
            .halign(gtk::Align::Center)
            .sensitive(false)
            .tooltip_text(strings.get("enable"))
            .build();
        toggle.add_css_class("warp-switch");
        toggle.set_margin_top(10);
        toggle.set_margin_bottom(4);
        hero.append(&toggle);

        let state_label = gtk::Label::new(Some(&strings.get("starting")));
        state_label.add_css_class("warp-state-title");
        state_label.set_halign(gtk::Align::Center);
        hero.append(&state_label);

        let status_detail = gtk::Label::new(Some(""));
        status_detail.add_css_class("warp-subtitle");
        status_detail.set_halign(gtk::Align::Center);
        status_detail.set_justify(gtk::Justification::Center);
        status_detail.set_wrap(true);
        status_detail.set_max_width_chars(46);
        hero.append(&status_detail);

        let status_error = gtk::Label::new(Some(""));
        status_error.add_css_class("warp-error");
        status_error.set_halign(gtk::Align::Center);
        status_error.set_justify(gtk::Justification::Center);
        status_error.set_wrap(true);
        status_error.set_max_width_chars(48);
        status_error.set_visible(false);
        hero.append(&status_error);

        status_scroll_content.append(&hero);

        let bottom_spacer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        bottom_spacer.set_vexpand(true);
        status_scroll_content.append(&bottom_spacer);

        let bottom_bar = gtk::Box::new(gtk::Orientation::Horizontal, 16);
        bottom_bar.add_css_class("warp-bottom-bar");
        bottom_bar.set_hexpand(true);

        let ip_col = gtk::Box::new(gtk::Orientation::Vertical, 4);
        ip_col.set_halign(gtk::Align::Start);
        ip_col.set_hexpand(true);
        let ip_key = gtk::Label::new(Some("Bağlı IP"));
        ip_key.add_css_class("warp-info-key");
        ip_key.set_xalign(0.0);
        let ip_button = gtk::Button::with_label("•••.•••.•••.•••");
        ip_button.add_css_class("flat");
        ip_button.add_css_class("warp-ip-pill");
        ip_button.set_halign(gtk::Align::Start);
        ip_button.set_tooltip_text(Some("Görmek için üzerine gelin · Kopyalamak için tıklayın"));
        ip_col.append(&ip_key);
        ip_col.append(&ip_button);
        bottom_bar.append(&ip_col);

        let loc_col = gtk::Box::new(gtk::Orientation::Vertical, 4);
        loc_col.set_halign(gtk::Align::End);
        let loc_key = gtk::Label::new(Some("Bağlı Konum"));
        loc_key.add_css_class("warp-info-key");
        loc_key.set_xalign(1.0);
        let location_value = gtk::Label::new(Some("Konum alınıyor…"));
        location_value.add_css_class("warp-info-val");
        location_value.set_xalign(1.0);
        location_value.set_halign(gtk::Align::End);
        loc_col.append(&loc_key);
        loc_col.append(&location_value);
        bottom_bar.append(&loc_col);

        status_scroll_content.append(&bottom_bar);

        let window_lifecycle = gtk::Label::new(Some(""));
        window_lifecycle.set_visible(false);

        let status_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&status_scroll_content)
            .build();
        let glow_layer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        glow_layer.add_css_class("spodpi-glow-layer");
        glow_layer.set_hexpand(true);
        glow_layer.set_vexpand(true);
        glow_layer.set_can_target(false);
        let status_overlay = gtk::Overlay::new();
        status_overlay.set_child(Some(&glow_layer));
        status_overlay.add_overlay(&status_scroll);
        stack.add_titled(&status_overlay, Some("status"), &strings.get("status"));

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
        let wg_page = page(&stack, &strings, "wireguard-page");
        wg_page.append(&wireguard_check);
        wg_page.append(&label(&strings.get("wireguard-detail")));
        wg_page.append(&label(&strings.get("wireguard-profile-help")));
        let wireguard_status = label("");
        wg_page.append(&wireguard_status);
        let wg_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let wireguard_import = button(&strings, "wireguard-import");
        let wireguard_remove = button(&strings, "wireguard-remove");
        wireguard_remove.set_sensitive(false);
        wg_actions.append(&wireguard_import);
        wg_actions.append(&wireguard_remove);
        wg_page.append(&wg_actions);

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

        let repair_sep = gtk::Separator::new(gtk::Orientation::Horizontal);
        repair_sep.set_margin_top(12);
        repair_sep.set_margin_bottom(6);
        settings.append(&repair_sep);
        let repair_heading = label(&strings.get("repair-section"));
        repair_heading.add_css_class("heading");
        settings.append(&repair_heading);
        settings.append(&label(&strings.get("repair-detail")));
        let repair_button = button(&strings, "repair-app");
        settings.append(&repair_button);
        let repair_status = label("");
        repair_status.set_selectable(true);
        repair_status.add_css_class("monospace");
        repair_status.set_visible(false);
        settings.append(&repair_status);
        set_theme(preferences.theme);
        sync_window_theme(&window);
        let style_manager = adw::StyleManager::default();
        let win_weak = window.downgrade();
        style_manager.connect_dark_notify(move |_| {
            if let Some(window) = win_weak.upgrade() {
                sync_window_theme(&window);
            }
        });

        let ui = Rc::new(Self {
            window,
            strings,
            backend: Arc::new(Backend::default()),
            runtime,
            preferences: RefCell::new(preferences),
            catalog: RefCell::new(Catalog::built_in()),
            status: RefCell::new(Status::default()),
            public_ip: RefCell::new(None),
            public_location: RefCell::new(None),
            ip_hovered: Cell::new(false),
            ip_fetching: Cell::new(false),
            last_conn_key: Cell::new(None),
            thumb_pos: Rc::new(Cell::new(0.0)),
            thumb_target: Cell::new(0.0),
            thumb_anim_gen: Rc::new(Cell::new(0)),
            mode_island_open: Cell::new(false),
            mode_island_width: Rc::new(Cell::new(0.0)),
            mode_island_collapsed_w: Cell::new(96.0),
            mode_island_anim_gen: Rc::new(Cell::new(0)),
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
            mode_island: mode_island.clone(),
            mode_island_header: mode_island_header.clone(),
            mode_island_label,
            mode_revealer,
            mode_panel,
            mode_dpi_btn: mode_dpi_btn.clone(),
            mode_dns_btn: mode_dns_btn.clone(),
            mode_openvpn_btn: mode_openvpn_btn.clone(),
            mode_wireguard_btn: mode_wireguard_btn.clone(),
            state_label,
            status_detail,
            status_error,
            location_value,
            ip_button,
            window_lifecycle,
            toggle,
            toggle_thumb,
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
            wireguard_status,
            wireguard_import,
            wireguard_remove,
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
            repair_button,
            repair_status,
            repairing: Cell::new(false),
            logs,
        });
        ui.draw_catalog();
        ui.draw_domains();
        ui.draw_apps();
        ui.render_split(&Status::default());

        let weak = Rc::downgrade(&ui);
        mode_island_header.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.set_mode_island_open(!ui.mode_island_open.get());
            }
        });
        let outside_click = gtk::GestureClick::new();
        let weak = Rc::downgrade(&ui);
        let content_ref = status_scroll_content.clone();
        let island_ref = mode_island.clone();
        outside_click.connect_pressed(move |_, _, x, y| {
            let Some(ui) = weak.upgrade() else { return };
            if !ui.mode_island_open.get() {
                return;
            }
            let inside = content_ref
                .pick(x, y, gtk::PickFlags::DEFAULT)
                .is_some_and(|w| w == island_ref || w.is_ancestor(&island_ref));
            if !inside {
                ui.set_mode_island_open(false);
            }
        });
        status_scroll_content.add_controller(outside_click);
        let weak = Rc::downgrade(&ui);
        mode_dpi_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.select_quick_mode(QuickMode::Dpi);
            }
        });
        let weak = Rc::downgrade(&ui);
        mode_dns_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.select_quick_mode(QuickMode::DnsOnly);
            }
        });
        let weak = Rc::downgrade(&ui);
        mode_openvpn_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.select_quick_mode(QuickMode::OpenVpn);
            }
        });
        let weak = Rc::downgrade(&ui);
        mode_wireguard_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.select_quick_mode(QuickMode::WireGuard);
            }
        });
        ui.render_mode_badge(&Status::default());

        let weak = Rc::downgrade(&ui);
        ui.toggle.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.toggle();
            }
        });
        let ip_motion = gtk::EventControllerMotion::new();
        let weak = Rc::downgrade(&ui);
        ip_motion.connect_enter(move |_, _, _| {
            if let Some(ui) = weak.upgrade() {
                ui.ip_hovered.set(true);
                ui.render_ip();
            }
        });
        let weak = Rc::downgrade(&ui);
        ip_motion.connect_leave(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.ip_hovered.set(false);
                ui.render_ip();
            }
        });
        ui.ip_button.add_controller(ip_motion);
        let weak = Rc::downgrade(&ui);
        ui.ip_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade()
                && let Some(ip) = ui.public_ip.borrow().clone()
            {
                ui.window.clipboard().set_text(&ip);
                ui.notify("IP adresi kopyalandı");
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
        ui.wireguard_import.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let chooser = gtk::FileChooserNative::new(
                Some(&ui.strings.get("wireguard-import")),
                Some(&ui.window),
                gtk::FileChooserAction::Open,
                None,
                None,
            );
            let filter = gtk::FileFilter::new();
            filter.set_name(Some("WireGuard (*.conf)"));
            filter.add_pattern("*.conf");
            chooser.add_filter(&filter);
            let weak = Rc::downgrade(&ui);
            chooser.connect_response(move |dialog, response| {
                if response == gtk::ResponseType::Accept
                    && let Some(ui) = weak.upgrade()
                    && let Some(path) = dialog.file().and_then(|f| f.path())
                {
                    ui.save_vpn(path, None);
                }
                dialog.destroy();
            });
            chooser.show();
        });
        let weak = Rc::downgrade(&ui);
        ui.wireguard_remove.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.action(UiAction::RemoveWireguard);
            }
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
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("profil.ovpn")
                .to_owned();
            let request = OpenvpnConfigRequest {
                name,
                config: String::new(),
                username: user_entry.text().trim().to_owned(),
                password: pass_entry.text().to_string(),
            };
            pass_entry.set_text("");
            ui.save_vpn(raw_path.into(), Some(request));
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
        let weak = Rc::downgrade(&ui);
        ui.repair_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.run_repair();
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
        ui.window.connect_visible_notify(move |window| {
            if window.is_visible()
                && let Some(ui) = weak.upgrade()
            {
                ui.poll();
            }
        });
        let weak = Rc::downgrade(ui);
        let mut last = std::time::Instant::now();
        glib::timeout_add_local(Duration::from_secs(1), move || {
            let Some(ui) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            if ui.window.is_visible()
                || ui.status.borrow().testing
                || last.elapsed() >= Duration::from_secs(5)
            {
                ui.poll();
                last = std::time::Instant::now();
            }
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

    fn run_repair(self: &Rc<Self>) {
        if self.repairing.replace(true) {
            return;
        }
        self.repair_button.set_sensitive(false);
        self.repair_status
            .set_label(&self.strings.get("repair-running"));
        self.repair_status.set_visible(true);
        let backend = self.backend.clone();
        self.work(
            async move { repair::diagnose_and_repair(backend).await },
            |ui, result| {
                ui.repairing.set(false);
                ui.repair_button.set_sensitive(true);
                match result {
                    Ok(report) => {
                        ui.repair_status.set_label(&report.format_details());
                        ui.repair_status.set_visible(true);
                        ui.notify(&report.summary);
                        if report.healthy {
                            ui.poll();
                            ui.refresh_catalog();
                            ui.refresh_logs();
                        }
                    }
                    Err(error) => {
                        let message = error.to_string();
                        ui.repair_status.set_label(&message);
                        ui.repair_status.set_visible(true);
                        ui.notify(&message);
                    }
                }
            },
        );
    }

    fn poll(self: &Rc<Self>) {
        if self.polling.replace(true) {
            return;
        }
        let backend = self.backend.clone();
        self.work(
            async move {
                let json: String = backend.call("Status", &()).await?;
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
                        ui.maybe_refresh_ip();
                    }
                    Err(error) => {
                        ui.mode_island_label.set_label("Çevrimdışı");
                        ui.mode_island_header.set_sensitive(false);
                        ui.mode_island.remove_css_class("mode-island-active");
                        ui.set_mode_island_open(false);
                        ui.state_label.set_label(&ui.strings.get("offline"));
                        ui.state_label.remove_css_class("warp-state-on");
                        ui.status_detail.set_label("");
                        ui.status_error.set_label(&error.to_string());
                        ui.status_error.set_visible(true);
                        ui.location_value.set_label("—");
                        ui.toggle.remove_css_class("warp-switch-on");
                        ui.toggle.remove_css_class("warp-switch-busy");
                        ui.animate_thumb(0.0);
                        ui.toggle.set_sensitive(false);
                        ui.find.set_sensitive(false);
                        ui.cancel.set_sensitive(false);
                        ui.restore.set_sensitive(false);
                        ui.strategy_apply.set_visible(false);
                        ui.dns_apply.set_visible(false);
                        ui.wireguard_import.set_sensitive(false);
                        ui.wireguard_remove.set_sensitive(false);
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
        let vpn_active = status.openvpn_active || status.wireguard_active;
        let has_openvpn = status.openvpn_profile.is_some();
        let has_wireguard = status.wireguard_imported;
        self.mode_openvpn_btn.set_sensitive(has_openvpn);
        self.mode_openvpn_btn.set_tooltip_text(Some(if has_openvpn {
            "OpenVPN profilini kullan"
        } else {
            "Önce OpenVPN sekmesinden bir .ovpn profili kaydedin"
        }));
        self.mode_wireguard_btn.set_sensitive(has_wireguard);
        self.mode_wireguard_btn
            .set_tooltip_text(Some(if has_wireguard {
                "WireGuard profilini kullan"
            } else {
                "Önce Strateji sekmesinden bir WireGuard .conf profili içe aktarın"
            }));
        let can_switch_mode = !status.activating && !self.acting.get() && !status.testing;
        self.mode_island_header.set_sensitive(can_switch_mode);
        if !can_switch_mode {
            self.set_mode_island_open(false);
        }

        if status.activating {
            self.state_label.set_label("Bağlanıyor…");
            self.state_label.remove_css_class("warp-state-on");
            self.toggle.remove_css_class("warp-switch-on");
            self.toggle.add_css_class("warp-switch-busy");
            self.animate_thumb(71.0);
        } else if status.active {
            self.state_label.set_label("Bağlı");
            self.state_label.add_css_class("warp-state-on");
            self.toggle.remove_css_class("warp-switch-busy");
            self.toggle.add_css_class("warp-switch-on");
            self.animate_thumb(142.0);
        } else {
            self.state_label.set_label("Bağlı değil");
            self.state_label.remove_css_class("warp-state-on");
            self.toggle.remove_css_class("warp-switch-on");
            self.toggle.remove_css_class("warp-switch-busy");
            self.animate_thumb(0.0);
        }
        self.render_mode_badge(&status);

        let mut details = Vec::new();
        if status.active {
            if status.openvpn_active {
                details.push(if status.traffic_mode == Some(TrafficMode::System) {
                    "İnternet bağlantınız OpenVPN ile korunuyor".to_owned()
                } else {
                    "Seçili alanlar OpenVPN ile yönlendiriliyor".to_owned()
                });
            } else if status.wireguard_active {
                details.push(if status.traffic_mode == Some(TrafficMode::System) {
                    "İnternet bağlantınız WireGuard ile korunuyor".to_owned()
                } else {
                    "Seçili alanlar WireGuard ile yönlendiriliyor".to_owned()
                });
            } else if status.dns_only_active {
                details.push(if status.traffic_mode == Some(TrafficMode::System) {
                    "Sadece şifreli DNS · Sistem geneli".to_owned()
                } else {
                    "Sadece şifreli DNS · Seçili alanlar".to_owned()
                });
            } else {
                match status.traffic_mode {
                    Some(TrafficMode::Split) => details.push(self.strings.get("split-active")),
                    Some(TrafficMode::System) => details.push(self.strings.get("system-active")),
                    _ => (),
                }
                if let Some(method) = status.active_dpi_method {
                    details.push(format!("DPI · {}", method.label()));
                }
            }
            if !vpn_active
                && !status.dns_only_active
                && let Some(port) = status.proxy_port
            {
                details.push(format!("SOCKS5 · 127.0.0.1:{port}"));
            }
            if status.dns_active && !status.dns_only_active {
                details.push(if status.traffic_mode == Some(TrafficMode::System) {
                    "Şifreli DNS · Sistem geneli".to_owned()
                } else {
                    "Şifreli DNS · Seçili alanlar".to_owned()
                });
            }
            if !status.can_stop {
                details.push(self.strings.get("other-session"));
            }
        } else if !status.activating {
            details.push("Bağlantıyı başlatmak için anahtara dokunun".to_owned());
        }
        self.status_detail.set_label(&details.join("\n"));

        if let Some(error) = &status.last_error {
            self.status_error.set_label(error);
            self.status_error.set_visible(true);
        } else {
            self.status_error.set_visible(false);
        }

        self.render_location();

        self.wireguard_status
            .set_label(&self.strings.get(if status.wireguard_imported {
                "wireguard-saved"
            } else {
                "wireguard-no-import"
            }));
        self.wireguard_import
            .set_sensitive(!status.wireguard_active && !self.acting.get());
        self.wireguard_remove.set_sensitive(
            status.wireguard_imported && !status.wireguard_active && !self.acting.get(),
        );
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
            None => self
                .openvpn_status
                .set_label(&self.strings.get("openvpn-none")),
        }
        self.openvpn_save.set_sensitive(!self.acting.get());
        self.openvpn_remove.set_sensitive(
            status.openvpn_profile.is_some() && !status.openvpn_active && !self.acting.get(),
        );

        let can_reapply = status.active && status.can_stop && !status.testing && !self.acting.get();
        self.strategy_apply
            .set_visible(status.active && status.can_stop);
        self.strategy_apply.set_sensitive(can_reapply);
        self.dns_apply.set_visible(status.active && status.can_stop);
        self.dns_apply.set_sensitive(can_reapply);

        self.toggle
            .set_tooltip_text(Some(&self.strings.get(if status.active {
                "disable"
            } else {
                "enable"
            })));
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

    fn save_vpn(self: &Rc<Self>, path: std::path::PathBuf, request: Option<OpenvpnConfigRequest>) {
        if self.acting.replace(true) {
            return;
        }
        let saved_message = if request.is_some() {
            "openvpn-saved"
        } else {
            "wireguard-saved"
        };
        self.wireguard_import.set_sensitive(false);
        self.wireguard_remove.set_sensitive(false);
        self.openvpn_save.set_sensitive(false);
        self.openvpn_remove.set_sensitive(false);
        let backend = self.backend.clone();
        self.work(
            async move {
                use tokio::io::AsyncReadExt;
                let file = tokio::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)
                    .await
                    .with_context(|| format!("{} okunamadı", path.display()))?;
                let metadata = file.metadata().await?;
                let limit = if request.is_some() {
                    256 * 1024
                } else {
                    64 * 1024
                };
                ensure!(
                    metadata.is_file() && metadata.len() <= limit,
                    "En fazla {} KiB boyutunda bir VPN dosyası seçin",
                    limit / 1024
                );
                let mut config = String::new();
                file.take(limit + 1).read_to_string(&mut config).await?;
                ensure!(config.len() <= limit as usize, "VPN dosyası çok büyük");
                if let Some(mut request) = request {
                    request.config = config;
                    let payload = serde_json::to_string(&request)?;
                    backend
                        .call::<_, ()>("SaveOpenvpnConfig", &(payload,))
                        .await?;
                } else {
                    backend
                        .call::<_, ()>("SaveWireguardConfig", &(config,))
                        .await?;
                }
                Ok(())
            },
            move |ui, result| {
                ui.acting.set(false);
                match result {
                    Ok(()) => ui.notify(&ui.strings.get(saved_message)),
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
                let proxy = backend;
                let json = serde_json::to_string(&profile)?;
                match action {
                    UiAction::Start | UiAction::ChangeTrafficMode(_) => {
                        proxy.call::<_, ()>("Start", &(json,)).await?;
                    }
                    UiAction::Stop => proxy.call::<_, ()>("Stop", &()).await?,
                    UiAction::StartSaved => proxy.call::<_, ()>("StartSaved", &()).await?,
                    UiAction::Find => proxy.call::<_, ()>("FindStrategy", &(json,)).await?,
                    UiAction::Cancel => proxy.call::<_, ()>("CancelStrategy", &()).await?,
                    UiAction::RestoreDns => proxy.call::<_, ()>("RestoreDns", &()).await?,
                    UiAction::RemoveWireguard => {
                        proxy.call::<_, ()>("RemoveWireguardConfig", &()).await?
                    }
                    UiAction::RemoveOpenvpn => {
                        proxy.call::<_, ()>("RemoveOpenvpnConfig", &()).await?;
                    }
                    UiAction::Auto(enabled) => {
                        proxy
                            .call::<_, ()>("SetBootProfile", &(enabled, json))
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
                let json: String = backend.call("Catalog", &()).await?;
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
                let json: String = backend.call("Logs", &()).await?;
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

    fn render_mode_badge(&self, status: &Status) {
        let active_mode = if status.active {
            if status.openvpn_active {
                QuickMode::OpenVpn
            } else if status.wireguard_active {
                QuickMode::WireGuard
            } else if status.dns_only_active {
                QuickMode::DnsOnly
            } else {
                QuickMode::Dpi
            }
        } else {
            let prefs = self.preferences.borrow();
            if prefs.profile.openvpn {
                QuickMode::OpenVpn
            } else if prefs.profile.wireguard {
                QuickMode::WireGuard
            } else if prefs.profile.dns_only {
                QuickMode::DnsOnly
            } else {
                QuickMode::Dpi
            }
        };
        for (mode, btn) in [
            (QuickMode::Dpi, &self.mode_dpi_btn),
            (QuickMode::DnsOnly, &self.mode_dns_btn),
            (QuickMode::OpenVpn, &self.mode_openvpn_btn),
            (QuickMode::WireGuard, &self.mode_wireguard_btn),
        ] {
            if mode == active_mode {
                btn.add_css_class("mode-island-item-active");
            } else {
                btn.remove_css_class("mode-island-item-active");
            }
        }
        if status.activating {
            self.mode_island_label.set_label("Bağlanıyor…");
            self.mode_island.remove_css_class("mode-island-active");
            return;
        }
        let label = match active_mode {
            QuickMode::OpenVpn => "OpenVPN",
            QuickMode::WireGuard => "WireGuard",
            QuickMode::DnsOnly => "Sadece DNS",
            QuickMode::Dpi => "DPI Aşımı",
        };
        self.mode_island_label.set_label(label);
        if status.active {
            self.mode_island.add_css_class("mode-island-active");
        } else {
            self.mode_island.remove_css_class("mode-island-active");
        }
    }

    fn set_mode_island_open(&self, open: bool) {
        if self.mode_island_open.get() == open {
            return;
        }
        self.mode_island_open.set(open);
        let generation = self.mode_island_anim_gen.get().wrapping_add(1);
        self.mode_island_anim_gen.set(generation);
        let expanded_w = 164.0;
        let collapsed_w = if open {
            let natural = self.mode_island.width().max(88) as f64;
            let w = if self.mode_island_width.get() > 0.0 {
                self.mode_island_collapsed_w.get()
            } else {
                natural
            };
            self.mode_island_collapsed_w.set(w);
            w
        } else {
            self.mode_island_collapsed_w.get().max(88.0)
        };
        let start_w = if self.mode_island_width.get() > 0.0 {
            self.mode_island_width.get()
        } else if open {
            collapsed_w
        } else {
            expanded_w
        };
        let target_w = if open { expanded_w } else { collapsed_w };
        if open {
            self.mode_island.set_width_request(start_w.round() as i32);
            self.mode_panel.set_visible(true);
            self.mode_island.add_css_class("mode-island-open");
            self.mode_revealer.set_reveal_child(true);
        } else {
            self.mode_island.remove_css_class("mode-island-open");
            self.mode_revealer.set_reveal_child(false);
        }
        let started = std::time::Instant::now();
        let duration = Duration::from_millis(200);
        let island = self.mode_island.clone();
        let panel = self.mode_panel.clone();
        let width_cell = self.mode_island_width.clone();
        let gen_cell = self.mode_island_anim_gen.clone();
        glib::timeout_add_local(Duration::from_millis(16), move || {
            if gen_cell.get() != generation {
                return glib::ControlFlow::Break;
            }
            let t = (started.elapsed().as_secs_f64() / duration.as_secs_f64()).clamp(0.0, 1.0);
            let eased = 1.0 - (1.0 - t).powi(3);
            let w = start_w + (target_w - start_w) * eased;
            width_cell.set(w);
            island.set_width_request(w.round() as i32);
            if t >= 1.0 {
                if open {
                    island.set_width_request(expanded_w as i32);
                    width_cell.set(expanded_w);
                } else {
                    panel.set_visible(false);
                    island.set_width_request(-1);
                    width_cell.set(0.0);
                }
                glib::ControlFlow::Break
            } else {
                glib::ControlFlow::Continue
            }
        });
    }

    fn select_quick_mode(self: &Rc<Self>, mode: QuickMode) {
        self.set_mode_island_open(false);
        {
            let mut prefs = self.preferences.borrow_mut();
            match mode {
                QuickMode::Dpi => {
                    prefs.profile.openvpn = false;
                    prefs.profile.wireguard = false;
                    prefs.profile.dns_only = false;
                }
                QuickMode::DnsOnly => {
                    prefs.profile.openvpn = false;
                    prefs.profile.wireguard = false;
                    prefs.profile.dns_only = true;
                    if prefs.profile.dns == DnsMode::Off {
                        prefs.profile.dns = DnsMode::Dot;
                    }
                }
                QuickMode::OpenVpn => {
                    prefs.profile.openvpn = true;
                    prefs.profile.wireguard = false;
                    prefs.profile.dns_only = false;
                }
                QuickMode::WireGuard => {
                    prefs.profile.openvpn = false;
                    prefs.profile.wireguard = true;
                    prefs.profile.dns_only = false;
                }
            }
        }
        let (wg, ovpn, dns_idx) = {
            let prefs = self.preferences.borrow();
            (
                prefs.profile.wireguard,
                prefs.profile.openvpn,
                prefs.profile.dns as u32,
            )
        };
        self.filling_vpn.set(true);
        self.wireguard_check.set_active(wg);
        self.openvpn_check.set_active(ovpn);
        self.filling_vpn.set(false);
        self.dns_choice.set_selected(dns_idx);
        self.update_dns_warning();
        self.save();
        let active = self.status.borrow().active;
        self.render_mode_badge(&self.status.borrow());
        if active {
            self.action(UiAction::Start);
        }
    }

    fn animate_thumb(&self, target: f64) {
        if (self.thumb_target.get() - target).abs() < 0.5 {
            return;
        }
        self.thumb_target.set(target);
        let generation = self.thumb_anim_gen.get().wrapping_add(1);
        self.thumb_anim_gen.set(generation);
        let start = self.thumb_pos.get();
        let started = std::time::Instant::now();
        let duration = Duration::from_millis(240);
        let thumb = self.toggle_thumb.clone();
        let pos_cell = self.thumb_pos.clone();
        let gen_cell = self.thumb_anim_gen.clone();
        glib::timeout_add_local(Duration::from_millis(16), move || {
            if gen_cell.get() != generation {
                return glib::ControlFlow::Break;
            }
            let elapsed = started.elapsed().as_secs_f64() / duration.as_secs_f64();
            let t = elapsed.clamp(0.0, 1.0);
            let eased = 1.0 - (1.0 - t).powi(3);
            let pos = start + (target - start) * eased;
            pos_cell.set(pos);
            thumb.set_margin_start(pos.round() as i32);
            if t >= 1.0 {
                glib::ControlFlow::Break
            } else {
                glib::ControlFlow::Continue
            }
        });
    }

    fn render_ip(&self) {
        let label = match (self.ip_hovered.get(), self.public_ip.borrow().as_deref()) {
            (true, Some(ip)) => ip.to_owned(),
            (true, None) => "Alınıyor…".to_owned(),
            (false, _) => "•••.•••.•••.•••".to_owned(),
        };
        self.ip_button.set_label(&label);
    }

    fn render_location(&self) {
        let text = match self.public_location.borrow().as_deref() {
            Some(location) => location.to_owned(),
            None if self.ip_fetching.get() => "Konum alınıyor…".to_owned(),
            None => "Bilinmiyor".to_owned(),
        };
        self.location_value.set_label(&text);
        self.location_value.set_tooltip_text(Some(&text));
    }

    fn maybe_refresh_ip(self: &Rc<Self>) {
        let status = self.status.borrow();
        if status.activating {
            return;
        }
        let key = (
            status.active,
            status.openvpn_active,
            status.wireguard_active,
        );
        drop(status);
        if self.last_conn_key.get() == Some(key) {
            return;
        }
        self.last_conn_key.set(Some(key));
        self.refresh_ip();
    }

    fn refresh_ip(self: &Rc<Self>) {
        if self.ip_fetching.replace(true) {
            return;
        }
        self.public_ip.replace(None);
        self.public_location.replace(None);
        self.render_ip();
        self.render_location();
        self.work(
            async move {
                tokio::time::sleep(Duration::from_millis(450)).await;
                fetch_public_geo().await
            },
            |ui, result| {
                ui.ip_fetching.set(false);
                match result {
                    Ok((ip, location)) => {
                        ui.public_ip.replace(Some(ip));
                        ui.public_location.replace(location);
                    }
                    Err(_) => {
                        ui.public_ip.replace(None);
                        ui.public_location.replace(None);
                    }
                }
                ui.render_ip();
                ui.render_location();
            },
        );
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        if let Some(task) = self.tray_task.get_mut().take() {
            task.abort();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuickMode {
    Dpi,
    DnsOnly,
    OpenVpn,
    WireGuard,
}

#[derive(Clone, Copy)]
enum UiAction {
    Start,
    ChangeTrafficMode(TrafficMode),
    Stop,
    RestoreDns,
    RemoveWireguard,
    RemoveOpenvpn,
    Find,
    Cancel,
    Auto(bool),
    StartSaved,
}

#[derive(serde::Deserialize)]
struct IpWhoIs {
    ip: String,
    country: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
}

#[derive(serde::Deserialize)]
struct IpApiCo {
    ip: String,
    country_name: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
}

fn country_flag(code: &str) -> Option<String> {
    let bytes = code.as_bytes();
    if bytes.len() == 2 && bytes.iter().all(u8::is_ascii_alphabetic) {
        let a = char::from_u32(0x1F1E6 + u32::from(bytes[0].to_ascii_uppercase() - b'A'))?;
        let b = char::from_u32(0x1F1E6 + u32::from(bytes[1].to_ascii_uppercase() - b'A'))?;
        return Some(format!("{a}{b}"));
    }
    None
}

fn format_location(
    code: Option<&str>,
    country: Option<&str>,
    city: Option<&str>,
) -> Option<String> {
    let country = country.map(str::trim).filter(|value| !value.is_empty())?;
    let city = city.map(str::trim).filter(|value| !value.is_empty());
    let flag = code.and_then(country_flag);
    let place = match city {
        Some(city) if !city.eq_ignore_ascii_case(country) => format!("{country}, {city}"),
        _ => country.to_owned(),
    };
    Some(match flag {
        Some(flag) => format!("{flag} {place}"),
        None => place,
    })
}

async fn fetch_public_geo() -> Result<(String, Option<String>)> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(4))
        .connect_timeout(Duration::from_secs(3))
        .user_agent("Spodpi")
        .build()?;
    if let Ok(response) = client.get("https://ipwho.is/").send().await
        && response.status().is_success()
        && let Ok(info) = response.json::<IpWhoIs>().await
        && info.ip.trim().parse::<std::net::IpAddr>().is_ok()
    {
        let loc = format_location(
            info.country_code.as_deref(),
            info.country.as_deref(),
            info.city.as_deref(),
        );
        return Ok((info.ip.trim().to_owned(), loc));
    }
    if let Ok(response) = client.get("https://ipapi.co/json/").send().await
        && response.status().is_success()
        && let Ok(info) = response.json::<IpApiCo>().await
        && info.ip.trim().parse::<std::net::IpAddr>().is_ok()
    {
        let loc = format_location(
            info.country_code.as_deref(),
            info.country_name.as_deref(),
            info.city.as_deref(),
        );
        return Ok((info.ip.trim().to_owned(), loc));
    }
    for url in ["https://api.ipify.org", "https://ifconfig.me/ip"] {
        if let Ok(response) = client.get(url).send().await
            && response.status().is_success()
            && let Ok(text) = response.text().await
        {
            let trimmed = text.trim();
            if trimmed.parse::<std::net::IpAddr>().is_ok() {
                return Ok((trimmed.to_owned(), None));
            }
        }
    }
    anyhow::bail!("IP adresi alınamadı")
}

fn sync_window_theme(window: &adw::ApplicationWindow) {
    if adw::StyleManager::default().is_dark() {
        window.add_css_class("spodpi-dark");
        window.remove_css_class("spodpi-light");
    } else {
        window.add_css_class("spodpi-light");
        window.remove_css_class("spodpi-dark");
    }
}

fn install_css() {
    let Some(display) = gtk::gdk::Display::default() else {
        return;
    };
    let provider = gtk::CssProvider::new();
    provider.load_from_data(
        "
        @keyframes spodpi-breathe {
            0% {
                opacity: 0.20;
            }
            100% {
                opacity: 0.95;
            }
        }
        .spodpi-glow-layer {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(0, 212, 255, 0.22) 0%, rgba(59, 130, 246, 0.16) 28%, rgba(139, 92, 246, 0.10) 50%, rgba(11, 14, 23, 0.0) 76%);
            animation: spodpi-breathe 4.8s ease-in-out infinite alternate;
        }
        window.spodpi-window.spodpi-dark {
            background-image:
                radial-gradient(ellipse at 52% 24%, rgba(59, 130, 246, 0.14) 0%, rgba(139, 92, 246, 0.08) 32%, rgba(11, 14, 23, 0.0) 68%),
                linear-gradient(160deg, #0b0e17 0%, #0f1424 52%, #090c14 100%);
            background-color: #0b0e17;
        }
        window.spodpi-window.spodpi-light {
            background-image:
                radial-gradient(ellipse at 52% 24%, rgba(0, 212, 255, 0.10) 0%, rgba(139, 92, 246, 0.08) 36%, rgba(255, 255, 255, 0.0) 70%),
                linear-gradient(160deg, #f4f7fc 0%, #eef2fa 55%, #f7f9fd 100%);
            background-color: #f4f7fc;
        }
        .spodpi-header {
            background: transparent;
            box-shadow: none;
        }
        .spodpi-sidebar,
        .spodpi-sidebar list {
            background: alpha(@window_fg_color, 0.02);
        }
        .warp-brand {
            font-size: 32px;
            font-weight: 800;
            letter-spacing: 0.6px;
        }
        .mode-island {
            border-radius: 15px;
            background: alpha(@window_fg_color, 0.08);
            transition: background 180ms ease;
        }
        .mode-island:hover {
            background: alpha(@window_fg_color, 0.13);
        }
        .mode-island.mode-island-active {
            background: linear-gradient(135deg, rgba(0, 212, 255, 0.18), rgba(139, 92, 246, 0.22));
        }
        .mode-island.mode-island-active:hover {
            background: linear-gradient(135deg, rgba(0, 212, 255, 0.23), rgba(139, 92, 246, 0.27));
        }
        button.mode-island-header {
            border-radius: 15px;
            padding: 4px 16px;
            min-height: 26px;
            background: transparent;
            border: none;
            box-shadow: none;
        }
        button.mode-island-header:hover {
            background: transparent;
        }
        .mode-island-title {
            font-size: 12px;
            font-weight: 700;
        }
        .mode-island-active .mode-island-title {
            color: #60a5fa;
        }
        .mode-island-clip {
            background: transparent;
        }
        .mode-island-panel {
            padding: 0 5px 5px 5px;
        }
        .mode-island-sep {
            min-height: 1px;
            margin: 2px 8px 4px 8px;
            background: alpha(@window_fg_color, 0.09);
        }
        button.mode-island-item {
            min-height: 28px;
            border-radius: 10px;
            padding: 4px 10px;
            font-size: 12px;
            font-weight: 600;
            background: transparent;
            border: none;
            box-shadow: none;
            transition: background 140ms ease, color 140ms ease;
        }
        button.mode-island-item:hover:not(:disabled) {
            background: alpha(@window_fg_color, 0.10);
        }
        button.mode-island-item-active,
        button.mode-island-item-active:hover {
            background: alpha(#60a5fa, 0.16);
            color: #60a5fa;
        }
        button.mode-island-item:disabled {
            background: transparent;
            opacity: 0.38;
        }
        .warp-switch {
            min-width: 196px;
            min-height: 54px;
            border-radius: 999px;
            padding: 5px;
            border: 1px solid alpha(@window_fg_color, 0.10);
            background: alpha(@window_fg_color, 0.12);
            box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.24);
            transition: background 240ms ease, box-shadow 240ms ease, border-color 240ms ease;
        }
        .warp-switch:hover {
            background: alpha(@window_fg_color, 0.18);
            border-color: alpha(#60a5fa, 0.35);
        }
        .warp-switch-on {
            background: linear-gradient(135deg, #00d4ff 0%, #3b82f6 50%, #8b5cf6 100%);
            border-color: rgba(196, 181, 253, 0.45);
            box-shadow: 0 8px 28px rgba(59, 130, 246, 0.38);
        }
        .warp-switch-on:hover {
            background: linear-gradient(135deg, #22d3ee 0%, #60a5fa 50%, #a78bfa 100%);
            box-shadow: 0 10px 32px rgba(96, 165, 250, 0.48);
        }
        .warp-switch-busy {
            background: linear-gradient(135deg, #38bdf8 0%, #818cf8 100%);
            box-shadow: 0 6px 20px rgba(99, 102, 241, 0.32);
        }
        .warp-thumb {
            min-width: 44px;
            min-height: 44px;
            border-radius: 999px;
            background: linear-gradient(180deg, #ffffff 0%, #eef2ff 100%);
            box-shadow: 0 3px 10px rgba(0, 0, 0, 0.32);
        }
        .warp-state-title {
            font-size: 24px;
            font-weight: 800;
        }
        .warp-state-on {
            color: #60a5fa;
        }
        .warp-subtitle {
            font-size: 13px;
            opacity: 0.78;
        }
        .warp-error {
            color: @error_color;
            font-size: 12px;
            padding: 8px 14px;
            border-radius: 10px;
            background: alpha(@error_color, 0.10);
        }
        .warp-bottom-bar {
            border-radius: 14px;
            padding: 12px 16px;
            background: alpha(@window_fg_color, 0.04);
            border: 1px solid alpha(@window_fg_color, 0.08);
        }
        .warp-info-key {
            font-size: 11px;
            font-weight: 600;
            opacity: 0.60;
        }
        .warp-info-val {
            font-size: 13px;
            font-weight: 600;
        }
        .warp-ip-pill {
            border-radius: 8px;
            padding: 3px 10px;
            background: alpha(@window_fg_color, 0.08);
            font-family: monospace;
            font-size: 13px;
            font-weight: 600;
            transition: all 150ms ease;
        }
        .warp-ip-pill:hover {
            background: linear-gradient(135deg, rgba(0, 212, 255, 0.18), rgba(139, 92, 246, 0.22));
            color: #60a5fa;
        }
        ",
    );
    gtk::style_context_add_provider_for_display(
        &display,
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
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

fn mode_menu_item(title: &str) -> gtk::Button {
    let text = gtk::Label::new(Some(title));
    text.set_halign(gtk::Align::Center);
    let button = gtk::Button::builder().child(&text).hexpand(true).build();
    button.add_css_class("flat");
    button.add_css_class("mode-island-item");
    button
}

pub fn dropdown(strings: &Strings, items: &[&str], current: u32) -> gtk::DropDown {
    let strings: Vec<_> = items.iter().map(|id| strings.get(id)).collect();
    let labels: Vec<_> = strings.iter().map(String::as_str).collect();
    let choice = gtk::DropDown::from_strings(&labels);
    choice.set_selected(current);
    choice
}
