use crate::{
    apps_scanner,
    backend::Backend,
    cgroup_attach,
    i18n::Strings,
    preferences::{
        self, App, Preferences, Preset, ProcessRule, ScheduleRule, SingboxProfile, Theme, WifiRule,
    },
    repair, tray, updates_ui,
};
use adw::{
    glib,
    gtk::{self, prelude::*},
    prelude::*,
};
use anyhow::{Context, Result, ensure};
use spodpi_core::{
    config::{
        DnsMode, DnsProvider, DpiMethod, HybridVpnScope, MAX_REQUEST_BYTES, QuicMode,
        QuickMode as CoreQuickMode, Strategy, TrafficMode, select_vpn_provider,
    },
    domain::Domain,
    ipc::{
        DnsEnvironment, DnsQueryLogEntry, OpenvpnConfigRequest, OpenvpnProfileInfo, Status,
        WireguardConfigRequest, WireguardProfileInfo,
    },
    profiles::Catalog,
    redact::redact_diagnostics,
    singbox_uri::parse_share_uri,
};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashSet},
    future::Future,
    net::IpAddr,
    path::Path,
    rc::Rc,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

type ConnKey = (bool, bool, bool, bool, bool);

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
    let (preferences, initial_mtime) = Preferences::load_with_mtime()?;
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?,
    );
    let application = adw::Application::builder().application_id(APP_ID).build();
    let desktop = Rc::new(RefCell::<Option<Rc<Desktop>>>::new(None));
    let desktop_for_activate = Rc::clone(&desktop);
    application.connect_activate(move |application| {
        if let Some(window) = desktop_for_activate.borrow().as_ref() {
            window.window.present();
            return;
        }
        let ui = Desktop::build(
            application,
            preferences.clone(),
            initial_mtime,
            runtime.clone(),
        );
        Desktop::start(&ui, auto);
        ui.window.present();
        desktop_for_activate.replace(Some(ui));
    });
    let exit = application.run_with_args::<&str>(&[]);
    if let Some(ui) = desktop.borrow().as_ref() {
        ui.flush_pending_save();
    }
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
    last_conn_key: Cell<Option<ConnKey>>,
    thumb_pos: Rc<Cell<f64>>,
    thumb_target: Cell<f64>,
    thumb_anim_gen: Rc<Cell<u32>>,
    last_rendered_mode: Cell<Option<QuickMode>>,
    wordmark_picture: Option<gtk::Picture>,
    wordmark_base: Option<gtk::gdk_pixbuf::Pixbuf>,
    ready: Cell<bool>,
    polling: Cell<bool>,
    acting: Cell<bool>,
    strategy_pending: Cell<bool>,
    tray_available: Cell<bool>,
    tray_task: RefCell<Option<tokio::task::JoinHandle<()>>>,
    tray_state: tokio::sync::watch::Sender<tray::TrayState>,
    filling_catalog: Cell<bool>,
    filling_methods: Cell<bool>,
    filling_vpn: Cell<bool>,
    syncing_widgets: Cell<bool>,
    save_gen: Rc<Cell<u64>>,
    save_pending: Rc<Cell<bool>>,
    save_io_lock: Arc<Mutex<()>>,
    last_prefs_mtime: Rc<Cell<Option<SystemTime>>>,
    process_scan_running: Cell<bool>,
    cgroup_sync_running: Cell<bool>,
    direct_vpn_pid_counts: RefCell<Vec<usize>>,
    direct_vpn_was_active: Cell<bool>,
    singbox_ping_cancel: RefCell<Option<tokio::sync::watch::Sender<bool>>>,
    discovered_apps: Rc<RefCell<Vec<apps_scanner::DiscoveredApp>>>,
    service_app_picker: gtk::DropDown,
    service_app_direct_vpn: gtk::Button,
    service_app_add: gtk::Button,
    hybrid_app_picker: gtk::DropDown,
    hybrid_app_direct_vpn: gtk::Button,
    hybrid_app_add: gtk::Button,
    app_picker: gtk::DropDown,
    app_picker_add: gtk::Button,
    vpn_failover_check: gtk::CheckButton,
    vpn_bypass_exp: gtk::Expander,
    cat_ads: gtk::CheckButton,
    cat_trackers: gtk::CheckButton,
    cat_malware: gtk::CheckButton,
    cat_social: gtk::CheckButton,
    theme_choice: gtk::DropDown,
    desktop_notif_check: gtk::CheckButton,
    cgroup_check: gtk::CheckButton,
    lan_proxy_check: gtk::CheckButton,
    http_proxy_check: gtk::CheckButton,
    singbox_sub_entry: gtk::Entry,
    toast: adw::ToastOverlay,
    mode_island: gtk::Box,
    mode_stack: gtk::Stack,
    mode_prev_btn: gtk::Button,
    mode_next_btn: gtk::Button,
    state_label: gtk::Label,
    status_detail: gtk::Label,
    status_error: gtk::Label,
    socks_button: gtk::Button,
    probe_button: gtk::Button,
    quick_repair_button: gtk::Button,
    probe_result: gtk::Label,
    probing: Cell<bool>,
    last_traffic: Cell<Option<(std::time::Instant, u64, u64)>>,
    glow_layer: gtk::Box,
    local_error: Cell<bool>,
    location_value: gtk::Label,
    uptime_value: gtk::Label,
    ping_button: gtk::Button,
    pinging: Cell<bool>,
    dirty_banner: gtk::Revealer,
    auto_disconnect_at: Cell<Option<std::time::Instant>>,
    last_ssid: RefCell<Option<String>>,
    ip_button: gtk::Button,
    window_lifecycle: gtk::Label,
    toggle: gtk::Button,
    toggle_thumb: gtk::Box,
    split_switch: gtk::Switch,
    split_body: gtk::Box,
    split_notice: gtk::Label,
    split_apply: gtk::Button,
    apps_section: gtk::Box,
    service_list: gtk::ListBox,
    split_direct_apps_list: gtk::ListBox,
    domain_list: gtk::ListBox,
    hybrid_direct_apps_list: gtk::ListBox,
    hybrid_vpn_list: gtk::ListBox,
    apps_list: gtk::ListBox,
    strategy_choice: gtk::DropDown,
    dpi_method_choice: gtk::DropDown,
    custom_dpi_entry: gtk::Entry,
    quic_choice: gtk::DropDown,
    strategy_apply: gtk::Button,
    isp_choice: gtk::DropDown,
    find: gtk::Button,
    cancel: gtk::Button,
    progress: gtk::Label,
    progress_bar: gtk::ProgressBar,
    wireguard_status: gtk::Label,
    wireguard_import: gtk::Button,
    wireguard_remove: gtk::Button,
    wireguard_qr: gtk::Button,
    wireguard_list: gtk::ListBox,
    rendered_wg_profiles: RefCell<Vec<WireguardProfileInfo>>,
    rendered_wg_locked: Cell<bool>,
    wireguard_check: gtk::CheckButton,
    wg_details: gtk::Box,
    vpn_common_controls: gtk::Box,
    vpn_kill_switch: gtk::CheckButton,
    block_ipv6_check: gtk::CheckButton,
    auto_reconnect_check: gtk::CheckButton,
    openvpn_check: gtk::CheckButton,
    ovpn_details: gtk::Box,
    singbox_check: gtk::CheckButton,
    singbox_details: gtk::Box,
    openvpn_status: gtk::Label,
    openvpn_save: gtk::Button,
    openvpn_remove: gtk::Button,
    openvpn_list: gtk::ListBox,
    rendered_ovpn_profiles: RefCell<Vec<OpenvpnProfileInfo>>,
    rendered_ovpn_locked: Cell<bool>,
    restore: gtk::Button,
    dns_choice: gtk::DropDown,
    dns_details: gtk::Box,
    dns_provider_choice: gtk::DropDown,
    dns_adblock_check: gtk::CheckButton,
    adblock_cat_box: gtk::Box,
    adblock_expander: gtk::Expander,
    adblock_wl_list: gtk::ListBox,
    adblock_bl_list: gtk::ListBox,
    adblock_url_list: gtk::ListBox,
    custom_dns_records_list: gtk::ListBox,
    singbox_uri_entry: gtk::Entry,
    singbox_tun_check: gtk::CheckButton,
    singbox_list: gtk::ListBox,
    vpn_bypass_list: gtk::ListBox,
    vpn_bypass_tr_check: gtk::CheckButton,
    live_conn_list: gtk::ListBox,
    process_rules_list: gtk::ListBox,
    schedule_rules_list: gtk::ListBox,
    last_process_rule: RefCell<Option<String>>,
    executed_schedule_keys: RefCell<BTreeSet<(String, String, usize)>>,
    pre_process_mode: Cell<Option<QuickMode>>,
    pre_process_was_active: Cell<bool>,
    last_notified_active: Cell<Option<bool>>,
    dns_query_list: gtk::ListBox,
    leak_button: gtk::Button,
    leak_result: gtk::Label,
    custom_dns_row: gtk::Box,
    custom_dns_entry: gtk::Entry,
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
    presets_list: gtk::ListBox,
    wifi_rules_list: gtk::ListBox,
    timer_choice: gtk::DropDown,
    logs_raw: RefCell<Vec<String>>,
    log_search: gtk::SearchEntry,
    log_filter: gtk::DropDown,
    logs: gtk::Label,
}

impl Desktop {
    fn build(
        application: &adw::Application,
        mut preferences: Preferences,
        initial_mtime: Option<SystemTime>,
        runtime: Arc<tokio::runtime::Runtime>,
    ) -> Rc<Self> {
        install_css();
        let strings = Strings::new();
        preferences.normalize_legacy_traffic_mode();
        if preferences.profile.wireguard && preferences.profile.openvpn {
            preferences.profile.openvpn = false;
        }
        if preferences.profile.openvpn {
            preferences.openvpn_enabled = true;
        }
        if preferences.profile.wireguard {
            preferences.wireguard_enabled = true;
        }
        if preferences.profile.singbox_enabled {
            preferences.singbox_enabled = true;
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
        let mini_toggle = gtk::ToggleButton::builder()
            .icon_name("view-restore-symbolic")
            .tooltip_text("Kompakt / Mini Pencere Modu")
            .build();
        header.pack_start(&mini_toggle);
        let title = adw::WindowTitle::new(&strings.get("window"), "");
        header.set_title_widget(Some(&title));
        let quit = gtk::Button::with_label(&strings.get("quit"));
        let app = application.clone();
        quit.connect_clicked(move |_| app.quit());
        header.pack_end(&quit);
        let about_btn = gtk::Button::builder()
            .icon_name("help-about-symbolic")
            .tooltip_text("Spodpi Hakkında ve Güncellemeler")
            .build();
        header.pack_end(&about_btn);
        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        outer.append(&header);
        let dirty_banner_box = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        dirty_banner_box.add_css_class("spodpi-dirty-banner");
        dirty_banner_box.set_margin_start(12);
        dirty_banner_box.set_margin_end(12);
        dirty_banner_box.set_margin_top(6);
        dirty_banner_box.set_margin_bottom(6);
        let dirty_label = label("Bağlıyken ayar değişikliği yapıldı. Etkin olması için uygulayın.");
        dirty_label.set_hexpand(true);
        let dirty_apply_btn = gtk::Button::with_label("Şimdi Uygula");
        dirty_apply_btn.add_css_class("suggested-action");
        dirty_banner_box.append(&dirty_label);
        dirty_banner_box.append(&dirty_apply_btn);
        let dirty_banner = gtk::Revealer::builder()
            .transition_type(gtk::RevealerTransitionType::SlideDown)
            .reveal_child(false)
            .child(&dirty_banner_box)
            .build();
        outer.append(&dirty_banner);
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
        top_spacer.set_vexpand(false);
        top_spacer.set_size_request(-1, 38);
        status_scroll_content.append(&top_spacer);

        let hero = gtk::Box::new(gtk::Orientation::Vertical, 14);
        hero.set_halign(gtk::Align::Center);
        hero.set_size_request(420, -1);

        let (wordmark_picture, wordmark_base) = if let Ok(pixbuf) =
            gtk::gdk_pixbuf::Pixbuf::from_read(std::io::Cursor::new(include_bytes!(
                "../../../assets/spodpi-wordmark.png"
            ))) {
            let texture = gtk::gdk::Texture::for_pixbuf(&pixbuf);
            let wordmark = gtk::Picture::for_paintable(&texture);
            wordmark.set_can_shrink(false);
            wordmark.set_size_request(213, 66);
            wordmark.set_hexpand(false);
            wordmark.set_vexpand(false);
            wordmark.set_halign(gtk::Align::Center);
            wordmark.set_valign(gtk::Align::Center);
            let wordmark_clamp = adw::Clamp::builder()
                .maximum_size(213)
                .tightening_threshold(213)
                .child(&wordmark)
                .build();
            wordmark_clamp.set_size_request(213, 66);
            wordmark_clamp.set_halign(gtk::Align::Center);
            wordmark_clamp.set_valign(gtk::Align::Center);
            hero.append(&wordmark_clamp);
            (Some(wordmark), Some(pixbuf))
        } else {
            let brand = gtk::Label::new(Some("Spodpi"));
            brand.add_css_class("warp-brand");
            brand.set_halign(gtk::Align::Center);
            hero.append(&brand);
            (None, None)
        };

        let mode_island = gtk::Box::new(gtk::Orientation::Horizontal, 2);
        mode_island.set_halign(gtk::Align::Center);
        mode_island.set_valign(gtk::Align::Center);
        mode_island.set_size_request(-1, 30);
        mode_island.set_overflow(gtk::Overflow::Hidden);
        mode_island.add_css_class("mode-island");

        let mode_prev_btn = gtk::Button::with_label("‹");
        mode_prev_btn.add_css_class("flat");
        mode_prev_btn.add_css_class("mode-nav-btn");
        mode_prev_btn
            .set_tooltip_text(Some("Önceki bağlantı türü (fare tekerleği ile de değişir)"));

        let mode_stack = gtk::Stack::new();
        mode_stack.set_vhomogeneous(true);
        mode_stack.set_hhomogeneous(true);
        mode_stack.set_transition_type(gtk::StackTransitionType::SlideLeftRight);
        mode_stack.set_transition_duration(180);
        mode_stack.set_size_request(112, 24);
        mode_stack.set_halign(gtk::Align::Center);
        mode_stack.set_valign(gtk::Align::Center);
        for (child_name, title) in [
            ("hybrid", "Hibrit"),
            ("dpi", "DPI Aşımı"),
            ("dns", "Sadece DNS"),
            ("openvpn", "OpenVPN"),
            ("wireguard", "WireGuard"),
            ("singbox", "3. Nesil"),
            ("connecting", "Bağlanıyor…"),
            ("offline", "Çevrimdışı"),
        ] {
            let lbl = gtk::Label::new(Some(title));
            lbl.add_css_class("mode-island-title");
            lbl.set_halign(gtk::Align::Center);
            lbl.set_valign(gtk::Align::Center);
            mode_stack.add_named(&lbl, Some(child_name));
        }
        mode_stack.set_visible_child_name("dpi");

        let mode_next_btn = gtk::Button::with_label("›");
        mode_next_btn.add_css_class("flat");
        mode_next_btn.add_css_class("mode-nav-btn");
        mode_next_btn.set_tooltip_text(Some(
            "Sonraki bağlantı türü (fare tekerleği ile de değişir)",
        ));

        mode_island.append(&mode_prev_btn);
        mode_island.append(&mode_stack);
        mode_island.append(&mode_next_btn);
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
        status_detail.set_valign(gtk::Align::Start);
        status_detail.set_yalign(0.0);
        status_detail.set_justify(gtk::Justification::Center);
        status_detail.set_wrap(true);
        status_detail.set_max_width_chars(46);
        status_detail.set_size_request(-1, 64);
        hero.append(&status_detail);

        let status_error = gtk::Label::new(Some(""));
        status_error.add_css_class("warp-error");
        status_error.set_halign(gtk::Align::Center);
        status_error.set_justify(gtk::Justification::Center);
        status_error.set_wrap(true);
        status_error.set_max_width_chars(48);
        status_error.set_visible(false);
        hero.append(&status_error);

        let hero_tools = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        hero_tools.set_halign(gtk::Align::Center);
        let socks_button = gtk::Button::with_label("");
        socks_button.add_css_class("flat");
        socks_button.add_css_class("warp-ip-pill");
        socks_button.set_tooltip_text(Some("SOCKS5 adresini panoya kopyalamak için tıklayın"));
        socks_button.set_visible(false);
        let quick_repair_button = gtk::Button::with_label("Servisi Onar");
        quick_repair_button.add_css_class("suggested-action");
        quick_repair_button.add_css_class("pill");
        quick_repair_button.set_visible(false);
        hero_tools.append(&socks_button);
        hero_tools.append(&quick_repair_button);
        hero.append(&hero_tools);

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

        let center_metrics = gtk::Box::new(gtk::Orientation::Horizontal, 20);
        center_metrics.set_halign(gtk::Align::Center);
        center_metrics.set_hexpand(true);

        let uptime_col = gtk::Box::new(gtk::Orientation::Vertical, 4);
        uptime_col.set_halign(gtk::Align::Center);
        let uptime_key = gtk::Label::new(Some("Süre"));
        uptime_key.add_css_class("warp-info-key");
        uptime_key.set_halign(gtk::Align::Center);
        let uptime_value = gtk::Label::new(Some("—"));
        uptime_value.add_css_class("warp-info-val");
        uptime_value.set_halign(gtk::Align::Center);
        uptime_col.append(&uptime_key);
        uptime_col.append(&uptime_value);
        center_metrics.append(&uptime_col);

        let ping_col = gtk::Box::new(gtk::Orientation::Vertical, 4);
        ping_col.set_halign(gtk::Align::Center);
        let ping_key = gtk::Label::new(Some("Ping"));
        ping_key.add_css_class("warp-info-key");
        ping_key.set_halign(gtk::Align::Center);
        let ping_button = gtk::Button::with_label("— ms");
        ping_button.add_css_class("flat");
        ping_button.add_css_class("warp-ip-pill");
        ping_button.set_halign(gtk::Align::Center);
        ping_button.set_tooltip_text(Some("Ping değerini güncellemek için tıklayın"));
        ping_col.append(&ping_key);
        ping_col.append(&ping_button);
        center_metrics.append(&ping_col);
        bottom_bar.append(&center_metrics);

        let loc_col = gtk::Box::new(gtk::Orientation::Vertical, 4);
        loc_col.set_halign(gtk::Align::End);
        loc_col.set_hexpand(true);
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

        let split = page_titled(
            &stack,
            "split-tunnel",
            "Siteler ve Uygulamalar",
            "Hangi servis, site veya uygulamaların engeli aşacağını ve tünelleneceğini yönetin.",
        );
        let split_switch = gtk::Switch::builder()
            .valign(gtk::Align::Center)
            .active(preferences.profile.traffic_mode == TrafficMode::Split)
            .sensitive(false)
            .build();
        split.append(&row(&strings.get("split-enabled"), &split_switch));
        let split_notice = label("");
        split_notice.add_css_class("dim-label");
        split.append(&split_notice);
        let split_apply = button(&strings, "split-apply");
        split_apply.set_sensitive(false);
        split_apply.set_visible(false);
        split.append(&split_apply);

        let split_body = gtk::Box::new(gtk::Orientation::Vertical, 12);
        let discovered_apps: Rc<RefCell<Vec<apps_scanner::DiscoveredApp>>> =
            Rc::new(RefCell::new(Vec::new()));
        let app_name_refs: Vec<&str> = Vec::new();

        let (services_exp, services_box) =
            collapsible_section("Hazır Servisler ve Profiller", true);
        let service_hint = label(
            "Bir servisin üzerindeki 'Alanlar / IP' butonuna tıklayarak kapsadığı alan adlarını ve IP'leri düzenleyebilir, 'Alan/IP Profili Ekle' ile uygulamanın alan adı/IP profilini oluşturabilir veya 'Direkt VPN'den Bağla' ile uygulamayı normal başlattığınızda (ya da zaten açıksa) otomatik olarak doğrudan VPN tünelinden (cgroup2) geçirebilirsiniz.",
        );
        service_hint.add_css_class("dim-label");
        services_box.append(&service_hint);
        let service_app_picker = gtk::DropDown::from_strings(&app_name_refs);
        service_app_picker.set_enable_search(true);
        service_app_picker.set_hexpand(true);
        let service_app_direct_vpn = gtk::Button::with_label("Direkt VPN'den Bağla");
        service_app_direct_vpn.add_css_class("suggested-action");
        service_app_direct_vpn.set_tooltip_text(Some(
            "Seçili uygulamanın tüm trafiğini IP/alan adı taramadan doğrudan VPN tünelinden (cgroup2) geçirir",
        ));
        service_app_direct_vpn.set_sensitive(false);
        let service_app_add = gtk::Button::with_label("Alan/IP Profili Ekle");
        service_app_add.set_tooltip_text(Some(
            "Seçili uygulamanın bilinen alan adlarını ve bağlı IP'lerini tarayıp servis profili oluşturur",
        ));
        service_app_add.set_sensitive(false);
        let service_app_row = row("Uygulamadan ekle", &service_app_picker);
        service_app_row.append(&service_app_direct_vpn);
        service_app_row.append(&service_app_add);
        services_box.append(&service_app_row);
        let split_direct_apps_list = list();
        split_direct_apps_list.set_visible(false);
        services_box.append(&split_direct_apps_list);
        let new_service_entry = gtk::Entry::builder()
            .placeholder_text("ör. Oyunlarım veya Özel Servis")
            .hexpand(true)
            .build();
        let new_service_add = gtk::Button::with_label("Yeni Profil Ekle");
        let new_service_row = row("Boş profil oluştur", &new_service_entry);
        new_service_row.append(&new_service_add);
        services_box.append(&new_service_row);
        let service_share_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let service_prof_export = gtk::Button::with_label("Profilleri Dışa Aktar (.json)");
        let service_prof_import = gtk::Button::with_label("Profil İçe Aktar (.json)");
        service_share_row.append(&service_prof_export);
        service_share_row.append(&service_prof_import);
        services_box.append(&service_share_row);
        let service_list = list();
        services_box.append(&service_list);
        split_body.append(&services_exp);

        let (custom_dom_exp, custom_dom_box) = collapsible_section("Özel Site Listesi", false);
        let domain_input = gtk::Entry::builder()
            .placeholder_text(strings.get("domain-example"))
            .hexpand(true)
            .build();
        let domain_add = button(&strings, "add");
        let field = row(&strings.get("custom"), &domain_input);
        field.append(&domain_add);
        custom_dom_box.append(&field);
        let domain_io = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let domain_import = gtk::Button::with_label("Listeyi İçe Aktar (.txt)");
        let domain_export = gtk::Button::with_label("Listeyi Dışa Aktar (.txt)");
        domain_io.append(&domain_import);
        domain_io.append(&domain_export);
        custom_dom_box.append(&domain_io);
        let domain_list = list();
        custom_dom_box.append(&domain_list);
        split_body.append(&custom_dom_exp);

        let (apps_exp, apps) = collapsible_section("Uygulama Proxy Başlatıcı", false);
        apps.append(&label(&strings.get("apps-detail")));
        apps.append(&label(&strings.get("apps-udp-detail")));
        let discovered_refs: Vec<&str> = Vec::new();
        let app_picker = gtk::DropDown::from_strings(&discovered_refs);
        app_picker.set_enable_search(true);
        app_picker.set_hexpand(true);
        let app_picker_add = gtk::Button::with_label("Seçileni Ekle");
        app_picker_add.set_sensitive(false);
        let picker_row = row("Kurulu uygulamalar", &app_picker);
        picker_row.append(&app_picker_add);
        apps.append(&picker_row);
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
        split_body.append(&apps_exp);

        let (live_conn_exp, live_conn_box) =
            collapsible_section("Canlı Ağ Bağlantıları (Süreç → IP / Site)", false);
        let live_conn_bar = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let live_conn_refresh = gtk::Button::with_label("Bağlantıları Tara");
        let live_conn_hint = label(
            "Açık uygulamaların anlık dış bağlantılarını tarayıp tek tıkla servis profiline veya Hibrit VPN'e ekleyebilirsiniz.",
        );
        live_conn_hint.add_css_class("dim-label");
        live_conn_bar.append(&live_conn_refresh);
        live_conn_box.append(&live_conn_hint);
        live_conn_box.append(&live_conn_bar);
        let live_conn_list = list();
        live_conn_box.append(&live_conn_list);
        split_body.append(&live_conn_exp);

        split.append(&split_body);

        let strategy = page_titled(
            &stack,
            "strategy",
            "DPI ve Testler",
            "İnternet sağlayıcınıza en uygun engelleme aşma yöntemini seçin, erişim ve hız testleri yapın.",
        );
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
        let (expert_exp, expert_box) =
            collapsible_section("Uzman Modu (Özel DPI Parametreleri)", false);
        let custom_dpi_entry = gtk::Entry::builder()
            .placeholder_text("İsteğe bağlı ek nfqws parametreleri (ör. --dpi-desync-ttl=4)")
            .text(&preferences.profile.custom_dpi_args)
            .hexpand(true)
            .build();
        expert_box.append(&row("Özel DPI parametreleri", &custom_dpi_entry));
        strategy.append(&expert_exp);
        let strategy_apply = button(&strings, "strategy-apply");
        strategy_apply.add_css_class("suggested-action");
        strategy_apply.set_visible(false);
        strategy_apply.set_sensitive(false);
        strategy.append(&strategy_apply);
        let find = button(&strings, "discover");
        find.add_css_class("suggested-action");
        let autopilot_btn = gtk::Button::with_label("Bana En İyi Ayarı Kur (Auto-Pilot)");
        let cancel = button(&strings, "cancel");
        cancel.set_sensitive(false);
        let strategy_find_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        strategy_find_row.append(&find);
        strategy_find_row.append(&autopilot_btn);
        strategy_find_row.append(&cancel);
        strategy.append(&strategy_find_row);
        let test_heading = label("Bağlantı ve Hız Testleri");
        test_heading.add_css_class("heading");
        test_heading.set_margin_top(6);
        strategy.append(&test_heading);
        let probe_button = gtk::Button::with_label("Erişim Testi");
        probe_button.set_tooltip_text(Some(
            "Seçili servislere canlı HTTPS erişim ve gecikme testi yap",
        ));
        let mtu_button = gtk::Button::with_label("Otomatik MTU Bul");
        let speedtest_button = gtk::Button::with_label("Hız Testi (Speedtest)");
        let privacy_audit_btn = gtk::Button::with_label("Gizlilik & Sağlık Puanı");
        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        actions.append(&probe_button);
        actions.append(&speedtest_button);
        actions.append(&mtu_button);
        actions.append(&privacy_audit_btn);
        strategy.append(&actions);
        let progress = label("");
        strategy.append(&progress);
        let progress_bar = gtk::ProgressBar::new();
        progress_bar.set_visible(false);
        strategy.append(&progress_bar);
        let probe_result = label("");
        probe_result.add_css_class("dim-label");
        probe_result.set_visible(false);
        strategy.append(&probe_result);

        let vpn_page = page_titled(
            &stack,
            "vpn",
            "VPN",
            "WireGuard, OpenVPN ve 3. Nesil (VLESS/SS) tünellerinizi, Hibrit VPN ve hariç tutma kurallarınızı yönetin.",
        );
        let vpn_common_controls = gtk::Box::new(gtk::Orientation::Vertical, 8);
        let vpn_kill_switch = gtk::CheckButton::with_label(
            "VPN Kill Switch (Sistem geneli modda tünel koparsa interneti kes)",
        );
        vpn_kill_switch.set_active(preferences.profile.kill_switch);
        vpn_common_controls.append(&vpn_kill_switch);
        let vpn_failover_check = gtk::CheckButton::with_label(
            "Otomatik Yedek Sunucu (VPN Failover — koparsa sıradaki profile geç)",
        );
        vpn_failover_check.set_active(preferences.profile.vpn_failover);
        vpn_common_controls.append(&vpn_failover_check);
        let block_ipv6_check = gtk::CheckButton::with_label(
            "VPN açıkken IPv6 trafiğini engelle (IPv6 Sızıntı Koruması)",
        );
        block_ipv6_check.set_active(preferences.profile.block_ipv6_on_vpn);
        vpn_common_controls.append(&block_ipv6_check);
        vpn_page.append(&vpn_common_controls);
        let (hybrid_exp, hybrid_box) = collapsible_section(
            "Hibrit VPN (DPI açıkken seçili siteler veya uygulamalar doğrudan VPN'den geçer)",
            false,
        );
        let hybrid_hint = label(
            "'Direkt VPN'den Bağla' seçili uygulamayı normal başlattığınızda (veya zaten açıksa) otomatik olarak doğrudan VPN tünelinden (cgroup2) geçirir; temiz başlangıç için 'VPN ile Başlat' da kullanılabilir. 'Alan Adı Tara' ise uygulamanın alan adlarını aşağıdaki Hibrit listesine ekler.",
        );
        hybrid_hint.add_css_class("dim-label");
        hybrid_box.append(&hybrid_hint);
        let hybrid_app_picker = gtk::DropDown::from_strings(&app_name_refs);
        hybrid_app_picker.set_enable_search(true);
        hybrid_app_picker.set_hexpand(true);
        let hybrid_app_direct_vpn = gtk::Button::with_label("Direkt VPN'den Bağla");
        hybrid_app_direct_vpn.add_css_class("suggested-action");
        hybrid_app_direct_vpn.set_tooltip_text(Some(
            "Seçili uygulamanın tüm trafiğini DPI açıkken doğrudan VPN tünelinden (cgroup2) geçirir",
        ));
        hybrid_app_direct_vpn.set_sensitive(false);
        let hybrid_app_add = gtk::Button::with_label("Alan Adı Tara");
        hybrid_app_add.set_tooltip_text(Some(
            "Seçili uygulamanın bilinen ve aktif alan adlarını tarayıp Hibrit VPN listesine ekler",
        ));
        hybrid_app_add.set_sensitive(false);
        let hybrid_app_row = row("Uygulamadan ekle", &hybrid_app_picker);
        hybrid_app_row.append(&hybrid_app_direct_vpn);
        hybrid_app_row.append(&hybrid_app_add);
        hybrid_box.append(&hybrid_app_row);
        let hybrid_direct_apps_list = list();
        hybrid_direct_apps_list.set_visible(false);
        hybrid_box.append(&hybrid_direct_apps_list);
        let hybrid_input = gtk::Entry::builder()
            .placeholder_text("ör. openai.com")
            .hexpand(true)
            .build();
        let hybrid_add = button(&strings, "add");
        let hybrid_row = row("Hibrit alan adı", &hybrid_input);
        hybrid_row.append(&hybrid_add);
        hybrid_box.append(&hybrid_row);
        let hybrid_vpn_list = list();
        hybrid_box.append(&hybrid_vpn_list);
        vpn_page.append(&hybrid_exp);
        let (vpn_bypass_exp, vpn_bypass_box) = collapsible_section(
            "VPN Hariç Tutma / Bypass (Bankalar ve Yerli Siteler)",
            false,
        );
        let vpn_bypass_hint = label(
            "Yalnız Sistem Geneli VPN veya 3. Nesil TUN modunda geçerlidir. Seçilen alan adları VPN'i atlayıp doğrudan çıkar (Kill Switch açıksa da çalışır). IP tabanlı yönlendirme nedeniyle aynı CDN IP'sini paylaşan başka siteler de etkilenebilir; Şifreli DNS kapalıyken yalnız kök/www ön çözümlemesi kullanılır.",
        );
        vpn_bypass_hint.add_css_class("dim-label");
        vpn_bypass_box.append(&vpn_bypass_hint);
        let vpn_bypass_tr_check = gtk::CheckButton::with_label(
            "Seçili Türkiye e-Devlet, Banka ve Alışveriş Sitelerini VPN'den Hariç Tut (hazır liste)",
        );
        vpn_bypass_tr_check.set_active(preferences.profile.vpn_bypass_tr);
        vpn_bypass_box.append(&vpn_bypass_tr_check);
        let vpn_bypass_entry = gtk::Entry::builder()
            .placeholder_text("Hariç tutulacak alan adı (ör. ziraatbank.com.tr)")
            .hexpand(true)
            .build();
        let vpn_bypass_add = button(&strings, "add");
        let vpn_bypass_row = row("VPN hariç tutma", &vpn_bypass_entry);
        vpn_bypass_row.append(&vpn_bypass_add);
        vpn_bypass_box.append(&vpn_bypass_row);
        let vpn_bypass_list = list();
        vpn_bypass_box.append(&vpn_bypass_list);
        vpn_page.append(&vpn_bypass_exp);
        let smart_connect_btn = gtk::Button::with_label("En Hızlı Sunucuya Bağlan (Smart Connect)");
        smart_connect_btn.add_css_class("suggested-action");
        smart_connect_btn.set_halign(gtk::Align::Start);
        vpn_page.append(&smart_connect_btn);

        let vpn_stack = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .build();
        let vpn_switcher = gtk::StackSwitcher::builder()
            .stack(&vpn_stack)
            .halign(gtk::Align::Start)
            .build();
        vpn_page.append(&vpn_switcher);
        vpn_page.append(&vpn_stack);

        let wireguard_check = gtk::CheckButton::with_label(&strings.get("wireguard"));
        wireguard_check.set_active(preferences.wireguard_enabled);
        let wg_page = gtk::Box::new(gtk::Orientation::Vertical, 14);
        wg_page.set_margin_top(8);
        wg_page.append(&wireguard_check);
        let wg_details = gtk::Box::new(gtk::Orientation::Vertical, 12);
        wg_details.append(&label(&strings.get("wireguard-detail")));
        wg_details.append(&label(&strings.get("wireguard-profile-help")));
        let wireguard_status = label("");
        wg_details.append(&wireguard_status);
        let wg_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let wireguard_import = button(&strings, "wireguard-import");
        let wireguard_bulk_import = gtk::Button::with_label("Toplu İçe Aktar (.conf / .zip)");
        let wireguard_remove = button(&strings, "wireguard-remove");
        let wireguard_qr = gtk::Button::with_label("QR Kod Göster");
        wireguard_remove.set_sensitive(false);
        wg_actions.append(&wireguard_import);
        wg_actions.append(&wireguard_bulk_import);
        wg_actions.append(&wireguard_remove);
        wg_actions.append(&wireguard_qr);
        wg_details.append(&wg_actions);
        let wg_list_heading = label("Kayıtlı WireGuard Profilleri");
        wg_list_heading.add_css_class("title-3");
        wg_details.append(&wg_list_heading);
        let wireguard_list = list();
        wg_details.append(&wireguard_list);
        wg_page.append(&wg_details);
        vpn_stack.add_titled(&wg_page, Some("wireguard"), "WireGuard");

        let openvpn_page = gtk::Box::new(gtk::Orientation::Vertical, 14);
        openvpn_page.set_margin_top(8);
        let openvpn_check = gtk::CheckButton::with_label(&strings.get("openvpn-enable"));
        openvpn_check.set_active(preferences.openvpn_enabled);
        openvpn_page.append(&openvpn_check);
        let ovpn_details = gtk::Box::new(gtk::Orientation::Vertical, 12);
        ovpn_details.append(&label(&strings.get("openvpn-detail")));
        let openvpn_status = label(&strings.get("openvpn-none"));
        openvpn_status.add_css_class("dim-label");
        ovpn_details.append(&openvpn_status);
        ovpn_details.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        let ovpn_path = gtk::Entry::builder()
            .placeholder_text(strings.get("openvpn-file-placeholder"))
            .hexpand(true)
            .build();
        let ovpn_browse = button(&strings, "openvpn-browse");
        let ovpn_file_row = row(&strings.get("openvpn-file"), &ovpn_path);
        ovpn_file_row.append(&ovpn_browse);
        ovpn_details.append(&ovpn_file_row);
        let ovpn_user = gtk::Entry::builder()
            .placeholder_text(strings.get("openvpn-username"))
            .hexpand(true)
            .build();
        ovpn_details.append(&row(&strings.get("openvpn-username"), &ovpn_user));
        let ovpn_pass = gtk::PasswordEntry::builder()
            .placeholder_text(strings.get("openvpn-password"))
            .show_peek_icon(true)
            .hexpand(true)
            .build();
        ovpn_details.append(&row(&strings.get("openvpn-password"), &ovpn_pass));
        let ovpn_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let openvpn_save = button(&strings, "openvpn-save");
        openvpn_save.add_css_class("suggested-action");
        let openvpn_bulk_import = gtk::Button::with_label("Toplu İçe Aktar (.ovpn / .zip)");
        let openvpn_remove = button(&strings, "openvpn-remove");
        openvpn_remove.set_sensitive(false);
        ovpn_actions.append(&openvpn_save);
        ovpn_actions.append(&openvpn_bulk_import);
        ovpn_actions.append(&openvpn_remove);
        ovpn_details.append(&ovpn_actions);
        let ovpn_security = label(&strings.get("openvpn-security"));
        ovpn_security.add_css_class("dim-label");
        ovpn_details.append(&ovpn_security);
        let ovpn_list_heading = label("Kayıtlı OpenVPN Profilleri");
        ovpn_list_heading.add_css_class("title-3");
        ovpn_details.append(&ovpn_list_heading);
        let openvpn_list = list();
        ovpn_details.append(&openvpn_list);
        openvpn_page.append(&ovpn_details);
        vpn_stack.add_titled(&openvpn_page, Some("openvpn"), "OpenVPN");
        let singbox_page = gtk::Box::new(gtk::Orientation::Vertical, 12);
        singbox_page.set_margin_top(8);
        let singbox_check = gtk::CheckButton::with_label(
            "3. Nesil Protokolü Etkinleştir (VLESS / Shadowsocks / Hysteria2 / Trojan)",
        );
        singbox_check.set_active(preferences.singbox_enabled);
        singbox_page.append(&singbox_check);
        let singbox_details = gtk::Box::new(gtk::Orientation::Vertical, 10);
        singbox_details.append(&label(
            "Paylaşım bağlantısını (vless://, ss://, hy2:// veya trojan://) yapıştırın. Sistemde 'sing-box' kurulu olduğunda yerel karma proxy (SOCKS5 + HTTP) veya Sistem Geneli TUN olarak başlatılır.",
        ));
        let singbox_tun_check = gtk::CheckButton::with_label(
            "Sistem Geneli TUN Modu (Proxy ayarı gerektirmeden tüm sistem trafiğini 3. Nesil tünelden geçir)",
        );
        singbox_tun_check.set_active(preferences.profile.singbox_tun);
        singbox_details.append(&singbox_tun_check);
        let singbox_uri_entry = gtk::Entry::builder()
            .placeholder_text("vless://uuid@sunucu:443?security=reality&sni=...")
            .text(&preferences.profile.singbox_uri)
            .hexpand(true)
            .build();
        let singbox_save_btn = gtk::Button::with_label("Profile Kaydet");
        let singbox_uri_row = row("Bağlantı URI", &singbox_uri_entry);
        singbox_uri_row.append(&singbox_save_btn);
        singbox_details.append(&singbox_uri_row);

        let singbox_sub_entry = gtk::Entry::builder()
            .placeholder_text("https://... abonelik linki (Subscription URL)")
            .text(&preferences.singbox_subscription_url)
            .hexpand(true)
            .build();
        let singbox_sub_fetch = gtk::Button::with_label("Aboneliği Çek");
        let singbox_ping_all = gtk::Button::with_label("En Hızlısını Seç");
        let singbox_sub_row = row("Abonelik URL", &singbox_sub_entry);
        singbox_sub_row.append(&singbox_sub_fetch);
        singbox_sub_row.append(&singbox_ping_all);
        singbox_details.append(&singbox_sub_row);

        let singbox_list_heading = label("Kayıtlı 3. Nesil Profilleri");
        singbox_list_heading.add_css_class("title-3");
        singbox_details.append(&singbox_list_heading);
        let singbox_list = list();
        singbox_details.append(&singbox_list);
        singbox_page.append(&singbox_details);
        vpn_stack.add_titled(&singbox_page, Some("singbox"), "3. Nesil (VLESS/SS)");
        if preferences.profile.openvpn && !preferences.profile.wireguard {
            vpn_stack.set_visible_child_name("openvpn");
        }

        let dns = page_titled(
            &stack,
            "dns",
            "DNS & AdBlock",
            "Şifreli DNS (DoH/DoT) ile sorgularınızı koruyun, reklam ve takipçileri engelleyin.",
        );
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
            "Özel DoH / DoT (NextDNS, ControlD…)",
        ]);
        provider.set_selected(preferences.profile.dns_provider as u32);
        dns.append(&row(&strings.get("dns-mode"), &dns_choice));
        let dns_details = gtk::Box::new(gtk::Orientation::Vertical, 12);
        dns_details.append(&row(&strings.get("provider"), &provider));
        let custom_dns_entry = gtk::Entry::builder()
            .placeholder_text("https://dns.nextdns.io/xxxx veya xxxx.dns.nextdns.io")
            .text(&preferences.profile.custom_dns)
            .hexpand(true)
            .build();
        let custom_dns_row = row("Özel DNS adresi", &custom_dns_entry);
        custom_dns_row.set_visible(preferences.profile.dns_provider == DnsProvider::Custom);
        dns_details.append(&custom_dns_row);
        let dns_adblock_check =
            gtk::CheckButton::with_label("Reklam ve Takipçi Engelleyici (Yerel DNS AdBlock)");
        dns_adblock_check.set_active(preferences.profile.dns_adblock);
        dns_details.append(&dns_adblock_check);
        let (adblock_expander, adblock_box) =
            collapsible_section("AdBlock Kategorileri & İstisna / Engel Listeleri", false);
        let cat_box = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let cat_ads = gtk::CheckButton::with_label("Reklamlar");
        cat_ads.set_active(preferences.profile.dns_categories.ads);
        let cat_trackers = gtk::CheckButton::with_label("İzleyiciler");
        cat_trackers.set_active(preferences.profile.dns_categories.trackers);
        let cat_malware = gtk::CheckButton::with_label("Zararlı");
        cat_malware.set_active(preferences.profile.dns_categories.malware);
        let cat_social = gtk::CheckButton::with_label("Sosyal Medya");
        cat_social.set_active(preferences.profile.dns_categories.social);
        cat_box.append(&cat_ads);
        cat_box.append(&cat_trackers);
        cat_box.append(&cat_malware);
        cat_box.append(&cat_social);
        adblock_box.append(&cat_box);
        let adblock_wl_entry = gtk::Entry::builder()
            .placeholder_text("Engellenmeyecek alan adı (ör. ads.example.com)")
            .hexpand(true)
            .build();
        let adblock_wl_add = button(&strings, "add");
        let wl_row = row("AdBlock istisnası (Whitelist)", &adblock_wl_entry);
        wl_row.append(&adblock_wl_add);
        adblock_box.append(&wl_row);
        let adblock_wl_list = list();
        adblock_box.append(&adblock_wl_list);
        let adblock_bl_entry = gtk::Entry::builder()
            .placeholder_text("Özel engellenecek alan adı (ör. tracker.example.com)")
            .hexpand(true)
            .build();
        let adblock_bl_add = button(&strings, "add");
        let bl_row = row("Özel engel (Blacklist)", &adblock_bl_entry);
        bl_row.append(&adblock_bl_add);
        adblock_box.append(&bl_row);
        let adblock_bl_list = list();
        adblock_box.append(&adblock_bl_list);
        let adblock_url_entry = gtk::Entry::builder()
            .placeholder_text("https://small.oisd.nl/domainswild2 veya hosts URL")
            .hexpand(true)
            .build();
        let adblock_url_add = button(&strings, "add");
        let adblock_url_row = row("Harici AdBlock liste URL'si", &adblock_url_entry);
        adblock_url_row.append(&adblock_url_add);
        adblock_box.append(&adblock_url_row);
        let adblock_preset_urls = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let adblock_oisd_btn = gtk::Button::with_label("+ OISD Small");
        let adblock_oisd_big_btn = gtk::Button::with_label("+ OISD Big");
        let adblock_sb_btn = gtk::Button::with_label("+ StevenBlack");
        adblock_preset_urls.append(&adblock_oisd_btn);
        adblock_preset_urls.append(&adblock_oisd_big_btn);
        adblock_preset_urls.append(&adblock_sb_btn);
        adblock_box.append(&adblock_preset_urls);
        let adblock_preset_urls2 = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let adblock_hagezi_light_btn = gtk::Button::with_label("+ HaGeZi Light");
        let adblock_hagezi_pro_btn = gtk::Button::with_label("+ HaGeZi Pro");
        let adblock_adguard_btn = gtk::Button::with_label("+ AdGuard DNS");
        let adblock_tr_btn = gtk::Button::with_label("+ Türk Filtresi");
        adblock_preset_urls2.append(&adblock_hagezi_light_btn);
        adblock_preset_urls2.append(&adblock_hagezi_pro_btn);
        adblock_preset_urls2.append(&adblock_adguard_btn);
        adblock_preset_urls2.append(&adblock_tr_btn);
        adblock_box.append(&adblock_preset_urls2);
        let adblock_url_list = list();
        adblock_box.append(&adblock_url_list);
        dns_details.append(&adblock_expander);
        let (qlog_exp, qlog_box) = collapsible_section("Canlı DNS Sorgu Günlüğü", false);
        let qlog_refresh = gtk::Button::with_label("Sorguları Yenile");
        qlog_refresh.set_halign(gtk::Align::Start);
        qlog_box.append(&qlog_refresh);
        let dns_query_list = list();
        qlog_box.append(&dns_query_list);
        dns_details.append(&qlog_exp);
        let (custom_rec_exp, custom_rec_box) =
            collapsible_section("Özel Yerel DNS Kayıtları (Hosts Yönlendirme)", false);
        let custom_rec_dom = gtk::Entry::builder()
            .placeholder_text("Alan adı (ör. sunucum.local)")
            .hexpand(true)
            .build();
        let custom_rec_ip = gtk::Entry::builder()
            .placeholder_text("IP adresi (ör. 192.168.1.50)")
            .hexpand(true)
            .build();
        let custom_rec_add = button(&strings, "add");
        let custom_rec_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        custom_rec_row.append(&custom_rec_dom);
        custom_rec_row.append(&custom_rec_ip);
        custom_rec_row.append(&custom_rec_add);
        custom_rec_box.append(&custom_rec_row);
        let custom_dns_records_list = list();
        custom_rec_box.append(&custom_dns_records_list);
        dns_details.append(&custom_rec_exp);
        dns.append(&dns_details);

        let leak_button = gtk::Button::with_label("DNS & IPv6 Sızıntı Testi");
        let leak_result = label("");
        leak_result.add_css_class("dim-label");
        leak_result.set_visible(false);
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
        let dns_bench_btn = gtk::Button::with_label("En Hızlı DNS'i Bul");
        let restore = button(&strings, "restore-dns");
        restore.set_sensitive(false);
        dns_actions.append(&dns_apply);
        dns_actions.append(&restore);
        dns_actions.append(&dns_bench_btn);
        dns_actions.append(&leak_button);
        dns.append(&dns_actions);
        dns.append(&leak_result);

        let automation = page_titled(
            &stack,
            "automation",
            "Otomasyon",
            "Wi-Fi ağına, açık oyun/uygulamalara veya saate göre Spodpi'nin otomatik davranmasını sağlayın.",
        );
        let timer_choice = gtk::DropDown::from_strings(&[
            "Kapalı",
            "15 dakika sonra durdur",
            "30 dakika sonra durdur",
            "1 saat sonra durdur",
            "2 saat sonra durdur",
        ]);
        automation.append(&row("Otomatik kapatma zamanlayıcısı", &timer_choice));
        let auto_reconnect_check =
            gtk::CheckButton::with_label("Bağlantı koptuğunda otomatik yeniden bağlan (Watchdog)");
        auto_reconnect_check.set_active(preferences.profile.auto_reconnect);
        automation.append(&auto_reconnect_check);

        let (wifi_exp, wifi_box) = collapsible_section("Wi-Fi (SSID) Kuralları", false);
        let wifi_ssid_entry = gtk::Entry::builder()
            .placeholder_text("Wi-Fi adı (SSID)")
            .hexpand(true)
            .build();
        let wifi_action_choice = gtk::DropDown::from_strings(&[
            "DPI Aşımı",
            "VPN (Aktif profil)",
            "VPN + Kill Switch",
            "Sadece Şifreli DNS",
            "Bağlantıyı Durdur",
        ]);
        let wifi_add_btn = button(&strings, "add");
        let wifi_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        wifi_row.append(&wifi_ssid_entry);
        wifi_row.append(&wifi_action_choice);
        wifi_row.append(&wifi_add_btn);
        wifi_box.append(&wifi_row);
        let wifi_rules_list = list();
        wifi_box.append(&wifi_rules_list);
        automation.append(&wifi_exp);

        let (proc_exp, proc_box) =
            collapsible_section("Uygulama / Oyun Algılama (Otomatik Mod Geçişi)", false);
        let proc_hint = label(
            "Belirttiğiniz bir uygulama/oyun (ör. cs2, steam, discord) açıldığında Spodpi otomatik seçili moda geçer, kapandığında önceki moda döner.",
        );
        proc_hint.add_css_class("dim-label");
        proc_box.append(&proc_hint);
        let proc_name_entry = gtk::Entry::builder()
            .placeholder_text("Süreç adı (ör. steam, cs2, discord)")
            .hexpand(true)
            .build();
        let proc_action_choice = gtk::DropDown::from_strings(&[
            "DPI Aşımı",
            "Hibrit",
            "VPN (Aktif profil)",
            "Sadece DNS",
        ]);
        let proc_add_btn = button(&strings, "add");
        let proc_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        proc_row.append(&proc_name_entry);
        proc_row.append(&proc_action_choice);
        proc_row.append(&proc_add_btn);
        proc_box.append(&proc_row);
        let process_rules_list = list();
        proc_box.append(&process_rules_list);
        automation.append(&proc_exp);

        let (schedule_exp, schedule_box) =
            collapsible_section("Saatlik Zamanlayıcı (SS:DD)", false);
        let sched_hint = label(
            "Belirttiğiniz saatte (SS:DD) Spodpi otomatik olarak seçilen moda geçer veya bağlantıyı durdurur.",
        );
        sched_hint.add_css_class("dim-label");
        schedule_box.append(&sched_hint);
        let sched_time_entry = gtk::Entry::builder()
            .placeholder_text("Saat (ör. 23:00)")
            .max_length(5)
            .width_chars(7)
            .build();
        let sched_action_choice = gtk::DropDown::from_strings(&[
            "DPI Aşımı",
            "Hibrit",
            "VPN (Aktif profil)",
            "Sadece DNS",
            "Bağlantıyı Durdur",
        ]);
        let sched_add_btn = button(&strings, "add");
        let sched_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        sched_row.append(&sched_time_entry);
        sched_row.append(&sched_action_choice);
        sched_row.append(&sched_add_btn);
        schedule_box.append(&sched_row);
        let schedule_rules_list = list();
        schedule_box.append(&schedule_rules_list);
        automation.append(&schedule_exp);

        let log_page = page_titled(
            &stack,
            "logs",
            "Günlükler",
            "Servis olaylarını inceleyin, filtreleyin veya sorun bildirmek için dışa aktarın.",
        );
        let log_search_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let log_search = gtk::SearchEntry::builder()
            .placeholder_text("Günlüklerde ara…")
            .hexpand(true)
            .build();
        let log_filter = gtk::DropDown::from_strings(&["Tümü", "Hatalar", "Bağlantı"]);
        log_search_row.append(&log_search);
        log_search_row.append(&log_filter);
        log_page.append(&log_search_row);
        let log_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let refresh = button(&strings, "refresh");
        let export_diag = gtk::Button::with_label("Tanılama Raporunu Kopyala");
        let log_export = gtk::Button::with_label("Dışa Aktar (.log)");
        log_actions.append(&refresh);
        log_actions.append(&export_diag);
        log_actions.append(&log_export);
        log_page.append(&log_actions);
        let logs = label("");
        logs.set_selectable(true);
        logs.add_css_class("monospace");
        log_page.append(&logs);

        let settings = page_titled(
            &stack,
            "settings",
            "Ayarlar",
            "Görünüm, bildirimler, başlangıç davranışı, ön ayarlar ve gelişmiş sistem araçları.",
        );
        let theme = dropdown(
            &strings,
            &["theme-system", "theme-light", "theme-dark"],
            preferences.theme as u32,
        );
        settings.append(&row(&strings.get("theme"), &theme));
        let desktop_notif_check = gtk::CheckButton::with_label(
            "Masaüstü bildirimleri (bağlantı kopması, yeniden bağlanma ve otomasyon kuralları)",
        );
        desktop_notif_check.set_active(preferences.desktop_notifications);
        settings.append(&desktop_notif_check);
        let autostart = gtk::CheckButton::with_label(&strings.get("autostart"));
        autostart.set_sensitive(false);
        settings.append(&autostart);
        let autostart_hint = label(&strings.get("autostart-detail"));
        autostart_hint.add_css_class("dim-label");
        settings.append(&autostart_hint);
        let autostart_save = button(&strings, "save-autostart");
        autostart_save.set_sensitive(false);
        autostart_save.set_halign(gtk::Align::Start);
        settings.append(&autostart_save);

        let (presets_exp, presets_box) = collapsible_section("Hızlı Ön Ayarlar (Presets)", false);
        let quick_presets = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let preset_gaming = gtk::Button::with_label("Oyun & Discord");
        let preset_privacy = gtk::Button::with_label("Tam Gizlilik (VPN)");
        let preset_dns = gtk::Button::with_label("Sadece Şifreli DNS");
        quick_presets.append(&preset_gaming);
        quick_presets.append(&preset_privacy);
        quick_presets.append(&preset_dns);
        presets_box.append(&quick_presets);
        let preset_name_entry = gtk::Entry::builder()
            .placeholder_text("Yeni ön ayar adı (ör. Ev, Ofis)")
            .hexpand(true)
            .build();
        let preset_save_btn = gtk::Button::with_label("Mevcut Ayarları Kaydet");
        let preset_row = row("Ön ayar kaydet", &preset_name_entry);
        preset_row.append(&preset_save_btn);
        presets_box.append(&preset_row);
        let presets_list = list();
        presets_box.append(&presets_list);
        settings.append(&presets_exp);

        let (backup_exp, backup_box) = collapsible_section("Yedekleme ve Geri Yükleme", false);
        let backup_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let backup_export = gtk::Button::with_label("Ayarları Yedekle (.toml)");
        let backup_export_enc = gtk::Button::with_label("Şifreli Yedekle (.spodpi-enc)");
        let backup_import = gtk::Button::with_label("Yedekten Geri Yükle");
        backup_actions.append(&backup_export);
        backup_actions.append(&backup_export_enc);
        backup_actions.append(&backup_import);
        backup_box.append(&backup_actions);
        settings.append(&backup_exp);

        let (proxy_exp, proxy_box) =
            collapsible_section("Gelişmiş Ağ, Proxy ve Masaüstü Araçları", false);
        let cgroup_check = gtk::CheckButton::with_label(
            "Uygulama Bazlı VPN Yönlendirme (Cgroup2 ile başlatılan uygulamaları VPN'den geçir)",
        );
        cgroup_check.set_active(preferences.profile.cgroup_tunnel);
        proxy_box.append(&cgroup_check);
        let lan_proxy_check = gtk::CheckButton::with_label(
            "Yerel Ağda Proxy Paylaşımı (Ev ağındaki telefon/TV cihazlara proxy aç)",
        );
        lan_proxy_check.set_active(preferences.profile.lan_proxy);
        proxy_box.append(&lan_proxy_check);
        let http_proxy_check = gtk::CheckButton::with_label(
            "Yerel HTTP Proxy Köprüsü (SOCKS5 yerine HTTP_PROXY kullanan araçlar için)",
        );
        http_proxy_check.set_active(preferences.profile.http_proxy);
        proxy_box.append(&http_proxy_check);
        let proxy_tools_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let lan_qr_btn = gtk::Button::with_label("LAN Proxy / PAC QR Kodu Göster");
        let waybar_btn = gtk::Button::with_label("Waybar Modül Kodu Kopyala");
        proxy_tools_row.append(&lan_qr_btn);
        proxy_tools_row.append(&waybar_btn);
        proxy_box.append(&proxy_tools_row);
        settings.append(&proxy_exp);

        let (maint_exp, maint_box) = collapsible_section("Sıfırlama ve Servis Onarımı", false);
        let reset_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let reset_profiles_btn = gtk::Button::with_label("Profilleri Varsayılan Ayara Çevir");
        let reset_app_btn = gtk::Button::with_label("Uygulamayı Varsayılan Ayarlara Çevir");
        reset_app_btn.add_css_class("destructive-action");
        reset_actions.append(&reset_profiles_btn);
        reset_actions.append(&reset_app_btn);
        maint_box.append(&reset_actions);
        let repair_sep = gtk::Separator::new(gtk::Orientation::Horizontal);
        repair_sep.set_margin_top(6);
        repair_sep.set_margin_bottom(2);
        maint_box.append(&repair_sep);
        let repair_detail = label(&strings.get("repair-detail"));
        repair_detail.add_css_class("dim-label");
        maint_box.append(&repair_detail);
        let repair_button = button(&strings, "repair-app");
        repair_button.set_halign(gtk::Align::Start);
        maint_box.append(&repair_button);
        let repair_status = label("");
        repair_status.set_selectable(true);
        repair_status.add_css_class("monospace");
        repair_status.set_visible(false);
        maint_box.append(&repair_status);
        settings.append(&maint_exp);
        set_theme(preferences.theme);
        sync_window_theme(&window);
        let style_manager = adw::StyleManager::default();
        let win_weak = window.downgrade();
        style_manager.connect_dark_notify(move |_| {
            if let Some(window) = win_weak.upgrade() {
                sync_window_theme(&window);
            }
        });

        let (tray_state, _) = tokio::sync::watch::channel(tray::TrayState::default());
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
            last_rendered_mode: Cell::new(None),
            wordmark_picture,
            wordmark_base,
            ready: Cell::new(false),
            polling: Cell::new(false),
            acting: Cell::new(false),
            strategy_pending: Cell::new(false),
            tray_available: Cell::new(false),
            tray_task: RefCell::new(None),
            tray_state,
            filling_catalog: Cell::new(false),
            filling_methods: Cell::new(false),
            filling_vpn: Cell::new(false),
            syncing_widgets: Cell::new(false),
            save_gen: Rc::new(Cell::new(0)),
            save_pending: Rc::new(Cell::new(false)),
            save_io_lock: Arc::new(Mutex::new(())),
            last_prefs_mtime: Rc::new(Cell::new(initial_mtime)),
            process_scan_running: Cell::new(false),
            cgroup_sync_running: Cell::new(false),
            direct_vpn_pid_counts: RefCell::new(Vec::new()),
            direct_vpn_was_active: Cell::new(false),
            singbox_ping_cancel: RefCell::new(None),
            discovered_apps: Rc::clone(&discovered_apps),
            service_app_picker: service_app_picker.clone(),
            service_app_direct_vpn: service_app_direct_vpn.clone(),
            service_app_add: service_app_add.clone(),
            hybrid_app_picker: hybrid_app_picker.clone(),
            hybrid_app_direct_vpn: hybrid_app_direct_vpn.clone(),
            hybrid_app_add: hybrid_app_add.clone(),
            app_picker: app_picker.clone(),
            app_picker_add: app_picker_add.clone(),
            vpn_failover_check: vpn_failover_check.clone(),
            vpn_bypass_exp: vpn_bypass_exp.clone(),
            cat_ads: cat_ads.clone(),
            cat_trackers: cat_trackers.clone(),
            cat_malware: cat_malware.clone(),
            cat_social: cat_social.clone(),
            theme_choice: theme.clone(),
            desktop_notif_check: desktop_notif_check.clone(),
            cgroup_check: cgroup_check.clone(),
            lan_proxy_check: lan_proxy_check.clone(),
            http_proxy_check: http_proxy_check.clone(),
            singbox_sub_entry: singbox_sub_entry.clone(),
            toast,
            mode_island: mode_island.clone(),
            mode_stack: mode_stack.clone(),
            mode_prev_btn: mode_prev_btn.clone(),
            mode_next_btn: mode_next_btn.clone(),
            state_label,
            status_detail,
            status_error,
            socks_button,
            probe_button,
            quick_repair_button,
            probe_result,
            probing: Cell::new(false),
            last_traffic: Cell::new(None),
            glow_layer,
            local_error: Cell::new(false),
            location_value,
            uptime_value,
            ping_button,
            pinging: Cell::new(false),
            dirty_banner,
            auto_disconnect_at: Cell::new(None),
            last_ssid: RefCell::new(None),
            ip_button,
            window_lifecycle,
            toggle,
            toggle_thumb,
            split_switch,
            split_body,
            split_notice,
            split_apply,
            apps_section: apps,
            service_list,
            split_direct_apps_list,
            domain_list,
            hybrid_direct_apps_list,
            hybrid_vpn_list,
            apps_list,
            strategy_choice,
            dpi_method_choice,
            custom_dpi_entry: custom_dpi_entry.clone(),
            quic_choice,
            strategy_apply,
            isp_choice,
            find,
            cancel,
            progress,
            progress_bar,
            wireguard_status,
            wireguard_import,
            wireguard_remove,
            wireguard_qr: wireguard_qr.clone(),
            wireguard_list,
            rendered_wg_profiles: RefCell::new(Vec::new()),
            rendered_wg_locked: Cell::new(false),
            wireguard_check,
            wg_details,
            vpn_common_controls,
            vpn_kill_switch,
            block_ipv6_check: block_ipv6_check.clone(),
            auto_reconnect_check: auto_reconnect_check.clone(),
            openvpn_check,
            ovpn_details,
            singbox_check: singbox_check.clone(),
            singbox_details,
            openvpn_status,
            openvpn_save,
            openvpn_remove,
            openvpn_list,
            rendered_ovpn_profiles: RefCell::new(Vec::new()),
            rendered_ovpn_locked: Cell::new(false),
            restore,
            dns_choice,
            dns_details,
            dns_provider_choice: provider.clone(),
            dns_adblock_check: dns_adblock_check.clone(),
            adblock_cat_box: cat_box,
            adblock_expander,
            adblock_wl_list,
            adblock_bl_list,
            adblock_url_list,
            custom_dns_records_list,
            singbox_uri_entry: singbox_uri_entry.clone(),
            singbox_tun_check: singbox_tun_check.clone(),
            singbox_list,
            vpn_bypass_list,
            vpn_bypass_tr_check: vpn_bypass_tr_check.clone(),
            live_conn_list,
            process_rules_list,
            schedule_rules_list,
            last_process_rule: RefCell::new(None),
            executed_schedule_keys: RefCell::new(BTreeSet::new()),
            pre_process_mode: Cell::new(None),
            pre_process_was_active: Cell::new(false),
            last_notified_active: Cell::new(None),
            dns_query_list,
            leak_button: leak_button.clone(),
            leak_result: leak_result.clone(),
            custom_dns_row: custom_dns_row.clone(),
            custom_dns_entry: custom_dns_entry.clone(),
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
            presets_list,
            wifi_rules_list,
            timer_choice: timer_choice.clone(),
            logs_raw: RefCell::new(Vec::new()),
            log_search: log_search.clone(),
            log_filter: log_filter.clone(),
            logs,
        });
        ui.draw_catalog();
        ui.draw_domains();
        ui.draw_hybrid_domains();
        ui.draw_apps();
        ui.draw_presets();
        ui.draw_adblock_lists();
        ui.draw_custom_dns_records();
        ui.draw_singbox_profiles();
        ui.draw_vpn_bypass_domains();
        ui.draw_wifi_rules();
        ui.draw_process_rules();
        ui.draw_schedule_rules();
        ui.sync_conditional_visibility();
        ui.render_split(&Status::default());
        ui.load_discovered_apps_async();

        // Pencere içi klavye kısayolları: Ctrl+Space bağlan/kes, Alt+Sol/Sağ mod değiştir
        let key_ctrl = gtk::EventControllerKey::new();
        let weak = Rc::downgrade(&ui);
        key_ctrl.connect_key_pressed(move |_, key, _, mods| {
            let Some(ui) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            if ui.focus_is_editable() {
                return glib::Propagation::Proceed;
            }
            if mods.contains(gtk::gdk::ModifierType::CONTROL_MASK) && key == gtk::gdk::Key::space {
                ui.toggle();
                return glib::Propagation::Stop;
            }
            if mods.contains(gtk::gdk::ModifierType::ALT_MASK) {
                if key == gtk::gdk::Key::Left {
                    ui.step_quick_mode(-1);
                    return glib::Propagation::Stop;
                }
                if key == gtk::gdk::Key::Right {
                    ui.step_quick_mode(1);
                    return glib::Propagation::Stop;
                }
            }
            glib::Propagation::Proceed
        });
        ui.window.add_controller(key_ctrl);

        let weak = Rc::downgrade(&ui);
        mode_prev_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.step_quick_mode(-1);
            }
        });
        let weak = Rc::downgrade(&ui);
        mode_next_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.step_quick_mode(1);
            }
        });
        let stack_click = gtk::GestureClick::new();
        let weak = Rc::downgrade(&ui);
        stack_click.connect_pressed(move |_, _, _, _| {
            if let Some(ui) = weak.upgrade() {
                ui.step_quick_mode(1);
            }
        });
        mode_stack.add_controller(stack_click);
        let mode_scroll = gtk::EventControllerScroll::new(
            gtk::EventControllerScrollFlags::VERTICAL | gtk::EventControllerScrollFlags::DISCRETE,
        );
        let weak = Rc::downgrade(&ui);
        mode_scroll.connect_scroll(move |_, _dx, dy| {
            if let Some(ui) = weak.upgrade() {
                if dy > 0.0 {
                    ui.step_quick_mode(1);
                    return glib::Propagation::Stop;
                } else if dy < 0.0 {
                    ui.step_quick_mode(-1);
                    return glib::Propagation::Stop;
                }
            }
            glib::Propagation::Proceed
        });
        mode_island.add_controller(mode_scroll);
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
            if ui.syncing_widgets.get() {
                return;
            }
            let mode = if switch.is_active() {
                TrafficMode::Split
            } else {
                TrafficMode::System
            };
            let previous = ui.preferences.borrow().profile.traffic_mode;
            if previous == mode {
                return;
            }
            if mode == TrafficMode::Split && ui.preferences.borrow().profile.hybrid_vpn {
                let ui_ref = ui.clone();
                ui.prompt_hybrid_vpn_scope(move |choice| {
                    let Some(scope) = choice else {
                        let prev_sync = ui_ref.syncing_widgets.replace(true);
                        ui_ref
                            .split_switch
                            .set_active(previous == TrafficMode::Split);
                        ui_ref.syncing_widgets.set(prev_sync);
                        return;
                    };
                    let prev_prefs = ui_ref.preferences.borrow().clone();
                    ui_ref.preferences.borrow_mut().profile.hybrid_vpn_scope = scope;
                    ui_ref.set_traffic_mode(TrafficMode::Split);
                    ui_ref.update_dns_warning();
                    if ui_ref.status.borrow().active {
                        ui_ref.action(UiAction::SwitchQuickMode(Box::new(prev_prefs)));
                    } else {
                        ui_ref.save();
                    }
                });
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
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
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
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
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
            let has_ovpn = ui.status.borrow().openvpn_profile.is_some();
            {
                let mut prefs = ui.preferences.borrow_mut();
                prefs.wireguard_enabled = active;
                if !active {
                    prefs.profile.wireguard = false;
                    if prefs.profile.hybrid_vpn {
                        if prefs.openvpn_enabled && has_ovpn {
                            prefs.profile.openvpn = true;
                        } else {
                            prefs.profile.hybrid_vpn = false;
                        }
                    }
                }
            }
            ui.save();
            ui.render_mode_badge(&ui.status.borrow());
        });
        let weak = Rc::downgrade(&ui);
        ui.openvpn_check.connect_toggled(move |check| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.filling_vpn.get() {
                return;
            }
            let active = check.is_active();
            let has_wg = ui.status.borrow().wireguard_imported;
            {
                let mut prefs = ui.preferences.borrow_mut();
                prefs.openvpn_enabled = active;
                if !active {
                    prefs.profile.openvpn = false;
                    if prefs.profile.hybrid_vpn {
                        if prefs.wireguard_enabled && has_wg {
                            prefs.profile.wireguard = true;
                        } else {
                            prefs.profile.hybrid_vpn = false;
                        }
                    }
                }
            }
            ui.save();
            ui.render_mode_badge(&ui.status.borrow());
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
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                let dns = match choice.selected() {
                    1 => DnsMode::Doh,
                    2 => DnsMode::Dot,
                    _ => DnsMode::Off,
                };
                {
                    let mut prefs = ui.preferences.borrow_mut();
                    prefs.profile.dns = dns;
                    if dns == DnsMode::Off {
                        prefs.profile.dns_only = false;
                    }
                }
                ui.update_dns_warning();
                ui.save();
                ui.render_mode_badge(&ui.status.borrow());
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.socks_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade()
                && let Some(port) = ui.status.borrow().proxy_port
                && let Some(display) = gtk::gdk::Display::default()
            {
                let addr = format!("socks5h://127.0.0.1:{port}");
                display.clipboard().set_text(&addr);
                ui.notify(&format!("SOCKS5 adresi kopyalandı: {addr}"));
            }
        });
        let key_controller = gtk::EventControllerKey::new();
        let weak = Rc::downgrade(&ui);
        let stack_for_keys = stack.clone();
        key_controller.connect_key_pressed(move |_, key, _, modifier| {
            if !modifier.contains(gtk::gdk::ModifierType::CONTROL_MASK) {
                return glib::Propagation::Proceed;
            }
            let Some(ui) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            if ui.focus_is_editable() && !matches!(key, gtk::gdk::Key::q | gtk::gdk::Key::Q) {
                return glib::Propagation::Proceed;
            }
            match key {
                gtk::gdk::Key::q | gtk::gdk::Key::Q => {
                    if let Some(app) = ui.window.application() {
                        app.quit();
                    }
                    glib::Propagation::Stop
                }
                gtk::gdk::Key::Return | gtk::gdk::Key::KP_Enter => {
                    ui.toggle();
                    glib::Propagation::Stop
                }
                gtk::gdk::Key::r | gtk::gdk::Key::R => {
                    ui.refresh_logs();
                    ui.notify("Günlükler yenilendi.");
                    glib::Propagation::Stop
                }
                gtk::gdk::Key::comma => {
                    stack_for_keys.set_visible_child_name("settings");
                    glib::Propagation::Stop
                }
                _ => glib::Propagation::Proceed,
            }
        });
        ui.window.add_controller(key_controller);

        let revealer_for_mini = sidebar_revealer.clone();
        let sidebar_btn_for_mini = sidebar_toggle.clone();
        let stack_for_mini = stack.clone();
        let win_for_mini = ui.window.clone();
        mini_toggle.connect_toggled(move |btn| {
            let compact = btn.is_active();
            revealer_for_mini.set_reveal_child(!compact);
            sidebar_btn_for_mini.set_active(!compact);
            if compact {
                stack_for_mini.set_visible_child_name("status");
                win_for_mini.set_size_request(420, 500);
                win_for_mini.set_default_size(440, 540);
            } else {
                win_for_mini.set_size_request(560, 580);
                win_for_mini.set_default_size(960, 680);
            }
        });
        let weak = Rc::downgrade(&ui);
        dirty_apply_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.dirty_banner.set_reveal_child(false);
                ui.action(UiAction::Start);
            }
        });
        let weak = Rc::downgrade(&ui);
        let hybrid_entry_ref = hybrid_input.clone();
        hybrid_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            match hybrid_entry_ref.text().trim().parse::<Domain>() {
                Ok(domain) => {
                    ui.preferences
                        .borrow_mut()
                        .profile
                        .hybrid_vpn_domains
                        .insert(domain);
                    hybrid_entry_ref.set_text("");
                    ui.save();
                    ui.draw_hybrid_domains();
                    let st = ui.status.borrow();
                    ui.render_mode_badge(&st);
                    if st.active && st.hybrid_vpn_active {
                        ui.dirty_banner.set_reveal_child(true);
                        drop(st);
                        ui.notify(
                            "Hibrit alan adı eklendi. Etkin bağlantıda devreye almak için üstteki 'Şimdi Uygula' düğmesine basın.",
                        );
                    }
                }
                Err(error) => ui.notify(&error.to_string()),
            }
        });
        {
            let btn = hybrid_add.clone();
            hybrid_input.connect_activate(move |_| btn.emit_clicked());
        }
        let weak = Rc::downgrade(&ui);
        cgroup_check.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.cgroup_tunnel = c.is_active();
                ui.save();
                ui.render_mode_badge(&ui.status.borrow());
            }
        });
        let weak = Rc::downgrade(&ui);
        lan_proxy_check.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.lan_proxy = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        http_proxy_check.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.http_proxy = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        mtu_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.run_mtu_discovery();
            }
        });
        let weak = Rc::downgrade(&ui);
        speedtest_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                let ip = ui.public_ip.borrow().clone();
                let loc = {
                    let t = ui.location_value.text().to_string();
                    (!t.is_empty() && !t.contains("alınıyor")).then_some(t)
                };
                crate::speedtest_ui::show_speedtest_window(&ui.window, ui.runtime.clone(), ip, loc);
            }
        });
        let weak = Rc::downgrade(&ui);
        privacy_audit_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.show_privacy_audit();
            }
        });
        let weak = Rc::downgrade(&ui);
        autopilot_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.run_autopilot();
            }
        });
        let weak = Rc::downgrade(&ui);
        dns_bench_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.run_dns_benchmark();
            }
        });
        for (btn, url, title) in [
            (
                adblock_oisd_big_btn,
                "https://big.oisd.nl/domainswild2",
                "OISD Big",
            ),
            (
                adblock_hagezi_light_btn,
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/light.txt",
                "HaGeZi Multi Light",
            ),
            (
                adblock_hagezi_pro_btn,
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.txt",
                "HaGeZi Multi Pro",
            ),
            (
                adblock_adguard_btn,
                "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
                "AdGuard DNS Filter",
            ),
            (
                adblock_tr_btn,
                "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_13_Turkish/filter.txt",
                "Türk Reklam Filtresi (AdGuard TR)",
            ),
        ] {
            let weak = Rc::downgrade(&ui);
            btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    let url_str = url.to_owned();
                    let mut prefs = ui.preferences.borrow_mut();
                    if !prefs.profile.dns_blocklist_urls.contains(&url_str) {
                        prefs.profile.dns_blocklist_urls.push(url_str);
                        prefs.profile.dns_adblock = true;
                    }
                    drop(prefs);
                    ui.dns_adblock_check.set_active(true);
                    ui.save();
                    ui.draw_adblock_lists();
                    ui.notify(&format!("{title} listesi eklendi."));
                }
            });
        }
        let weak = Rc::downgrade(&ui);
        service_prof_export.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.export_service_profiles();
            }
        });
        let weak = Rc::downgrade(&ui);
        service_prof_import.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.import_service_profiles();
            }
        });
        let weak = Rc::downgrade(&ui);
        vpn_bypass_tr_check.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.vpn_bypass_tr = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        let bypass_entry_ref = vpn_bypass_entry.clone();
        vpn_bypass_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            match bypass_entry_ref.text().trim().parse::<Domain>() {
                Ok(domain) => {
                    ui.preferences
                        .borrow_mut()
                        .profile
                        .vpn_bypass_domains
                        .insert(domain);
                    bypass_entry_ref.set_text("");
                    ui.save();
                    ui.draw_vpn_bypass_domains();
                }
                Err(err) => ui.notify(&err.to_string()),
            }
        });
        {
            let btn = vpn_bypass_add.clone();
            vpn_bypass_entry.connect_activate(move |_| btn.emit_clicked());
        }
        let weak = Rc::downgrade(&ui);
        wireguard_bulk_import.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.bulk_import_vpn(true);
            }
        });
        let weak = Rc::downgrade(&ui);
        openvpn_bulk_import.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.bulk_import_vpn(false);
            }
        });
        let weak = Rc::downgrade(&ui);
        singbox_tun_check.connect_toggled(move |c| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.filling_vpn.get() {
                return;
            }
            {
                let mut prefs = ui.preferences.borrow_mut();
                prefs.profile.singbox_tun = c.is_active();
                if c.is_active() {
                    prefs.profile.http_proxy = false;
                    if prefs.singbox_enabled {
                        prefs.profile.wireguard = false;
                        prefs.profile.openvpn = false;
                        prefs.profile.hybrid_vpn = false;
                        prefs.profile.dns_only = false;
                    }
                }
            }
            ui.save();
            ui.render_mode_badge(&ui.status.borrow());
        });
        let weak = Rc::downgrade(&ui);
        let sched_time_ref = sched_time_entry.clone();
        let sched_act_ref = sched_action_choice.clone();
        sched_add_btn.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let raw = sched_time_ref.text().trim().to_owned();
            if !is_valid_hhmm(&raw) {
                ui.notify("Saat biçimi SS:DD olmalıdır (ör. 23:00 veya 08:30).");
                return;
            }
            let action = match sched_act_ref.selected() {
                1 => "hybrid",
                2 => "vpn",
                3 => "dns_only",
                4 => "off",
                _ => "dpi",
            }
            .to_owned();
            {
                let mut prefs = ui.preferences.borrow_mut();
                prefs.schedule_rules.retain(|r| r.time_hhmm != raw);
                prefs.schedule_rules.push(ScheduleRule {
                    time_hhmm: raw,
                    action,
                });
                prefs
                    .schedule_rules
                    .sort_by(|a, b| a.time_hhmm.cmp(&b.time_hhmm));
            }
            sched_time_ref.set_text("");
            ui.save();
            ui.draw_schedule_rules();
        });
        let weak = Rc::downgrade(&ui);
        vpn_failover_check.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.vpn_failover = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        smart_connect_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.run_smart_connect();
            }
        });
        let weak = Rc::downgrade(&ui);
        wireguard_qr.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.show_wireguard_qr();
            }
        });
        let weak = Rc::downgrade(&ui);
        singbox_check.connect_toggled(move |c| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.filling_vpn.get() {
                return;
            }
            let active = c.is_active();
            {
                let mut prefs = ui.preferences.borrow_mut();
                prefs.singbox_enabled = active;
                if !active {
                    prefs.profile.singbox_enabled = false;
                }
            }
            ui.save();
            ui.render_mode_badge(&ui.status.borrow());
        });
        let weak = Rc::downgrade(&ui);
        live_conn_refresh.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.scan_live_connections();
            }
        });
        let weak = Rc::downgrade(&ui);
        singbox_uri_entry.connect_changed(move |e| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.singbox_uri = e.text().trim().to_owned();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        singbox_save_btn.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let uri = ui.singbox_uri_entry.text().trim().to_owned();
            if uri.is_empty() {
                ui.notify("Önce geçerli bir paylaşım URI'si girin.");
                return;
            }
            let name = extract_uri_label(&uri);
            {
                let mut prefs = ui.preferences.borrow_mut();
                if let Some(existing) = prefs.singbox_profiles.iter_mut().find(|p| p.uri == uri) {
                    existing.name = name.clone();
                } else {
                    prefs.singbox_profiles.push(SingboxProfile {
                        name: name.clone(),
                        uri: uri.clone(),
                    });
                }
                prefs.profile.singbox_uri = uri;
            }
            ui.save();
            ui.draw_singbox_profiles();
            ui.notify(&format!("{name} profili kaydedildi."));
        });
        let weak = Rc::downgrade(&ui);
        singbox_sub_entry.connect_changed(move |e| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().singbox_subscription_url = e.text().trim().to_owned();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        let sub_entry_ref = singbox_sub_entry.clone();
        singbox_sub_fetch.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                let url = sub_entry_ref.text().trim().to_owned();
                ui.fetch_singbox_subscription(url);
            }
        });
        let weak = Rc::downgrade(&ui);
        singbox_ping_all.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.select_fastest_singbox();
            }
        });
        let weak = Rc::downgrade(&ui);
        let adblock_url_entry_ref = adblock_url_entry.clone();
        adblock_url_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let url = adblock_url_entry_ref.text().trim().to_owned();
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                ui.notify("Geçerli bir http:// veya https:// liste URL'si girin.");
                return;
            }
            {
                let mut prefs = ui.preferences.borrow_mut();
                if !prefs.profile.dns_blocklist_urls.contains(&url) {
                    prefs.profile.dns_blocklist_urls.push(url);
                }
            }
            adblock_url_entry_ref.set_text("");
            ui.save();
            ui.draw_adblock_lists();
            ui.draw_custom_dns_records();
        });
        let weak = Rc::downgrade(&ui);
        adblock_oisd_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                let url = "https://small.oisd.nl/domainswild2".to_owned();
                {
                    let mut prefs = ui.preferences.borrow_mut();
                    prefs.profile.dns_adblock = true;
                    if !prefs.profile.dns_blocklist_urls.contains(&url) {
                        prefs.profile.dns_blocklist_urls.push(url);
                    }
                }
                let prev = ui.syncing_widgets.replace(true);
                ui.dns_adblock_check.set_active(true);
                ui.syncing_widgets.set(prev);
                ui.sync_conditional_visibility();
                ui.save();
                ui.draw_adblock_lists();
                ui.draw_custom_dns_records();
                ui.notify("OISD Small listesi eklendi ve AdBlock etkinleştirildi.");
            }
        });
        let weak = Rc::downgrade(&ui);
        adblock_sb_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                let url =
                    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".to_owned();
                {
                    let mut prefs = ui.preferences.borrow_mut();
                    prefs.profile.dns_adblock = true;
                    if !prefs.profile.dns_blocklist_urls.contains(&url) {
                        prefs.profile.dns_blocklist_urls.push(url);
                    }
                }
                let prev = ui.syncing_widgets.replace(true);
                ui.dns_adblock_check.set_active(true);
                ui.syncing_widgets.set(prev);
                ui.sync_conditional_visibility();
                ui.save();
                ui.draw_adblock_lists();
                ui.draw_custom_dns_records();
                ui.notify("StevenBlack Hosts listesi eklendi ve AdBlock etkinleştirildi.");
            }
        });
        let weak = Rc::downgrade(&ui);
        desktop_notif_check.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().desktop_notifications = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        let proc_name_ref = proc_name_entry.clone();
        let proc_action_ref = proc_action_choice.clone();
        proc_add_btn.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let name = proc_name_ref.text().trim().to_ascii_lowercase();
            if name.is_empty() {
                ui.notify("Lütfen bir süreç adı girin (ör. steam, cs2, discord).");
                return;
            }
            let action = match proc_action_ref.selected() {
                1 => "hybrid",
                2 => "vpn",
                3 => "dns_only",
                _ => "dpi",
            }
            .to_owned();
            {
                let mut prefs = ui.preferences.borrow_mut();
                prefs.process_rules.retain(|r| r.process_name != name);
                prefs.process_rules.push(ProcessRule {
                    process_name: name,
                    action,
                });
            }
            proc_name_ref.set_text("");
            ui.save();
            ui.draw_process_rules();
        });
        let weak = Rc::downgrade(&ui);
        cat_ads.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.dns_categories.ads = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        cat_trackers.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.dns_categories.trackers = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        cat_malware.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.dns_categories.malware = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        cat_social.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.dns_categories.social = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        qlog_refresh.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.refresh_dns_query_log();
            }
        });
        let weak = Rc::downgrade(&ui);
        log_search.connect_search_changed(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.render_filtered_logs();
            }
        });
        let weak = Rc::downgrade(&ui);
        log_filter.connect_selected_notify(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.render_filtered_logs();
            }
        });
        let weak = Rc::downgrade(&ui);
        timer_choice.connect_selected_notify(move |choice| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                let mins: Option<u64> = match choice.selected() {
                    1 => Some(15),
                    2 => Some(30),
                    3 => Some(60),
                    4 => Some(120),
                    _ => None,
                };
                ui.auto_disconnect_at
                    .set(mins.map(|m| std::time::Instant::now() + Duration::from_secs(m * 60)));
                if let Some(m) = mins {
                    ui.notify(&format!(
                        "Zamanlayıcı ayarlandı: {m} dakika sonra durdurulacak."
                    ));
                } else {
                    ui.notify("Otomatik kapatma zamanlayıcısı kapatıldı.");
                }
            }
        });
        let weak = Rc::downgrade(&ui);
        waybar_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade()
                && let Some(display) = gtk::gdk::Display::default()
            {
                let snippet = r#""custom/spodpi": {
  "exec": "spodpi status --json | jq -c '{text: (if .active then \"󰒃 Spodpi\" else \"󰒄 Kapalı\" end), class: (if .active then \"active\" else \"inactive\" end)}'",
  "return-type": "json",
  "interval": 3,
  "on-click": "spodpi toggle"
}"#;
                display.clipboard().set_text(snippet);
                ui.notify("Waybar modül kodu panoya kopyalandı!");
            }
        });

        let weak = Rc::downgrade(&ui);
        ui.ping_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.refresh_ping();
            }
        });
        let weak = Rc::downgrade(&ui);
        custom_dpi_entry.connect_changed(move |entry| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.custom_dpi_args =
                    entry.text().trim().to_owned();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        let wl_entry_ref = adblock_wl_entry;
        adblock_wl_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            match wl_entry_ref.text().trim().parse::<Domain>() {
                Ok(domain) => {
                    ui.preferences
                        .borrow_mut()
                        .profile
                        .dns_whitelist
                        .insert(domain);
                    wl_entry_ref.set_text("");
                    ui.save();
                    ui.draw_adblock_lists();
                    ui.draw_custom_dns_records();
                }
                Err(error) => ui.notify(&error.to_string()),
            }
        });
        let weak = Rc::downgrade(&ui);
        let bl_entry_ref = adblock_bl_entry;
        adblock_bl_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            match bl_entry_ref.text().trim().parse::<Domain>() {
                Ok(domain) => {
                    ui.preferences
                        .borrow_mut()
                        .profile
                        .dns_blacklist
                        .insert(domain);
                    bl_entry_ref.set_text("");
                    ui.save();
                    ui.draw_adblock_lists();
                    ui.draw_custom_dns_records();
                }
                Err(error) => ui.notify(&error.to_string()),
            }
        });
        let weak = Rc::downgrade(&ui);
        let wifi_entry_ref = wifi_ssid_entry;
        let wifi_choice_ref = wifi_action_choice;
        wifi_add_btn.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let ssid = wifi_entry_ref.text().trim().to_owned();
            if ssid.is_empty() {
                ui.notify("Lütfen bir Wi-Fi adı (SSID) girin.");
                return;
            }
            let action = match wifi_choice_ref.selected() {
                1 => "vpn",
                2 => "vpn_killswitch",
                3 => "dns_only",
                4 => "off",
                _ => "dpi",
            }
            .to_owned();
            {
                let mut prefs = ui.preferences.borrow_mut();
                if let Some(existing) = prefs.wifi_rules.iter_mut().find(|r| r.ssid == ssid) {
                    existing.action = action;
                } else {
                    prefs.wifi_rules.push(WifiRule {
                        ssid: ssid.clone(),
                        action,
                    });
                }
            }
            wifi_entry_ref.set_text("");
            ui.save();
            ui.draw_wifi_rules();
            ui.notify(&format!("Wi-Fi kuralı kaydedildi: {ssid}"));
        });

        let weak = Rc::downgrade(&ui);
        ui.quick_repair_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.run_repair();
            }
        });
        let weak = Rc::downgrade(&ui);
        dns_adblock_check.connect_toggled(move |check| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.dns_adblock = check.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        leak_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.run_leak_test();
            }
        });
        let weak = Rc::downgrade(&ui);
        reset_profiles_btn.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            ui.confirm_action(
                "Profilleri Varsayılan Ayara Çevir",
                "Tüm özel servis profilleri, alan adı/IP düzenlemeleri, silinen dahili profiller ve kayıtlı profil ön ayarları varsayılan değerlere döndürülecek.",
                "Profilleri Sıfırla",
                |ui| {
                    {
                        let mut prefs = ui.preferences.borrow_mut();
                        let default_profile = spodpi_core::config::Profile::default();
                        prefs.profile.services = default_profile.services;
                        prefs.profile.hidden_services.clear();
                        prefs.profile.service_overrides.clear();
                        prefs.profile.custom_services.clear();
                        prefs.profile.service_ips.clear();
                        prefs.presets.clear();
                    }
                    ui.save();
                    ui.draw_catalog();
                    ui.draw_presets();
                    ui.notify("Profiller varsayılan ayarlara çevrildi.");
                },
            );
        });
        let weak = Rc::downgrade(&ui);
        reset_app_btn.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            ui.confirm_action(
                "Uygulamayı Varsayılan Ayarlara Çevir",
                "Tüm uygulama ayarları, tema, bölünmüş tünelleme profilleri, özel alan adları, Hibrit VPN alanları ve Wi-Fi kuralları fabrika ayarlarına döndürülecek.",
                "Uygulamayı Sıfırla",
                |ui| {
                    let mut defaults = Preferences::default();
                    defaults.normalize_legacy_traffic_mode();
                    let default_theme = defaults.theme;
                    ui.preferences.replace(defaults);
                    set_theme(default_theme);
                    ui.sync_widgets_from_preferences();
                    ui.save();
                    if ui.status.borrow().active {
                        ui.dirty_banner.set_reveal_child(true);
                        ui.notify("Uygulama varsayılan ayarlara çevrildi. Etkin bağlantıya uygulamak için 'Yeniden Uygula'ya basın.");
                    } else {
                        ui.notify("Uygulama varsayılan ayarlara çevrildi.");
                    }
                },
            );
        });

        let weak = Rc::downgrade(&ui);
        backup_export.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            ui.confirm_action(
                "Açık (Şifresiz) Yedekleme Uyarısı",
                "Düz .toml yedek dosyası 3. Nesil (sing-box) bağlantı URI'leri, abonelik bağlantısı ve özel DNS ayarları gibi hassas verileri şifresiz içerir. Dosya 0600 izinleriyle kaydedilecektir; daha güvenli saklama için şifreli yedek (.spodpi-enc) önerilir.",
                "Devam Et ve Kaydet",
                |ui| {
                    let chooser = gtk::FileChooserNative::new(
                        Some("Spodpi Ayarlarını Yedekle (.toml)"),
                        Some(&ui.window),
                        gtk::FileChooserAction::Save,
                        None,
                        None,
                    );
                    chooser.set_current_name("spodpi-yedek.toml");
                    let weak = Rc::downgrade(ui);
                    chooser.connect_response(move |dialog, response| {
                        if response == gtk::ResponseType::Accept
                            && let Some(ui) = weak.upgrade()
                            && let Some(path) = dialog.file().and_then(|f| f.path())
                        {
                            let snapshot = ui.preferences.borrow().clone();
                            ui.work(
                                async move {
                                    tokio::task::spawn_blocking(move || {
                                        let text = toml::to_string_pretty(&snapshot)?;
                                        preferences::write_private_atomic(&path, text.as_bytes())
                                    })
                                    .await??;
                                    Ok(())
                                },
                                |ui, res| match res {
                                    Ok(()) => ui.notify("Ayarlar 0600 izinleriyle yedeklendi."),
                                    Err(error) => ui.notify(&format!("Yedekleme hatası: {error}")),
                                },
                            );
                        }
                        dialog.destroy();
                    });
                    chooser.show();
                },
            );
        });
        let weak = Rc::downgrade(&ui);
        block_ipv6_check.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.block_ipv6_on_vpn = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        auto_reconnect_check.connect_toggled(move |c| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.auto_reconnect = c.is_active();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        let rec_dom_ref = custom_rec_dom;
        let rec_ip_ref = custom_rec_ip;
        custom_rec_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let raw_dom = rec_dom_ref.text().trim().to_owned();
            let raw_ip = rec_ip_ref.text().trim().to_owned();
            let Ok(domain) = raw_dom.parse::<Domain>() else {
                ui.notify("Geçerli bir alan adı girin (ör. sunucum.local).");
                return;
            };
            if raw_ip.parse::<std::net::IpAddr>().is_err() {
                ui.notify("Geçerli bir IPv4 veya IPv6 adresi girin (ör. 192.168.1.50).");
                return;
            }
            ui.preferences
                .borrow_mut()
                .profile
                .custom_dns_records
                .insert(domain, raw_ip);
            rec_dom_ref.set_text("");
            rec_ip_ref.set_text("");
            ui.save();
            ui.draw_custom_dns_records();
        });
        let weak = Rc::downgrade(&ui);
        lan_qr_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.show_lan_proxy_qr();
            }
        });
        let weak = Rc::downgrade(&ui);
        backup_export_enc.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            ui.prompt_password(
                "Şifreli Yedek Parolası",
                "Yedek dosyasını şifrelemek için güçlü bir parola belirleyin:",
                "Şifrele ve Kaydet",
                |ui, password| {
                    let chooser = gtk::FileChooserNative::new(
                        Some("Şifreli Spodpi Yedeğini Kaydet (.spodpi-enc)"),
                        Some(&ui.window),
                        gtk::FileChooserAction::Save,
                        None,
                        None,
                    );
                    chooser.set_current_name("spodpi-yedek.spodpi-enc");
                    let weak = Rc::downgrade(ui);
                    chooser.connect_response(move |dialog, response| {
                        if response == gtk::ResponseType::Accept
                            && let Some(ui) = weak.upgrade()
                            && let Some(path) = dialog.file().and_then(|f| f.path())
                        {
                            let snapshot = ui.preferences.borrow().clone();
                            let pw = password.clone();
                            ui.notify("Şifreli yedek hazırlanıyor…");
                            ui.work(
                                async move {
                                    tokio::task::spawn_blocking(move || {
                                        let text = toml::to_string_pretty(&snapshot)?;
                                        let enc = crate::backup_crypto::encrypt_backup(
                                            text.as_bytes(),
                                            &pw,
                                        )?;
                                        preferences::write_private_atomic(&path, &enc)
                                    })
                                    .await??;
                                    Ok(())
                                },
                                |ui, res| match res {
                                    Ok(()) => {
                                        ui.notify("Şifreli yedek 0600 izinleriyle kaydedildi.")
                                    }
                                    Err(error) => {
                                        ui.notify(&format!("Şifreli yedek hatası: {error}"));
                                    }
                                },
                            );
                        }
                        dialog.destroy();
                    });
                    chooser.show();
                },
            );
        });
        let weak = Rc::downgrade(&ui);
        backup_import.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let chooser = gtk::FileChooserNative::new(
                Some("Yedekten Geri Yükle (.toml veya .spodpi-enc)"),
                Some(&ui.window),
                gtk::FileChooserAction::Open,
                None,
                None,
            );
            let weak = Rc::downgrade(&ui);
            chooser.connect_response(move |dialog, response| {
                if response == gtk::ResponseType::Accept
                    && let Some(ui) = weak.upgrade()
                    && let Some(path) = dialog.file().and_then(|f| f.path())
                {
                    let catalog = ui.catalog.borrow().clone();
                    ui.work(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                preferences::read_bounded_regular_file(
                                    &path,
                                    preferences::MAX_BACKUP_FILE_BYTES,
                                )
                            })
                            .await?
                        },
                        move |ui, result| match result {
                            Ok(raw_bytes)
                                if crate::backup_crypto::is_encrypted_backup(&raw_bytes) =>
                            {
                                let catalog = catalog.clone();
                                ui.prompt_password(
                                    "Şifreli Yedeği Aç",
                                    "Bu yedek dosyası parolayla şifrelenmiş. Geri yüklemek için parolayı girin:",
                                    "Çöz ve Geri Yükle",
                                    move |ui, password| {
                                        let bytes = raw_bytes.clone();
                                        let catalog = catalog.clone();
                                        ui.notify("Şifreli yedek çözülüyor…");
                                        ui.work(
                                            async move {
                                                tokio::task::spawn_blocking(move || {
                                                    let plain = crate::backup_crypto::decrypt_backup(
                                                        &bytes, &password,
                                                    )?;
                                                    let text = String::from_utf8(plain)
                                                        .context("Yedek geçerli UTF-8 metni değil")?;
                                                    Preferences::parse_backup_toml(&text, &catalog)
                                                })
                                                .await?
                                            },
                                            |ui, res| match res {
                                                Ok(loaded) => {
                                                    ui.restore_loaded_preferences(loaded)
                                                }
                                                Err(error) => {
                                                    ui.notify(&format!(
                                                        "Geri yükleme hatası: {error}"
                                                    ));
                                                }
                                            },
                                        );
                                    },
                                );
                            }
                            Ok(raw_bytes) => {
                                let catalog = catalog.clone();
                                ui.work(
                                    async move {
                                        tokio::task::spawn_blocking(move || {
                                            let text = String::from_utf8(raw_bytes)
                                                .context("Yedek geçerli UTF-8 metni değil")?;
                                            Preferences::parse_backup_toml(&text, &catalog)
                                        })
                                        .await?
                                    },
                                    |ui, res| match res {
                                        Ok(loaded) => ui.restore_loaded_preferences(loaded),
                                        Err(error) => {
                                            ui.notify(&format!("Geri yükleme hatası: {error}"));
                                        }
                                    },
                                );
                            }
                            Err(error) => ui.notify(&format!("Dosya okunamadı: {error}")),
                        },
                    );
                }
                dialog.destroy();
            });
            chooser.show();
        });

        let weak = Rc::downgrade(&ui);
        ui.probe_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.run_probe();
            }
        });
        let weak = Rc::downgrade(&ui);
        domain_import.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let chooser = gtk::FileChooserNative::new(
                Some("Alan Adı Listesi İçe Aktar (.txt)"),
                Some(&ui.window),
                gtk::FileChooserAction::Open,
                None,
                None,
            );
            let weak = Rc::downgrade(&ui);
            chooser.connect_response(move |dialog, response| {
                if response == gtk::ResponseType::Accept
                    && let Some(ui) = weak.upgrade()
                    && let Some(path) = dialog.file().and_then(|f| f.path())
                {
                    ui.import_domains_file(&path);
                }
                dialog.destroy();
            });
            chooser.show();
        });
        let weak = Rc::downgrade(&ui);
        domain_export.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let chooser = gtk::FileChooserNative::new(
                Some("Alan Adı Listesini Dışa Aktar (.txt)"),
                Some(&ui.window),
                gtk::FileChooserAction::Save,
                None,
                None,
            );
            chooser.set_current_name("spodpi-alanlar.txt");
            let weak = Rc::downgrade(&ui);
            chooser.connect_response(move |dialog, response| {
                if response == gtk::ResponseType::Accept
                    && let Some(ui) = weak.upgrade()
                    && let Some(path) = dialog.file().and_then(|f| f.path())
                {
                    ui.export_domains_file(&path);
                }
                dialog.destroy();
            });
            chooser.show();
        });
        let weak = Rc::downgrade(&ui);
        let new_service_entry_ref = new_service_entry.clone();
        new_service_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let name = new_service_entry_ref.text().trim().to_owned();
            if name.is_empty() {
                ui.notify("Lütfen yeni profil için bir ad girin.");
                return;
            }
            let lower = name.to_ascii_lowercase();
            let is_builtin = ui.catalog.borrow().services.contains_key(&lower);
            {
                let mut prefs = ui.preferences.borrow_mut();
                if is_builtin && prefs.profile.hidden_services.remove(&lower) {
                    prefs.profile.services.insert(lower.clone());
                    drop(prefs);
                    new_service_entry_ref.set_text("");
                    ui.save();
                    ui.draw_catalog();
                    ui.notify(&format!("{name} dahili profili geri yüklendi."));
                    return;
                }
                if prefs.profile.custom_services.contains_key(&name) {
                    drop(prefs);
                    ui.notify(&format!("{name} adında bir profil zaten var."));
                    return;
                }
                prefs
                    .profile
                    .custom_services
                    .insert(name.clone(), BTreeSet::new());
                prefs.profile.services.insert(name.clone());
            }
            new_service_entry_ref.set_text("");
            ui.save();
            ui.draw_catalog();
            ui.open_service_editor(name.clone(), name, true);
        });
        {
            let btn = new_service_add.clone();
            new_service_entry.connect_activate(move |_| btn.emit_clicked());
        }
        let weak = Rc::downgrade(&ui);
        let discovered_for_service_direct = Rc::clone(&discovered_apps);
        service_app_direct_vpn.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let idx = ui.service_app_picker.selected() as usize;
            let item = discovered_for_service_direct.borrow().get(idx).cloned();
            let Some(item) = item else {
                return;
            };
            ui.add_app_for_direct_vpn(item, "Bölünmüş Tünelleme");
        });
        let weak = Rc::downgrade(&ui);
        let discovered_for_service = Rc::clone(&discovered_apps);
        service_app_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let idx = ui.service_app_picker.selected() as usize;
            let item = discovered_for_service.borrow().get(idx).cloned();
            let Some(item) = item else {
                return;
            };
            ui.add_app_as_service_profile(item);
        });
        let weak = Rc::downgrade(&ui);
        let discovered_for_hybrid_direct = Rc::clone(&discovered_apps);
        hybrid_app_direct_vpn.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let idx = ui.hybrid_app_picker.selected() as usize;
            let item = discovered_for_hybrid_direct.borrow().get(idx).cloned();
            let Some(item) = item else {
                return;
            };
            ui.add_app_for_direct_vpn(item, "Hibrit VPN");
        });
        let weak = Rc::downgrade(&ui);
        let discovered_for_hybrid = Rc::clone(&discovered_apps);
        hybrid_app_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let idx = ui.hybrid_app_picker.selected() as usize;
            let item = discovered_for_hybrid.borrow().get(idx).cloned();
            let Some(item) = item else {
                return;
            };
            ui.add_app_to_hybrid_vpn(item);
        });
        let weak = Rc::downgrade(&ui);
        let discovered_ref = Rc::clone(&discovered_apps);
        app_picker_add.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let idx = ui.app_picker.selected() as usize;
            let item = discovered_ref.borrow().get(idx).cloned();
            let Some(item) = item else {
                return;
            };
            let launch_args = item.launch_args();
            {
                let mut prefs = ui.preferences.borrow_mut();
                if prefs
                    .apps
                    .iter()
                    .any(|a| a.executable == item.executable && a.arguments == launch_args)
                {
                    drop(prefs);
                    ui.notify(&format!("{} zaten listede.", item.name));
                    return;
                }
                prefs.apps.push(App {
                    name: item.name.clone(),
                    executable: item.executable.clone(),
                    arguments: launch_args,
                    selected: true,
                });
            }
            ui.save();
            ui.draw_apps();
            ui.notify(&format!("{} eklendi.", item.name));
        });
        let weak = Rc::downgrade(&ui);
        ui.vpn_kill_switch.connect_toggled(move |check| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.filling_vpn.get() {
                return;
            }
            ui.preferences.borrow_mut().profile.kill_switch = check.is_active();
            ui.save();
        });
        let weak = Rc::downgrade(&ui);
        provider.connect_selected_notify(move |choice| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                let selected = match choice.selected() {
                    1 => DnsProvider::Quad9,
                    2 => DnsProvider::Google,
                    3 => DnsProvider::AdGuard,
                    4 => DnsProvider::Custom,
                    _ => DnsProvider::Cloudflare,
                };
                ui.preferences.borrow_mut().profile.dns_provider = selected;
                ui.custom_dns_row
                    .set_visible(selected == DnsProvider::Custom);
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        custom_dns_entry.connect_changed(move |entry| {
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
                ui.preferences.borrow_mut().profile.custom_dns = entry.text().trim().to_owned();
                ui.save();
            }
        });
        let weak = Rc::downgrade(&ui);
        export_diag.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.copy_diagnostics();
            }
        });
        let weak = Rc::downgrade(&ui);
        log_export.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let chooser = gtk::FileChooserNative::new(
                Some("Günlükleri Dışa Aktar (.log)"),
                Some(&ui.window),
                gtk::FileChooserAction::Save,
                None,
                None,
            );
            chooser.set_current_name("spodpi.log");
            let weak = Rc::downgrade(&ui);
            chooser.connect_response(move |dialog, response| {
                if response == gtk::ResponseType::Accept
                    && let Some(ui) = weak.upgrade()
                    && let Some(path) = dialog.file().and_then(|f| f.path())
                {
                    let text = redact_diagnostics(&ui.logs_raw.borrow().join("\n"));
                    ui.work(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                preferences::write_private_atomic(&path, text.as_bytes())
                            })
                            .await??;
                            Ok(())
                        },
                        |ui, res| match res {
                            Ok(()) => ui.notify("Maskelenmiş günlükler dosyaya kaydedildi."),
                            Err(err) => ui.notify(&format!("Günlük kaydedilemedi: {err}")),
                        },
                    );
                }
                dialog.destroy();
            });
            chooser.show();
        });
        // 5 saniyelik süreç / oyun algılama ve saatlik zamanlayıcı izleyici
        let weak_proc = Rc::downgrade(&ui);
        glib::timeout_add_seconds_local(5, move || {
            let Some(ui) = weak_proc.upgrade() else {
                return glib::ControlFlow::Break;
            };
            ui.poll_process_rules();
            ui.poll_schedule_rules();
            glib::ControlFlow::Continue
        });
        let weak = Rc::downgrade(&ui);
        preset_gaming.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                let mut profile = ui.preferences.borrow().profile.clone();
                profile.traffic_mode = TrafficMode::Split;
                profile.dns_only = false;
                profile.hybrid_vpn = false;
                profile.singbox_enabled = false;
                profile.wireguard = false;
                profile.openvpn = false;
                profile.kill_switch = false;
                profile.http_proxy = false;
                profile.hidden_services.remove("discord");
                profile.hidden_services.remove("roblox");
                profile.services = ["discord".into(), "roblox".into()].into();
                profile.dns = DnsMode::Dot;
                profile.dns_provider = DnsProvider::Cloudflare;
                ui.apply_preset_profile("Oyun & Discord", profile);
            }
        });
        let weak = Rc::downgrade(&ui);
        preset_privacy.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                let status = ui.status.borrow();
                let has_ovpn = status.openvpn_profile.is_some();
                let has_wg = status.wireguard_imported;
                drop(status);
                let chosen = {
                    let prefs = ui.preferences.borrow();
                    select_vpn_provider(
                        prefs.wireguard_enabled,
                        prefs.openvpn_enabled,
                        has_wg,
                        has_ovpn,
                    )
                };
                let Some(provider) = chosen else {
                    ui.notify(
                        "Tam Gizlilik (VPN) ön ayarı için VPN sekmesinden etkinleştirilmiş ve hazır bir WireGuard veya OpenVPN profili gerekir.",
                    );
                    return;
                };
                let mut profile = ui.preferences.borrow().profile.clone();
                profile.traffic_mode = TrafficMode::System;
                profile.dns_only = false;
                profile.hybrid_vpn = false;
                profile.singbox_enabled = false;
                profile.singbox_tun = false;
                profile.openvpn = provider == spodpi_core::config::VpnProvider::OpenVpn;
                profile.wireguard = provider == spodpi_core::config::VpnProvider::WireGuard;
                profile.kill_switch = true;
                profile.block_ipv6_on_vpn = true;
                profile.http_proxy = false;
                profile.dns = DnsMode::Dot;
                profile.dns_provider = DnsProvider::Quad9;
                ui.apply_preset_profile("Tam Gizlilik (VPN)", profile);
            }
        });
        let weak = Rc::downgrade(&ui);
        preset_dns.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                let mut profile = ui.preferences.borrow().profile.clone();
                profile.traffic_mode = TrafficMode::System;
                profile.dns_only = true;
                profile.hybrid_vpn = false;
                profile.singbox_enabled = false;
                profile.wireguard = false;
                profile.openvpn = false;
                profile.kill_switch = false;
                profile.http_proxy = false;
                profile.dns = DnsMode::Dot;
                if profile.dns_provider == DnsProvider::Custom
                    && profile.custom_dns.trim().is_empty()
                {
                    profile.dns_provider = DnsProvider::Quad9;
                }
                ui.apply_preset_profile("Sadece Şifreli DNS", profile);
            }
        });
        let weak = Rc::downgrade(&ui);
        let preset_entry_ref = preset_name_entry;
        preset_save_btn.connect_clicked(move |_| {
            let Some(ui) = weak.upgrade() else { return };
            let name = preset_entry_ref.text().trim().to_owned();
            if name.is_empty() {
                ui.notify("Lütfen ön ayar için bir ad girin.");
                return;
            }
            {
                let mut prefs = ui.preferences.borrow_mut();
                let profile = prefs.profile.clone();
                if let Some(existing) = prefs.presets.iter_mut().find(|p| p.name == name) {
                    existing.profile = profile;
                } else {
                    prefs.presets.push(Preset {
                        name: name.clone(),
                        profile,
                    });
                }
            }
            preset_entry_ref.set_text("");
            ui.save();
            ui.draw_presets();
            ui.notify(&format!("Ön ayar kaydedildi: {name}"));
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
            if let Some(ui) = weak.upgrade()
                && !ui.syncing_widgets.get()
            {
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
        let _updates = updates_ui::init(&ui, &about_btn);
        ui
    }

    fn start(ui: &Rc<Self>, auto: bool) {
        ui.poll();
        ui.refresh_catalog();
        ui.refresh_logs();
        ui.refresh_ping();
        if auto {
            ui.action(UiAction::StartSaved);
        }
        let weak = Rc::downgrade(ui);
        glib::timeout_add_local(Duration::from_secs(15), move || {
            let Some(ui) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            ui.check_wifi_automation();
            glib::ControlFlow::Continue
        });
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
        let weak = Rc::downgrade(ui);
        glib::timeout_add_local(Duration::from_millis(500), move || {
            let Some(ui) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            ui.sync_direct_vpn_cgroups();
            glib::ControlFlow::Continue
        });
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        let tray_rx = ui.tray_state.subscribe();
        ui.tray_task.replace(Some(ui.runtime.spawn(async move {
            if let Err(error) = tray::serve(sender, tray_rx).await {
                tracing::debug!(%error, "Tepsi simgesi kaydedilemedi");
            }
        })));
        if !auto {
            ui.maybe_show_onboarding();
        }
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
                    tray::Event::QuickMode(idx) => {
                        let mode = match idx {
                            1 => QuickMode::DnsOnly,
                            2 => QuickMode::OpenVpn,
                            3 => QuickMode::WireGuard,
                            4 => QuickMode::Hybrid,
                            5 => QuickMode::SingBox,
                            _ => QuickMode::Dpi,
                        };
                        let _ = ui.select_quick_mode(mode);
                    }
                    tray::Event::Quit => {
                        if let Some(app) = ui.window.application() {
                            app.quit();
                        }
                    }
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
                        ui.mode_stack.set_visible_child_name("offline");
                        ui.mode_prev_btn.set_sensitive(false);
                        ui.mode_next_btn.set_sensitive(false);
                        ui.mode_island.remove_css_class("mode-island-active");
                        ui.state_label.set_label(&ui.strings.get("offline"));
                        ui.state_label.remove_css_class("warp-state-on");
                        ui.state_label.add_css_class("warp-state-error");
                        ui.set_error_glow(true);
                        ui.quick_repair_button.set_visible(true);
                        ui.socks_button.set_visible(false);
                        ui.tray_state.send_replace(tray::TrayState {
                            active: false,
                            activating: false,
                            error: true,
                            mode_label: "Çevrimdışı".to_owned(),
                            has_openvpn: false,
                            has_wireguard: false,
                            has_hybrid: false,
                            has_singbox: false,
                        });
                        ui.status_detail.set_label("");
                        ui.status_error.set_label(&error.to_string());
                        ui.status_error.set_visible(true);
                        ui.location_value.set_label("—");
                        ui.uptime_value.set_label("—");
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
                        ui.wireguard_qr.set_sensitive(false);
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

    fn set_error_glow(&self, is_error: bool) {
        if is_error {
            self.glow_layer.add_css_class("spodpi-glow-error");
            self.window.add_css_class("spodpi-window-error");
        } else {
            self.glow_layer.remove_css_class("spodpi-glow-error");
            self.window.remove_css_class("spodpi-window-error");
        }
    }

    fn render_status(self: &Rc<Self>, status: Status) {
        self.quick_repair_button.set_visible(false);
        let prev_active = self.status.borrow().active;
        let prev_error = self.status.borrow().last_error.clone();
        if prev_active
            && !status.active
            && !self.acting.get()
            && let Some(err) = &status.last_error
        {
            self.send_desktop_notification("Spodpi bağlantısı kesildi", err);
        } else if status.last_error != prev_error
            && let Some(err) = &status.last_error
        {
            self.send_desktop_notification("Spodpi uyarısı", err);
        }
        self.maybe_reload_external_preferences();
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
        let can_switch_mode = !status.activating && !self.acting.get() && !status.testing;
        self.mode_prev_btn.set_sensitive(can_switch_mode);
        self.mode_next_btn.set_sensitive(can_switch_mode);
        self.mode_island.set_tooltip_text(Some(
            "Bağlantı türünü oklarla, tıklayarak veya fare tekerleği ile değiştirin",
        ));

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
        } else if status.kill_switch_active {
            self.state_label
                .set_label("Kill Switch Etkin (Bağlantı Kesik)");
            self.state_label.remove_css_class("warp-state-on");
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
            if status.hybrid_vpn_active {
                let vpn_name = if status.openvpn_active {
                    "OpenVPN"
                } else {
                    "WireGuard"
                };
                let scope_note = if self
                    .preferences
                    .borrow()
                    .profile
                    .uses_split_for_hybrid_vpn()
                {
                    "Bölünmüş tünelleme"
                } else {
                    "Hibrit profili"
                };
                details.push(format!("Hibrit · {vpn_name} ({scope_note}) + DPI"));
            } else if status.openvpn_active {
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
                self.socks_button
                    .set_label(&format!("SOCKS5 · 127.0.0.1:{port}"));
                self.socks_button.set_visible(true);
            } else {
                self.socks_button.set_visible(false);
            }
            if let Some(server) = &status.connected_server {
                details.push(format!("Sunucu · {server}"));
            }
            if status.kill_switch_active {
                details.push("Kill Switch · Etkin".to_owned());
            }
            if status.blocked_dns_queries > 0 {
                details.push(format!(
                    "AdBlock · {} engellendi",
                    status.blocked_dns_queries
                ));
            }
            if status.rx_bytes > 0 || status.tx_bytes > 0 {
                let now = std::time::Instant::now();
                let rate = self
                    .last_traffic
                    .get()
                    .and_then(|(prev_t, prev_rx, prev_tx)| {
                        let dt = now.duration_since(prev_t).as_secs_f64();
                        (dt >= 0.25 && status.rx_bytes >= prev_rx && status.tx_bytes >= prev_tx)
                            .then(|| {
                                (
                                    ((status.rx_bytes - prev_rx) as f64 / dt) as u64,
                                    ((status.tx_bytes - prev_tx) as f64 / dt) as u64,
                                )
                            })
                    });
                self.last_traffic
                    .set(Some((now, status.rx_bytes, status.tx_bytes)));
                let total = format_bytes(status.rx_bytes + status.tx_bytes);
                if let Some((rx_s, tx_s)) = rate {
                    details.push(format!(
                        "↓ {}/s · ↑ {}/s · Toplam {total}",
                        format_bytes(rx_s),
                        format_bytes(tx_s)
                    ));
                } else {
                    details.push(format!("Veri · {total}"));
                }
            } else {
                self.last_traffic.set(None);
            }
            if let Some(http_port) = status.http_proxy_port {
                details.push(format!("HTTP Proxy · 127.0.0.1:{http_port}"));
            }
            if status.singbox_active {
                details.push("3. Nesil Tünel (sing-box) · Etkin".to_owned());
            }
            if status.cgroup_active {
                details.push("Cgroup2 Yönlendirme · Etkin".to_owned());
            }
            if let Some(deadline) = self.auto_disconnect_at.get()
                && std::time::Instant::now() >= deadline
            {
                self.auto_disconnect_at.set(None);
                self.send_desktop_notification(
                    "Spodpi Zamanlayıcı",
                    "Süre doldu, bağlantı otomatik durduruluyor.",
                );
                self.action(UiAction::Stop);
            }
            if let Some(since) = status.connected_since_unix {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let elapsed = now.saturating_sub(since);
                let h = elapsed / 3600;
                let m = (elapsed % 3600) / 60;
                let s = elapsed % 60;
                self.uptime_value
                    .set_label(&format!("{h:02}:{m:02}:{s:02}"));
            } else {
                self.uptime_value.set_label("—");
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
            if status.kill_switch_active {
                details.push(
                    "Kill Switch koruması etkin — tünel olmadan dış trafik engelleniyor. Korumayı kaldırmak için Durdur'a basın.".to_owned(),
                );
            } else {
                details.push("Bağlantıyı başlatmak için anahtara dokunun".to_owned());
            }
        }
        self.status_detail.set_label(&details.join("\n"));

        if status.active && status.last_error.is_none() {
            self.local_error.set(false);
        }
        let has_error = status.last_error.is_some() || self.local_error.get();
        self.set_error_glow(has_error);
        if !status.active {
            self.socks_button.set_visible(false);
            self.uptime_value.set_label("—");
            self.dirty_banner.set_reveal_child(false);
        }
        let tray_mode = if status.hybrid_vpn_active {
            "Hibrit"
        } else if status.singbox_active && !status.openvpn_active && !status.wireguard_active {
            "3. Nesil"
        } else if status.openvpn_active {
            "OpenVPN"
        } else if status.wireguard_active {
            "WireGuard"
        } else if status.dns_only_active {
            "Sadece DNS"
        } else {
            "DPI Aşımı"
        };
        let available_core_modes = {
            let prefs = self.preferences.borrow();
            prefs.available_quick_modes(has_wireguard, has_openvpn)
        };
        if let Some(prev_active) = self.last_notified_active.get()
            && prev_active != status.active
            && !status.activating
        {
            if status.active {
                self.send_desktop_notification(
                    "Spodpi Bağlandı",
                    &format!("Aktif mod: {tray_mode}"),
                );
            } else if has_error {
                let err_msg = status
                    .last_error
                    .as_deref()
                    .unwrap_or("Bağlantı beklenmedik şekilde kesildi.");
                self.send_desktop_notification("Spodpi Bağlantı Hatası", err_msg);
            } else {
                self.send_desktop_notification("Spodpi", "Bağlantı sonlandırıldı.");
            }
        }
        if !status.activating {
            self.last_notified_active.set(Some(status.active));
        }
        self.tray_state.send_if_modified(|current| {
            let next = tray::tray_state_from_modes(
                status.active || status.kill_switch_active,
                status.activating,
                has_error || (!status.active && status.kill_switch_active),
                if !status.active && status.kill_switch_active {
                    "Kill Switch (Kesik)".to_owned()
                } else {
                    tray_mode.to_owned()
                },
                &available_core_modes,
            );
            if *current == next {
                false
            } else {
                *current = next;
                true
            }
        });
        if has_error && !status.active && !status.activating {
            self.state_label.add_css_class("warp-state-error");
        } else {
            self.state_label.remove_css_class("warp-state-error");
        }

        if let Some(error) = &status.last_error {
            self.status_error.set_label(error);
            self.status_error.set_visible(true);
        } else {
            self.status_error.set_visible(false);
        }

        self.render_location();

        self.draw_wireguard_profiles(&status);
        self.draw_openvpn_profiles(&status);

        if let Some(selected) = status.wireguard_profiles.iter().find(|p| p.selected) {
            let active_note = if status.wireguard_active {
                " · Bağlı"
            } else {
                ""
            };
            self.wireguard_status.set_label(&format!(
                "Seçili profil: {} ({}){} · Toplam {} profil",
                selected.name,
                selected.server,
                active_note,
                status.wireguard_profiles.len()
            ));
        } else {
            self.wireguard_status
                .set_label(&self.strings.get(if status.wireguard_imported {
                    "wireguard-saved"
                } else {
                    "wireguard-no-import"
                }));
        }
        self.wireguard_import
            .set_sensitive(!status.wireguard_active && !self.acting.get());
        self.wireguard_remove.set_sensitive(
            status.wireguard_imported && !status.wireguard_active && !self.acting.get(),
        );
        self.wireguard_qr
            .set_sensitive(status.wireguard_imported && !self.acting.get());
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
                let count_note = if status.openvpn_profiles.len() > 1 {
                    format!(" · Toplam {} profil", status.openvpn_profiles.len())
                } else {
                    String::new()
                };
                self.openvpn_status.set_label(&format!(
                    "Seçili profil: {name}{auth_note}{active_note}{count_note}"
                ));
            }
            None => self
                .openvpn_status
                .set_label(&self.strings.get("openvpn-none")),
        }
        self.openvpn_save
            .set_sensitive(!status.openvpn_active && !self.acting.get());
        self.openvpn_remove.set_sensitive(
            status.openvpn_profile.is_some() && !status.openvpn_active && !self.acting.get(),
        );

        let can_reapply = status.active && status.can_stop && !status.testing && !self.acting.get();
        self.strategy_apply
            .set_visible(status.active && status.can_stop);
        self.strategy_apply.set_sensitive(can_reapply);
        self.dns_apply.set_visible(status.active && status.can_stop);
        self.dns_apply.set_sensitive(can_reapply);

        let stoppable = status.active || status.kill_switch_active;
        self.toggle
            .set_tooltip_text(Some(&self.strings.get(if stoppable {
                "disable"
            } else {
                "enable"
            })));
        self.toggle.set_sensitive(
            !self.acting.get()
                && (if stoppable {
                    status.can_stop
                } else {
                    status.traffic_mode.is_some()
                })
                && (!status.testing || stoppable),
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
            let frac = if status.candidate_count > 0 {
                (status.tested as f64 / status.candidate_count as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            self.progress_bar.set_fraction(frac);
            self.progress_bar.set_visible(true);
        } else {
            self.progress_bar.set_visible(false);
        }
        if !status.testing && self.strategy_pending.replace(false) {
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
        let normalized = if mode == TrafficMode::Legacy {
            TrafficMode::Split
        } else {
            mode
        };
        self.preferences.borrow_mut().profile.traffic_mode = normalized;
        let prev = self.syncing_widgets.replace(true);
        self.split_switch
            .set_active(normalized == TrafficMode::Split);
        self.syncing_widgets.set(prev);
        self.render_split(&self.status.borrow());
        self.sync_conditional_visibility();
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
            let st = self.status.borrow();
            let action = if st.active || st.kill_switch_active {
                UiAction::Stop
            } else {
                UiAction::Start
            };
            drop(st);
            self.action(action);
        }
    }

    fn focus_is_editable(&self) -> bool {
        use adw::gtk::prelude::RootExt;
        RootExt::focus(&self.window).is_some_and(|w| {
            w.is::<gtk::Text>()
                || w.is::<gtk::TextView>()
                || w.is::<gtk::Entry>()
                || w.is::<gtk::SearchEntry>()
                || w.is::<gtk::PasswordEntry>()
                || w.ancestor(gtk::Text::static_type()).is_some()
                || w.ancestor(gtk::TextView::static_type()).is_some()
        })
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
                    let name = path
                        .file_name()
                        .and_then(|value| value.to_str())
                        .unwrap_or("wireguard.conf")
                        .to_owned();
                    let payload = serde_json::to_string(&WireguardConfigRequest { name, config })?;
                    backend
                        .call::<_, ()>("SaveWireguardProfile", &(payload,))
                        .await?;
                }
                Ok(())
            },
            move |ui, result| {
                ui.acting.set(false);
                match result {
                    Ok(()) => {
                        ui.local_error.set(false);
                        ui.notify(&ui.strings.get(saved_message));
                    }
                    Err(error) => {
                        ui.local_error.set(true);
                        ui.set_error_glow(true);
                        ui.notify(&error.to_string());
                    }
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
        if matches!(action, UiAction::Stop) {
            self.auto_disconnect_at.set(None);
            let prev = self.syncing_widgets.replace(true);
            self.timer_choice.set_selected(0);
            self.syncing_widgets.set(prev);
        }
        self.local_error.set(false);
        self.toggle.set_sensitive(false);
        self.render_split(&self.status.borrow());
        let backend = self.backend.clone();
        let profile = {
            let status = self.status.borrow();
            let has_ovpn = status.openvpn_profile.is_some();
            let has_wg = status.wireguard_imported;
            let prefs = self.preferences.borrow();
            prefs.effective_profile(has_wg, has_ovpn)
        };
        let action_for_result = action.clone();
        self.work(
            async move {
                let proxy = backend;
                let json = serde_json::to_string(&profile)?;
                match action {
                    UiAction::Start
                    | UiAction::ChangeTrafficMode(_)
                    | UiAction::SwitchQuickMode(_) => {
                        if profile.cgroup_tunnel
                            && (profile.wireguard || profile.openvpn || profile.hybrid_vpn)
                        {
                            tokio::task::spawn_blocking(|| {
                                preferences::ensure_user_slice(preferences::CGROUP_APP_SLICE)
                            })
                            .await??;
                        }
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
                    UiAction::SelectWireguard(id) => {
                        proxy
                            .call::<_, ()>("SelectWireguardProfile", &(id,))
                            .await?;
                    }
                    UiAction::RemoveWireguardById(id) => {
                        proxy
                            .call::<_, ()>("RemoveWireguardProfile", &(id,))
                            .await?;
                    }
                    UiAction::RemoveOpenvpn => {
                        proxy.call::<_, ()>("RemoveOpenvpnConfig", &()).await?;
                    }
                    UiAction::SelectOpenvpn(id) => {
                        proxy.call::<_, ()>("SelectOpenvpnProfile", &(id,)).await?;
                    }
                    UiAction::RemoveOpenvpnById(id) => {
                        proxy.call::<_, ()>("RemoveOpenvpnProfile", &(id,)).await?;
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
                    match action_for_result {
                        UiAction::ChangeTrafficMode(previous) => {
                            ui.set_traffic_mode(previous);
                        }
                        UiAction::SwitchQuickMode(previous_prefs) => {
                            ui.preferences.replace(*previous_prefs);
                            ui.sync_widgets_from_preferences();
                            ui.render_mode_badge(&ui.status.borrow());
                        }
                        _ => {}
                    }
                    ui.local_error.set(true);
                    ui.set_error_glow(true);
                    ui.notify(&error.to_string());
                } else {
                    ui.local_error.set(false);
                    ui.dirty_banner.set_reveal_child(false);
                    match action_for_result {
                        UiAction::ChangeTrafficMode(_) | UiAction::SwitchQuickMode(_) => {
                            ui.save();
                        }
                        UiAction::Find => ui.strategy_pending.set(true),
                        UiAction::RemoveOpenvpn | UiAction::RemoveOpenvpnById(_) => {
                            ui.notify(&ui.strings.get("openvpn-removed"))
                        }
                        UiAction::SelectOpenvpn(_) => ui.notify("OpenVPN profili seçildi"),
                        UiAction::SelectWireguard(_) => ui.notify("WireGuard profili seçildi"),
                        UiAction::RemoveWireguardById(_) => ui.notify("WireGuard profili silindi"),
                        UiAction::Auto(_) => {
                            ui.autostart_dirty.set(false);
                            if let Err(error) = preferences::remove_legacy_autostart() {
                                ui.notify(&error.to_string());
                            }
                        }
                        UiAction::RestoreDns => {
                            {
                                let mut prefs = ui.preferences.borrow_mut();
                                prefs.profile.dns = DnsMode::Off;
                                prefs.profile.dns_only = false;
                            }
                            let prev = ui.syncing_widgets.replace(true);
                            ui.dns_choice.set_selected(0);
                            ui.syncing_widgets.set(prev);
                            ui.update_dns_warning();
                            ui.sync_conditional_visibility();
                            ui.save();
                        }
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
                    let lines: Vec<String> = logs
                        .into_iter()
                        .map(|entry| {
                            let time = glib::DateTime::from_unix_local(entry.time_unix as i64)
                                .and_then(|time| time.format("%d.%m %H:%M:%S"))
                                .map(|text| text.to_string())
                                .unwrap_or_default();
                            format!("{time}  {}", entry.message)
                        })
                        .collect();
                    ui.logs_raw.replace(lines);
                    ui.render_filtered_logs();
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
        let (custom_services, hidden_services) = {
            let prefs = self.preferences.borrow();
            (
                prefs.profile.custom_services.clone(),
                prefs.profile.hidden_services.clone(),
            )
        };
        let mut entries: Vec<(String, String, bool)> = services
            .into_iter()
            .filter(|(id, _)| !hidden_services.contains(id))
            .map(|(id, service)| (id, service.name, false))
            .collect();
        for id in custom_services.keys() {
            if !entries.iter().any(|(existing, _, _)| existing == id) {
                entries.push((id.clone(), id.clone(), true));
            }
        }
        for (id, name, is_custom) in entries {
            let (dom_count, ip_count, active) = {
                let prefs = self.preferences.borrow();
                let dom_count = if let Some(overridden) = prefs.profile.service_overrides.get(&id) {
                    overridden.len()
                } else if let Some(custom) = prefs.profile.custom_services.get(&id) {
                    custom.len()
                } else {
                    self.catalog
                        .borrow()
                        .services
                        .get(&id)
                        .map_or(0, |s| s.domains.len())
                };
                let ip_count = prefs.profile.service_ips.get(&id).map_or(0, BTreeSet::len);
                (dom_count, ip_count, prefs.profile.services.contains(&id))
            };

            let row_box = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            row_box.set_margin_start(12);
            row_box.set_margin_end(12);
            row_box.set_margin_top(6);
            row_box.set_margin_bottom(6);

            let label_text = if is_custom {
                format!("{name} (Özel)")
            } else {
                name.clone()
            };
            let check = gtk::CheckButton::with_label(&label_text);
            check.set_active(active);
            check.set_hexpand(true);
            let weak = Rc::downgrade(self);
            let id_for_check = id.clone();
            check.connect_toggled(move |check| {
                if let Some(ui) = weak.upgrade() {
                    let mut preferences = ui.preferences.borrow_mut();
                    if check.is_active() {
                        preferences.profile.services.insert(id_for_check.clone());
                    } else {
                        preferences.profile.services.remove(&id_for_check);
                    }
                    drop(preferences);
                    ui.save();
                }
            });
            row_box.append(&check);

            let detail_label = if ip_count > 0 {
                format!("Alanlar / IP ({dom_count} · {ip_count})")
            } else {
                format!("Alanlar / IP ({dom_count})")
            };
            let edit_btn = gtk::Button::with_label(&detail_label);
            let weak = Rc::downgrade(self);
            let id_for_edit = id.clone();
            let name_for_edit = name.clone();
            edit_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.open_service_editor(id_for_edit.clone(), name_for_edit.clone(), is_custom);
                }
            });
            row_box.append(&edit_btn);

            let del_btn = gtk::Button::with_label("Sil");
            let weak = Rc::downgrade(self);
            let id_for_del = id.clone();
            let name_for_del = name.clone();
            del_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    {
                        let mut prefs = ui.preferences.borrow_mut();
                        if is_custom {
                            prefs.profile.custom_services.remove(&id_for_del);
                        } else {
                            prefs.profile.hidden_services.insert(id_for_del.clone());
                            prefs.profile.service_overrides.remove(&id_for_del);
                        }
                        prefs.profile.service_ips.remove(&id_for_del);
                        prefs.profile.services.remove(&id_for_del);
                    }
                    ui.save();
                    ui.draw_catalog();
                    ui.notify(&format!("{name_for_del} profili silindi."));
                }
            });
            row_box.append(&del_btn);

            self.service_list.append(&row_box);
        }

        if !hidden_services.is_empty() {
            let restore_box = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            restore_box.set_margin_start(12);
            restore_box.set_margin_end(12);
            restore_box.set_margin_top(6);
            restore_box.set_margin_bottom(6);
            let restore_btn = gtk::Button::with_label(&format!(
                "Silinen Dahili Profilleri Geri Yükle ({})",
                hidden_services.len()
            ));
            restore_btn.set_hexpand(true);
            let weak = Rc::downgrade(self);
            restore_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.preferences.borrow_mut().profile.hidden_services.clear();
                    ui.save();
                    ui.draw_catalog();
                    ui.notify("Silinen dahili profiller geri yüklendi.");
                }
            });
            restore_box.append(&restore_btn);
            self.service_list.append(&restore_box);
        }
    }

    fn open_service_editor(self: &Rc<Self>, id: String, name: String, is_custom: bool) {
        let initial_domains: BTreeSet<Domain> = {
            let prefs = self.preferences.borrow();
            if let Some(overridden) = prefs.profile.service_overrides.get(&id) {
                overridden.clone()
            } else if let Some(custom) = prefs.profile.custom_services.get(&id) {
                custom.clone()
            } else {
                self.catalog
                    .borrow()
                    .services
                    .get(&id)
                    .map(|s| s.domains.iter().cloned().collect())
                    .unwrap_or_default()
            }
        };
        let initial_ips: BTreeSet<String> = self
            .preferences
            .borrow()
            .profile
            .service_ips
            .get(&id)
            .cloned()
            .unwrap_or_default();

        let working_domains = Rc::new(RefCell::new(initial_domains));
        let working_ips = Rc::new(RefCell::new(initial_ips));

        let dialog = adw::Window::builder()
            .title(format!("{name} — Alan Adları ve IP'ler"))
            .transient_for(&self.window)
            .modal(true)
            .default_width(540)
            .default_height(620)
            .build();

        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        outer.append(&adw::HeaderBar::new());

        let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
        body.set_margin_top(16);
        body.set_margin_bottom(16);
        body.set_margin_start(16);
        body.set_margin_end(16);

        let dom_title = label("Kapsanan Alan Adları");
        dom_title.add_css_class("heading");
        body.append(&dom_title);

        let dom_entry = gtk::Entry::builder()
            .placeholder_text("ör. discord.com")
            .hexpand(true)
            .build();
        let dom_add_btn = gtk::Button::with_label("Ekle");
        let dom_input_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        dom_input_row.append(&dom_entry);
        dom_input_row.append(&dom_add_btn);
        body.append(&dom_input_row);

        let dom_list = list();
        let dom_scroll = gtk::ScrolledWindow::builder()
            .min_content_height(150)
            .vexpand(true)
            .child(&dom_list)
            .build();
        body.append(&dom_scroll);

        let ip_header_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let ip_title = label("Kapsanan IP Adresleri / CIDR");
        ip_title.add_css_class("heading");
        ip_title.set_hexpand(true);
        let resolve_btn = gtk::Button::with_label("Canlı IP'leri Çözümle");
        ip_header_row.append(&ip_title);
        ip_header_row.append(&resolve_btn);
        body.append(&ip_header_row);

        let ip_entry = gtk::Entry::builder()
            .placeholder_text("ör. 162.159.136.232 veya 162.159.128.0/20")
            .hexpand(true)
            .build();
        let ip_add_btn = gtk::Button::with_label("Ekle");
        let ip_input_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        ip_input_row.append(&ip_entry);
        ip_input_row.append(&ip_add_btn);
        body.append(&ip_input_row);

        let ip_status = label("");
        ip_status.add_css_class("dim-label");
        body.append(&ip_status);

        let ip_list = list();
        let ip_scroll = gtk::ScrolledWindow::builder()
            .min_content_height(150)
            .vexpand(true)
            .child(&ip_list)
            .build();
        body.append(&ip_scroll);

        let redraw_domains: Rc<dyn Fn()> = {
            let dom_list = dom_list.clone();
            let working_domains = Rc::clone(&working_domains);
            Rc::new(move || {
                clear(&dom_list);
                let items: Vec<Domain> = working_domains.borrow().iter().cloned().collect();
                if items.is_empty() {
                    let empty = label("Henüz alan adı eklenmemiş.");
                    empty.add_css_class("dim-label");
                    empty.set_margin_start(12);
                    empty.set_margin_top(8);
                    empty.set_margin_bottom(8);
                    dom_list.append(&empty);
                    return;
                }
                for domain in items {
                    let rm = gtk::Button::with_label("Sil");
                    let r = row(domain.as_str(), &rm);
                    let wd = Rc::clone(&working_domains);
                    let dl = dom_list.clone();
                    let d_clone = domain.clone();
                    rm.connect_clicked(move |btn| {
                        wd.borrow_mut().remove(&d_clone);
                        if let Some(parent) = btn.parent().and_then(|p| p.parent()) {
                            dl.remove(&parent);
                        }
                    });
                    dom_list.append(&r);
                }
            })
        };

        let redraw_ips: Rc<dyn Fn()> = {
            let ip_list = ip_list.clone();
            let working_ips = Rc::clone(&working_ips);
            Rc::new(move || {
                clear(&ip_list);
                let items: Vec<String> = working_ips.borrow().iter().cloned().collect();
                if items.is_empty() {
                    let empty = label(
                        "Kayıtlı IP yok. 'Canlı IP'leri Çözümle' ile alan adlarının güncel IP'lerini çekebilirsiniz.",
                    );
                    empty.add_css_class("dim-label");
                    empty.set_margin_start(12);
                    empty.set_margin_top(8);
                    empty.set_margin_bottom(8);
                    ip_list.append(&empty);
                    return;
                }
                for ip in items {
                    let rm = gtk::Button::with_label("Sil");
                    let r = row(&ip, &rm);
                    let wi = Rc::clone(&working_ips);
                    let il = ip_list.clone();
                    let ip_clone = ip.clone();
                    rm.connect_clicked(move |btn| {
                        wi.borrow_mut().remove(&ip_clone);
                        if let Some(parent) = btn.parent().and_then(|p| p.parent()) {
                            il.remove(&parent);
                        }
                    });
                    ip_list.append(&r);
                }
            })
        };

        redraw_domains();
        redraw_ips();

        {
            let wd = Rc::clone(&working_domains);
            let redraw = Rc::clone(&redraw_domains);
            let entry = dom_entry.clone();
            let status_lbl = ip_status.clone();
            dom_add_btn.connect_clicked(move |_| {
                let raw = entry.text().trim().to_owned();
                match raw.parse::<Domain>() {
                    Ok(domain) => {
                        wd.borrow_mut().insert(domain);
                        entry.set_text("");
                        status_lbl.set_text("");
                        redraw();
                    }
                    Err(_) => {
                        status_lbl.set_text("Geçersiz alan adı (ör. discord.com).");
                    }
                }
            });
        }
        {
            let add_btn = dom_add_btn.clone();
            dom_entry.connect_activate(move |_| add_btn.emit_clicked());
        }

        {
            let wi = Rc::clone(&working_ips);
            let redraw = Rc::clone(&redraw_ips);
            let entry = ip_entry.clone();
            let status_lbl = ip_status.clone();
            ip_add_btn.connect_clicked(move |_| {
                let raw = entry.text().trim().to_owned();
                if is_valid_ip_or_cidr(&raw) {
                    wi.borrow_mut().insert(raw);
                    entry.set_text("");
                    status_lbl.set_text("");
                    redraw();
                } else {
                    status_lbl.set_text(
                        "Geçersiz IP veya CIDR (ör. 162.159.136.232 veya 162.159.128.0/20).",
                    );
                }
            });
        }
        {
            let add_btn = ip_add_btn.clone();
            ip_entry.connect_activate(move |_| add_btn.emit_clicked());
        }

        {
            let weak = Rc::downgrade(self);
            let wd = Rc::clone(&working_domains);
            let wi = Rc::clone(&working_ips);
            let redraw = Rc::clone(&redraw_ips);
            let status_lbl = ip_status.clone();
            let resolve_ref = resolve_btn.clone();
            resolve_btn.connect_clicked(move |_| {
                let Some(ui) = weak.upgrade() else { return };
                let domains: Vec<String> = wd
                    .borrow()
                    .iter()
                    .take(20)
                    .map(|d| d.as_str().to_owned())
                    .collect();
                if domains.is_empty() {
                    status_lbl.set_text("Çözümlenecek alan adı yok.");
                    return;
                }
                resolve_ref.set_sensitive(false);
                status_lbl.set_text("Canlı IP adresleri çözümleniyor...");
                let wi_inner = Rc::clone(&wi);
                let redraw_inner = Rc::clone(&redraw);
                let status_inner = status_lbl.clone();
                let btn_inner = resolve_ref.clone();
                ui.work(
                    async move { Ok(resolve_domains_to_ips(&domains).await) },
                    move |_ui, result| {
                        btn_inner.set_sensitive(true);
                        match result {
                            Ok(ips) => {
                                let count = ips.len();
                                {
                                    let mut set = wi_inner.borrow_mut();
                                    for ip in ips {
                                        set.insert(ip);
                                    }
                                }
                                redraw_inner();
                                if count == 0 {
                                    status_inner.set_text("Aktif IP çözümlenemedi.");
                                } else {
                                    status_inner.set_text(&format!(
                                        "{count} canlı IP adresi çözümlenip listeye eklendi."
                                    ));
                                }
                            }
                            Err(err) => {
                                status_inner.set_text(&format!("IP çözümleme hatası: {err}"));
                            }
                        }
                    },
                );
            });
        }

        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        actions.set_halign(gtk::Align::End);
        if !is_custom {
            let reset_btn = gtk::Button::with_label("Varsayılana Sıfırla");
            let weak = Rc::downgrade(self);
            let id_reset = id.clone();
            let name_reset = name.clone();
            let dlg_reset = dialog.clone();
            reset_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    {
                        let mut prefs = ui.preferences.borrow_mut();
                        prefs.profile.service_overrides.remove(&id_reset);
                        prefs.profile.service_ips.remove(&id_reset);
                    }
                    ui.save();
                    ui.draw_catalog();
                    ui.notify(&format!("{name_reset} varsayılan ayarlarına sıfırlandı."));
                }
                dlg_reset.close();
            });
            actions.append(&reset_btn);
        }

        let cancel_btn = gtk::Button::with_label("İptal");
        let dlg_cancel = dialog.clone();
        cancel_btn.connect_clicked(move |_| dlg_cancel.close());
        actions.append(&cancel_btn);

        let save_btn = gtk::Button::with_label("Kaydet");
        save_btn.add_css_class("suggested-action");
        {
            let weak = Rc::downgrade(self);
            let wd = Rc::clone(&working_domains);
            let wi = Rc::clone(&working_ips);
            let id_save = id;
            let name_save = name;
            let dlg_save = dialog.clone();
            save_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    let domains = wd.borrow().clone();
                    let ips = wi.borrow().clone();
                    {
                        let mut prefs = ui.preferences.borrow_mut();
                        if is_custom {
                            prefs
                                .profile
                                .custom_services
                                .insert(id_save.clone(), domains);
                        } else {
                            let built_in: BTreeSet<Domain> = ui
                                .catalog
                                .borrow()
                                .services
                                .get(&id_save)
                                .map(|s| s.domains.iter().cloned().collect())
                                .unwrap_or_default();
                            if domains == built_in {
                                prefs.profile.service_overrides.remove(&id_save);
                            } else {
                                prefs
                                    .profile
                                    .service_overrides
                                    .insert(id_save.clone(), domains);
                            }
                        }
                        if ips.is_empty() {
                            prefs.profile.service_ips.remove(&id_save);
                        } else {
                            prefs.profile.service_ips.insert(id_save.clone(), ips);
                        }
                    }
                    ui.save();
                    ui.draw_catalog();
                    ui.notify(&format!("{name_save} alan adları ve IP'leri kaydedildi."));
                }
                dlg_save.close();
            });
        }
        actions.append(&save_btn);
        body.append(&actions);

        outer.append(&body);
        dialog.set_content(Some(&outer));
        dialog.present();
    }

    fn add_app_for_direct_vpn(
        self: &Rc<Self>,
        app: apps_scanner::DiscoveredApp,
        context_label: &str,
    ) {
        let launch_args = app.launch_args();
        let app_name = app.name.clone();
        let already_exists = {
            let mut prefs = self.preferences.borrow_mut();
            let existing = prefs
                .apps
                .iter_mut()
                .find(|a| a.executable == app.executable && a.arguments == launch_args);
            let existed = if let Some(entry) = existing {
                entry.selected = true;
                true
            } else {
                prefs.apps.push(App {
                    name: app.name,
                    executable: app.executable,
                    arguments: launch_args,
                    selected: true,
                });
                false
            };
            prefs.profile.cgroup_tunnel = true;
            existed
        };
        let prev_sync = self.syncing_widgets.replace(true);
        self.cgroup_check.set_active(true);
        self.syncing_widgets.set(prev_sync);

        self.save();
        self.draw_apps();
        let (is_active, cgroup_active) = {
            let st = self.status.borrow();
            self.render_mode_badge(&st);
            (st.active, st.cgroup_active)
        };
        let verb = if already_exists {
            "doğrudan VPN listesinde zaten kayıtlı"
        } else {
            "doğrudan VPN listesine eklendi"
        };
        if is_active && cgroup_active {
            self.sync_direct_vpn_cgroups();
            self.notify(&format!(
                "{app_name} {verb} ({context_label}). Uygulama otomatik olarak VPN tünelinden geçirilecek; açık pencerelerde yeni bağlantılar hemen VPN'den çıkar."
            ));
        } else if is_active {
            self.dirty_banner.set_reveal_child(true);
            self.notify(&format!(
                "{app_name} {verb} ({context_label}). Etkin bağlantıda devreye almak için üstteki 'Şimdi Uygula' düğmesine basın."
            ));
        } else {
            self.notify(&format!(
                "{app_name} {verb} ({context_label}). WireGuard/OpenVPN (Bölünmüş veya Hibrit) bağlantısını başlattığınızda uygulama otomatik olarak VPN'den geçer."
            ));
        }
    }

    fn sync_direct_vpn_cgroups(self: &Rc<Self>) {
        if self.cgroup_sync_running.get() {
            return;
        }
        let (is_active, cgroup_active) = {
            let st = self.status.borrow();
            (st.active, st.cgroup_active)
        };
        let apps = self.preferences.borrow().apps.clone();
        let active = is_active && cgroup_active && !apps.is_empty();
        if !active && !self.direct_vpn_was_active.get() {
            if !self.direct_vpn_pid_counts.borrow().is_empty() {
                self.direct_vpn_pid_counts.borrow_mut().clear();
                self.draw_direct_vpn_apps();
            }
            return;
        }
        self.cgroup_sync_running.set(true);
        self.work(
            async move {
                tokio::task::spawn_blocking(move || {
                    if active {
                        let _ = preferences::ensure_user_slice(preferences::CGROUP_APP_SLICE);
                    }
                    Ok(cgroup_attach::sync_direct_vpn_apps(&apps, active))
                })
                .await?
            },
            move |ui, res| {
                ui.cgroup_sync_running.set(false);
                ui.direct_vpn_was_active.set(active);
                if let Ok(summary) = res {
                    let changed = {
                        let mut counts = ui.direct_vpn_pid_counts.borrow_mut();
                        if *counts != summary.per_app_pids {
                            *counts = summary.per_app_pids;
                            true
                        } else {
                            false
                        }
                    };
                    if changed {
                        ui.draw_direct_vpn_apps();
                    }
                }
            },
        );
    }

    fn launch_app_direct_vpn(self: &Rc<Self>, app: App) {
        let (is_active, cgroup_active) = {
            let st = self.status.borrow();
            (st.active, st.cgroup_active)
        };
        if !is_active {
            self.notify(
                "Doğrudan VPN yönlendirmesi için önce WireGuard/OpenVPN (Bölünmüş veya Hibrit) bağlantısını başlatın; uygulama korumasız başlatılmadı.",
            );
            return;
        }
        if !cgroup_active {
            self.dirty_banner.set_reveal_child(true);
            self.notify(
                "Cgroup2 VPN yönlendirme kuralı etkin bağlantıda henüz devreye alınmadı; uygulama korumasız başlatılmadı. Önce üstteki 'Şimdi Uygula' düğmesine basın.",
            );
            return;
        }
        self.work(
            async move {
                tokio::task::spawn_blocking(move || {
                    preferences::ensure_user_slice(preferences::CGROUP_APP_SLICE)?;
                    app.launch_cgroup()?;
                    Ok(app.name)
                })
                .await?
            },
            |ui, res| match res {
                Ok(name) => {
                    ui.sync_direct_vpn_cgroups();
                    ui.notify(&format!("{name} doğrudan VPN (cgroup2) içinde başlatıldı."));
                }
                Err(error) => ui.notify(&error.to_string()),
            },
        );
    }

    fn add_app_as_service_profile(self: &Rc<Self>, app: apps_scanner::DiscoveredApp) {
        let app_name = app.name.clone();
        let executable = app.executable.clone();
        self.notify(&format!(
            "{app_name} için alan adları ve bağlı IP'ler taranıyor..."
        ));
        self.work(
            async move {
                let known = apps_scanner::known_domains_for_app(&app_name, &executable);
                let (live_domains, live_ips) =
                    apps_scanner::discover_live_app_endpoints(&executable).await;
                let mut domains = BTreeSet::new();
                for raw in known.into_iter().chain(live_domains) {
                    if let Ok(domain) = raw.parse::<Domain>() {
                        domains.insert(domain);
                    }
                }
                let mut ips: BTreeSet<String> = live_ips.into_iter().collect();
                let to_resolve: Vec<String> = domains
                    .iter()
                    .take(10)
                    .map(|d| d.as_str().to_owned())
                    .collect();
                for ip in resolve_domains_to_ips(&to_resolve).await {
                    ips.insert(ip);
                }
                Ok((app_name, domains, ips))
            },
            |ui, result| match result {
                Ok((name, domains, ips)) => {
                    let dom_count = domains.len();
                    let ip_count = ips.len();
                    {
                        let mut prefs = ui.preferences.borrow_mut();
                        prefs
                            .profile
                            .custom_services
                            .insert(name.clone(), domains);
                        if !ips.is_empty() {
                            prefs.profile.service_ips.insert(name.clone(), ips);
                        }
                        prefs.profile.services.insert(name.clone());
                    }
                    ui.save();
                    ui.draw_catalog();
                    if dom_count == 0 && ip_count == 0 {
                        ui.notify(&format!(
                            "{name} profili eklendi ancak aktif bağlantı bulunamadı. Alan adı/IP ekleyebilirsiniz."
                        ));
                        ui.open_service_editor(name.clone(), name, true);
                    } else {
                        ui.notify(&format!(
                            "{name} servis profili eklendi ({dom_count} alan adı, {ip_count} IP)."
                        ));
                    }
                }
                Err(error) => ui.notify(&error.to_string()),
            },
        );
    }

    fn add_app_to_hybrid_vpn(self: &Rc<Self>, app: apps_scanner::DiscoveredApp) {
        let app_name = app.name.clone();
        let executable = app.executable.clone();
        self.notify(&format!(
            "{app_name} için Hibrit VPN alan adları taranıyor..."
        ));
        self.work(
            async move {
                let known = apps_scanner::known_domains_for_app(&app_name, &executable);
                let (live_domains, live_ips) =
                    apps_scanner::discover_live_app_endpoints(&executable).await;
                let mut domains = BTreeSet::new();
                for raw in known.into_iter().chain(live_domains) {
                    if let Ok(domain) = raw.parse::<Domain>() {
                        domains.insert(domain);
                    }
                }
                Ok((app_name, domains, live_ips.len()))
            },
            |ui, result| match result {
                Ok((name, domains, live_ip_count)) => {
                    if domains.is_empty() {
                        ui.notify(&format!(
                            "{name} için bilinen veya aktif alan adı bulunamadı. Uygulama açıkken tekrar deneyin veya alan adını elle ekleyin."
                        ));
                        return;
                    }
                    let count = domains.len();
                    {
                        let mut prefs = ui.preferences.borrow_mut();
                        prefs.profile.hybrid_vpn_domains.extend(domains);
                    }
                    ui.save();
                    ui.draw_hybrid_domains();
                    let hybrid_active = {
                        let st = ui.status.borrow();
                        ui.render_mode_badge(&st);
                        st.active && st.hybrid_vpn_active
                    };
                    if hybrid_active {
                        ui.dirty_banner.set_reveal_child(true);
                    }
                    let apply_hint = if hybrid_active {
                        " Etkin bağlantıda uygulamak için 'Şimdi Uygula'ya basın."
                    } else {
                        ""
                    };
                    if live_ip_count > 0 {
                        ui.notify(&format!(
                            "{name} için {count} alan adı Hibrit VPN'e eklendi ({live_ip_count} aktif IP algılandı).{apply_hint}"
                        ));
                    } else {
                        ui.notify(&format!(
                            "{name} için {count} alan adı Hibrit VPN'e eklendi.{apply_hint}"
                        ));
                    }
                }
                Err(error) => ui.notify(&error.to_string()),
            },
        );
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

    fn draw_wireguard_profiles(self: &Rc<Self>, status: &Status) {
        let locked = status.wireguard_active || self.acting.get();
        if *self.rendered_wg_profiles.borrow() == status.wireguard_profiles
            && self.rendered_wg_locked.get() == locked
        {
            return;
        }
        self.rendered_wg_profiles
            .replace(status.wireguard_profiles.clone());
        self.rendered_wg_locked.set(locked);
        clear(&self.wireguard_list);
        if status.wireguard_profiles.is_empty() {
            let empty = label("Henüz kayıtlı WireGuard profili yok.");
            empty.add_css_class("dim-label");
            empty.set_margin_start(12);
            empty.set_margin_end(12);
            empty.set_margin_top(10);
            empty.set_margin_bottom(10);
            self.wireguard_list.append(&empty);
            return;
        }
        for profile in &status.wireguard_profiles {
            let row_box = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            row_box.set_margin_start(12);
            row_box.set_margin_end(12);
            row_box.set_margin_top(8);
            row_box.set_margin_bottom(8);
            let info = gtk::Box::new(gtk::Orientation::Vertical, 2);
            info.set_hexpand(true);
            let title = label(&profile.name);
            if profile.selected {
                title.add_css_class("spodpi-profile-selected");
            }
            info.append(&title);
            let sub = label(if profile.server.is_empty() {
                "WireGuard profili"
            } else {
                &profile.server
            });
            sub.add_css_class("dim-label");
            sub.add_css_class("caption");
            info.append(&sub);
            row_box.append(&info);

            let ping_btn = gtk::Button::with_label("— ms");
            ping_btn.add_css_class("flat");
            ping_btn.add_css_class("warp-ip-pill");
            ping_btn.set_valign(gtk::Align::Center);
            ping_btn.set_tooltip_text(Some("Sunucu gecikmesini ölçmek için tıklayın"));
            let server_for_ping = profile.server.clone();
            let weak = Rc::downgrade(self);
            let ping_btn_ref = ping_btn.clone();
            ping_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.measure_server_ping(&server_for_ping, &ping_btn_ref);
                }
            });
            row_box.append(&ping_btn);

            let select_btn =
                gtk::Button::with_label(if profile.selected { "Seçili" } else { "Seç" });
            if profile.selected {
                select_btn.add_css_class("suggested-action");
            }
            select_btn.set_valign(gtk::Align::Center);
            select_btn.set_sensitive(!profile.selected && !locked);
            let id_for_select = profile.id.clone();
            let weak = Rc::downgrade(self);
            select_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.action(UiAction::SelectWireguard(id_for_select.clone()));
                }
            });
            row_box.append(&select_btn);

            let remove_btn = button(&self.strings, "remove");
            remove_btn.add_css_class("destructive-action");
            remove_btn.set_valign(gtk::Align::Center);
            remove_btn.set_sensitive(!locked);
            let id_for_remove = profile.id.clone();
            let weak = Rc::downgrade(self);
            remove_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.action(UiAction::RemoveWireguardById(id_for_remove.clone()));
                }
            });
            row_box.append(&remove_btn);
            self.wireguard_list.append(&row_box);
        }
    }

    fn draw_openvpn_profiles(self: &Rc<Self>, status: &Status) {
        let locked = status.openvpn_active || self.acting.get();
        if *self.rendered_ovpn_profiles.borrow() == status.openvpn_profiles
            && self.rendered_ovpn_locked.get() == locked
        {
            return;
        }
        self.rendered_ovpn_profiles
            .replace(status.openvpn_profiles.clone());
        self.rendered_ovpn_locked.set(locked);
        clear(&self.openvpn_list);
        if status.openvpn_profiles.is_empty() {
            let empty = label("Henüz kayıtlı OpenVPN profili yok.");
            empty.add_css_class("dim-label");
            empty.set_margin_start(12);
            empty.set_margin_end(12);
            empty.set_margin_top(10);
            empty.set_margin_bottom(10);
            self.openvpn_list.append(&empty);
            return;
        }
        for profile in &status.openvpn_profiles {
            let row_box = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            row_box.set_margin_start(12);
            row_box.set_margin_end(12);
            row_box.set_margin_top(8);
            row_box.set_margin_bottom(8);
            let info = gtk::Box::new(gtk::Orientation::Vertical, 2);
            info.set_hexpand(true);
            let title = label(&profile.name);
            if profile.selected {
                title.add_css_class("spodpi-profile-selected");
            }
            info.append(&title);
            let mut subtitle_parts = Vec::new();
            if !profile.server.is_empty() {
                subtitle_parts.push(profile.server.clone());
            }
            if profile.has_auth {
                subtitle_parts.push("Kimlik kayıtlı".to_owned());
            }
            let sub_text = if subtitle_parts.is_empty() {
                "OpenVPN profili".to_owned()
            } else {
                subtitle_parts.join(" · ")
            };
            let sub = label(&sub_text);
            sub.add_css_class("dim-label");
            sub.add_css_class("caption");
            info.append(&sub);
            row_box.append(&info);

            let ping_btn = gtk::Button::with_label("— ms");
            ping_btn.add_css_class("flat");
            ping_btn.add_css_class("warp-ip-pill");
            ping_btn.set_valign(gtk::Align::Center);
            ping_btn.set_tooltip_text(Some("Sunucu gecikmesini ölçmek için tıklayın"));
            let server_for_ping = profile.server.clone();
            let weak = Rc::downgrade(self);
            let ping_btn_ref = ping_btn.clone();
            ping_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.measure_server_ping(&server_for_ping, &ping_btn_ref);
                }
            });
            row_box.append(&ping_btn);

            let select_btn =
                gtk::Button::with_label(if profile.selected { "Seçili" } else { "Seç" });
            if profile.selected {
                select_btn.add_css_class("suggested-action");
            }
            select_btn.set_valign(gtk::Align::Center);
            select_btn.set_sensitive(!profile.selected && !locked);
            let id_for_select = profile.id.clone();
            let weak = Rc::downgrade(self);
            select_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.action(UiAction::SelectOpenvpn(id_for_select.clone()));
                }
            });
            row_box.append(&select_btn);

            let remove_btn = button(&self.strings, "remove");
            remove_btn.add_css_class("destructive-action");
            remove_btn.set_valign(gtk::Align::Center);
            remove_btn.set_sensitive(!locked);
            let id_for_remove = profile.id.clone();
            let weak = Rc::downgrade(self);
            remove_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.action(UiAction::RemoveOpenvpnById(id_for_remove.clone()));
                }
            });
            row_box.append(&remove_btn);
            self.openvpn_list.append(&row_box);
        }
    }

    fn render_filtered_logs(&self) {
        let query = self.log_search.text().trim().to_ascii_lowercase();
        let mode = self.log_filter.selected();
        let filtered: Vec<String> = self
            .logs_raw
            .borrow()
            .iter()
            .filter(|line| {
                let lower = line.to_ascii_lowercase();
                let mode_ok = match mode {
                    1 => {
                        lower.contains("hata")
                            || lower.contains("başarısız")
                            || lower.contains("koptu")
                    }
                    2 => {
                        lower.contains("etkin")
                            || lower.contains("durdur")
                            || lower.contains("vpn")
                            || lower.contains("bağlan")
                    }
                    _ => true,
                };
                mode_ok && (query.is_empty() || lower.contains(&query))
            })
            .cloned()
            .collect();
        self.logs.set_label(&filtered.join("\n"));
    }

    fn draw_hybrid_domains(self: &Rc<Self>) {
        clear(&self.hybrid_vpn_list);
        for domain in self.preferences.borrow().profile.hybrid_vpn_domains.clone() {
            let remove = button(&self.strings, "remove");
            let content = row(domain.as_str(), &remove);
            let weak = Rc::downgrade(self);
            remove.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.preferences
                        .borrow_mut()
                        .profile
                        .hybrid_vpn_domains
                        .remove(&domain);
                    ui.save();
                    ui.draw_hybrid_domains();
                    let st = ui.status.borrow();
                    ui.render_mode_badge(&st);
                    if st.active && st.hybrid_vpn_active {
                        ui.dirty_banner.set_reveal_child(true);
                    }
                }
            });
            self.hybrid_vpn_list.append(&content);
        }
    }

    fn refresh_dns_query_log(self: &Rc<Self>) {
        let backend = self.backend.clone();
        self.work(
            async move {
                let raw: String = backend.call("DnsQueryLog", &()).await?;
                Ok(serde_json::from_str::<Vec<DnsQueryLogEntry>>(&raw)?)
            },
            |ui, result| {
                clear(&ui.dns_query_list);
                let Ok(entries) = result else {
                    return;
                };
                if entries.is_empty() {
                    let empty = label("Henüz kaydedilmiş şifreli DNS sorgusu yok.");
                    empty.add_css_class("dim-label");
                    empty.set_margin_start(12);
                    empty.set_margin_top(8);
                    empty.set_margin_bottom(8);
                    ui.dns_query_list.append(&empty);
                    return;
                }
                for entry in entries.into_iter().rev().take(40) {
                    let box_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                    box_row.set_margin_start(12);
                    box_row.set_margin_end(12);
                    box_row.set_margin_top(5);
                    box_row.set_margin_bottom(5);
                    let status_text = if entry.blocked {
                        format!("{}  ·  Engellendi ✗", entry.domain)
                    } else {
                        format!(
                            "{}  ·  {} ms · {}",
                            entry.domain, entry.latency_ms, entry.mode
                        )
                    };
                    let lbl = label(&status_text);
                    lbl.set_hexpand(true);
                    box_row.append(&lbl);

                    let dom_hyb = entry.domain.clone();
                    let hyb_btn = gtk::Button::with_label("+ Hibrit");
                    hyb_btn.add_css_class("flat");
                    let weak = Rc::downgrade(ui);
                    hyb_btn.connect_clicked(move |_| {
                        if let Some(ui) = weak.upgrade()
                            && let Ok(domain) = dom_hyb.parse::<Domain>()
                        {
                            ui.preferences
                                .borrow_mut()
                                .profile
                                .hybrid_vpn_domains
                                .insert(domain);
                            ui.save();
                            ui.draw_hybrid_domains();
                            ui.notify(&format!("Hibrit VPN'e eklendi: {dom_hyb}"));
                        }
                    });
                    box_row.append(&hyb_btn);

                    let dom_dpi = entry.domain.clone();
                    let dpi_btn = gtk::Button::with_label("+ DPI");
                    dpi_btn.add_css_class("flat");
                    let weak = Rc::downgrade(ui);
                    dpi_btn.connect_clicked(move |_| {
                        if let Some(ui) = weak.upgrade()
                            && let Ok(domain) = dom_dpi.parse::<Domain>()
                        {
                            ui.preferences.borrow_mut().profile.domains.insert(domain);
                            ui.save();
                            ui.draw_domains();
                            ui.notify(&format!("DPI site listesine eklendi: {dom_dpi}"));
                        }
                    });
                    box_row.append(&dpi_btn);

                    let dom_wl = entry.domain.clone();
                    let wl_btn = gtk::Button::with_label("İzin Ver");
                    let weak = Rc::downgrade(ui);
                    wl_btn.connect_clicked(move |_| {
                        if let Some(ui) = weak.upgrade()
                            && let Ok(domain) = dom_wl.parse::<Domain>()
                        {
                            ui.preferences
                                .borrow_mut()
                                .profile
                                .dns_whitelist
                                .insert(domain);
                            ui.save();
                            ui.draw_adblock_lists();
                            ui.draw_custom_dns_records();
                            ui.notify(&format!("Whitelist'e eklendi: {dom_wl}"));
                        }
                    });
                    box_row.append(&wl_btn);

                    let dom_bl = entry.domain.clone();
                    let bl_btn = gtk::Button::with_label("Engelle");
                    let weak = Rc::downgrade(ui);
                    bl_btn.connect_clicked(move |_| {
                        if let Some(ui) = weak.upgrade()
                            && let Ok(domain) = dom_bl.parse::<Domain>()
                        {
                            ui.preferences
                                .borrow_mut()
                                .profile
                                .dns_blacklist
                                .insert(domain);
                            ui.save();
                            ui.draw_adblock_lists();
                            ui.draw_custom_dns_records();
                            ui.notify(&format!("Blacklist'e eklendi: {dom_bl}"));
                        }
                    });
                    box_row.append(&bl_btn);
                    ui.dns_query_list.append(&box_row);
                }
            },
        );
    }

    fn run_mtu_discovery(self: &Rc<Self>) {
        self.notify("Otomatik MTU keşfi başlatıldı…");
        self.work(
            async move {
                let mut low = 1200u16;
                let mut high = 1472u16;
                let mut best = 1280u16;
                while low <= high {
                    let mid = (low + high) / 2;
                    let ok = tokio::process::Command::new("ping")
                        .args([
                            "-c",
                            "1",
                            "-W",
                            "1",
                            "-M",
                            "do",
                            "-s",
                            &mid.to_string(),
                            "1.1.1.1",
                        ])
                        .output()
                        .await
                        .is_ok_and(|o| o.status.success());
                    if ok {
                        best = mid + 28;
                        low = mid + 1;
                    } else if mid > 0 {
                        high = mid - 1;
                    } else {
                        break;
                    }
                }
                Ok(best.clamp(1280, 1500))
            },
            |ui, result| match result {
                Ok(mtu) => {
                    ui.preferences.borrow_mut().profile.custom_mtu = Some(mtu);
                    ui.save();
                    ui.notify(&format!("Önerilen en uygun MTU: {mtu} bayt (kaydedildi)."));
                }
                Err(error) => ui.notify(&format!("MTU keşfi başarısız: {error}")),
            },
        );
    }

    fn run_smart_connect(self: &Rc<Self>) {
        let status = self.status.borrow().clone();
        let (wg_on, ovpn_on) = {
            let prefs = self.preferences.borrow();
            (prefs.wireguard_enabled, prefs.openvpn_enabled)
        };
        let mut candidates: Vec<(bool, String, String, String)> = Vec::new();
        if wg_on {
            candidates.extend(
                status
                    .wireguard_profiles
                    .iter()
                    .map(|p| (true, p.id.clone(), p.name.clone(), p.server.clone())),
            );
        }
        if ovpn_on {
            candidates.extend(
                status
                    .openvpn_profiles
                    .iter()
                    .map(|p| (false, p.id.clone(), p.name.clone(), p.server.clone())),
            );
        }
        if candidates.is_empty() {
            self.notify(
                "Smart Connect için önce WireGuard veya OpenVPN tünelini etkinleştirip profil ekleyin.",
            );
            return;
        }
        self.notify("Tüm VPN sunucuları ölçülüyor…");
        self.work(
            async move {
                let mut best: Option<(u128, bool, String, String)> = None;
                for (is_wg, id, name, server) in candidates {
                    if let Ok(ms) = measure_tcp_ping(&server).await
                        && best.as_ref().is_none_or(|b| ms < b.0)
                    {
                        best = Some((ms, is_wg, id, name));
                    }
                }
                best.context("Hiçbir VPN sunucusundan ping yanıtı alınamadı")
            },
            |ui, result| match result {
                Ok((ms, is_wg, id, name)) => {
                    if ui.acting.replace(true) {
                        return;
                    }
                    ui.notify(&format!(
                        "Tahmini en hızlı sunucu: {name} (~{ms} ms, erişim tahmini) — bağlanılıyor…"
                    ));
                    let prev_prefs = ui.preferences.borrow().clone();
                    let (profile, has_wg, has_ovpn) = {
                        let st = ui.status.borrow();
                        let (wg_r, ovpn_r) = (st.wireguard_imported, st.openvpn_profile.is_some());
                        drop(st);
                        let mut prefs = ui.preferences.borrow_mut();
                        prefs.profile.dns_only = false;
                        prefs.profile.hybrid_vpn = false;
                        prefs.profile.singbox_enabled = false;
                        prefs.profile.wireguard = is_wg;
                        prefs.profile.openvpn = !is_wg;
                        if prefs.profile.traffic_mode == TrafficMode::System
                            || !prefs.apps.iter().any(|a| a.selected)
                        {
                            prefs.profile.http_proxy = false;
                        }
                        (prefs.effective_profile(wg_r, ovpn_r), wg_r, ovpn_r)
                    };
                    let _ = (has_wg, has_ovpn);
                    let backend = ui.backend.clone();
                    ui.work(
                        async move {
                            // K02: Kill Switch kesintisi olmaması için ayrı Stop gönderilmez;
                            // daemon yeni profili seçip mevcut koruma altında atomik olarak uygular.
                            if is_wg {
                                backend
                                    .call::<_, ()>("SelectWireguardProfile", &(id,))
                                    .await?;
                            } else {
                                backend
                                    .call::<_, ()>("SelectOpenvpnProfile", &(id,))
                                    .await?;
                            }
                            let json = serde_json::to_string(&profile)?;
                            backend.call::<_, ()>("Start", &(json,)).await?;
                            Ok(())
                        },
                        move |ui, res| {
                            ui.acting.set(false);
                            match res {
                                Ok(()) => {
                                    ui.sync_widgets_from_preferences();
                                    ui.render_mode_badge(&ui.status.borrow());
                                    ui.save();
                                    ui.local_error.set(false);
                                    ui.dirty_banner.set_reveal_child(false);
                                    ui.notify("Seçilen VPN sunucusuna bağlanıldı.");
                                }
                                Err(error) => {
                                    ui.preferences.replace(prev_prefs);
                                    ui.sync_widgets_from_preferences();
                                    ui.local_error.set(true);
                                    ui.set_error_glow(true);
                                    ui.notify(&error.to_string());
                                }
                            }
                            ui.poll();
                            ui.refresh_logs();
                        },
                    );
                }
                Err(error) => ui.notify(&error.to_string()),
            },
        );
    }

    fn show_wireguard_qr(self: &Rc<Self>) {
        let backend = self.backend.clone();
        self.work(
            async move {
                let raw: String = backend.call("ExportWireguardProfile", &()).await?;
                let mut child = tokio::process::Command::new("qrencode")
                    .args(["-t", "UTF8"])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .context(
                        "QR kodu oluşturmak için 'qrencode' aracı kurulu olmalı. Güvenlik nedeniyle ham WireGuard özel anahtarı otomatik gösterilmedi.",
                    )?;
                use tokio::io::AsyncWriteExt;
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(raw.as_bytes()).await;
                }
                let out = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
                    .await
                    .context("QR kodu üretimi zaman aşımına uğradı")??;
                ensure!(
                    out.status.success() && !out.stdout.is_empty(),
                    "qrencode QR çıktısı üretemedi. Güvenlik nedeniyle ham WireGuard anahtarı gösterilmedi."
                );
                Ok(String::from_utf8_lossy(&out.stdout).into_owned())
            },
            |ui, result| match result {
                Ok(text) => {
                    let win = adw::Window::builder()
                        .title("WireGuard QR / Profil Paylaşımı")
                        .transient_for(&ui.window)
                        .modal(true)
                        .default_width(480)
                        .default_height(520)
                        .build();
                    let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
                    outer.append(&adw::HeaderBar::new());
                    let lbl = gtk::Label::new(Some(&text));
                    lbl.add_css_class("monospace");
                    lbl.set_selectable(true);
                    lbl.set_margin_top(16);
                    lbl.set_margin_bottom(16);
                    lbl.set_margin_start(16);
                    lbl.set_margin_end(16);
                    let scroll = gtk::ScrolledWindow::builder()
                        .vexpand(true)
                        .child(&lbl)
                        .build();
                    outer.append(&scroll);
                    win.set_content(Some(&outer));
                    win.present();
                }
                Err(error) => ui.notify(&error.to_string()),
            },
        );
    }

    fn refresh_ping(self: &Rc<Self>) {
        if self.pinging.replace(true) {
            return;
        }
        self.ping_button.set_label("… ms");
        let target = self
            .status
            .borrow()
            .connected_server
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "1.1.1.1:443".to_owned());
        self.work(
            async move { measure_tcp_ping(&target).await },
            |ui, result| {
                ui.pinging.set(false);
                match result {
                    Ok(ms) => ui.ping_button.set_label(&format!("{ms} ms")),
                    Err(_) => ui.ping_button.set_label("— ms"),
                }
            },
        );
    }

    fn measure_server_ping(self: &Rc<Self>, server: &str, btn: &gtk::Button) {
        if server.trim().is_empty() {
            btn.set_label("— ms");
            return;
        }
        btn.set_label("… ms");
        btn.set_sensitive(false);
        let target = server.to_owned();
        let btn_ref = btn.clone();
        self.work(
            async move { measure_tcp_ping(&target).await },
            move |_ui, result| {
                btn_ref.set_sensitive(true);
                match result {
                    Ok(ms) => btn_ref.set_label(&format!("{ms} ms")),
                    Err(_) => btn_ref.set_label("— ms"),
                }
            },
        );
    }

    fn draw_adblock_lists(self: &Rc<Self>) {
        clear(&self.adblock_wl_list);
        for domain in self.preferences.borrow().profile.dns_whitelist.clone() {
            let remove = button(&self.strings, "remove");
            let content = row(domain.as_str(), &remove);
            let weak = Rc::downgrade(self);
            remove.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.preferences
                        .borrow_mut()
                        .profile
                        .dns_whitelist
                        .remove(&domain);
                    ui.save();
                    ui.draw_adblock_lists();
                    ui.draw_custom_dns_records();
                }
            });
            self.adblock_wl_list.append(&content);
        }
        clear(&self.adblock_bl_list);
        for domain in self.preferences.borrow().profile.dns_blacklist.clone() {
            let remove = button(&self.strings, "remove");
            let content = row(domain.as_str(), &remove);
            let weak = Rc::downgrade(self);
            remove.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.preferences
                        .borrow_mut()
                        .profile
                        .dns_blacklist
                        .remove(&domain);
                    ui.save();
                    ui.draw_adblock_lists();
                    ui.draw_custom_dns_records();
                }
            });
            self.adblock_bl_list.append(&content);
        }
        clear(&self.adblock_url_list);
        for url in self.preferences.borrow().profile.dns_blocklist_urls.clone() {
            let remove = button(&self.strings, "remove");
            let content = row(&url, &remove);
            let weak = Rc::downgrade(self);
            remove.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.preferences
                        .borrow_mut()
                        .profile
                        .dns_blocklist_urls
                        .retain(|u| u != &url);
                    ui.save();
                    ui.draw_adblock_lists();
                    ui.draw_custom_dns_records();
                }
            });
            self.adblock_url_list.append(&content);
        }
    }

    fn draw_singbox_profiles(self: &Rc<Self>) {
        clear(&self.singbox_list);
        let (profiles, active_uri) = {
            let prefs = self.preferences.borrow();
            (
                prefs.singbox_profiles.clone(),
                prefs.profile.singbox_uri.clone(),
            )
        };
        if profiles.is_empty() {
            let empty = label("Henüz kayıtlı 3. Nesil profili yok.");
            empty.add_css_class("dim-label");
            empty.set_margin_start(12);
            empty.set_margin_top(8);
            empty.set_margin_bottom(8);
            self.singbox_list.append(&empty);
            return;
        }
        for (idx, item) in profiles.into_iter().enumerate() {
            let is_selected = item.uri == active_uri;
            let row_box = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            row_box.set_margin_start(12);
            row_box.set_margin_end(12);
            row_box.set_margin_top(6);
            row_box.set_margin_bottom(6);

            let title = label(&item.name);
            title.set_hexpand(true);
            if is_selected {
                title.add_css_class("spodpi-profile-selected");
            }
            row_box.append(&title);

            let ping_btn = gtk::Button::with_label("— ms");
            ping_btn.add_css_class("flat");
            if let Some(host_port) = extract_uri_host_port(&item.uri) {
                let weak = Rc::downgrade(self);
                let pb = ping_btn.clone();
                ping_btn.connect_clicked(move |_| {
                    if let Some(ui) = weak.upgrade() {
                        ui.measure_server_ping(&host_port, &pb);
                    }
                });
            } else {
                ping_btn.set_sensitive(false);
            }
            row_box.append(&ping_btn);

            let select_btn = gtk::Button::with_label(if is_selected { "Seçili" } else { "Seç" });
            if is_selected {
                select_btn.add_css_class("suggested-action");
            }
            let uri_sel = item.uri.clone();
            let weak = Rc::downgrade(self);
            select_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.preferences.borrow_mut().profile.singbox_uri = uri_sel.clone();
                    ui.singbox_uri_entry.set_text(&uri_sel);
                    ui.save();
                    ui.draw_singbox_profiles();
                }
            });
            row_box.append(&select_btn);

            let del_btn = button(&self.strings, "remove");
            let weak = Rc::downgrade(self);
            del_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    {
                        let mut prefs = ui.preferences.borrow_mut();
                        if idx < prefs.singbox_profiles.len() {
                            prefs.singbox_profiles.remove(idx);
                        }
                    }
                    ui.save();
                    ui.draw_singbox_profiles();
                }
            });
            row_box.append(&del_btn);
            self.singbox_list.append(&row_box);
        }
    }

    fn fetch_singbox_subscription(self: &Rc<Self>, url: String) {
        let trimmed = url.trim().to_owned();
        if !trimmed.starts_with("https://") {
            self.notify("Güvenlik için yalnızca https:// abonelik URL'leri kabul edilir.");
            return;
        }
        self.notify("Abonelik listesi indiriliyor…");
        self.work(
            async move { fetch_and_parse_subscription(&trimmed).await },
            |ui, result| match result {
                Ok((found, skipped)) => {
                    if found.is_empty() {
                        ui.notify(&format!(
                            "Abonelikte geçerli 3. Nesil sunucusu bulunamadı ({skipped} geçersiz satır atlandı)."
                        ));
                        return;
                    }
                    let mut added = 0usize;
                    let mut limit_hit = false;
                    {
                        let mut prefs = ui.preferences.borrow_mut();
                        let mut seen: HashSet<String> = prefs
                            .singbox_profiles
                            .iter()
                            .map(|p| p.uri.clone())
                            .collect();
                        for p in found {
                            if prefs.singbox_profiles.len() >= MAX_SINGBOX_PROFILES {
                                limit_hit = true;
                                break;
                            }
                            if seen.insert(p.uri.clone()) {
                                prefs.singbox_profiles.push(p);
                                added += 1;
                            }
                        }
                        if prefs.profile.singbox_uri.trim().is_empty()
                            && let Some(first) = prefs.singbox_profiles.first()
                        {
                            prefs.profile.singbox_uri = first.uri.clone();
                        }
                    }
                    let active = ui.preferences.borrow().profile.singbox_uri.clone();
                    let prev_sync = ui.syncing_widgets.replace(true);
                    ui.singbox_uri_entry.set_text(&active);
                    ui.syncing_widgets.set(prev_sync);
                    ui.save();
                    ui.draw_singbox_profiles();
                    let mut msg = format!("Abonelikten {added} yeni sunucu eklendi");
                    if skipped > 0 {
                        msg.push_str(&format!(" ({skipped} geçersiz satır atlandı)"));
                    }
                    if limit_hit {
                        msg.push_str(&format!(" · üst sınır: {MAX_SINGBOX_PROFILES}"));
                    }
                    msg.push('.');
                    ui.notify(&msg);
                }
                Err(err) => ui.notify(&format!("Abonelik alınamadı: {err}")),
            },
        );
    }

    fn select_fastest_singbox(self: &Rc<Self>) {
        let profiles = self.preferences.borrow().singbox_profiles.clone();
        if profiles.is_empty() {
            self.notify("Önce en az bir 3. Nesil profili kaydedin veya abonelik çekin.");
            return;
        }
        if let Some(prev_cancel) = self.singbox_ping_cancel.borrow_mut().take() {
            let _ = prev_cancel.send(true);
        }
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        self.singbox_ping_cancel.replace(Some(cancel_tx));
        self.notify("3. Nesil sunuculara erişim gecikmesi ölçülüyor…");
        self.work(
            async move { probe_fastest_singbox_profiles(profiles, cancel_rx).await },
            |ui, result| match result {
                Ok(Some((ms, best))) => {
                    ui.preferences.borrow_mut().profile.singbox_uri = best.uri.clone();
                    let prev_sync = ui.syncing_widgets.replace(true);
                    ui.singbox_uri_entry.set_text(&best.uri);
                    ui.syncing_widgets.set(prev_sync);
                    ui.save();
                    ui.draw_singbox_profiles();
                    ui.notify(&format!(
                        "Tahmini en hızlı sunucu seçildi: {} (~{ms} ms)",
                        best.name
                    ));
                }
                Ok(None) => ui.notify("Hiçbir 3. Nesil sunucuya ulaşılamadı."),
                Err(err) => ui.notify(&err.to_string()),
            },
        );
    }

    fn scan_live_connections(self: &Rc<Self>) {
        self.notify("Aktif uygulamaların dış bağlantıları taranıyor…");
        self.work(
            async move { Ok(scan_live_ss_connections().await) },
            |ui, result| {
                clear(&ui.live_conn_list);
                let Ok(entries) = result else { return };
                if entries.is_empty() {
                    let empty = label("Aktif dış ağ bağlantısı tespit edilemedi.");
                    empty.add_css_class("dim-label");
                    empty.set_margin_start(12);
                    empty.set_margin_top(8);
                    empty.set_margin_bottom(8);
                    ui.live_conn_list.append(&empty);
                    return;
                }
                for (proc_name, remote_ip, resolved_domain) in entries.into_iter().take(40) {
                    let display = if let Some(ref dom) = resolved_domain {
                        format!("{proc_name}  ·  {dom} ({remote_ip})")
                    } else {
                        format!("{proc_name}  ·  {remote_ip}")
                    };
                    let row_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
                    row_box.set_margin_start(12);
                    row_box.set_margin_end(12);
                    row_box.set_margin_top(4);
                    row_box.set_margin_bottom(4);
                    let lbl = label(&display);
                    lbl.set_hexpand(true);
                    row_box.append(&lbl);

                    let add_prof = gtk::Button::with_label("+ Profil");
                    add_prof.add_css_class("flat");
                    let weak = Rc::downgrade(ui);
                    let p_name = {
                        let builtin = ui
                            .catalog
                            .borrow()
                            .services
                            .contains_key(&proc_name.to_ascii_lowercase());
                        if builtin {
                            format!("{proc_name} (canlı)")
                        } else {
                            proc_name.clone()
                        }
                    };
                    let ip_c = remote_ip.clone();
                    let dom_c = resolved_domain.clone();
                    add_prof.connect_clicked(move |_| {
                        if let Some(ui) = weak.upgrade() {
                            {
                                let mut prefs = ui.preferences.borrow_mut();
                                let doms = prefs
                                    .profile
                                    .custom_services
                                    .entry(p_name.clone())
                                    .or_default();
                                if let Some(ref d) = dom_c
                                    && let Ok(parsed) = d.parse::<Domain>()
                                {
                                    doms.insert(parsed);
                                }
                                prefs
                                    .profile
                                    .service_ips
                                    .entry(p_name.clone())
                                    .or_default()
                                    .insert(ip_c.clone());
                                prefs.profile.services.insert(p_name.clone());
                            }
                            ui.save();
                            ui.draw_catalog();
                            ui.notify(&format!("{p_name} profiline eklendi."));
                        }
                    });
                    row_box.append(&add_prof);

                    if let Some(dom) = resolved_domain
                        && let Ok(parsed) = dom.parse::<Domain>()
                    {
                        let add_hyb = gtk::Button::with_label("+ Hibrit");
                        add_hyb.add_css_class("flat");
                        let weak = Rc::downgrade(ui);
                        let parsed_hyb = parsed.clone();
                        add_hyb.connect_clicked(move |_| {
                            if let Some(ui) = weak.upgrade() {
                                ui.preferences
                                    .borrow_mut()
                                    .profile
                                    .hybrid_vpn_domains
                                    .insert(parsed_hyb.clone());
                                ui.save();
                                ui.draw_hybrid_domains();
                                ui.notify(&format!(
                                    "{} Hibrit VPN'e eklendi.",
                                    parsed_hyb.as_str()
                                ));
                            }
                        });
                        row_box.append(&add_hyb);

                        let add_blk = gtk::Button::with_label("+ Engelle");
                        add_blk.add_css_class("flat");
                        let weak = Rc::downgrade(ui);
                        add_blk.connect_clicked(move |_| {
                            if let Some(ui) = weak.upgrade() {
                                ui.preferences
                                    .borrow_mut()
                                    .profile
                                    .dns_blacklist
                                    .insert(parsed.clone());
                                ui.save();
                                ui.draw_adblock_lists();
                                ui.notify(&format!(
                                    "{} AdBlock kara listesine eklendi.",
                                    parsed.as_str()
                                ));
                            }
                        });
                        row_box.append(&add_blk);
                    }
                    ui.live_conn_list.append(&row_box);
                }
            },
        );
    }

    fn draw_process_rules(self: &Rc<Self>) {
        clear(&self.process_rules_list);
        let rules = self.preferences.borrow().process_rules.clone();
        if rules.is_empty() {
            let empty = label("Henüz uygulama/oyun algılama kuralı yok.");
            empty.add_css_class("dim-label");
            empty.set_margin_start(12);
            empty.set_margin_top(8);
            empty.set_margin_bottom(8);
            self.process_rules_list.append(&empty);
            return;
        }
        for (idx, rule) in rules.into_iter().enumerate() {
            let action_label = match rule.action.as_str() {
                "hybrid" => "Hibrit",
                "vpn" => "VPN",
                "dns_only" => "Sadece DNS",
                _ => "DPI Aşımı",
            };
            let remove = button(&self.strings, "remove");
            let content = row(
                &format!("{}  →  {action_label}", rule.process_name),
                &remove,
            );
            let weak = Rc::downgrade(self);
            remove.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    let mut prefs = ui.preferences.borrow_mut();
                    if idx < prefs.process_rules.len() {
                        prefs.process_rules.remove(idx);
                    }
                    drop(prefs);
                    ui.save();
                    ui.draw_process_rules();
                }
            });
            self.process_rules_list.append(&content);
        }
    }

    fn poll_process_rules(self: &Rc<Self>) {
        let rules = self.preferences.borrow().process_rules.clone();
        if rules.is_empty() || !self.ready.get() || self.acting.get() {
            return;
        }
        if self.process_scan_running.replace(true) {
            return;
        }
        self.work(
            async move {
                tokio::task::spawn_blocking(move || find_matching_user_process_rule(&rules))
                    .await
                    .context("Süreç tarama görevi başarısız")
            },
            |ui, result| {
                ui.process_scan_running.set(false);
                let Ok(matched) = result else { return };
                if ui.acting.get() {
                    return;
                }
                let current_rule = ui.last_process_rule.borrow().clone();
                match (matched, current_rule) {
                    (Some(rule), prev) if prev.as_deref() != Some(rule.process_name.as_str()) => {
                        let status = ui.status.borrow().clone();
                        let was_active = status.active;
                        let cur_mode = ui.current_quick_mode(&status);
                        let target_mode = match rule.action.as_str() {
                            "hybrid" => QuickMode::Hybrid,
                            "dns_only" => QuickMode::DnsOnly,
                            "vpn" => {
                                let prefs = ui.preferences.borrow();
                                match select_vpn_provider(
                                    prefs.wireguard_enabled,
                                    prefs.openvpn_enabled,
                                    status.wireguard_imported,
                                    status.openvpn_profile.is_some(),
                                ) {
                                    Some(spodpi_core::config::VpnProvider::OpenVpn) => {
                                        QuickMode::OpenVpn
                                    }
                                    Some(spodpi_core::config::VpnProvider::WireGuard) => {
                                        QuickMode::WireGuard
                                    }
                                    None => {
                                        drop(prefs);
                                        ui.notify(&format!(
                                            "{} algılandı ancak etkinleştirilmiş hazır VPN profili yok.",
                                            rule.process_name
                                        ));
                                        return;
                                    }
                                }
                            }
                            _ => QuickMode::Dpi,
                        };
                        if !ui.available_quick_modes(&status).contains(&target_mode) {
                            ui.notify(&format!(
                                "{} algılandı ancak hedef mod için gerekli profil hazır değil.",
                                rule.process_name
                            ));
                            return;
                        }
                        if ui.apply_quick_mode_with_scope(target_mode, None).is_ok() {
                            if prev.is_none() {
                                ui.pre_process_mode.set(Some(cur_mode));
                                ui.pre_process_was_active.set(was_active);
                            }
                            ui.last_process_rule
                                .replace(Some(rule.process_name.clone()));
                            if !was_active {
                                ui.action(UiAction::Start);
                            }
                            ui.send_desktop_notification(
                                "Spodpi Otomatik Mod",
                                &format!("{} algılandı, mod uygulanıyor.", rule.process_name),
                            );
                        }
                    }
                    (None, Some(prev_name)) => {
                        ui.last_process_rule.replace(None);
                        let prev_was_active = ui.pre_process_was_active.replace(false);
                        if let Some(prev_mode) = ui.pre_process_mode.take() {
                            if !prev_was_active && ui.status.borrow().active {
                                let (wg_ready, ovpn_ready) = {
                                    let st = ui.status.borrow();
                                    (st.wireguard_imported, st.openvpn_profile.is_some())
                                };
                                let _ = ui.preferences.borrow_mut().apply_quick_mode(
                                    prev_mode.to_core(),
                                    wg_ready,
                                    ovpn_ready,
                                );
                                ui.sync_widgets_from_preferences();
                                ui.save();
                                ui.action(UiAction::Stop);
                            } else {
                                let _ = ui.apply_quick_mode_with_scope(prev_mode, None);
                            }
                            ui.send_desktop_notification(
                                "Spodpi Otomatik Mod",
                                &format!("{prev_name} kapandı, önceki duruma dönüldü."),
                            );
                        }
                    }
                    _ => {}
                }
            },
        );
    }

    fn draw_vpn_bypass_domains(self: &Rc<Self>) {
        clear(&self.vpn_bypass_list);
        let list = self.preferences.borrow().profile.vpn_bypass_domains.clone();
        if list.is_empty() {
            let empty = label("Özel hariç tutulan alan adı yok.");
            empty.add_css_class("dim-label");
            empty.set_margin_start(12);
            empty.set_margin_top(6);
            empty.set_margin_bottom(6);
            self.vpn_bypass_list.append(&empty);
            return;
        }
        for domain in list {
            let remove = button(&self.strings, "remove");
            let content = row(domain.as_str(), &remove);
            let weak = Rc::downgrade(self);
            remove.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.preferences
                        .borrow_mut()
                        .profile
                        .vpn_bypass_domains
                        .remove(&domain);
                    ui.save();
                    ui.draw_vpn_bypass_domains();
                }
            });
            self.vpn_bypass_list.append(&content);
        }
    }

    fn draw_schedule_rules(self: &Rc<Self>) {
        clear(&self.schedule_rules_list);
        let rules = self.preferences.borrow().schedule_rules.clone();
        if rules.is_empty() {
            let empty = label("Henüz saatlik zamanlayıcı kuralı yok.");
            empty.add_css_class("dim-label");
            empty.set_margin_start(12);
            empty.set_margin_top(8);
            empty.set_margin_bottom(8);
            self.schedule_rules_list.append(&empty);
            return;
        }
        for (idx, rule) in rules.into_iter().enumerate() {
            let action_label = match rule.action.as_str() {
                "hybrid" => "Hibrit",
                "vpn" => "VPN",
                "dns_only" => "Sadece DNS",
                "off" => "Bağlantıyı Durdur",
                _ => "DPI Aşımı",
            };
            let remove = button(&self.strings, "remove");
            let content = row(&format!("{}  →  {action_label}", rule.time_hhmm), &remove);
            let weak = Rc::downgrade(self);
            remove.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    {
                        let mut prefs = ui.preferences.borrow_mut();
                        if idx < prefs.schedule_rules.len() {
                            prefs.schedule_rules.remove(idx);
                        }
                    }
                    ui.save();
                    ui.draw_schedule_rules();
                }
            });
            self.schedule_rules_list.append(&content);
        }
    }

    fn poll_schedule_rules(self: &Rc<Self>) {
        let rules = self.preferences.borrow().schedule_rules.clone();
        if rules.is_empty() || !self.ready.get() || self.acting.get() {
            return;
        }
        let (today, now_hhmm) = current_local_date_and_hhmm();
        let due_indices = {
            let mut executed = self.executed_schedule_keys.borrow_mut();
            collect_due_schedule_rules(&rules, &today, &now_hhmm, &mut executed)
        };
        if due_indices.is_empty() {
            return;
        }
        for idx in due_indices {
            if self.acting.get() {
                // Geçici meşguliyette kuralı tüketme; sonraki yoklamada yeniden dene.
                self.executed_schedule_keys.borrow_mut().remove(&(
                    today.clone(),
                    now_hhmm.clone(),
                    idx,
                ));
                break;
            }
            let rule = &rules[idx];
            match rule.action.as_str() {
                "off" => {
                    if self.status.borrow().active || self.status.borrow().kill_switch_active {
                        self.action(UiAction::Stop);
                    }
                    self.send_desktop_notification(
                        "Spodpi Zamanlayıcı",
                        &format!("{now_hhmm} kuralı: Bağlantı durduruluyor."),
                    );
                }
                other => {
                    let status = self.status.borrow().clone();
                    let target = match other {
                        "hybrid" => QuickMode::Hybrid,
                        "dns_only" => QuickMode::DnsOnly,
                        "vpn" => {
                            let prefs = self.preferences.borrow();
                            match select_vpn_provider(
                                prefs.wireguard_enabled,
                                prefs.openvpn_enabled,
                                status.wireguard_imported,
                                status.openvpn_profile.is_some(),
                            ) {
                                Some(spodpi_core::config::VpnProvider::OpenVpn) => {
                                    QuickMode::OpenVpn
                                }
                                Some(spodpi_core::config::VpnProvider::WireGuard) => {
                                    QuickMode::WireGuard
                                }
                                None => {
                                    drop(prefs);
                                    self.notify(&format!(
                                        "{now_hhmm} zamanlayıcısı atlandı: etkinleştirilmiş hazır VPN profili yok."
                                    ));
                                    continue;
                                }
                            }
                        }
                        _ => QuickMode::Dpi,
                    };
                    if !self.available_quick_modes(&status).contains(&target) {
                        self.notify(&format!(
                            "{now_hhmm} zamanlayıcısı atlandı: hedef mod için gerekli profil hazır değil."
                        ));
                        continue;
                    }
                    if self.apply_quick_mode_with_scope(target, None).is_ok() {
                        if !status.active {
                            self.action(UiAction::Start);
                        }
                        self.send_desktop_notification(
                            "Spodpi Zamanlayıcı",
                            &format!("{now_hhmm} kuralı uygulandı."),
                        );
                    }
                }
            }
        }
    }

    fn run_dns_benchmark(self: &Rc<Self>) {
        self.notify("Şifreli DNS (DoH) sağlayıcıları gerçek DNS sorgusuyla ölçülüyor…");
        self.work(
            async move {
                let providers = [
                    (
                        DnsProvider::Cloudflare,
                        "Cloudflare (1.1.1.1)",
                        "https://1.1.1.1/dns-query",
                    ),
                    (
                        DnsProvider::Quad9,
                        "Quad9 (9.9.9.9)",
                        "https://dns.quad9.net/dns-query",
                    ),
                    (
                        DnsProvider::Google,
                        "Google (8.8.8.8)",
                        "https://dns.google/dns-query",
                    ),
                    (
                        DnsProvider::AdGuard,
                        "AdGuard (94.140.14.14)",
                        "https://dns.adguard-dns.com/dns-query",
                    ),
                ];
                let mut tasks = tokio::task::JoinSet::new();
                for (prov, name, doh_url) in providers {
                    tasks.spawn(async move {
                        let mut best: Option<u128> = None;
                        for _ in 0..2 {
                            if let Ok(ms) = measure_verified_doh_query(doh_url).await {
                                best = Some(best.map_or(ms, |b| b.min(ms)));
                            }
                        }
                        (prov, name, best)
                    });
                }
                let mut results = Vec::new();
                while let Some(Ok(item)) = tasks.join_next().await {
                    results.push(item);
                }
                results.sort_by_key(|(_, _, ms)| ms.unwrap_or(u128::MAX));
                Ok(results)
            },
            |ui, result| {
                let Ok(results) = result else { return };
                let win = adw::Window::builder()
                    .title("DNS Hız Karşılaştırması")
                    .transient_for(&ui.window)
                    .modal(true)
                    .default_width(440)
                    .resizable(false)
                    .build();
                let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
                outer.append(&adw::HeaderBar::new());
                let body = gtk::Box::new(gtk::Orientation::Vertical, 10);
                body.set_margin_top(16);
                body.set_margin_bottom(18);
                body.set_margin_start(18);
                body.set_margin_end(18);
                body.append(&label(
                    "DoT (port 853) bağlantı gecikmesine göre en hızlıdan yavaşa sıralama:",
                ));
                let list_box = list();
                for (idx, (prov, name, ms)) in results.into_iter().enumerate() {
                    let row_box = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                    row_box.set_margin_start(12);
                    row_box.set_margin_end(12);
                    row_box.set_margin_top(6);
                    row_box.set_margin_bottom(6);
                    let ms_txt = ms
                        .map(|v| format!("{v} ms"))
                        .unwrap_or_else(|| "Erişilemedi".to_owned());
                    let badge = if idx == 0 && ms.is_some() {
                        format!("★ {name}  ·  {ms_txt}")
                    } else {
                        format!("{name}  ·  {ms_txt}")
                    };
                    let lbl = label(&badge);
                    lbl.set_hexpand(true);
                    row_box.append(&lbl);
                    let pick = gtk::Button::with_label("Seç");
                    if idx == 0 && ms.is_some() {
                        pick.add_css_class("suggested-action");
                    }
                    let weak = Rc::downgrade(ui);
                    let win_ref = win.clone();
                    pick.connect_clicked(move |_| {
                        if let Some(ui) = weak.upgrade() {
                            {
                                let mut prefs = ui.preferences.borrow_mut();
                                if prefs.profile.dns == DnsMode::Off {
                                    prefs.profile.dns = DnsMode::Dot;
                                }
                                prefs.profile.dns_provider = prov;
                            }
                            let dns_idx = ui.preferences.borrow().profile.dns as u32;
                            ui.dns_choice.set_selected(dns_idx);
                            ui.dns_provider_choice.set_selected(prov as u32);
                            ui.save();
                            ui.notify(&format!("En hızlı DNS seçildi: {name}"));
                            win_ref.close();
                        }
                    });
                    row_box.append(&pick);
                    list_box.append(&row_box);
                }
                body.append(&list_box);
                outer.append(&body);
                win.set_content(Some(&outer));
                win.present();
            },
        );
    }

    fn show_privacy_audit(self: &Rc<Self>) {
        self.notify("Gizlilik ve bağlantı sağlığı taranıyor…");
        let status_snap = self.status.borrow().clone();
        let prof_snap = self.preferences.borrow().profile.clone();
        self.work(
            async move {
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(4))
                    .user_agent(concat!("spodpi/", env!("CARGO_PKG_VERSION")))
                    .build()?;
                let discord_ok = client.head("https://discord.com").send().await.is_ok();
                let cf_ok = client.head("https://1.1.1.1").send().await.is_ok();
                Ok((status_snap, prof_snap, discord_ok, cf_ok))
            },
            |ui, result| {
                let Ok((st, prof, discord_ok, cf_ok)) = result else {
                    return;
                };
                let mut score = 0u32;
                let connected = st.active;
                let dns_on = prof.dns != DnsMode::Off;
                let adblock_on = dns_on && prof.dns_adblock;
                let vpn_configured = {
                    let prefs = ui.preferences.borrow();
                    prefs.wireguard_enabled
                        || prefs.openvpn_enabled
                        || (prefs.singbox_enabled && prof.singbox_tun)
                };
                let ipv6_ok = !vpn_configured || prof.block_ipv6_on_vpn;
                let watchdog_on = prof.auto_reconnect;
                if connected {
                    score += 20;
                }
                if dns_on {
                    score += 20;
                }
                if adblock_on {
                    score += 15;
                }
                if ipv6_ok {
                    score += 15;
                }
                if watchdog_on {
                    score += 10;
                }
                if discord_ok {
                    score += 10;
                }
                if cf_ok {
                    score += 10;
                }

                let win = adw::Window::builder()
                    .title("Gizlilik & Bağlantı Sağlık Puanı")
                    .transient_for(&ui.window)
                    .modal(true)
                    .default_width(480)
                    .resizable(false)
                    .build();
                let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
                outer.append(&adw::HeaderBar::new());
                let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
                body.set_margin_top(18);
                body.set_margin_bottom(20);
                body.set_margin_start(20);
                body.set_margin_end(20);

                let score_lbl = gtk::Label::new(Some(&format!("{score} / 100")));
                score_lbl.add_css_class("title-1");
                body.append(&score_lbl);
                let grade = if score >= 85 {
                    "Mükemmel koruma ve erişim"
                } else if score >= 60 {
                    "İyi — birkaç ayar daha güçlendirilebilir"
                } else {
                    "Temel seviye — aşağıdaki önerileri tek tıkla açabilirsiniz"
                };
                let grade_lbl = label(grade);
                grade_lbl.add_css_class("dim-label");
                grade_lbl.set_halign(gtk::Align::Center);
                body.append(&grade_lbl);

                let checks_list = list();
                type FixFn = Box<dyn Fn(&Rc<Desktop>)>;
                let add_row =
                    |text: &str, ok: bool, fix_label: Option<&str>, fix_cb: Option<FixFn>| {
                        let r = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                        r.set_margin_start(12);
                        r.set_margin_end(12);
                        r.set_margin_top(6);
                        r.set_margin_bottom(6);
                        let mark = if ok { "✓" } else { "✗" };
                        let l = label(&format!("{mark}  {text}"));
                        l.set_hexpand(true);
                        r.append(&l);
                        if !ok && let (Some(fl), Some(cb)) = (fix_label, fix_cb) {
                            let b = gtk::Button::with_label(fl);
                            b.add_css_class("suggested-action");
                            let weak = Rc::downgrade(ui);
                            let win_ref = win.clone();
                            b.connect_clicked(move |_| {
                                if let Some(ui) = weak.upgrade() {
                                    cb(&ui);
                                    win_ref.close();
                                }
                            });
                            r.append(&b);
                        }
                        checks_list.append(&r);
                    };

                add_row("Spodpi Bağlantısı Aktif", connected, None, None);
                add_row(
                    "Şifreli DNS (DoH / DoT) Etkin",
                    dns_on,
                    Some("DNS Aç"),
                    Some(Box::new(|ui| {
                        ui.preferences.borrow_mut().profile.dns = DnsMode::Dot;
                        let prev = ui.syncing_widgets.replace(true);
                        ui.dns_choice.set_selected(DnsMode::Dot as u32);
                        ui.syncing_widgets.set(prev);
                        ui.update_dns_warning();
                        ui.sync_conditional_visibility();
                        ui.save();
                        if ui.status.borrow().active {
                            ui.dirty_banner.set_reveal_child(true);
                        }
                        ui.notify("Şifreli DNS (DoT) açıldı.");
                    })),
                );
                add_row(
                    "DNS AdBlock Koruması Etkin",
                    adblock_on,
                    Some("AdBlock Aç"),
                    Some(Box::new(|ui| {
                        let dns_mode = {
                            let mut p = ui.preferences.borrow_mut();
                            if p.profile.dns == DnsMode::Off {
                                p.profile.dns = DnsMode::Dot;
                            }
                            p.profile.dns_adblock = true;
                            p.profile.dns
                        };
                        let prev = ui.syncing_widgets.replace(true);
                        ui.dns_choice.set_selected(dns_mode as u32);
                        ui.dns_adblock_check.set_active(true);
                        ui.syncing_widgets.set(prev);
                        ui.update_dns_warning();
                        ui.sync_conditional_visibility();
                        ui.save();
                        if ui.status.borrow().active {
                            ui.dirty_banner.set_reveal_child(true);
                        }
                        ui.notify("AdBlock etkinleştirildi.");
                    })),
                );
                if vpn_configured {
                    add_row(
                        "VPN IPv6 Sızıntı Koruması",
                        ipv6_ok,
                        Some("IPv6 Engelle"),
                        Some(Box::new(|ui| {
                            ui.preferences.borrow_mut().profile.block_ipv6_on_vpn = true;
                            let prev = ui.syncing_widgets.replace(true);
                            ui.block_ipv6_check.set_active(true);
                            ui.syncing_widgets.set(prev);
                            ui.save();
                            if ui.status.borrow().active {
                                ui.dirty_banner.set_reveal_child(true);
                            }
                            ui.notify("IPv6 sızıntı koruması açıldı.");
                        })),
                    );
                }
                add_row(
                    "Kopma Bekçisi (Otomatik Yeniden Bağlanma)",
                    watchdog_on,
                    Some("Watchdog Aç"),
                    Some(Box::new(|ui| {
                        ui.preferences.borrow_mut().profile.auto_reconnect = true;
                        let prev = ui.syncing_widgets.replace(true);
                        ui.auto_reconnect_check.set_active(true);
                        ui.syncing_widgets.set(prev);
                        ui.save();
                        if ui.status.borrow().active {
                            ui.dirty_banner.set_reveal_child(true);
                        }
                        ui.notify("Kopma Bekçisi (Watchdog) açıldı.");
                    })),
                );
                add_row("Discord HTTPS Erişimi", discord_ok, None, None);
                add_row("Genel İnternet / Cloudflare Erişimi", cf_ok, None, None);

                body.append(&checks_list);
                outer.append(&body);
                win.set_content(Some(&outer));
                win.present();
            },
        );
    }

    fn run_autopilot(self: &Rc<Self>) {
        self.notify(
            "Auto-Pilot başladı: doğrulanmış DoH DNS yanıtı ve en iyi DPI stratejisi belirleniyor…",
        );
        self.work(
            async move {
                let providers = [
                    (
                        DnsProvider::Cloudflare,
                        "Cloudflare",
                        "https://1.1.1.1/dns-query",
                    ),
                    (
                        DnsProvider::Quad9,
                        "Quad9",
                        "https://dns.quad9.net/dns-query",
                    ),
                    (
                        DnsProvider::Google,
                        "Google",
                        "https://dns.google/dns-query",
                    ),
                    (
                        DnsProvider::AdGuard,
                        "AdGuard",
                        "https://dns.adguard-dns.com/dns-query",
                    ),
                ];
                let mut best: Option<(u128, DnsProvider, &'static str)> = None;
                for (prov, name, url) in providers {
                    if let Ok(ms) = measure_verified_doh_query(url).await
                        && best.as_ref().is_none_or(|b| ms < b.0)
                    {
                        best = Some((ms, prov, name));
                    }
                }
                Ok(best)
            },
            |ui, result| {
                if let Ok(Some((ms, prov, name))) = result {
                    {
                        let mut prefs = ui.preferences.borrow_mut();
                        prefs.profile.dns = DnsMode::Doh;
                        prefs.profile.dns_provider = prov;
                        prefs.profile.auto_reconnect = true;
                        prefs.profile.dns_only = false;
                        prefs.profile.wireguard = false;
                        prefs.profile.openvpn = false;
                        prefs.profile.hybrid_vpn = false;
                        prefs.profile.singbox_enabled = false;
                        prefs.profile.http_proxy = false;
                    }
                    ui.sync_widgets_from_preferences();
                    ui.render_mode_badge(&ui.status.borrow());
                    ui.save();
                    ui.notify(&format!(
                        "Auto-Pilot: Doğrulanmış en hızlı DoH DNS {name} ({ms} ms) seçildi, şimdi en iyi DPI stratejisi taranıyor…"
                    ));
                } else {
                    ui.notify(
                        "Auto-Pilot: Hiçbir DoH sağlayıcısından doğrulanmış DNS yanıtı alınamadı; mevcut DNS ayarı korundu.",
                    );
                }
                ui.action(UiAction::Find);
            },
        );
    }

    fn bulk_import_vpn(self: &Rc<Self>, is_wireguard: bool) {
        let title = if is_wireguard {
            "Toplu WireGuard İçe Aktar (.conf / .zip)"
        } else {
            "Toplu OpenVPN İçe Aktar (.ovpn / .zip)"
        };
        let chooser = gtk::FileChooserNative::new(
            Some(title),
            Some(&self.window),
            gtk::FileChooserAction::Open,
            None,
            None,
        );
        chooser.set_select_multiple(true);
        let weak = Rc::downgrade(self);
        chooser.connect_response(move |dialog, response| {
            if response == gtk::ResponseType::Accept
                && let Some(ui) = weak.upgrade()
            {
                let files = dialog.files();
                let mut paths = Vec::new();
                for i in 0..files.n_items() {
                    if let Some(obj) = files.item(i)
                        && let Ok(file) = obj.downcast::<gtk::gio::File>()
                        && let Some(path) = file.path()
                    {
                        paths.push(path);
                    }
                }
                if !paths.is_empty() {
                    ui.import_vpn_paths(paths, is_wireguard);
                }
            }
            dialog.destroy();
        });
        chooser.show();
    }

    fn import_vpn_paths(self: &Rc<Self>, paths: Vec<std::path::PathBuf>, is_wireguard: bool) {
        let backend = self.backend.clone();
        self.notify("VPN profilleri toplu olarak içe aktarılıyor…");
        self.work(
            async move {
                let (items, pre_failed, limit_skipped) =
                    collect_bulk_vpn_items(&paths, is_wireguard).await?;
                let mut imported = 0usize;
                let mut failed = pre_failed;
                for (name, content) in items {
                    let res: Result<()> = if is_wireguard {
                        let req = serde_json::to_string(&WireguardConfigRequest {
                            name,
                            config: content,
                        })?;
                        backend
                            .call::<_, ()>("SaveWireguardProfile", &(req,))
                            .await
                            .map(|_| ())
                    } else {
                        let req = serde_json::to_string(&OpenvpnConfigRequest {
                            name,
                            config: content,
                            username: String::new(),
                            password: String::new(),
                        })?;
                        backend
                            .call::<_, ()>("SaveOpenvpnConfig", &(req,))
                            .await
                            .map(|_| ())
                    };
                    if res.is_ok() {
                        imported += 1;
                    } else {
                        failed += 1;
                    }
                }
                Ok((imported, failed, limit_skipped))
            },
            |ui, result| match result {
                Ok((imported, failed, limit_skipped)) => {
                    ui.poll();
                    let mut msg = if failed == 0 {
                        format!("{imported} VPN profili başarıyla içe aktarıldı")
                    } else {
                        format!("{imported} profil içe aktarıldı, {failed} geçersiz/okunamayan dosya atlandı")
                    };
                    if limit_skipped > 0 {
                        msg.push_str(&format!(
                            " (en fazla {MAX_BULK_VPN_PROFILES} profil sınırı nedeniyle {limit_skipped} fazla öğe alınmadı)"
                        ));
                    }
                    msg.push('.');
                    ui.notify(&msg);
                }
                Err(err) => ui.notify(&format!("Toplu içe aktarma hatası: {err}")),
            },
        );
    }

    fn export_service_profiles(self: &Rc<Self>) {
        let chooser = gtk::FileChooserNative::new(
            Some("Servis Profillerini Dışa Aktar (.json)"),
            Some(&self.window),
            gtk::FileChooserAction::Save,
            None,
            None,
        );
        chooser.set_current_name("spodpi-servis-profilleri.json");
        let weak = Rc::downgrade(self);
        chooser.connect_response(move |dialog, response| {
            if response == gtk::ResponseType::Accept
                && let Some(ui) = weak.upgrade()
                && let Some(path) = dialog.file().and_then(|f| f.path())
            {
                let bundle = {
                    let prefs = ui.preferences.borrow();
                    serde_json::json!({
                        "custom_services": prefs.profile.custom_services,
                        "service_overrides": prefs.profile.service_overrides,
                        "service_ips": prefs.profile.service_ips,
                    })
                };
                ui.work(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let text = serde_json::to_string_pretty(&bundle)?;
                            preferences::write_private_atomic(&path, text.as_bytes())
                        })
                        .await??;
                        Ok(())
                    },
                    |ui, res| match res {
                        Ok(()) => ui.notify("Servis profilleri (.json) dışa aktarıldı."),
                        Err(err) => ui.notify(&format!("Dışa aktarma hatası: {err}")),
                    },
                );
            }
            dialog.destroy();
        });
        chooser.show();
    }

    fn import_service_profiles(self: &Rc<Self>) {
        let chooser = gtk::FileChooserNative::new(
            Some("Servis Profili İçe Aktar (.json)"),
            Some(&self.window),
            gtk::FileChooserAction::Open,
            None,
            None,
        );
        let weak = Rc::downgrade(self);
        chooser.connect_response(move |dialog, response| {
            if response == gtk::ResponseType::Accept
                && let Some(ui) = weak.upgrade()
                && let Some(path) = dialog.file().and_then(|f| f.path())
            {
                let base_prefs = ui.preferences.borrow().clone();
                let catalog = ui.catalog.borrow().clone();
                ui.work(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let raw =
                                preferences::read_bounded_regular_file(&path, MAX_REQUEST_BYTES)?;
                            let text = String::from_utf8(raw)
                                .context("Servis profili dosyası geçerli UTF-8 değil")?;
                            let (staged, count) =
                                merge_service_profiles_json(&base_prefs, &text, &catalog)?;
                            staged.save()?;
                            Ok((staged, count))
                        })
                        .await?
                    },
                    |ui, res| match res {
                        Ok((staged, count)) => {
                            ui.preferences.replace(staged);
                            ui.refresh_saved_mtime();
                            ui.draw_catalog();
                            ui.notify(&format!("{count} servis profili doğrulanıp içe aktarıldı."));
                        }
                        Err(err) => ui.notify(&format!("Profil içe aktarma hatası: {err}")),
                    },
                );
            }
            dialog.destroy();
        });
        chooser.show();
    }

    fn draw_wifi_rules(self: &Rc<Self>) {
        clear(&self.wifi_rules_list);
        let rules = self.preferences.borrow().wifi_rules.clone();
        if rules.is_empty() {
            let empty = label("Henüz Wi-Fi otomasyon kuralı yok.");
            empty.add_css_class("dim-label");
            empty.set_margin_start(12);
            empty.set_margin_end(12);
            empty.set_margin_top(8);
            empty.set_margin_bottom(8);
            self.wifi_rules_list.append(&empty);
            return;
        }
        for (idx, rule) in rules.into_iter().enumerate() {
            let action_label = match rule.action.as_str() {
                "vpn" => "VPN",
                "vpn_killswitch" => "VPN + Kill Switch",
                "dns_only" => "Sadece DNS",
                "off" => "Durdur",
                _ => "DPI Aşımı",
            };
            let remove = button(&self.strings, "remove");
            let content = row(&format!("{}  →  {action_label}", rule.ssid), &remove);
            let weak = Rc::downgrade(self);
            remove.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    let mut prefs = ui.preferences.borrow_mut();
                    if idx < prefs.wifi_rules.len() {
                        prefs.wifi_rules.remove(idx);
                    }
                    drop(prefs);
                    ui.save();
                    ui.draw_wifi_rules();
                }
            });
            self.wifi_rules_list.append(&content);
        }
    }

    fn check_wifi_automation(self: &Rc<Self>) {
        let rules = self.preferences.borrow().wifi_rules.clone();
        if rules.is_empty() || self.acting.get() || !self.ready.get() {
            return;
        }
        self.work(
            async move {
                let out = tokio::process::Command::new("nmcli")
                    .args(["-t", "-f", "active,ssid", "dev", "wifi"])
                    .output()
                    .await?;
                let text = String::from_utf8_lossy(&out.stdout);
                let active_ssid = text.lines().find_map(|line| {
                    let (active, ssid) = line.split_once(':')?;
                    (active == "yes" && !ssid.trim().is_empty())
                        .then(|| ssid.trim().replace("\\:", ":"))
                });
                Ok(active_ssid)
            },
            move |ui, result| {
                let ssid = match result {
                    Ok(Some(ssid)) => ssid,
                    Ok(None) => {
                        ui.last_ssid.replace(None);
                        return;
                    }
                    Err(_) => return,
                };
                if ui.acting.get() {
                    return;
                }
                if ui.last_ssid.borrow().as_deref() == Some(ssid.as_str()) {
                    return;
                }
                let Some(rule) = ui
                    .preferences
                    .borrow()
                    .wifi_rules
                    .iter()
                    .find(|r| r.ssid == ssid)
                    .cloned()
                else {
                    ui.last_ssid.replace(Some(ssid));
                    return;
                };
                let status = ui.status.borrow().clone();
                let applied = match rule.action.as_str() {
                    "off" => {
                        if status.active || status.kill_switch_active {
                            ui.action(UiAction::Stop);
                        }
                        true
                    }
                    "dns_only" => match ui.select_quick_mode(QuickMode::DnsOnly) {
                        Ok(()) => {
                            if !status.active {
                                ui.action(UiAction::Start);
                            }
                            true
                        }
                        Err(_) => false,
                    },
                    "vpn" | "vpn_killswitch" => {
                        let ks = rule.action == "vpn_killswitch";
                        let chosen = {
                            let p = ui.preferences.borrow();
                            select_vpn_provider(
                                p.wireguard_enabled,
                                p.openvpn_enabled,
                                status.wireguard_imported,
                                status.openvpn_profile.is_some(),
                            )
                        };
                        if let Some(provider) = chosen {
                            let target_mode = match provider {
                                spodpi_core::config::VpnProvider::OpenVpn => QuickMode::OpenVpn,
                                spodpi_core::config::VpnProvider::WireGuard => QuickMode::WireGuard,
                            };
                            let prev_prefs = ui.preferences.borrow().clone();
                            let (wg_ready, ovpn_ready) =
                                (status.wireguard_imported, status.openvpn_profile.is_some());
                            let mut candidate = prev_prefs.clone();
                            candidate.profile.kill_switch = ks;
                            if ks {
                                candidate.profile.traffic_mode = TrafficMode::System;
                                candidate.profile.http_proxy = false;
                            }
                            match candidate.apply_quick_mode(
                                target_mode.to_core(),
                                wg_ready,
                                ovpn_ready,
                            ) {
                                Ok(()) => {
                                    ui.preferences.replace(candidate);
                                    ui.sync_widgets_from_preferences();
                                    ui.render_mode_badge(&ui.status.borrow());
                                    if status.active {
                                        ui.action(UiAction::SwitchQuickMode(Box::new(prev_prefs)));
                                    } else {
                                        ui.save();
                                        ui.action(UiAction::Start);
                                    }
                                    true
                                }
                                Err(msg) => {
                                    ui.notify(&msg);
                                    false
                                }
                            }
                        } else {
                            ui.notify(&format!(
                                "Wi-Fi otomasyonu ({ssid}): etkinleştirilmiş hazır VPN profili bulunamadı."
                            ));
                            false
                        }
                    }
                    _ => match ui.select_quick_mode(QuickMode::Dpi) {
                        Ok(()) => {
                            if !status.active {
                                ui.action(UiAction::Start);
                            }
                            true
                        }
                        Err(_) => false,
                    },
                };
                if applied {
                    ui.last_ssid.replace(Some(ssid.clone()));
                    ui.notify(&format!("Wi-Fi otomasyonu başlatıldı: {ssid}"));
                }
            },
        );
    }

    fn send_desktop_notification(&self, title: &str, body: &str) {
        if !self.preferences.borrow().desktop_notifications {
            return;
        }
        if let Some(app) = self.window.application() {
            let notification = gtk::gio::Notification::new(title);
            notification.set_body(Some(body));
            app.send_notification(Some("spodpi-status"), &notification);
        }
    }

    fn run_leak_test(self: &Rc<Self>) {
        self.leak_button.set_sensitive(false);
        self.leak_result
            .set_label("DNS gözlemi ve IPv4/IPv6 çıkış testi yapılıyor…");
        self.leak_result.set_visible(true);
        let status = self.status.borrow().clone();
        self.work(
            async move {
                let client = build_safe_public_client(Duration::from_secs(4))?;
                let v4_outcome = probe_ip_endpoint(&client, "https://api4.ipify.org", false).await;
                let v6_outcome = probe_ip_endpoint(&client, "https://api6.ipify.org", true).await;
                Ok(format_leak_test_summary(&v4_outcome, &v6_outcome, &status))
            },
            |ui, result| {
                ui.leak_button.set_sensitive(true);
                match result {
                    Ok(text) => ui.leak_result.set_label(&text),
                    Err(error) => ui.leak_result.set_label(&format!("Test hatası: {error}")),
                }
                ui.leak_result.set_visible(true);
            },
        );
    }

    fn run_probe(self: &Rc<Self>) {
        if self.probing.replace(true) {
            return;
        }
        self.probe_button.set_sensitive(false);
        self.probe_result.set_label("Erişim testi yapılıyor…");
        self.probe_result.set_visible(true);

        let targets = {
            let prefs = self.preferences.borrow();
            let catalog = self.catalog.borrow();
            let mut list = prefs.profile.probe_targets(&catalog);
            list.truncate(6);
            list
        };
        if targets.is_empty() {
            self.probing.set(false);
            self.probe_button.set_sensitive(true);
            self.probe_result
                .set_label("Test edilecek seçili servis, alan adı veya IP bulunamadı.");
            return;
        }
        let status = self.status.borrow();
        let proxy_port = status.proxy_port;
        let http_proxy_port = status.http_proxy_port;
        drop(status);

        self.work(
            async move {
                let mut builder = reqwest::Client::builder()
                    .https_only(true)
                    .timeout(Duration::from_secs(5))
                    .connect_timeout(Duration::from_secs(4))
                    .user_agent("Spodpi");
                if let Some(port) = proxy_port
                    && let Ok(proxy) = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))
                {
                    builder = builder.proxy(proxy);
                } else if let Some(port) = http_proxy_port
                    && let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
                {
                    builder = builder.proxy(proxy);
                }
                let client = builder.build()?;
                let mut tasks = tokio::task::JoinSet::new();
                for target in targets {
                    let client = client.clone();
                    tasks.spawn(async move {
                        let started = std::time::Instant::now();
                        let label = target.display_host();
                        let url = target.https_url();
                        match client.head(&url).send().await {
                            Ok(resp) => {
                                let code = resp.status().as_u16();
                                let ms = started.elapsed().as_millis();
                                if code < 500 {
                                    format!("{label} · {ms} ms (HTTP {code}) ✓")
                                } else {
                                    format!("{label} · HTTP {code} ({ms} ms) ✗")
                                }
                            }
                            Err(_) => format!("{label} · Erişilemiyor ✗"),
                        }
                    });
                }
                let mut lines = Vec::new();
                while let Some(res) = tasks.join_next().await {
                    if let Ok(line) = res {
                        lines.push(line);
                    }
                }
                lines.sort();
                Ok(lines.join("  ·  "))
            },
            |ui, result| {
                ui.probing.set(false);
                ui.probe_button.set_sensitive(true);
                match result {
                    Ok(summary) => {
                        ui.probe_result.set_label(&summary);
                        ui.probe_result.set_visible(true);
                    }
                    Err(error) => {
                        ui.probe_result.set_label(&format!("Test hatası: {error}"));
                        ui.probe_result.set_visible(true);
                    }
                }
            },
        );
    }

    fn import_domains_file(self: &Rc<Self>, path: &Path) {
        let path = path.to_path_buf();
        let base_prefs = self.preferences.borrow().clone();
        let catalog = self.catalog.borrow().clone();
        self.work(
            async move {
                tokio::task::spawn_blocking(move || {
                    let raw = preferences::read_bounded_regular_file(&path, MAX_REQUEST_BYTES)?;
                    let content = String::from_utf8(raw)
                        .context("Alan adı dosyası geçerli UTF-8 metni değil")?;
                    let (staged, added) = merge_domains_txt(&base_prefs, &content, &catalog)?;
                    staged.save()?;
                    Ok((staged, added))
                })
                .await?
            },
            |ui, res| match res {
                Ok((staged, added)) => {
                    ui.preferences.replace(staged);
                    ui.refresh_saved_mtime();
                    ui.draw_domains();
                    ui.notify(&format!("{added} yeni alan adı doğrulanıp içe aktarıldı."));
                }
                Err(error) => ui.notify(&format!("Alan adı içe aktarma hatası: {error}")),
            },
        );
    }

    fn export_domains_file(self: &Rc<Self>, path: &Path) {
        let path = path.to_path_buf();
        let content = self
            .preferences
            .borrow()
            .profile
            .domains
            .iter()
            .map(Domain::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        self.work(
            async move {
                tokio::task::spawn_blocking(move || {
                    preferences::write_private_atomic(&path, content.as_bytes())
                })
                .await??;
                Ok(())
            },
            |ui, res| match res {
                Ok(()) => ui.notify("Alan adı listesi dışa aktarıldı."),
                Err(error) => ui.notify(&format!("Dışa aktarma hatası: {error}")),
            },
        );
    }

    fn copy_diagnostics(self: &Rc<Self>) {
        let status = self.status.borrow().clone();
        let profile = self.preferences.borrow().profile.clone();
        let logs = self.logs_raw.borrow().join("\n");
        self.work(
            async move {
                let report = repair::diagnose().await;
                let mut out = String::new();
                out.push_str(&format!(
                    "=== Spodpi {} Tanılama Raporu ===\n",
                    env!("CARGO_PKG_VERSION")
                ));
                out.push_str(&format!("Özet: {}\n", report.summary));
                for line in &report.details {
                    out.push_str(&format!("  {line}\n"));
                }
                out.push_str(&format!(
                    "\nDurum: active={}, mode={}, dns={}, wg={}, ovpn={}, kill_switch={}\n",
                    status.active,
                    status
                        .traffic_mode
                        .map_or("Yok", TrafficMode::label_tr),
                    status.dns_active,
                    status.wireguard_active,
                    status.openvpn_active,
                    status.kill_switch_active
                ));
                if let Some(err) = &status.last_error {
                    out.push_str(&format!("Son Hata: {err}\n"));
                }
                out.push_str(&format!(
                    "Profil: isp={}, strategy={:?}, dpi={:?}, quic={:?}, dns={:?}/{:?}, servisler={}\n",
                    profile.isp,
                    profile.strategy,
                    profile.dpi_method,
                    profile.quic_mode,
                    profile.dns,
                    profile.dns_provider,
                    profile.services.len()
                ));
                if !logs.is_empty() {
                    out.push_str("\n=== Son Günlükler ===\n");
                    for line in logs.lines().rev().take(25).collect::<Vec<_>>().into_iter().rev() {
                        out.push_str(line);
                        out.push('\n');
                    }
                }
                Ok(redact_diagnostics(&out))
            },
            |ui, result| match result {
                Ok(text) => {
                    if let Some(display) = gtk::gdk::Display::default() {
                        display.clipboard().set_text(&text);
                        ui.notify("Maskelenmiş tanılama raporu panoya kopyalandı.");
                    }
                }
                Err(error) => ui.notify(&format!("Tanılama hatası: {error}")),
            },
        );
    }

    fn confirm_action<F>(
        self: &Rc<Self>,
        title: &str,
        body_text: &str,
        confirm_label: &str,
        on_confirm: F,
    ) where
        F: Fn(&Rc<Self>) + 'static,
    {
        let dialog = adw::Window::builder()
            .title(title)
            .transient_for(&self.window)
            .modal(true)
            .default_width(420)
            .resizable(false)
            .build();
        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        outer.append(&adw::HeaderBar::new());
        let content = gtk::Box::new(gtk::Orientation::Vertical, 16);
        content.set_margin_top(16);
        content.set_margin_bottom(16);
        content.set_margin_start(16);
        content.set_margin_end(16);
        let msg = label(body_text);
        content.append(&msg);
        let btns = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        btns.set_halign(gtk::Align::End);
        let cancel_btn = gtk::Button::with_label("İptal");
        let dlg_cancel = dialog.clone();
        cancel_btn.connect_clicked(move |_| dlg_cancel.close());
        let ok_btn = gtk::Button::with_label(confirm_label);
        ok_btn.add_css_class("destructive-action");
        let weak = Rc::downgrade(self);
        let dlg_ok = dialog.clone();
        ok_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                on_confirm(&ui);
            }
            dlg_ok.close();
        });
        btns.append(&cancel_btn);
        btns.append(&ok_btn);
        content.append(&btns);
        outer.append(&content);
        dialog.set_content(Some(&outer));
        dialog.present();
    }

    fn sync_widgets_from_preferences(self: &Rc<Self>) {
        let prev_sync = self.syncing_widgets.replace(true);
        let prev_vpn = self.filling_vpn.replace(true);
        let prefs = self.preferences.borrow().clone();
        let profile = &prefs.profile;

        self.wireguard_check.set_active(prefs.wireguard_enabled);
        self.openvpn_check.set_active(prefs.openvpn_enabled);
        self.singbox_check.set_active(prefs.singbox_enabled);
        self.vpn_kill_switch.set_active(profile.kill_switch);
        self.vpn_failover_check.set_active(profile.vpn_failover);
        self.block_ipv6_check.set_active(profile.block_ipv6_on_vpn);
        self.auto_reconnect_check.set_active(profile.auto_reconnect);
        self.singbox_tun_check.set_active(profile.singbox_tun);
        self.vpn_bypass_tr_check.set_active(profile.vpn_bypass_tr);
        self.singbox_uri_entry.set_text(&profile.singbox_uri);
        self.singbox_sub_entry
            .set_text(&prefs.singbox_subscription_url);
        self.dns_choice.set_selected(profile.dns as u32);
        self.dns_provider_choice
            .set_selected(profile.dns_provider as u32);
        self.dns_adblock_check.set_active(profile.dns_adblock);
        self.cat_ads.set_active(profile.dns_categories.ads);
        self.cat_trackers
            .set_active(profile.dns_categories.trackers);
        self.cat_malware.set_active(profile.dns_categories.malware);
        self.cat_social.set_active(profile.dns_categories.social);
        self.custom_dns_entry.set_text(&profile.custom_dns);
        self.custom_dpi_entry.set_text(&profile.custom_dpi_args);
        self.strategy_choice.set_selected(profile.strategy as u32);
        self.quic_choice.set_selected(profile.quic_mode as u32);
        self.theme_choice.set_selected(prefs.theme as u32);
        self.desktop_notif_check
            .set_active(prefs.desktop_notifications);
        self.cgroup_check.set_active(profile.cgroup_tunnel);
        self.lan_proxy_check.set_active(profile.lan_proxy);
        self.http_proxy_check.set_active(profile.http_proxy);
        self.split_switch
            .set_active(profile.traffic_mode == TrafficMode::Split);

        self.filling_vpn.set(prev_vpn);
        self.syncing_widgets.set(prev_sync);

        set_theme(prefs.theme);
        self.refresh_dpi_methods();
        self.draw_catalog();
        self.draw_domains();
        self.draw_apps();
        self.draw_presets();
        self.draw_hybrid_domains();
        self.draw_vpn_bypass_domains();
        self.draw_adblock_lists();
        self.draw_custom_dns_records();
        self.draw_singbox_profiles();
        self.draw_wifi_rules();
        self.draw_process_rules();
        self.draw_schedule_rules();
        self.sync_conditional_visibility();
        self.update_dns_warning();
        let st = self.status.borrow();
        self.render_split(&st);
        self.render_mode_badge(&st);
    }

    fn apply_preset_profile(
        self: &Rc<Self>,
        name: &str,
        mut profile: spodpi_core::config::Profile,
    ) {
        if profile.traffic_mode == TrafficMode::Legacy {
            profile.traffic_mode = TrafficMode::Split;
        }
        profile.normalize();
        {
            let mut prefs = self.preferences.borrow_mut();
            if profile.wireguard {
                prefs.wireguard_enabled = true;
            }
            if profile.openvpn {
                prefs.openvpn_enabled = true;
            }
            if profile.singbox_enabled {
                prefs.singbox_enabled = true;
            }
            prefs.profile = profile;
        }
        self.sync_widgets_from_preferences();
        self.save();
        if self.status.borrow().active {
            self.dirty_banner.set_reveal_child(true);
            self.notify(&format!(
                "Ön ayar yüklendi: {name}. Etkin bağlantıya uygulamak için 'Yeniden Uygula'ya basın."
            ));
        } else {
            self.notify(&format!("Ön ayar uygulandı: {name}"));
        }
    }

    fn restore_loaded_preferences(self: &Rc<Self>, mut loaded: Preferences) {
        loaded.normalize_legacy_traffic_mode();
        let staged = loaded.clone();
        self.work(
            async move {
                tokio::task::spawn_blocking(move || {
                    staged.save()?;
                    Ok(staged)
                })
                .await?
            },
            |ui, res| match res {
                Ok(saved_prefs) => {
                    ui.preferences.replace(saved_prefs);
                    ui.refresh_saved_mtime();
                    ui.sync_widgets_from_preferences();
                    if ui.status.borrow().active {
                        ui.dirty_banner.set_reveal_child(true);
                        ui.notify(
                            "Yedek geri yüklendi. Etkin bağlantıya uygulamak için 'Yeniden Uygula'ya basın.",
                        );
                    } else {
                        ui.notify("Yedek başarıyla geri yüklendi.");
                    }
                }
                Err(error) => {
                    ui.notify(&format!(
                        "Yedek diske kaydedilemedi, önceki ayarlar korundu: {error}"
                    ));
                }
            },
        );
    }

    fn draw_custom_dns_records(self: &Rc<Self>) {
        clear(&self.custom_dns_records_list);
        let records: Vec<(Domain, String)> = self
            .preferences
            .borrow()
            .profile
            .custom_dns_records
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if records.is_empty() {
            let empty = label("Henüz özel yerel DNS kaydı yok.");
            empty.add_css_class("dim-label");
            empty.set_margin_start(12);
            empty.set_margin_top(6);
            empty.set_margin_bottom(6);
            self.custom_dns_records_list.append(&empty);
            return;
        }
        for (domain, ip) in records {
            let row_box = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            row_box.set_margin_start(12);
            row_box.set_margin_end(12);
            row_box.set_margin_top(5);
            row_box.set_margin_bottom(5);
            let lbl = label(&format!("{}  →  {}", domain.as_str(), ip));
            lbl.set_hexpand(true);
            row_box.append(&lbl);
            let rm = button(&self.strings, "remove");
            let weak = Rc::downgrade(self);
            rm.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.preferences
                        .borrow_mut()
                        .profile
                        .custom_dns_records
                        .remove(&domain);
                    ui.save();
                    ui.draw_custom_dns_records();
                }
            });
            row_box.append(&rm);
            self.custom_dns_records_list.append(&row_box);
        }
    }

    fn prompt_password<F>(
        self: &Rc<Self>,
        title: &str,
        message: &str,
        confirm_label: &str,
        on_submit: F,
    ) where
        F: Fn(&Rc<Self>, String) + 'static,
    {
        let dialog = adw::Window::builder()
            .title(title)
            .transient_for(&self.window)
            .modal(true)
            .default_width(380)
            .resizable(false)
            .build();
        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        outer.append(&adw::HeaderBar::new());
        let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
        body.set_margin_top(16);
        body.set_margin_bottom(18);
        body.set_margin_start(18);
        body.set_margin_end(18);
        body.append(&label(message));
        let pass_entry = gtk::PasswordEntry::builder()
            .placeholder_text("Parola")
            .show_peek_icon(true)
            .hexpand(true)
            .build();
        body.append(&pass_entry);
        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        actions.set_halign(gtk::Align::End);
        let cancel = gtk::Button::with_label("İptal");
        let ok = gtk::Button::with_label(confirm_label);
        ok.add_css_class("suggested-action");
        let dlg_cancel = dialog.clone();
        cancel.connect_clicked(move |_| dlg_cancel.close());
        let weak = Rc::downgrade(self);
        let dlg_ok = dialog.clone();
        let pass_ref = pass_entry.clone();
        ok.connect_clicked(move |_| {
            let pw = pass_ref.text().to_string();
            if pw.is_empty() {
                if let Some(ui) = weak.upgrade() {
                    ui.notify("Lütfen bir parola girin.");
                }
                return;
            }
            dlg_ok.close();
            if let Some(ui) = weak.upgrade() {
                on_submit(&ui, pw);
            }
        });
        actions.append(&cancel);
        actions.append(&ok);
        body.append(&actions);
        outer.append(&body);
        dialog.set_content(Some(&outer));
        dialog.present();
    }

    fn show_lan_proxy_qr(self: &Rc<Self>) {
        let status = self.status.borrow().clone();
        if !status.active || (status.http_proxy_port.is_none() && status.proxy_port.is_none()) {
            self.notify(
                "LAN Proxy / PAC QR kodu için önce HTTP Proxy veya SOCKS5 açıkken bağlantıyı başlatın.",
            );
            return;
        }
        let Some(lan_ip) = status
            .lan_proxy_addresses
            .iter()
            .find(|addr| {
                addr.parse::<IpAddr>()
                    .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
            })
            .cloned()
        else {
            self.notify(
                "LAN Proxy paylaşımı etkin değil veya doğrulanmış yerel ağ arayüzü bulunamadı. Önce 'Yerel Ağda Proxy Paylaşımı'nı açıp bağlantıyı yeniden başlatın.",
            );
            return;
        };
        let pac_url = status
            .http_proxy_port
            .map(|p| format!("http://{lan_ip}:{p}/proxy.pac"));
        let http_url = status
            .http_proxy_port
            .map(|p| format!("http://{lan_ip}:{p}"));
        let socks_url = status.proxy_port.map(|p| format!("socks5://{lan_ip}:{p}"));
        let qr_payload = pac_url
            .clone()
            .or_else(|| http_url.clone())
            .or_else(|| socks_url.clone())
            .unwrap_or_default();
        self.work(
            async move {
                let qr = if let Ok(mut child) = tokio::process::Command::new("qrencode")
                    .args(["-t", "UTF8"])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                {
                    use tokio::io::AsyncWriteExt;
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(qr_payload.as_bytes()).await;
                    }
                    if let Ok(out) = child.wait_with_output().await
                        && out.status.success()
                    {
                        String::from_utf8_lossy(&out.stdout).into_owned()
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                Ok((lan_ip, pac_url, http_url, socks_url, qr))
            },
            |ui, result| {
                let Ok((lan_ip, pac_url, http_url, socks_url, qr)) = result else {
                    return;
                };
                let win = adw::Window::builder()
                    .title("LAN Proxy & Otomatik PAC Paylaşımı")
                    .transient_for(&ui.window)
                    .modal(true)
                    .default_width(460)
                    .default_height(460)
                    .build();
                let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
                outer.append(&adw::HeaderBar::new());
                let body = gtk::Box::new(gtk::Orientation::Vertical, 10);
                body.set_margin_top(16);
                body.set_margin_bottom(16);
                body.set_margin_start(18);
                body.set_margin_end(18);
                let mut info = format!("Yerel Ağ IP Adresi: {lan_ip}");
                if let Some(pac) = &pac_url {
                    info.push_str(&format!("\nOtomatik PAC URL: {pac}"));
                }
                if let Some(http) = &http_url {
                    info.push_str(&format!("\nHTTP Proxy: {http}"));
                }
                if let Some(socks) = &socks_url {
                    info.push_str(&format!("\nSOCKS5 Proxy: {socks}"));
                }
                let info_lbl = label(&info);
                info_lbl.set_selectable(true);
                info_lbl.add_css_class("monospace");
                body.append(&info_lbl);
                if !qr.is_empty() {
                    let qr_lbl = gtk::Label::new(Some(&qr));
                    qr_lbl.add_css_class("monospace");
                    qr_lbl.set_selectable(true);
                    body.append(&qr_lbl);
                } else {
                    let hint = label(
                        "QR çizimi için 'qrencode' paketini kurabilirsiniz; yukarıdaki PAC veya Proxy adresini telefonunuzun Wi-Fi Proxy ayarlarına doğrudan yazabilirsiniz.",
                    );
                    hint.add_css_class("dim-label");
                    body.append(&hint);
                }
                let scroll = gtk::ScrolledWindow::builder().child(&body).vexpand(true).build();
                outer.append(&scroll);
                win.set_content(Some(&outer));
                win.present();
            },
        );
    }

    fn draw_presets(self: &Rc<Self>) {
        clear(&self.presets_list);
        let presets = self.preferences.borrow().presets.clone();
        if presets.is_empty() {
            let empty = label("Henüz kayıtlı özel ön ayar yok.");
            empty.add_css_class("dim-label");
            empty.set_margin_start(12);
            empty.set_margin_end(12);
            empty.set_margin_top(8);
            empty.set_margin_bottom(8);
            self.presets_list.append(&empty);
            return;
        }
        for (idx, preset) in presets.into_iter().enumerate() {
            let box_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            box_row.set_margin_start(12);
            box_row.set_margin_end(12);
            box_row.set_margin_top(6);
            box_row.set_margin_bottom(6);
            let title = label(&preset.name);
            title.set_hexpand(true);
            box_row.append(&title);

            let apply_btn = gtk::Button::with_label("Uygula");
            apply_btn.add_css_class("suggested-action");
            let name_clone = preset.name.clone();
            let profile_clone = preset.profile.clone();
            let weak = Rc::downgrade(self);
            apply_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.apply_preset_profile(&name_clone, profile_clone.clone());
                }
            });
            box_row.append(&apply_btn);

            let del_btn = button(&self.strings, "remove");
            del_btn.add_css_class("destructive-action");
            let weak = Rc::downgrade(self);
            del_btn.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    let mut prefs = ui.preferences.borrow_mut();
                    if idx < prefs.presets.len() {
                        prefs.presets.remove(idx);
                    }
                    drop(prefs);
                    ui.save();
                    ui.draw_presets();
                }
            });
            box_row.append(&del_btn);
            self.presets_list.append(&box_row);
        }
    }

    fn maybe_show_onboarding(self: &Rc<Self>) {
        if self.preferences.borrow().onboarding_done {
            return;
        }
        let dialog = adw::Window::builder()
            .title("Spodpi'ye Hoş Geldin")
            .transient_for(&self.window)
            .modal(true)
            .default_width(440)
            .resizable(false)
            .build();
        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        outer.append(&adw::HeaderBar::new());
        let body = gtk::Box::new(gtk::Orientation::Vertical, 14);
        body.set_margin_top(20);
        body.set_margin_bottom(24);
        body.set_margin_start(24);
        body.set_margin_end(24);

        let heading = label("Hızlı Başlangıç");
        heading.add_css_class("title-2");
        body.append(&heading);
        body.append(&label(
            "İnternet servis sağlayıcını seçerek en uygun DPI aşım yöntemlerini hemen hazırlayabilirsin. Motorlar kurulu değilse Hakkında penceresindeki menüden tek tıkla kurabilirsin.",
        ));

        let catalog = self.catalog.borrow();
        let isp_keys: Vec<String> = catalog.isps.keys().cloned().collect();
        let isp_names: Vec<String> = catalog.isps.values().map(|v| v.name.clone()).collect();
        drop(catalog);
        let name_refs: Vec<&str> = isp_names.iter().map(String::as_str).collect();
        let isp_dropdown = gtk::DropDown::from_strings(&name_refs);
        let current_isp = self.preferences.borrow().profile.isp.clone();
        if let Some(pos) = isp_keys.iter().position(|k| k == &current_isp) {
            isp_dropdown.set_selected(pos as u32);
        }
        body.append(&row("İnternet Sağlayıcısı", &isp_dropdown));

        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        buttons.set_halign(gtk::Align::End);
        let skip_btn = gtk::Button::with_label("Atla");
        let start_btn = gtk::Button::with_label("Kaydet ve Başla");
        start_btn.add_css_class("suggested-action");
        buttons.append(&skip_btn);
        buttons.append(&start_btn);
        body.append(&buttons);

        outer.append(&body);
        dialog.set_content(Some(&outer));

        let weak = Rc::downgrade(self);
        let dlg = dialog.clone();
        skip_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.preferences.borrow_mut().onboarding_done = true;
                ui.save();
            }
            dlg.close();
        });
        let weak = Rc::downgrade(self);
        let dlg = dialog.clone();
        start_btn.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                let idx = isp_dropdown.selected() as usize;
                if let Some(key) = isp_keys.get(idx) {
                    ui.preferences.borrow_mut().profile.isp = key.clone();
                }
                ui.preferences.borrow_mut().onboarding_done = true;
                ui.save();
                ui.draw_catalog();
                ui.notify("İlk kurulum tamamlandı! Bağlanmak için anahtara dokun.");
            }
            dlg.close();
        });
        dialog.present();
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
            let cgroup_btn = gtk::Button::with_label("VPN ile Başlat");
            cgroup_btn.set_tooltip_text(Some(
                "Uygulamayı systemd cgroup2 (spodpi-app.slice) içinde doğrudan VPN tünelinden başlat",
            ));
            let offline_btn = gtk::Button::with_label("İnternetsiz");
            offline_btn.set_tooltip_text(Some(
                "Uygulamayı internet erişimi tamamen engellenmiş çevrimdışı cgroup2 alanında başlat (App Firewall)",
            ));
            let remove = button(&self.strings, "remove");
            let content = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            content.append(&selected);
            content.append(&launch);
            content.append(&cgroup_btn);
            content.append(&offline_btn);
            content.append(&remove);
            let app_for_offline = app.clone();
            let weak = Rc::downgrade(self);
            offline_btn.connect_clicked(move |_| {
                let Some(ui) = weak.upgrade() else { return };
                let backend = ui.backend.clone();
                let app_clone = app_for_offline.clone();
                ui.work(
                    async move {
                        // Y03: Çevrimdışı kural istenmeden önce kullanıcı systemd slice'ı hazırlanır.
                        tokio::task::spawn_blocking(|| {
                            preferences::ensure_user_slice(preferences::CGROUP_OFFLINE_SLICE)
                        })
                        .await??;
                        backend.call::<_, ()>("EnsureOfflineFirewall", &()).await?;
                        Ok(app_clone)
                    },
                    |ui, result| match result {
                        Ok(app_ready) => {
                            if let Err(error) = app_ready.launch_offline() {
                                ui.notify(&error.to_string());
                            } else {
                                ui.notify(&format!(
                                    "{} çevrimdışı (internetsiz) olarak başlatıldı.",
                                    app_ready.name
                                ));
                            }
                        }
                        Err(error) => {
                            ui.notify(&format!("Çevrimdışı güvenlik duvarı kurulamadı: {error}"))
                        }
                    },
                );
            });
            let app_for_cgroup = app.clone();
            let weak = Rc::downgrade(self);
            cgroup_btn.connect_clicked(move |_| {
                let Some(ui) = weak.upgrade() else { return };
                ui.launch_app_direct_vpn(app_for_cgroup.clone());
            });
            let weak = Rc::downgrade(self);
            let launch_button = launch.clone();
            selected.connect_toggled(move |choice| {
                if let Some(ui) = weak.upgrade() {
                    if let Some(app) = ui.preferences.borrow_mut().apps.get_mut(index) {
                        app.selected = choice.is_active();
                    }
                    launch_button.set_sensitive(choice.is_active());
                    ui.save();
                    ui.sync_direct_vpn_cgroups();
                }
            });
            let weak = Rc::downgrade(self);
            launch.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    let status = ui.status.borrow();
                    match status.proxy_port {
                        Some(port) if !ui.acting.get() => {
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
                    ui.sync_direct_vpn_cgroups();
                }
            });
            self.apps_list.append(&content);
        }
        self.draw_direct_vpn_apps();
    }

    fn draw_direct_vpn_apps(self: &Rc<Self>) {
        let apps = self.preferences.borrow().apps.clone();
        let pid_counts = self.direct_vpn_pid_counts.borrow().clone();
        let cgroup_live = {
            let st = self.status.borrow();
            st.active && st.cgroup_active
        };
        for target in [&self.split_direct_apps_list, &self.hybrid_direct_apps_list] {
            clear(target);
            target.set_visible(!apps.is_empty());
            for (index, app) in apps.iter().cloned().enumerate() {
                let count = pid_counts.get(index).copied().unwrap_or(0);
                let label_text = if !app.selected {
                    format!("{} — Direkt VPN (devre dışı)", app.name)
                } else if cgroup_live && count > 0 {
                    format!("{} — Direkt VPN aktif ({count} süreç)", app.name)
                } else if cgroup_live {
                    format!("{} — Direkt VPN (açıldığında otomatik bağlanır)", app.name)
                } else {
                    format!("{} — Direkt VPN (cgroup2)", app.name)
                };
                let title = label(&label_text);
                title.set_hexpand(true);
                let launch_btn = gtk::Button::with_label("VPN ile Başlat");
                launch_btn.add_css_class("suggested-action");
                launch_btn.set_tooltip_text(Some(
                    "Uygulamayı doğrudan VPN tüneli (systemd cgroup2 / spodpi-app.slice) üzerinden başlat",
                ));
                let remove_btn = button(&self.strings, "remove");
                let content = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                content.append(&title);
                content.append(&launch_btn);
                content.append(&remove_btn);

                let app_for_launch = app.clone();
                let weak = Rc::downgrade(self);
                launch_btn.connect_clicked(move |_| {
                    if let Some(ui) = weak.upgrade() {
                        ui.launch_app_direct_vpn(app_for_launch.clone());
                    }
                });
                let weak = Rc::downgrade(self);
                remove_btn.connect_clicked(move |_| {
                    if let Some(ui) = weak.upgrade() {
                        if index < ui.preferences.borrow().apps.len() {
                            ui.preferences.borrow_mut().apps.remove(index);
                        }
                        ui.save();
                        ui.draw_apps();
                        ui.sync_direct_vpn_cgroups();
                    }
                });
                target.append(&content);
            }
        }
    }

    pub fn notify(&self, text: &str) {
        self.toast.add_toast(adw::Toast::new(text));
    }

    fn sync_conditional_visibility(&self) {
        let prefs = self.preferences.borrow();
        let profile = &prefs.profile;
        let is_split = profile.traffic_mode == TrafficMode::Split;
        self.split_body.set_visible(is_split);
        let classic_vpn = prefs.wireguard_enabled || prefs.openvpn_enabled;
        let vpn_any = classic_vpn || (prefs.singbox_enabled && profile.singbox_tun);
        self.vpn_common_controls.set_visible(vpn_any);
        self.vpn_kill_switch.set_visible(
            classic_vpn && profile.traffic_mode == TrafficMode::System && !profile.hybrid_vpn,
        );
        self.vpn_failover_check.set_visible(prefs.openvpn_enabled);
        let system_tunnel_bypass_applicable = (prefs.singbox_enabled && profile.singbox_tun)
            || ((prefs.wireguard_enabled || prefs.openvpn_enabled)
                && profile.traffic_mode == TrafficMode::System
                && !profile.hybrid_vpn);
        self.vpn_bypass_exp
            .set_visible(system_tunnel_bypass_applicable);
        self.wg_details.set_visible(prefs.wireguard_enabled);
        self.ovpn_details.set_visible(prefs.openvpn_enabled);
        self.singbox_details.set_visible(prefs.singbox_enabled);
        let dns_on = profile.dns != DnsMode::Off;
        self.dns_details.set_visible(dns_on);
        self.custom_dns_row
            .set_visible(dns_on && profile.dns_provider == DnsProvider::Custom);
        self.adblock_expander.set_visible(dns_on);
        self.adblock_cat_box
            .set_visible(dns_on && profile.dns_adblock);
    }

    fn load_discovered_apps_async(self: &Rc<Self>) {
        self.work(
            async move {
                tokio::task::spawn_blocking(apps_scanner::scan_desktop_apps)
                    .await
                    .context("Uygulama taraması başarısız")
            },
            |ui, result| {
                let Ok(apps) = result else { return };
                let has_apps = !apps.is_empty();
                let name_labels: Vec<String> = apps.iter().map(|a| a.name.clone()).collect();
                let name_refs: Vec<&str> = name_labels.iter().map(String::as_str).collect();
                let proxy_labels: Vec<String> = apps
                    .iter()
                    .map(|a| {
                        if a.suggested_args.is_empty() {
                            a.name.clone()
                        } else {
                            format!("{} (SOCKS5 hazır)", a.name)
                        }
                    })
                    .collect();
                let proxy_refs: Vec<&str> = proxy_labels.iter().map(String::as_str).collect();

                ui.discovered_apps.replace(apps);
                ui.service_app_picker
                    .set_model(Some(&gtk::StringList::new(&name_refs)));
                ui.service_app_direct_vpn.set_sensitive(has_apps);
                ui.service_app_add.set_sensitive(has_apps);
                ui.hybrid_app_picker
                    .set_model(Some(&gtk::StringList::new(&name_refs)));
                ui.hybrid_app_direct_vpn.set_sensitive(has_apps);
                ui.hybrid_app_add.set_sensitive(has_apps);
                ui.app_picker
                    .set_model(Some(&gtk::StringList::new(&proxy_refs)));
                ui.app_picker_add.set_sensitive(has_apps);
            },
        );
    }

    fn refresh_saved_mtime(&self) {
        if let Ok(path) = preferences::settings_path()
            && let Ok(meta) = std::fs::metadata(path)
            && let Ok(mtime) = meta.modified()
        {
            self.last_prefs_mtime.set(Some(mtime));
        }
    }

    fn maybe_reload_external_preferences(self: &Rc<Self>) {
        if self.save_pending.get() || self.acting.get() {
            return;
        }
        let Ok(path) = preferences::settings_path() else {
            return;
        };
        let Ok(meta) = std::fs::metadata(&path) else {
            return;
        };
        let Ok(mtime) = meta.modified() else {
            return;
        };
        if self.last_prefs_mtime.get() == Some(mtime) {
            return;
        }
        if let Ok((mut reloaded, new_mtime)) = Preferences::load_with_mtime() {
            reloaded.normalize_legacy_traffic_mode();
            self.last_prefs_mtime.set(new_mtime);
            let cur_toml = toml::to_string(&*self.preferences.borrow()).ok();
            let new_toml = toml::to_string(&reloaded).ok();
            if cur_toml != new_toml {
                self.preferences.replace(reloaded);
                self.sync_widgets_from_preferences();
            }
        }
    }

    pub fn save(&self) {
        self.sync_conditional_visibility();
        let save_seq = self.save_gen.get().wrapping_add(1);
        self.save_gen.set(save_seq);
        self.save_pending.set(true);
        let snapshot = self.preferences.borrow().clone();
        let lock = Arc::clone(&self.save_io_lock);
        let runtime = Arc::clone(&self.runtime);
        let (tx, rx) = std::sync::mpsc::channel::<Result<Option<SystemTime>>>();
        // O19: Hızlı ardışık değişiklikleri kısa bir pencerede birleştirip arka planda diske yaz.
        let save_gen_rc = Rc::clone(&self.save_gen);
        let save_pending_rc = Rc::clone(&self.save_pending);
        let last_mtime_rc = Rc::clone(&self.last_prefs_mtime);
        let toast_ref = self.toast.clone();
        glib::timeout_add_local_once(Duration::from_millis(120), move || {
            if save_gen_rc.get() != save_seq {
                return;
            }
            runtime.spawn_blocking(move || {
                let res = {
                    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    snapshot.save().map(|()| {
                        preferences::settings_path()
                            .ok()
                            .and_then(|p| std::fs::metadata(p).ok())
                            .and_then(|m| m.modified().ok())
                    })
                };
                let _ = tx.send(res);
            });
            glib::timeout_add_local(Duration::from_millis(30), move || match rx.try_recv() {
                Ok(Ok(mtime)) => {
                    if save_gen_rc.get() == save_seq {
                        save_pending_rc.set(false);
                    }
                    if mtime.is_some() {
                        last_mtime_rc.set(mtime);
                    }
                    glib::ControlFlow::Break
                }
                Ok(Err(err)) => {
                    if save_gen_rc.get() == save_seq {
                        save_pending_rc.set(false);
                    }
                    toast_ref.add_toast(adw::Toast::new(&err.to_string()));
                    glib::ControlFlow::Break
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if save_gen_rc.get() == save_seq {
                        save_pending_rc.set(false);
                    }
                    glib::ControlFlow::Break
                }
            });
        });
    }

    pub fn flush_pending_save(&self) {
        if self.save_pending.replace(false) {
            let _guard = self.save_io_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _ = self.preferences.borrow().save();
            self.refresh_saved_mtime();
        }
    }

    fn current_quick_mode(&self, status: &Status) -> QuickMode {
        if status.active {
            if status.hybrid_vpn_active {
                QuickMode::Hybrid
            } else if status.singbox_active && !status.openvpn_active && !status.wireguard_active {
                QuickMode::SingBox
            } else if status.openvpn_active {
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
            QuickMode::from_core(CoreQuickMode::from_profile(&prefs.profile))
        }
    }

    fn apply_mode_theme(&self, mode: QuickMode) {
        if self.last_rendered_mode.get() == Some(mode) {
            return;
        }
        self.last_rendered_mode.set(Some(mode));
        for class in [
            "mode-theme-hybrid",
            "mode-theme-dpi",
            "mode-theme-dns",
            "mode-theme-openvpn",
            "mode-theme-wireguard",
            "mode-theme-singbox",
        ] {
            self.window.remove_css_class(class);
            self.glow_layer.remove_css_class(class);
        }
        let theme_class = mode.theme_class();
        self.window.add_css_class(theme_class);
        self.glow_layer.add_css_class(theme_class);

        if let (Some(picture), Some(base)) = (&self.wordmark_picture, &self.wordmark_base) {
            let texture = match mode {
                QuickMode::Dpi => gtk::gdk::Texture::for_pixbuf(base),
                QuickMode::Hybrid => tinted_wordmark_texture(base, (168, 85, 247), (236, 72, 153)),
                QuickMode::DnsOnly => tinted_wordmark_texture(base, (16, 185, 129), (20, 184, 166)),
                QuickMode::OpenVpn => tinted_wordmark_texture(base, (249, 115, 22), (245, 158, 11)),
                QuickMode::WireGuard => tinted_wordmark_texture(base, (239, 68, 68), (244, 63, 94)),
                QuickMode::SingBox => tinted_wordmark_texture(base, (99, 102, 241), (168, 85, 247)),
            };
            picture.set_paintable(Some(&texture));
        }
    }

    fn render_mode_badge(&self, status: &Status) {
        let active_mode = self.current_quick_mode(status);
        self.apply_mode_theme(active_mode);
        if status.activating {
            self.mode_stack.set_visible_child_name("connecting");
            self.mode_island.remove_css_class("mode-island-active");
            return;
        }
        self.mode_stack
            .set_visible_child_name(active_mode.stack_name());
        if status.active {
            self.mode_island.add_css_class("mode-island-active");
        } else {
            self.mode_island.remove_css_class("mode-island-active");
        }
    }

    fn available_quick_modes(&self, status: &Status) -> Vec<QuickMode> {
        let prefs = self.preferences.borrow();
        prefs
            .available_quick_modes(status.wireguard_imported, status.openvpn_profile.is_some())
            .into_iter()
            .map(QuickMode::from_core)
            .collect()
    }

    fn step_quick_mode(self: &Rc<Self>, delta: isize) {
        if !self.ready.get() || self.acting.get() {
            return;
        }
        let (current, modes) = {
            let status = self.status.borrow();
            if status.activating || status.testing {
                return;
            }
            (
                self.current_quick_mode(&status),
                self.available_quick_modes(&status),
            )
        };
        if modes.is_empty() {
            return;
        }
        let next = next_quick_mode_step(&modes, current, delta);
        if next == current && modes.len() == 1 {
            return;
        }
        self.mode_stack.set_transition_type(if delta >= 0 {
            gtk::StackTransitionType::SlideLeft
        } else {
            gtk::StackTransitionType::SlideRight
        });
        let _ = self.select_quick_mode(next);
    }

    fn select_quick_mode(self: &Rc<Self>, mode: QuickMode) -> Result<(), String> {
        if !self.ready.get() || self.acting.get() {
            return Err("Uygulama şu anda meşgul".into());
        }
        if mode == QuickMode::Hybrid
            && self.preferences.borrow().profile.traffic_mode == TrafficMode::Split
        {
            let ui_ref = self.clone();
            self.prompt_hybrid_vpn_scope(move |choice| {
                if let Some(scope) = choice {
                    let _ = ui_ref.apply_quick_mode_with_scope(QuickMode::Hybrid, Some(scope));
                } else {
                    ui_ref.render_mode_badge(&ui_ref.status.borrow());
                }
            });
            return Ok(());
        }
        self.apply_quick_mode_with_scope(mode, None)
    }

    fn apply_quick_mode_with_scope(
        self: &Rc<Self>,
        mode: QuickMode,
        hybrid_scope: Option<HybridVpnScope>,
    ) -> Result<(), String> {
        if !self.ready.get() || self.acting.get() {
            return Err("Uygulama şu anda meşgul".into());
        }
        let (is_active, wg_ready, ovpn_ready) = {
            let status = self.status.borrow();
            (
                status.active,
                status.wireguard_imported,
                status.openvpn_profile.is_some(),
            )
        };
        let prev_prefs = self.preferences.borrow().clone();
        let mut candidate = prev_prefs.clone();
        if let Some(scope) = hybrid_scope {
            candidate.profile.hybrid_vpn_scope = scope;
        }
        if let Err(msg) = candidate.apply_quick_mode(mode.to_core(), wg_ready, ovpn_ready) {
            self.notify(&msg);
            return Err(msg);
        }
        self.preferences.replace(candidate);
        let prev_sync = self.syncing_widgets.replace(true);
        let dns_idx = self.preferences.borrow().profile.dns as u32;
        self.dns_choice.set_selected(dns_idx);
        self.syncing_widgets.set(prev_sync);
        self.update_dns_warning();
        self.dirty_banner.set_reveal_child(false);
        self.sync_conditional_visibility();
        self.render_mode_badge(&self.status.borrow());
        if is_active {
            // O17: Etkin bağlantıda diske yazım yalnız Start RPC başarılı olursa yapılır.
            self.action(UiAction::SwitchQuickMode(Box::new(prev_prefs)));
        } else {
            self.save();
        }
        Ok(())
    }

    fn prompt_hybrid_vpn_scope<F>(self: &Rc<Self>, on_choice: F)
    where
        F: Fn(Option<HybridVpnScope>) + 'static,
    {
        if !self.window.is_visible() {
            self.window.present();
        }
        let (has_split, has_hybrid, has_cgroup) = {
            let p = &self.preferences.borrow().profile;
            (
                p.has_split_targets(),
                !p.hybrid_vpn_domains.is_empty(),
                p.cgroup_tunnel,
            )
        };
        let can_split = has_split || has_cgroup;
        let can_hybrid = has_hybrid || has_cgroup;

        let dialog = adw::Window::builder()
            .title("Hibrit VPN Kapsamı")
            .transient_for(&self.window)
            .modal(true)
            .default_width(460)
            .resizable(false)
            .build();
        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        outer.append(&adw::HeaderBar::new());

        let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
        body.set_margin_top(18);
        body.set_margin_bottom(22);
        body.set_margin_start(22);
        body.set_margin_end(22);

        let heading = label("Bölünmüş tünelleme açıkken Hibrit VPN nasıl çalışsın?");
        heading.add_css_class("title-3");
        body.append(&heading);

        let split_desc = label(
            "Siteler ve Uygulamalar sekmesinde seçtiğin servisler, alan adları ve IP'ler VPN'den geçer; kalan trafik DPI aşımı ile çalışır.",
        );
        split_desc.add_css_class("dim-label");
        let split_btn = gtk::Button::with_label("Bölünmüş tünellemeye göre VPN kullan");
        split_btn.add_css_class("suggested-action");
        split_btn.set_sensitive(can_split);
        if !can_split {
            split_btn.set_tooltip_text(Some(
                "Siteler ve Uygulamalar sekmesinden en az bir servis, alan adı veya IP seçin",
            ));
        }
        body.append(&split_btn);
        body.append(&split_desc);

        body.append(&gtk::Separator::new(gtk::Orientation::Horizontal));

        let hybrid_desc = label(
            "Yalnızca VPN sekmesindeki Hibrit VPN listesi ve doğrudan VPN uygulamaları VPN'den geçer; Bölünmüş tünelleme hedefleri DPI aşımı kullanır.",
        );
        hybrid_desc.add_css_class("dim-label");
        let hybrid_btn = gtk::Button::with_label("Hibrit profilini kullan");
        hybrid_btn.set_sensitive(can_hybrid);
        if !can_hybrid {
            hybrid_btn.set_tooltip_text(Some(
                "VPN sekmesinden en az bir Hibrit VPN alanı veya doğrudan VPN uygulaması ekleyin",
            ));
        }
        body.append(&hybrid_btn);
        body.append(&hybrid_desc);

        let cancel_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        cancel_row.set_halign(gtk::Align::End);
        cancel_row.set_margin_top(6);
        let cancel_btn = gtk::Button::with_label("İptal");
        cancel_row.append(&cancel_btn);
        body.append(&cancel_row);

        outer.append(&body);
        dialog.set_content(Some(&outer));

        let callback: Rc<dyn Fn(Option<HybridVpnScope>)> = Rc::new(on_choice);
        let resolved = Rc::new(Cell::new(false));

        let dlg = dialog.clone();
        let cb = callback.clone();
        let res = resolved.clone();
        split_btn.connect_clicked(move |_| {
            if !res.replace(true) {
                cb(Some(HybridVpnScope::SplitTunnel));
            }
            dlg.close();
        });

        let dlg = dialog.clone();
        let cb = callback.clone();
        let res = resolved.clone();
        hybrid_btn.connect_clicked(move |_| {
            if !res.replace(true) {
                cb(Some(HybridVpnScope::HybridProfile));
            }
            dlg.close();
        });

        let dlg = dialog.clone();
        let cb = callback.clone();
        let res = resolved.clone();
        cancel_btn.connect_clicked(move |_| {
            if !res.replace(true) {
                cb(None);
            }
            dlg.close();
        });

        let key_ctl = gtk::EventControllerKey::new();
        let dlg = dialog.clone();
        key_ctl.connect_key_pressed(move |_, key, _, _| {
            if key == gtk::gdk::Key::Escape {
                dlg.close();
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        dialog.add_controller(key_ctl);

        let cb = callback;
        let res = resolved;
        dialog.connect_close_request(move |_| {
            if !res.replace(true) {
                cb(None);
            }
            glib::Propagation::Proceed
        });

        dialog.present();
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
            status.singbox_active,
            status.hybrid_vpn_active,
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
        self.flush_pending_save();
        if let Some(cancel) = self.singbox_ping_cancel.get_mut().take() {
            let _ = cancel.send(true);
        }
        if let Some(task) = self.tray_task.get_mut().take() {
            task.abort();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuickMode {
    Hybrid,
    Dpi,
    DnsOnly,
    OpenVpn,
    WireGuard,
    SingBox,
}

impl QuickMode {
    fn from_core(mode: CoreQuickMode) -> Self {
        match mode {
            CoreQuickMode::Hybrid => Self::Hybrid,
            CoreQuickMode::Dpi => Self::Dpi,
            CoreQuickMode::DnsOnly => Self::DnsOnly,
            CoreQuickMode::OpenVpn => Self::OpenVpn,
            CoreQuickMode::WireGuard => Self::WireGuard,
            CoreQuickMode::SingBox => Self::SingBox,
        }
    }

    fn to_core(self) -> CoreQuickMode {
        match self {
            Self::Hybrid => CoreQuickMode::Hybrid,
            Self::Dpi => CoreQuickMode::Dpi,
            Self::DnsOnly => CoreQuickMode::DnsOnly,
            Self::OpenVpn => CoreQuickMode::OpenVpn,
            Self::WireGuard => CoreQuickMode::WireGuard,
            Self::SingBox => CoreQuickMode::SingBox,
        }
    }

    fn stack_name(self) -> &'static str {
        match self {
            QuickMode::Hybrid => "hybrid",
            QuickMode::Dpi => "dpi",
            QuickMode::DnsOnly => "dns",
            QuickMode::OpenVpn => "openvpn",
            QuickMode::WireGuard => "wireguard",
            QuickMode::SingBox => "singbox",
        }
    }

    fn theme_class(self) -> &'static str {
        match self {
            QuickMode::Hybrid => "mode-theme-hybrid",
            QuickMode::Dpi => "mode-theme-dpi",
            QuickMode::DnsOnly => "mode-theme-dns",
            QuickMode::OpenVpn => "mode-theme-openvpn",
            QuickMode::WireGuard => "mode-theme-wireguard",
            QuickMode::SingBox => "mode-theme-singbox",
        }
    }
}

fn next_quick_mode_step(modes: &[QuickMode], current: QuickMode, delta: isize) -> QuickMode {
    if modes.is_empty() {
        return current;
    }
    match modes.iter().position(|m| *m == current) {
        Some(idx) => {
            let next_idx = (idx as isize + delta).rem_euclid(modes.len() as isize) as usize;
            modes[next_idx]
        }
        None => {
            if delta >= 0 {
                modes[0]
            } else {
                modes[modes.len() - 1]
            }
        }
    }
}

#[derive(Clone)]
enum UiAction {
    Start,
    ChangeTrafficMode(TrafficMode),
    SwitchQuickMode(Box<Preferences>),
    Stop,
    RestoreDns,
    RemoveWireguard,
    SelectWireguard(String),
    RemoveWireguardById(String),
    RemoveOpenvpn,
    SelectOpenvpn(String),
    RemoveOpenvpnById(String),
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

fn sanitize_geo_label(raw: &str, max_chars: usize) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn format_location(
    code: Option<&str>,
    country: Option<&str>,
    city: Option<&str>,
) -> Option<String> {
    let country = country.and_then(|s| sanitize_geo_label(s, 48))?;
    let city = city.and_then(|s| sanitize_geo_label(s, 48));
    let flag = code.and_then(country_flag);
    let place = match city {
        Some(city) if !city.eq_ignore_ascii_case(&country) => format!("{country}, {city}"),
        _ => country,
    };
    Some(match flag {
        Some(flag) => format!("{flag} {place}"),
        None => place,
    })
}

async fn read_http_limited(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    ensure!(
        resp.status().is_success(),
        "HTTP hata durumu: {}",
        resp.status().as_u16()
    );
    if let Some(len) = resp.content_length() {
        ensure!(
            len as usize <= max_bytes,
            "Sunucu yanıtı izin verilen boyutu ({max_bytes} bayt) aşıyor"
        );
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            buf.len().saturating_add(chunk.len()) <= max_bytes,
            "Sunucu yanıtı izin verilen boyutu ({max_bytes} bayt) aşıyor"
        );
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn is_forbidden_public_host(host: &str) -> bool {
    let clean = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if clean.is_empty()
        || clean == "localhost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
        || clean.ends_with(".home.arpa")
    {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_private() || v4.is_link_local())
            }
        };
    }
    false
}

fn build_safe_public_client(timeout: Duration) -> Result<reqwest::Client> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 3 {
            return attempt.error("Çok fazla yönlendirme");
        }
        let url = attempt.url();
        if url.scheme() != "https" {
            return attempt.error("Güvensiz yönlendirme engellendi");
        }
        if url.host_str().is_none_or(is_forbidden_public_host) {
            return attempt.error("Yerel veya özel ağa yönlendirme engellendi");
        }
        attempt.follow()
    });
    Ok(reqwest::Client::builder()
        .https_only(true)
        .redirect(policy)
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(3)))
        .user_agent(concat!("Spodpi/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

async fn fetch_public_geo() -> Result<(String, Option<String>)> {
    const MAX_GEO_BYTES: usize = 32 * 1024;
    let client = build_safe_public_client(Duration::from_secs(4))?;
    if let Ok(response) = client.get("https://ipwho.is/").send().await
        && let Ok(bytes) = read_http_limited(response, MAX_GEO_BYTES).await
        && let Ok(info) = serde_json::from_slice::<IpWhoIs>(&bytes)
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
        && let Ok(bytes) = read_http_limited(response, MAX_GEO_BYTES).await
        && let Ok(info) = serde_json::from_slice::<IpApiCo>(&bytes)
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
            && let Ok(bytes) = read_http_limited(response, 256).await
            && let Ok(text) = String::from_utf8(bytes)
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
    sync_widget_theme(window);
}

pub fn sync_widget_theme(widget: &impl IsA<gtk::Widget>) {
    if adw::StyleManager::default().is_dark() {
        widget.add_css_class("spodpi-dark");
        widget.remove_css_class("spodpi-light");
    } else {
        widget.add_css_class("spodpi-light");
        widget.remove_css_class("spodpi-dark");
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
            transition: background-image 300ms ease;
        }
        .spodpi-glow-layer.spodpi-glow-error {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(239, 68, 68, 0.30) 0%, rgba(220, 38, 38, 0.20) 28%, rgba(185, 28, 28, 0.12) 50%, rgba(11, 14, 23, 0.0) 76%);
        }
        window.spodpi-window.spodpi-dark {
            background-image:
                radial-gradient(ellipse at 52% 24%, rgba(59, 130, 246, 0.14) 0%, rgba(139, 92, 246, 0.08) 32%, rgba(11, 14, 23, 0.0) 68%),
                linear-gradient(160deg, #0b0e17 0%, #0f1424 52%, #090c14 100%);
            background-color: #0b0e17;
        }
        window.spodpi-window.spodpi-dark.spodpi-window-error {
            background-image:
                radial-gradient(ellipse at 52% 24%, rgba(239, 68, 68, 0.20) 0%, rgba(185, 28, 28, 0.12) 32%, rgba(11, 14, 23, 0.0) 68%),
                linear-gradient(160deg, #170b0d 0%, #220f13 52%, #11090b 100%);
            background-color: #170b0d;
        }
        window.spodpi-window.spodpi-light {
            background-image:
                radial-gradient(ellipse at 52% 24%, rgba(0, 180, 235, 0.24) 0%, rgba(124, 58, 237, 0.16) 38%, rgba(255, 255, 255, 0.0) 74%),
                linear-gradient(160deg, #edf2fb 0%, #e6edf9 55%, #f2f5fc 100%);
            background-color: #edf2fb;
        }
        window.spodpi-window.spodpi-light.spodpi-window-error {
            background-image:
                radial-gradient(ellipse at 52% 24%, rgba(239, 68, 68, 0.34) 0%, rgba(220, 38, 38, 0.20) 38%, rgba(255, 255, 255, 0.0) 74%),
                linear-gradient(160deg, #fcecec 0%, #f9e2e2 55%, #fdf2f2 100%);
            background-color: #fcecec;
        }
        window.spodpi-light .spodpi-glow-layer {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(0, 175, 240, 0.42) 0%, rgba(59, 130, 246, 0.30) 30%, rgba(139, 92, 246, 0.20) 54%, rgba(255, 255, 255, 0.0) 78%);
        }
        window.spodpi-light .spodpi-glow-layer.spodpi-glow-error {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(239, 68, 68, 0.44) 0%, rgba(220, 38, 38, 0.30) 30%, rgba(185, 28, 28, 0.18) 54%, rgba(255, 255, 255, 0.0) 78%);
        }
        window.spodpi-light .spodpi-glow-layer.mode-theme-hybrid:not(.spodpi-glow-error) {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(168, 85, 247, 0.44) 0%, rgba(236, 72, 153, 0.32) 30%, rgba(139, 92, 246, 0.18) 54%, rgba(255, 255, 255, 0.0) 78%);
        }
        window.spodpi-light .spodpi-glow-layer.mode-theme-dns:not(.spodpi-glow-error) {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(16, 185, 129, 0.42) 0%, rgba(20, 184, 166, 0.30) 30%, rgba(5, 150, 105, 0.18) 54%, rgba(255, 255, 255, 0.0) 78%);
        }
        window.spodpi-light .spodpi-glow-layer.mode-theme-openvpn:not(.spodpi-glow-error) {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(249, 115, 22, 0.44) 0%, rgba(245, 158, 11, 0.32) 30%, rgba(234, 88, 12, 0.18) 54%, rgba(255, 255, 255, 0.0) 78%);
        }
        window.spodpi-light .spodpi-glow-layer.mode-theme-wireguard:not(.spodpi-glow-error) {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(239, 68, 68, 0.42) 0%, rgba(244, 63, 94, 0.30) 30%, rgba(225, 29, 72, 0.18) 54%, rgba(255, 255, 255, 0.0) 78%);
        }
        window.spodpi-light .spodpi-glow-layer.mode-theme-singbox:not(.spodpi-glow-error) {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(99, 102, 241, 0.44) 0%, rgba(139, 92, 246, 0.32) 30%, rgba(79, 70, 229, 0.20) 54%, rgba(255, 255, 255, 0.0) 78%);
        }
        .spodpi-profile-selected {
            font-weight: 700;
        }
        .spodpi-dirty-banner {
            padding: 8px 14px;
            border-radius: 10px;
            background: alpha(#f59e0b, 0.16);
            border: 1px solid alpha(#f59e0b, 0.35);
        }
        expander.spodpi-expander {
            background: alpha(@window_fg_color, 0.035);
            border: 1px solid alpha(@window_fg_color, 0.08);
            border-radius: 12px;
            padding: 10px 14px;
            transition: background 160ms ease, border-color 160ms ease;
        }
        expander.spodpi-expander:hover {
            border-color: alpha(@window_fg_color, 0.14);
        }
        expander.spodpi-expander > title {
            font-weight: 700;
            font-size: 14px;
            padding: 2px 0;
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
            border-radius: 999px;
            padding: 1px 3px;
            background: alpha(@window_fg_color, 0.08);
            border: 1px solid alpha(@window_fg_color, 0.10);
            transition: background 220ms ease, border-color 220ms ease;
        }
        .mode-island:hover {
            background: alpha(@window_fg_color, 0.13);
        }
        .mode-island.mode-island-active {
            background: linear-gradient(135deg, rgba(0, 212, 255, 0.18), rgba(139, 92, 246, 0.22));
            border-color: rgba(96, 165, 250, 0.35);
        }
        button.mode-nav-btn {
            min-width: 22px;
            min-height: 22px;
            border-radius: 999px;
            padding: 0 4px;
            font-size: 15px;
            font-weight: 700;
            background: transparent;
            border: none;
            box-shadow: none;
            opacity: 0.72;
            transition: opacity 150ms ease, background 150ms ease;
        }
        button.mode-nav-btn:hover:not(:disabled) {
            opacity: 1.0;
            background: alpha(@window_fg_color, 0.12);
        }
        button.mode-nav-btn:disabled {
            opacity: 0.28;
        }
        .mode-island-title {
            font-size: 12px;
            font-weight: 700;
        }
        .mode-island-active .mode-island-title {
            color: #60a5fa;
        }

        /* Bağlantı türüne göre dinamik renk temaları */
        .spodpi-glow-layer.mode-theme-hybrid:not(.spodpi-glow-error) {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(168, 85, 247, 0.26) 0%, rgba(236, 72, 153, 0.18) 30%, rgba(139, 92, 246, 0.10) 52%, rgba(11, 14, 23, 0.0) 76%);
        }
        window.mode-theme-hybrid .warp-switch-on {
            background: linear-gradient(135deg, #a855f7 0%, #d946ef 50%, #ec4899 100%);
            border-color: rgba(244, 114, 182, 0.50);
            box-shadow: 0 8px 28px rgba(192, 38, 211, 0.42);
        }
        window.mode-theme-hybrid .warp-state-on,
        window.mode-theme-hybrid .mode-island-title,
        window.mode-theme-hybrid .warp-brand {
            color: #e879f9;
        }
        window.mode-theme-hybrid .mode-island {
            background: linear-gradient(135deg, rgba(168, 85, 247, 0.16), rgba(236, 72, 153, 0.16));
            border-color: rgba(232, 121, 249, 0.35);
        }

        .spodpi-glow-layer.mode-theme-dns:not(.spodpi-glow-error) {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(16, 185, 129, 0.25) 0%, rgba(20, 184, 166, 0.18) 30%, rgba(5, 150, 105, 0.10) 52%, rgba(11, 14, 23, 0.0) 76%);
        }
        window.mode-theme-dns .warp-switch-on {
            background: linear-gradient(135deg, #10b981 0%, #14b8a6 100%);
            border-color: rgba(52, 211, 153, 0.48);
            box-shadow: 0 8px 28px rgba(16, 185, 129, 0.40);
        }
        window.mode-theme-dns .warp-state-on,
        window.mode-theme-dns .mode-island-title,
        window.mode-theme-dns .warp-brand {
            color: #34d399;
        }
        window.mode-theme-dns .mode-island {
            background: linear-gradient(135deg, rgba(16, 185, 129, 0.16), rgba(20, 184, 166, 0.16));
            border-color: rgba(52, 211, 153, 0.35);
        }

        .spodpi-glow-layer.mode-theme-openvpn:not(.spodpi-glow-error) {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(249, 115, 22, 0.26) 0%, rgba(245, 158, 11, 0.18) 30%, rgba(234, 88, 12, 0.10) 52%, rgba(11, 14, 23, 0.0) 76%);
        }
        window.mode-theme-openvpn .warp-switch-on {
            background: linear-gradient(135deg, #f97316 0%, #f59e0b 100%);
            border-color: rgba(251, 146, 60, 0.50);
            box-shadow: 0 8px 28px rgba(249, 115, 22, 0.42);
        }
        window.mode-theme-openvpn .warp-state-on,
        window.mode-theme-openvpn .mode-island-title,
        window.mode-theme-openvpn .warp-brand {
            color: #fb923c;
        }
        window.mode-theme-openvpn .mode-island {
            background: linear-gradient(135deg, rgba(249, 115, 22, 0.16), rgba(245, 158, 11, 0.16));
            border-color: rgba(251, 146, 60, 0.38);
        }

        .spodpi-glow-layer.mode-theme-wireguard:not(.spodpi-glow-error) {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(239, 68, 68, 0.25) 0%, rgba(244, 63, 94, 0.18) 30%, rgba(225, 29, 72, 0.10) 52%, rgba(11, 14, 23, 0.0) 76%);
        }
        window.mode-theme-wireguard .warp-switch-on {
            background: linear-gradient(135deg, #ef4444 0%, #f43f5e 100%);
            border-color: rgba(251, 113, 133, 0.50);
            box-shadow: 0 8px 28px rgba(239, 68, 68, 0.42);
        }
        window.mode-theme-wireguard .warp-state-on,
        window.mode-theme-wireguard .mode-island-title,
        window.mode-theme-wireguard .warp-brand {
            color: #fb7185;
        }
        window.mode-theme-wireguard .mode-island {
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.16), rgba(244, 63, 94, 0.16));
            border-color: rgba(251, 113, 133, 0.38);
        }

        .spodpi-glow-layer.mode-theme-singbox:not(.spodpi-glow-error) {
            background-image:
                radial-gradient(ellipse at 50% 34%, rgba(99, 102, 241, 0.28) 0%, rgba(139, 92, 246, 0.20) 30%, rgba(79, 70, 229, 0.12) 52%, rgba(11, 14, 23, 0.0) 76%);
        }
        window.mode-theme-singbox .warp-switch-on {
            background: linear-gradient(135deg, #6366f1 0%, #8b5cf6 100%);
            border-color: rgba(165, 180, 252, 0.50);
            box-shadow: 0 8px 28px rgba(99, 102, 241, 0.44);
        }
        window.mode-theme-singbox .warp-state-on,
        window.mode-theme-singbox .mode-island-title,
        window.mode-theme-singbox .warp-brand {
            color: #a5b4fc;
        }
        window.mode-theme-singbox .mode-island {
            background: linear-gradient(135deg, rgba(99, 102, 241, 0.18), rgba(139, 92, 246, 0.18));
            border-color: rgba(165, 180, 252, 0.38);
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
        window.spodpi-light .warp-state-on,
        window.spodpi-light .mode-island-active .mode-island-title,
        window.spodpi-light button.mode-island-item-active {
            color: #2563eb;
        }
        .warp-state-error {
            color: #ef4444;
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
        button.spodpi-update-badge {
            color: #a78bfa;
            background: rgba(139, 92, 246, 0.18);
        }
        window.spodpi-about-window.spodpi-dark {
            background-image:
                radial-gradient(ellipse at 56% 14%, rgba(126, 34, 206, 0.56) 0%, rgba(88, 28, 135, 0.34) 28%, rgba(17, 16, 48, 0.0) 64%),
                radial-gradient(ellipse at 24% 32%, rgba(30, 58, 138, 0.48) 0%, rgba(23, 37, 84, 0.26) 34%, rgba(0, 0, 0, 0.0) 68%),
                radial-gradient(ellipse at 90% 18%, rgba(147, 51, 234, 0.28) 0%, rgba(88, 28, 135, 0.12) 28%, rgba(0, 0, 0, 0.0) 58%),
                linear-gradient(180deg, #1a0f38 0%, #12123c 26%, #070a1e 48%, #000000 66%, #000000 100%);
            background-color: #000000;
        }
        window.spodpi-about-window.spodpi-light {
            background-image:
                radial-gradient(ellipse at 56% 12%, rgba(126, 34, 206, 0.62) 0%, rgba(91, 33, 182, 0.36) 28%, rgba(30, 27, 75, 0.0) 60%),
                radial-gradient(ellipse at 22% 28%, rgba(37, 99, 235, 0.44) 0%, rgba(29, 78, 216, 0.22) 32%, rgba(243, 244, 248, 0.0) 62%),
                linear-gradient(180deg, #22134d 0%, #1d1e5c 24%, #2d327d 40%, #e5e8f6 58%, #f3f4f8 72%, #f3f4f8 100%);
            background-color: #f3f4f8;
        }
        .spodpi-about-header {
            background: transparent;
            box-shadow: none;
            border: none;
            color: rgba(255, 255, 255, 0.90);
        }
        .spodpi-about-header windowcontrols button,
        button.spodpi-about-menu-btn,
        menubutton.spodpi-about-menu-btn > button {
            color: rgba(255, 255, 255, 0.88);
            border-radius: 999px;
            background: transparent;
            border: none;
            box-shadow: none;
        }
        menubutton.spodpi-about-menu-btn > button:hover,
        menubutton.spodpi-about-menu-btn > button:checked {
            background: rgba(255, 255, 255, 0.14);
            color: #ffffff;
        }
        .spodpi-about-brand-fallback {
            font-size: 36px;
            font-weight: 800;
            letter-spacing: 0.4px;
            color: #ffffff;
        }
        .spodpi-about-version {
            font-size: 15px;
            font-weight: 500;
            letter-spacing: 0.4px;
            color: rgba(235, 238, 255, 0.74);
        }
        button.spodpi-about-check-btn {
            border-radius: 999px;
            padding: 9px 22px;
            font-size: 13px;
            font-weight: 600;
            color: #ffffff;
            background: rgba(255, 255, 255, 0.12);
            border: 1px solid rgba(255, 255, 255, 0.20);
            box-shadow: 0 4px 18px rgba(0, 0, 0, 0.22);
            transition: background 180ms ease, border-color 180ms ease;
        }
        button.spodpi-about-check-btn:hover:not(:disabled) {
            background: rgba(255, 255, 255, 0.20);
            border-color: rgba(196, 181, 253, 0.46);
        }
        button.spodpi-about-check-btn:active:not(:disabled) {
            background: rgba(255, 255, 255, 0.26);
        }
        button.spodpi-about-check-btn:disabled {
            opacity: 0.65;
        }
        .spodpi-about-status {
            font-size: 12.5px;
            color: rgba(232, 236, 255, 0.78);
            margin-top: 2px;
        }
        .spodpi-about-offer-card {
            border-radius: 18px;
            padding: 16px 18px;
            background: linear-gradient(135deg, rgba(124, 58, 237, 0.24) 0%, rgba(59, 130, 246, 0.18) 100%);
            border: 1px solid rgba(167, 139, 250, 0.36);
        }
        window.spodpi-about-window.spodpi-light .spodpi-about-offer-card {
            background: #ffffff;
            border: 1px solid rgba(124, 58, 237, 0.28);
            box-shadow: 0 4px 16px rgba(91, 33, 182, 0.08);
        }
        .spodpi-about-offer-title {
            font-size: 14px;
            font-weight: 700;
            color: #e9d5ff;
        }
        window.spodpi-about-window.spodpi-light .spodpi-about-offer-title {
            color: #5b21b6;
        }
        .spodpi-about-offer-notes {
            font-size: 12.5px;
            color: rgba(244, 245, 248, 0.80);
        }
        window.spodpi-about-window.spodpi-light .spodpi-about-offer-notes {
            color: #334155;
        }
        .spodpi-about-card {
            border-radius: 18px;
            background-color: rgba(255, 255, 255, 0.082);
            border: 1px solid rgba(255, 255, 255, 0.045);
        }
        window.spodpi-about-window.spodpi-light .spodpi-about-card {
            background-color: #ffffff;
            border: 1px solid rgba(15, 23, 42, 0.07);
            box-shadow: 0 2px 10px rgba(15, 23, 42, 0.04);
        }
        .spodpi-about-row {
            padding: 15px 18px;
        }
        button.spodpi-about-row-btn {
            padding: 0;
            margin: 0;
            border-radius: 0;
            background: transparent;
            border: none;
            box-shadow: none;
            transition: background-color 140ms ease;
        }
        button.spodpi-about-row-btn:hover {
            background-color: rgba(255, 255, 255, 0.055);
        }
        window.spodpi-about-window.spodpi-light button.spodpi-about-row-btn:hover {
            background-color: rgba(15, 23, 42, 0.04);
        }
        .spodpi-about-row-title {
            font-size: 14px;
            font-weight: 600;
            color: #f4f5f8;
        }
        window.spodpi-about-window.spodpi-light .spodpi-about-row-title {
            color: #111827;
        }
        .spodpi-about-row-value {
            font-size: 13px;
            font-weight: 500;
            color: rgba(255, 255, 255, 0.54);
        }
        window.spodpi-about-window.spodpi-light .spodpi-about-row-value {
            color: #64748b;
        }
        .spodpi-about-chevron {
            font-size: 18px;
            font-weight: 500;
            color: rgba(255, 255, 255, 0.36);
        }
        window.spodpi-about-window.spodpi-light .spodpi-about-chevron {
            color: rgba(15, 23, 42, 0.36);
        }
        .spodpi-about-divider {
            min-height: 1px;
            margin-left: 18px;
            margin-right: 18px;
            background-color: rgba(255, 255, 255, 0.065);
        }
        window.spodpi-about-window.spodpi-light .spodpi-about-divider {
            background-color: rgba(15, 23, 42, 0.07);
        }
        .spodpi-about-menu-heading {
            font-size: 11.5px;
            font-weight: 700;
            letter-spacing: 0.3px;
            opacity: 0.62;
        }
        button.spodpi-about-menu-action {
            padding: 7px 10px;
            border-radius: 8px;
            font-weight: 500;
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

fn parse_safe_host_port(target: &str) -> Result<(String, u16)> {
    let trimmed = target.trim();
    ensure!(
        !trimmed.is_empty()
            && trimmed.len() <= 260
            && !trimmed.starts_with('-')
            && !trimmed.chars().any(|c| c.is_control() || c.is_whitespace()),
        "Geçersiz hedef adresi"
    );
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        ensure!(sock.port() != 0, "Port 0 olamaz");
        return Ok((sock.ip().to_string(), sock.port()));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok((ip.to_string(), 443));
    }
    if let Ok((host, port)) = spodpi_core::singbox_uri::parse_host_port(trimmed) {
        return Ok((host, port));
    }
    // Bare hostname without port
    ensure!(
        trimmed.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }),
        "Geçersiz sunucu adı"
    );
    Ok((trimmed.to_ascii_lowercase(), 443))
}

async fn measure_tcp_ping(target: &str) -> Result<u128> {
    let (clean_host, port) = parse_safe_host_port(target)?;
    if let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::process::Command::new("ping")
            .args(["-c", "1", "-W", "2", "--", &clean_host])
            .kill_on_drop(true)
            .output(),
    )
    .await
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(pos) = stdout.find("time=") {
            let rest = &stdout[pos + 5..];
            let num = rest.split_whitespace().next().unwrap_or("");
            if let Ok(val) = num.parse::<f64>() {
                return Ok(val.round().max(1.0) as u128);
            }
        }
    }
    let started = std::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect((clean_host.as_str(), port)),
    )
    .await
    .context("Bağlantı zaman aşımı")??;
    Ok(started.elapsed().as_millis().max(1))
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn collapsible_section(title: &str, expanded: bool) -> (gtk::Expander, gtk::Box) {
    let expander = gtk::Expander::builder()
        .label(title)
        .expanded(expanded)
        .build();
    expander.add_css_class("spodpi-expander");
    let content = gtk::Box::new(gtk::Orientation::Vertical, 10);
    content.set_margin_top(8);
    content.set_margin_bottom(6);
    content.set_margin_start(14);
    expander.set_child(Some(&content));
    (expander, content)
}

fn page_titled(stack: &gtk::Stack, id: &str, title: &str, subtitle: &str) -> gtk::Box {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 14);
    content.set_margin_top(26);
    content.set_margin_bottom(28);
    content.set_margin_start(28);
    content.set_margin_end(28);
    let heading = label(title);
    heading.add_css_class("title-1");
    content.append(&heading);
    if !subtitle.is_empty() {
        let sub = label(subtitle);
        sub.add_css_class("dim-label");
        sub.set_margin_bottom(4);
        content.append(&sub);
    }
    let clamp = adw::Clamp::builder()
        .maximum_size(740)
        .tightening_threshold(580)
        .child(&content)
        .build();
    let scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&clamp)
        .build();
    stack.add_titled(&scroll, Some(id), title);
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

fn tinted_wordmark_texture(
    base: &gtk::gdk_pixbuf::Pixbuf,
    start_rgb: (u8, u8, u8),
    end_rgb: (u8, u8, u8),
) -> gtk::gdk::Texture {
    let Some(tinted) = base.copy() else {
        return gtk::gdk::Texture::for_pixbuf(base);
    };
    let width = tinted.width().max(1);
    let height = tinted.height().max(1);
    let n_channels = tinted.n_channels() as usize;
    let rowstride = tinted.rowstride() as usize;
    if n_channels < 3 {
        return gtk::gdk::Texture::for_pixbuf(base);
    }
    // SAFETY: `tinted` is a freshly copied, unshared Pixbuf owned exclusively by this function.
    let pixels = unsafe { tinted.pixels() };
    for y in 0..height as usize {
        for x in 0..width as usize {
            let idx = y * rowstride + x * n_channels;
            if idx + n_channels > pixels.len() {
                continue;
            }
            let r = pixels[idx];
            let g = pixels[idx + 1];
            let b = pixels[idx + 2];
            let a = if n_channels >= 4 {
                pixels[idx + 3]
            } else {
                255
            };
            if a == 0 {
                continue;
            }
            let max_c = r.max(g).max(b);
            let min_c = r.min(g).min(b);
            let chroma = f32::from(max_c.saturating_sub(min_c));
            // Smoothly recolor saturated brand gradient pixels while preserving crisp white letters.
            if chroma > 6.0 {
                let sat_weight = ((chroma - 6.0) / 48.0).clamp(0.0, 1.0);
                let t = x as f32 / (width as f32).max(1.0);
                let luma =
                    (0.299 * f32::from(r) + 0.587 * f32::from(g) + 0.114 * f32::from(b)) / 255.0;
                let boost = (0.68 + 0.50 * luma).clamp(0.58, 1.12);
                let tr = (f32::from(start_rgb.0)
                    + (f32::from(end_rgb.0) - f32::from(start_rgb.0)) * t)
                    * boost;
                let tg = (f32::from(start_rgb.1)
                    + (f32::from(end_rgb.1) - f32::from(start_rgb.1)) * t)
                    * boost;
                let tb = (f32::from(start_rgb.2)
                    + (f32::from(end_rgb.2) - f32::from(start_rgb.2)) * t)
                    * boost;
                let nr = f32::from(r) * (1.0 - sat_weight) + tr * sat_weight;
                let ng = f32::from(g) * (1.0 - sat_weight) + tg * sat_weight;
                let nb = f32::from(b) * (1.0 - sat_weight) + tb * sat_weight;
                pixels[idx] = nr.clamp(0.0, 255.0) as u8;
                pixels[idx + 1] = ng.clamp(0.0, 255.0) as u8;
                pixels[idx + 2] = nb.clamp(0.0, 255.0) as u8;
            }
        }
    }
    gtk::gdk::Texture::for_pixbuf(&tinted)
}

pub fn dropdown(strings: &Strings, items: &[&str], current: u32) -> gtk::DropDown {
    let strings: Vec<_> = items.iter().map(|id| strings.get(id)).collect();
    let labels: Vec<_> = strings.iter().map(String::as_str).collect();
    let choice = gtk::DropDown::from_strings(&labels);
    choice.set_selected(current);
    choice
}

fn is_valid_ip_or_cidr(raw: &str) -> bool {
    if raw.parse::<IpAddr>().is_ok() {
        return true;
    }
    if let Some((ip_part, prefix_part)) = raw.split_once('/')
        && let (Ok(ip), Ok(prefix)) = (ip_part.parse::<IpAddr>(), prefix_part.parse::<u8>())
    {
        return match ip {
            IpAddr::V4(_) => prefix <= 32,
            IpAddr::V6(_) => prefix <= 128,
        };
    }
    false
}

async fn resolve_domains_to_ips(domains: &[String]) -> BTreeSet<String> {
    let mut ips = BTreeSet::new();
    for domain in domains {
        let lookup = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::lookup_host((domain.as_str(), 443)),
        )
        .await;
        if let Ok(Ok(addrs)) = lookup {
            for addr in addrs {
                ips.insert(addr.ip().to_string());
            }
        }
    }
    ips
}

fn extract_uri_label(uri: &str) -> String {
    if let Ok(parsed) = parse_share_uri(uri) {
        return parsed.label;
    }
    if let Some((_, frag)) = uri.split_once('#') {
        let cleaned: String = frag
            .trim()
            .replace("%20", " ")
            .chars()
            .filter(|c| !c.is_control())
            .take(80)
            .collect();
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    extract_uri_host_port(uri).unwrap_or_else(|| "3. Nesil Sunucu".to_owned())
}

fn extract_uri_host_port(uri: &str) -> Option<String> {
    let parsed = parse_share_uri(uri).ok()?;
    if parsed.server.contains(':') {
        Some(format!("[{}]:{}", parsed.server, parsed.port))
    } else {
        Some(format!("{}:{}", parsed.server, parsed.port))
    }
}

const MAX_SUBSCRIPTION_BYTES: usize = 1024 * 1024;
const MAX_SUBSCRIPTION_LINES: usize = 2000;
const MAX_SINGBOX_PROFILES: usize = 256;
const MAX_BULK_VPN_PROFILES: usize = 50;
const MAX_ZIP_LIST_BYTES: usize = 512 * 1024;
const MAX_ZIP_ENTRIES: usize = 500;
const MAX_ZIP_TOTAL_BYTES: usize = 16 * 1024 * 1024;

fn decode_base64_bounded(input: &str, max_output: usize) -> Result<String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    ensure!(
        clean.len() <= max_output.saturating_mul(2),
        "Base64 içeriği izin verilen boyutu aşıyor"
    );
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() * 3 / 4).min(max_output));
    let mut i = 0;
    while i < clean.len() {
        let a = val(clean[i]).context("Geçersiz Base64 karakteri")?;
        let b = clean
            .get(i + 1)
            .copied()
            .and_then(val)
            .context("Eksik Base64 verisi")?;
        out.push((a << 2) | (b >> 4));
        if let Some(c) = clean
            .get(i + 2)
            .copied()
            .filter(|&x| x != b'=')
            .and_then(val)
        {
            out.push((b << 4) | (c >> 2));
            if let Some(d) = clean
                .get(i + 3)
                .copied()
                .filter(|&x| x != b'=')
                .and_then(val)
            {
                out.push((c << 6) | d);
            }
        }
        ensure!(
            out.len() <= max_output,
            "Çözülen abonelik içeriği boyutu sınırı aşıyor"
        );
        i += 4;
    }
    String::from_utf8(out).context("Abonelik Base64 çıktısı geçerli UTF-8 değil")
}

fn parse_subscription_body(raw_bytes: &[u8]) -> Result<(Vec<SingboxProfile>, usize)> {
    ensure!(
        raw_bytes.len() <= MAX_SUBSCRIPTION_BYTES,
        "Abonelik yanıtı çok büyük"
    );
    let raw = std::str::from_utf8(raw_bytes).context("Abonelik içeriği geçerli UTF-8 değil")?;
    let decoded = if raw.contains("://") {
        raw.to_owned()
    } else {
        decode_base64_bounded(raw, MAX_SUBSCRIPTION_BYTES)?
    };
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut skipped = 0usize;
    for line in decoded.lines().take(MAX_SUBSCRIPTION_LINES) {
        let uri = line.trim();
        if uri.is_empty() || uri.starts_with('#') {
            continue;
        }
        match parse_share_uri(uri) {
            Ok(parsed) => {
                if seen.insert(uri.to_owned()) {
                    found.push(SingboxProfile {
                        name: parsed.label,
                        uri: uri.to_owned(),
                    });
                    if found.len() >= MAX_SINGBOX_PROFILES {
                        break;
                    }
                }
            }
            Err(_) => {
                skipped += 1;
            }
        }
    }
    Ok((found, skipped))
}

async fn fetch_and_parse_subscription(url: &str) -> Result<(Vec<SingboxProfile>, usize)> {
    let parsed_url = reqwest::Url::parse(url).context("Geçersiz abonelik URL'si")?;
    ensure!(
        parsed_url.scheme() == "https",
        "Yalnızca https:// abonelik URL'leri desteklenir"
    );
    ensure!(
        parsed_url
            .host_str()
            .is_some_and(|h| !is_forbidden_public_host(h)),
        "Yerel veya özel ağ abonelik adresi engellendi"
    );
    let client = build_safe_public_client(Duration::from_secs(10))?;
    let resp = client.get(parsed_url).send().await?;
    let bytes = read_http_limited(resp, MAX_SUBSCRIPTION_BYTES).await?;
    parse_subscription_body(&bytes)
}

async fn probe_fastest_singbox_profiles(
    profiles: Vec<SingboxProfile>,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<Option<(u128, SingboxProfile)>> {
    let sem = Arc::new(tokio::sync::Semaphore::new(8));
    let mut tasks = tokio::task::JoinSet::new();
    for p in profiles.into_iter().take(MAX_SINGBOX_PROFILES) {
        if let Some(hp) = extract_uri_host_port(&p.uri) {
            let permit_sem = Arc::clone(&sem);
            let mut task_cancel = cancel_rx.clone();
            tasks.spawn(async move {
                let _permit = tokio::select! {
                    p = permit_sem.acquire_owned() => p.ok()?,
                    _ = task_cancel.changed() => return None,
                };
                if *task_cancel.borrow() {
                    return None;
                }
                let ms = tokio::select! {
                    res = measure_tcp_ping(&hp) => res.ok()?,
                    _ = task_cancel.changed() => return None,
                };
                Some((ms, p))
            });
        }
    }
    let mut best: Option<(u128, SingboxProfile)> = None;
    loop {
        tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    tasks.abort_all();
                    return Ok(None);
                }
            }
            joined = tasks.join_next() => {
                let Some(joined) = joined else { break };
                if let Ok(Some((ms, p))) = joined
                    && best.as_ref().is_none_or(|(b, _)| ms < *b)
                {
                    best = Some((ms, p));
                }
            }
        }
    }
    Ok(best)
}

fn find_matching_user_process_rule(rules: &[ProcessRule]) -> Option<ProcessRule> {
    use std::os::unix::fs::MetadataExt;
    let my_uid = unsafe { libc::geteuid() };
    let mut user_comms = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if !entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
            {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.uid() != my_uid {
                continue;
            }
            if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
                user_comms.push(comm.trim().to_ascii_lowercase());
            }
        }
    }
    // Deterministik kural önceliği: /proc sırası yerine kullanıcının tanımladığı kural sırası.
    rules
        .iter()
        .find(|rule| {
            let needle = rule.process_name.trim().to_ascii_lowercase();
            !needle.is_empty() && user_comms.iter().any(|comm| comm.contains(&needle))
        })
        .cloned()
}

fn collect_due_schedule_rules(
    rules: &[ScheduleRule],
    today: &str,
    now_hhmm: &str,
    executed: &mut BTreeSet<(String, String, usize)>,
) -> Vec<usize> {
    // Önceki günlerin kayıtlarını temizle (ertesi gün aynı saat yeniden çalışsın, O15).
    executed.retain(|(date, _, _)| date == today);
    let mut due = Vec::new();
    for (idx, rule) in rules.iter().enumerate() {
        if rule.time_hhmm == now_hhmm {
            let key = (today.to_owned(), now_hhmm.to_owned(), idx);
            if executed.insert(key) {
                due.push(idx);
            }
        }
    }
    due
}

/// Küçük bir DNS A sorgusu (example.com) üzerinden gerçek DoH HTTPS + DNS yanıtı doğrular (O22).
async fn measure_verified_doh_query(doh_url: &str) -> Result<u128> {
    // Wire-format DNS query: TXID=0x4242, RD=1, QNAME=example.com, QTYPE=A(1), QCLASS=IN(1)
    const QUERY: &[u8] = &[
        0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
    ];
    let client = build_safe_public_client(Duration::from_secs(3))?;
    let started = std::time::Instant::now();
    let resp = client
        .post(doh_url)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(QUERY)
        .send()
        .await?;
    let body = read_http_limited(resp, 4096).await?;
    ensure!(
        body.len() >= 12
            && body[0] == 0x42
            && body[1] == 0x42
            && (body[2] & 0x80) != 0
            && (body[3] & 0x0F) == 0,
        "Geçersiz DNS yanıtı"
    );
    Ok(started.elapsed().as_millis().max(1))
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum IpProbeOutcome {
    Reachable(IpAddr),
    DisabledOrUnreachable,
    Unmeasurable(String),
}

async fn probe_ip_endpoint(client: &reqwest::Client, url: &str, expect_v6: bool) -> IpProbeOutcome {
    match client.get(url).send().await {
        Ok(resp) => {
            if !resp.status().is_success() {
                return IpProbeOutcome::Unmeasurable(format!("HTTP {}", resp.status().as_u16()));
            }
            match read_http_limited(resp, 128).await {
                Ok(bytes) => match std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
                {
                    Some(ip) if ip.is_ipv6() == expect_v6 => IpProbeOutcome::Reachable(ip),
                    Some(_) => IpProbeOutcome::Unmeasurable("beklenmeyen IP ailesi".into()),
                    None => IpProbeOutcome::Unmeasurable("geçersiz IP yanıtı".into()),
                },
                Err(e) => IpProbeOutcome::Unmeasurable(e.to_string()),
            }
        }
        Err(err) => {
            if err.is_timeout() {
                return IpProbeOutcome::Unmeasurable("zaman aşımı".into());
            }
            let msg = err.to_string().to_ascii_lowercase();
            if msg.contains("network is unreachable")
                || msg.contains("no route to host")
                || msg.contains("cannot assign requested address")
                || msg.contains("address family not supported")
            {
                IpProbeOutcome::DisabledOrUnreachable
            } else {
                IpProbeOutcome::Unmeasurable("bağlantı hatası".into())
            }
        }
    }
}

fn format_leak_test_summary(v4: &IpProbeOutcome, v6: &IpProbeOutcome, status: &Status) -> String {
    let ipv4_str = match v4 {
        IpProbeOutcome::Reachable(ip) => ip.to_string(),
        IpProbeOutcome::DisabledOrUnreachable => "Erişim yok".to_owned(),
        IpProbeOutcome::Unmeasurable(reason) => format!("Ölçülemedi ({reason})"),
    };
    let ipv6_str = match v6 {
        IpProbeOutcome::Reachable(ip) => {
            if status.wireguard_active || status.openvpn_active || status.singbox_active {
                format!("Açık ({ip} — tünel çıkışı olup olmadığını doğrulayın)")
            } else {
                format!("Açık ({ip})")
            }
        }
        IpProbeOutcome::DisabledOrUnreachable => "IPv6 ağ erişimi yok / kapalı".to_owned(),
        IpProbeOutcome::Unmeasurable(reason) => {
            format!("Ölçülemedi ({reason}) — sızıntı yok varsayılamaz")
        }
    };
    let dns_env = status.dns_environment.label_tr();
    let dns_str = if status.dns_active {
        format!("Şifreli DNS Etkin ({dns_env})")
    } else {
        format!("Sistem DNS'i ({dns_env})")
    };
    format!("IPv4: {ipv4_str}  ·  IPv6: {ipv6_str}\nDaemon DNS Gözlemi: {dns_str}")
}

fn merge_service_profiles_json(
    base: &Preferences,
    text: &str,
    catalog: &Catalog,
) -> Result<(Preferences, usize)> {
    #[derive(serde::Deserialize, Default)]
    #[serde(default, deny_unknown_fields)]
    struct Bundle {
        custom_services: std::collections::BTreeMap<String, BTreeSet<Domain>>,
        service_overrides: std::collections::BTreeMap<String, BTreeSet<Domain>>,
        service_ips: std::collections::BTreeMap<String, BTreeSet<String>>,
    }
    ensure!(!text.trim().is_empty(), "Servis profili dosyası boş");
    let bundle: Bundle = serde_json::from_str(text)?;
    let count =
        bundle.custom_services.len() + bundle.service_overrides.len() + bundle.service_ips.len();
    ensure!(count > 0, "İçe aktarılacak servis profili bulunamadı");
    let mut staged = base.clone();
    for (k, v) in bundle.custom_services {
        staged.profile.custom_services.insert(k.clone(), v);
        staged.profile.services.insert(k);
    }
    for (k, v) in bundle.service_overrides {
        staged.profile.service_overrides.insert(k, v);
    }
    for (k, v) in bundle.service_ips {
        staged.profile.service_ips.insert(k, v);
    }
    staged.validate_and_clamp(catalog)?;
    Ok((staged, count))
}

fn merge_domains_txt(
    base: &Preferences,
    content: &str,
    catalog: &Catalog,
) -> Result<(Preferences, usize)> {
    let mut staged = base.clone();
    let mut added = 0usize;
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let domain: Domain = trimmed
            .parse()
            .with_context(|| format!("Geçersiz alan adı: {trimmed}"))?;
        if staged.profile.domains.insert(domain) {
            added += 1;
        }
    }
    staged.validate_and_clamp(catalog)?;
    Ok((staged, added))
}

fn is_safe_zip_entry(entry: &str, target_ext: &str) -> bool {
    if entry.is_empty()
        || entry.len() > 512
        || entry.starts_with('/')
        || entry.starts_with('\\')
        || entry.chars().any(char::is_control)
    {
        return false;
    }
    let path = Path::new(entry);
    if path.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    }) {
        return false;
    }
    entry
        .to_ascii_lowercase()
        .ends_with(&format!(".{target_ext}"))
}

async fn read_child_stdout_bounded(
    mut child: tokio::process::Child,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let Some(stdout) = child.stdout.take() else {
        anyhow::bail!("Alt süreç çıktısı alınamadı");
    };
    let read_fut = async {
        let mut buf = Vec::new();
        let mut limited = stdout.take((max_bytes as u64).saturating_add(1));
        limited.read_to_end(&mut buf).await?;
        let status = child.wait().await?;
        ensure!(status.success(), "unzip komutu başarısız oldu");
        ensure!(
            buf.len() <= max_bytes,
            "Arşiv öğesi izin verilen boyutu ({max_bytes} bayt) aşıyor"
        );
        Ok::<Vec<u8>, anyhow::Error>(buf)
    };
    tokio::time::timeout(timeout, read_fut)
        .await
        .context("unzip zaman aşımına uğradı")?
}

async fn collect_bulk_vpn_items(
    paths: &[std::path::PathBuf],
    is_wireguard: bool,
) -> Result<(Vec<(String, String)>, usize, usize)> {
    let target_ext = if is_wireguard { "conf" } else { "ovpn" };
    let file_limit = if is_wireguard { 64 * 1024 } else { 256 * 1024 };
    let mut items: Vec<(String, String)> = Vec::new();
    let mut failed = 0usize;
    let mut limit_skipped = 0usize;
    let mut total_zip_bytes = 0usize;

    for path in paths {
        if items.len() >= MAX_BULK_VPN_PROFILES {
            limit_skipped += 1;
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "zip" {
            let list_child = tokio::process::Command::new("unzip")
                .args(["-Z1", "--"])
                .arg(path)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn();
            let Ok(list_child) = list_child else {
                failed += 1;
                continue;
            };
            let Ok(list_bytes) =
                read_child_stdout_bounded(list_child, MAX_ZIP_LIST_BYTES, Duration::from_secs(10))
                    .await
            else {
                failed += 1;
                continue;
            };
            let Ok(list_text) = String::from_utf8(list_bytes) else {
                failed += 1;
                continue;
            };
            for entry in list_text.lines().take(MAX_ZIP_ENTRIES) {
                let e_trim = entry.trim();
                if !is_safe_zip_entry(e_trim, target_ext) {
                    continue;
                }
                if items.len() >= MAX_BULK_VPN_PROFILES {
                    limit_skipped += 1;
                    continue;
                }
                let remaining_zip = MAX_ZIP_TOTAL_BYTES.saturating_sub(total_zip_bytes);
                let cap = file_limit.min(remaining_zip);
                if cap == 0 {
                    failed += 1;
                    break;
                }
                let content_child = tokio::process::Command::new("unzip")
                    .args(["-p", "--"])
                    .arg(path)
                    .arg(e_trim)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .spawn();
                let Ok(content_child) = content_child else {
                    failed += 1;
                    continue;
                };
                match read_child_stdout_bounded(content_child, cap, Duration::from_secs(10)).await {
                    Ok(bytes) => {
                        total_zip_bytes = total_zip_bytes.saturating_add(bytes.len());
                        match String::from_utf8(bytes) {
                            Ok(content) if !content.trim().is_empty() => {
                                let name = Path::new(e_trim)
                                    .file_stem()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("profil")
                                    .to_owned();
                                items.push((name, content));
                            }
                            _ => failed += 1,
                        }
                    }
                    Err(_) => failed += 1,
                }
            }
        } else {
            let p_clone = path.clone();
            let read_res = tokio::task::spawn_blocking(move || {
                preferences::read_bounded_regular_file(&p_clone, file_limit)
            })
            .await
            .ok()
            .and_then(Result::ok);
            match read_res.and_then(|b| String::from_utf8(b).ok()) {
                Some(content) if !content.trim().is_empty() => {
                    let name = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("profil")
                        .to_owned();
                    items.push((name, content));
                }
                _ => failed += 1,
            }
        }
    }
    Ok((items, failed, limit_skipped))
}

async fn scan_live_ss_connections() -> Vec<(String, String, Option<String>)> {
    let Ok(output) = tokio::process::Command::new("ss")
        .args(["-tunp", "-H"])
        .output()
        .await
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut seen = BTreeSet::new();
    let mut raw_pairs = Vec::new();
    for line in text.lines() {
        let Some(users_idx) = line.find("users:((\"") else {
            continue;
        };
        let rest = &line[users_idx + 9..];
        let Some(end_quote) = rest.find('"') else {
            continue;
        };
        let proc_name = rest[..end_quote].to_owned();
        if proc_name.is_empty() || proc_name.starts_with("spodpi") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(peer) = cols.get(5) else { continue };
        let ip_str = if let Some(s) = peer.strip_prefix('[') {
            s.split(']').next().unwrap_or("")
        } else {
            peer.rsplit_once(':').map_or(*peer, |(h, _)| h)
        };
        let ip_clean = ip_str.strip_prefix("::ffff:").unwrap_or(ip_str);
        let Ok(ip) = ip_clean.parse::<IpAddr>() else {
            continue;
        };
        let is_public = match ip {
            IpAddr::V4(v4) => {
                !v4.is_loopback() && !v4.is_private() && !v4.is_link_local() && !v4.is_unspecified()
            }
            IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified(),
        };
        if !is_public {
            continue;
        }
        let key = (proc_name.clone(), ip.to_string());
        if seen.insert(key.clone()) {
            raw_pairs.push(key);
        }
    }
    let mut results = Vec::new();
    for (proc_name, ip_str) in raw_pairs.into_iter().take(25) {
        let resolved = tokio::time::timeout(
            Duration::from_millis(450),
            tokio::process::Command::new("getent")
                .args(["hosts", &ip_str])
                .output(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .filter(|o| o.status.success())
        .and_then(|o| {
            let out = String::from_utf8_lossy(&o.stdout);
            out.split_whitespace()
                .nth(1)
                .map(|s| s.trim_end_matches('.').to_owned())
        });
        results.push((proc_name, ip_str, resolved));
    }
    results
}

fn is_valid_hhmm(raw: &str) -> bool {
    let Some((h_str, m_str)) = raw.split_once(':') else {
        return false;
    };
    if h_str.len() != 2 || m_str.len() != 2 {
        return false;
    }
    matches!(
        (h_str.parse::<u8>(), m_str.parse::<u8>()),
        (Ok(h), Ok(m)) if h < 24 && m < 60
    )
}

fn current_local_date_and_hhmm() -> (String, String) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `now` and `tm` are valid pointers for `localtime_r`.
    unsafe {
        libc::localtime_r(&now, &mut tm);
    }
    (
        format!(
            "{:04}-{:02}-{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday
        ),
        format!("{:02}:{:02}", tm.tm_hour, tm.tm_min),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        IpProbeOutcome, MAX_BULK_VPN_PROFILES, QuickMode, collect_bulk_vpn_items,
        collect_due_schedule_rules, format_leak_test_summary, is_forbidden_public_host,
        merge_domains_txt, merge_service_profiles_json, next_quick_mode_step, parse_safe_host_port,
        parse_subscription_body,
    };
    use crate::preferences::{Preferences, ScheduleRule};
    use spodpi_core::{
        ipc::{DnsEnvironment, Status},
        profiles::Catalog,
    };
    use std::collections::BTreeSet;

    #[test]
    fn schedule_rules_fire_again_next_day_and_support_multiple_same_minute() {
        let rules = vec![
            ScheduleRule {
                time_hhmm: "08:30".into(),
                action: "dpi".into(),
            },
            ScheduleRule {
                time_hhmm: "08:30".into(),
                action: "off".into(),
            },
        ];
        let mut executed = BTreeSet::new();
        assert_eq!(
            collect_due_schedule_rules(&rules, "2026-12-28", "08:30", &mut executed),
            vec![0, 1]
        );
        // Same day, same minute poll does not refire
        assert!(
            collect_due_schedule_rules(&rules, "2026-12-28", "08:30", &mut executed).is_empty()
        );
        // Next day, same minute fires again! (O15)
        assert_eq!(
            collect_due_schedule_rules(&rules, "2026-12-29", "08:30", &mut executed),
            vec![0, 1]
        );
    }

    #[test]
    fn step_quick_mode_never_skips_first_mode_when_current_disappears() {
        let modes = [QuickMode::Hybrid, QuickMode::Dpi, QuickMode::DnsOnly];
        assert_eq!(
            next_quick_mode_step(&modes, QuickMode::WireGuard, 1),
            QuickMode::Hybrid
        );
        assert_eq!(
            next_quick_mode_step(&modes, QuickMode::WireGuard, -1),
            QuickMode::DnsOnly
        );
        assert_eq!(
            next_quick_mode_step(&modes, QuickMode::Hybrid, 1),
            QuickMode::Dpi
        );
    }

    #[test]
    fn subscription_parser_validates_uris_deduplicates_and_rejects_invalid() {
        let raw = "vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443#Sunucu1\n\
                   vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443#Sunucu1\n\
                   vless://not-a-uuid@bad.example.com:443\n\
                   hy2://pass@vpn.example.com:443?insecure=1\n\
                   <html>502 Bad Gateway</html>\n";
        let (found, skipped) = parse_subscription_body(raw.as_bytes()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Sunucu1");
        assert_eq!(skipped, 3);
    }

    #[test]
    fn leak_test_never_reports_no_leak_on_timeout_or_error_and_uses_turkish_dns_label() {
        let st = Status {
            dns_active: true,
            dns_environment: DnsEnvironment::ResolvedStub,
            ..Status::default()
        };
        let summary = format_leak_test_summary(
            &IpProbeOutcome::Reachable("198.51.100.1".parse().unwrap()),
            &IpProbeOutcome::Unmeasurable("zaman aşımı".into()),
            &st,
        );
        assert!(summary.contains("Ölçülemedi"), "{summary}");
        assert!(!summary.contains("Sızıntı yok"), "{summary}");
        assert!(
            summary.contains("systemd-resolved (yerel önbellek)"),
            "{summary}"
        );
        assert!(!summary.contains("ResolvedStub"), "{summary}");
    }

    #[test]
    fn staged_service_and_domain_imports_reject_invalid_and_unknown_fields() {
        let catalog = Catalog::built_in();
        let base = Preferences::default();
        assert!(merge_service_profiles_json(&base, "", &catalog).is_err());
        assert!(merge_service_profiles_json(&base, r#"{"unknown": 1}"#, &catalog).is_err());
        assert!(merge_domains_txt(&base, "bad domain!\n", &catalog).is_err());

        let (staged, added) = merge_domains_txt(&base, "example.com\n# yorum\n", &catalog).unwrap();
        assert_eq!(added, 1);
        assert!(
            staged
                .profile
                .domains
                .contains(&"example.com".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn bulk_vpn_import_enforces_size_limit_global_50_cap_and_counts_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = Vec::new();
        for i in 0..52 {
            let p = dir.path().join(format!("wg-{i}.conf"));
            std::fs::write(&p, "[Interface]\nPrivateKey=abc\n").unwrap();
            paths.push(p);
        }
        // Oversized WG file (> 64 KiB)
        let big = dir.path().join("big.conf");
        std::fs::write(&big, "a".repeat(64 * 1024 + 5)).unwrap();
        // Invalid UTF-8 file
        let bad_utf8 = dir.path().join("bad.conf");
        std::fs::write(&bad_utf8, [0xFF, 0xFE, 0xFD]).unwrap();

        let (items, failed, skipped) = collect_bulk_vpn_items(&paths, true).await.unwrap();
        assert_eq!(items.len(), MAX_BULK_VPN_PROFILES);
        assert_eq!(failed, 0);
        assert_eq!(skipped, 2);

        let (items2, failed2, _) = collect_bulk_vpn_items(&[big, bad_utf8], true)
            .await
            .unwrap();
        assert!(items2.is_empty());
        assert_eq!(failed2, 2);
    }

    #[test]
    fn ping_target_and_public_host_validation_reject_flags_and_private_ips() {
        assert!(parse_safe_host_port("-f").is_err());
        assert!(parse_safe_host_port("host;id").is_err());
        assert_eq!(
            parse_safe_host_port("1.1.1.1:443").unwrap(),
            ("1.1.1.1".to_owned(), 443)
        );
        assert!(is_forbidden_public_host("127.0.0.1"));
        assert!(is_forbidden_public_host("192.168.1.1"));
        assert!(is_forbidden_public_host("localhost"));
        assert!(!is_forbidden_public_host("api.ipify.org"));
    }
}
