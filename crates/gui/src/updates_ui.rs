use crate::desktop::{Desktop, dropdown, label, sync_widget_theme};
use adw::{
    glib,
    gtk::{self, prelude::*},
    prelude::*,
};
use anyhow::{Context, Result};
use spodpi_updater::{
    appimage,
    releases::{self, Channel, Release, UpdateConfig},
    system::{self, InstallKind, PackageManager},
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

const WEBSITE_URL: &str = "https://github.com/xopess/spodpi";
const LICENSE_URL: &str = "https://github.com/xopess/spodpi/blob/main/LICENSE";

struct AboutView {
    window: adw::Window,
    check_button: gtk::Button,
    status_label: gtk::Label,
    offer_card: gtk::Box,
    offer_title: gtk::Label,
    offer_notes: gtk::Label,
    install_button: gtk::Button,
    later_button: gtk::Button,
    channel_value: gtk::Label,
    engine_value: gtk::Label,
    zapret_button: gtk::Button,
    byedpi_button: gtk::Button,
    auto_switch: gtk::Switch,
    interval_spin: gtk::SpinButton,
    channel_dropdown: gtk::DropDown,
}

pub struct Updates {
    available: RefCell<Option<(UpdateConfig, Release)>>,
    busy: Cell<bool>,
    engine_busy: Cell<bool>,
    engines_loaded: Cell<bool>,
    last_check: Cell<Option<Instant>>,
    status_text: RefCell<String>,
    engine_text: RefCell<String>,
    about_btn: gtk::Button,
    view: RefCell<Option<AboutView>>,
}

pub fn init(ui: &Rc<Desktop>, about_btn: &gtk::Button) -> Rc<Updates> {
    let state = Rc::new(Updates {
        available: RefCell::new(None),
        busy: Cell::new(false),
        engine_busy: Cell::new(false),
        engines_loaded: Cell::new(false),
        last_check: Cell::new(None),
        status_text: RefCell::new(String::new()),
        engine_text: RefCell::new(String::new()),
        about_btn: about_btn.clone(),
        view: RefCell::new(None),
    });

    let weak = Rc::downgrade(ui);
    let updates = state.clone();
    about_btn.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            updates.open_about(&ui);
        }
    });

    let weak = Rc::downgrade(ui);
    let updates = state.clone();
    glib::timeout_add_local(Duration::from_secs(60), move || {
        let Some(ui) = weak.upgrade() else {
            return glib::ControlFlow::Break;
        };
        let preferences = ui.preferences.borrow();
        let interval = Duration::from_secs(u64::from(preferences.update_interval_hours) * 3_600);
        if preferences.auto_check
            && updates
                .last_check
                .get()
                .is_none_or(|last| last.elapsed() >= interval)
        {
            updates.check(&ui, false);
        }
        glib::ControlFlow::Continue
    });

    if ui.preferences.borrow().auto_check {
        let weak = Rc::downgrade(ui);
        let updates = state.clone();
        glib::idle_add_local_once(move || {
            if let Some(ui) = weak.upgrade() {
                updates.check(&ui, false);
            }
        });
    }

    state
}

impl Updates {
    pub fn open_about(self: &Rc<Self>, ui: &Rc<Desktop>) {
        if let Some(existing) = self.view.borrow().as_ref() {
            existing.window.present();
            return;
        }

        let window = adw::Window::builder()
            .title("Spodpi Hakkında")
            .transient_for(&ui.window)
            .modal(true)
            .default_width(430)
            .default_height(640)
            .resizable(false)
            .build();
        window.add_css_class("spodpi-about-window");
        sync_widget_theme(&window);

        let style_manager = adw::StyleManager::default();
        let win_weak = window.downgrade();
        let theme_handler = style_manager.connect_dark_notify(move |_| {
            if let Some(win) = win_weak.upgrade() {
                sync_widget_theme(&win);
            }
        });

        // Escape closes the modal smoothly.
        let key_ctl = gtk::EventControllerKey::new();
        let win_for_esc = window.clone();
        key_ctl.connect_key_pressed(move |_, key, _, _| {
            if key == gtk::gdk::Key::Escape {
                win_for_esc.close();
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        window.add_controller(key_ctl);

        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);

        // Transparent header bar seamlessly blending into the top gradient.
        let header = adw::HeaderBar::new();
        header.set_title_widget(Some(&gtk::Box::new(gtk::Orientation::Horizontal, 0)));
        header.add_css_class("spodpi-about-header");

        // Top-right 3-dot menu button for all update settings and tools.
        let (
            menu_btn,
            popover,
            zapret_button,
            byedpi_button,
            auto_switch,
            interval_spin,
            channel_dropdown,
        ) = self.build_settings_menu(ui);
        header.pack_end(&menu_btn);
        outer.append(&header);

        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content.set_vexpand(true);

        // Hero section (Xiaomi HyperOS design language: centered logo, version, check button).
        let hero = gtk::Box::new(gtk::Orientation::Vertical, 10);
        hero.set_halign(gtk::Align::Center);
        hero.set_margin_top(26);
        hero.set_margin_bottom(28);
        hero.set_margin_start(24);
        hero.set_margin_end(24);

        if let Ok(pixbuf) = gtk::gdk_pixbuf::Pixbuf::from_read(std::io::Cursor::new(
            include_bytes!("../../../assets/spodpi-wordmark.png"),
        )) {
            let texture = gtk::gdk::Texture::for_pixbuf(&pixbuf);
            let logo = gtk::Picture::for_paintable(&texture);
            logo.set_can_shrink(false);
            logo.set_size_request(213, 66);
            logo.set_hexpand(false);
            logo.set_vexpand(false);
            logo.set_halign(gtk::Align::Center);
            logo.set_valign(gtk::Align::Center);
            hero.append(&logo);
        } else {
            let brand = gtk::Label::new(Some("Spodpi"));
            brand.add_css_class("spodpi-about-brand-fallback");
            brand.set_halign(gtk::Align::Center);
            hero.append(&brand);
        }

        let version_label = gtk::Label::new(Some(env!("CARGO_PKG_VERSION")));
        version_label.add_css_class("spodpi-about-version");
        version_label.set_halign(gtk::Align::Center);
        hero.append(&version_label);

        let check_button = gtk::Button::with_label(&ui.strings.get("updates-check"));
        check_button.add_css_class("spodpi-about-check-btn");
        check_button.set_halign(gtk::Align::Center);
        check_button.set_margin_top(10);
        hero.append(&check_button);

        let status_label = gtk::Label::new(None);
        status_label.add_css_class("spodpi-about-status");
        status_label.set_halign(gtk::Align::Center);
        status_label.set_justify(gtk::Justification::Center);
        status_label.set_wrap(true);
        status_label.set_max_width_chars(40);
        status_label.set_visible(false);
        hero.append(&status_label);

        content.append(&hero);

        // Cards area.
        let cards = gtk::Box::new(gtk::Orientation::Vertical, 12);
        cards.set_margin_start(18);
        cards.set_margin_end(18);
        cards.set_margin_bottom(22);

        // Conditional update offer card (hidden unless a newer release is available).
        let offer_card = gtk::Box::new(gtk::Orientation::Vertical, 10);
        offer_card.add_css_class("spodpi-about-offer-card");
        offer_card.set_visible(false);

        let offer_title = label("");
        offer_title.add_css_class("spodpi-about-offer-title");
        offer_card.append(&offer_title);

        let offer_notes = label("");
        offer_notes.add_css_class("spodpi-about-offer-notes");
        offer_notes.set_selectable(true);
        offer_card.append(&offer_notes);

        let offer_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        offer_actions.set_margin_top(4);
        let install_button = gtk::Button::with_label(&ui.strings.get("updates-install"));
        install_button.add_css_class("suggested-action");
        install_button.add_css_class("pill");
        let later_button = gtk::Button::with_label(&ui.strings.get("updates-later"));
        later_button.add_css_class("pill");
        offer_actions.append(&install_button);
        offer_actions.append(&later_button);
        offer_card.append(&offer_actions);
        cards.append(&offer_card);

        // Card 1: Version & Channel.
        let card_version = info_card();
        card_version.append(&info_row("Sürüm", env!("CARGO_PKG_VERSION")).0);
        card_version.append(&card_divider());
        let channel_text = channel_label(ui.preferences.borrow().channel, &ui.strings);
        let (channel_row, channel_value) = info_row("Güncelleme kanalı", &channel_text);
        card_version.append(&channel_row);
        cards.append(&card_version);

        // Card 2: Install kind.
        let card_install = info_card();
        let install_kind = system::detect_install_kind();
        card_install.append(&info_row("Kurulum türü", install_kind_label(&install_kind)).0);
        cards.append(&card_install);

        // Card 3: DPI Engines.
        let card_engines = info_card();
        let (engine_row, engine_value) = info_row("DPI motorları", "Denetleniyor…");
        engine_value.set_wrap(true);
        engine_value.set_max_width_chars(26);
        engine_value.set_justify(gtk::Justification::Right);
        engine_value.set_xalign(1.0);
        card_engines.append(&engine_row);
        cards.append(&card_engines);

        // Card 4: Website & License links.
        let card_links = info_card();
        let website_btn = link_row("Web sitesi", "github.com/xopess/spodpi");
        website_btn.connect_clicked(|_| open_external_url(WEBSITE_URL));
        card_links.append(&website_btn);
        card_links.append(&card_divider());
        let license_btn = link_row("Lisans", "MIT");
        license_btn.connect_clicked(|_| open_external_url(LICENSE_URL));
        card_links.append(&license_btn);
        cards.append(&card_links);

        content.append(&cards);

        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&content)
            .build();
        outer.append(&scroll);
        window.set_content(Some(&outer));

        // Wire check / install / later buttons.
        let weak_ui = Rc::downgrade(ui);
        let updates_ref = self.clone();
        check_button.connect_clicked(move |_| {
            if let Some(ui) = weak_ui.upgrade() {
                updates_ref.check(&ui, true);
            }
        });

        let weak_ui = Rc::downgrade(ui);
        let updates_weak = Rc::downgrade(self);
        install_button.connect_clicked(move |_| {
            if let (Some(ui), Some(updates)) = (weak_ui.upgrade(), updates_weak.upgrade()) {
                updates.install(&ui);
            }
        });

        let updates_weak = Rc::downgrade(self);
        later_button.connect_clicked(move |_| {
            if let Some(updates) = updates_weak.upgrade() {
                updates.dismiss();
            }
        });

        // Clean up view references and theme signal handler when window closes.
        let updates_weak = Rc::downgrade(self);
        let handler_cell = RefCell::new(Some(theme_handler));
        let popover_for_close = popover;
        window.connect_close_request(move |_| {
            popover_for_close.popdown();
            if let Some(id) = handler_cell.borrow_mut().take() {
                adw::StyleManager::default().disconnect(id);
            }
            if let Some(updates) = updates_weak.upgrade() {
                updates.view.replace(None);
            }
            glib::Propagation::Proceed
        });

        self.view.replace(Some(AboutView {
            window: window.clone(),
            check_button,
            status_label,
            offer_card,
            offer_title,
            offer_notes,
            install_button,
            later_button,
            channel_value,
            engine_value,
            zapret_button,
            byedpi_button,
            auto_switch,
            interval_spin,
            channel_dropdown,
        }));

        self.sync_view(ui);

        // If local engine status hasn't been fetched yet, fetch installed engine versions offline.
        if !self.engines_loaded.get() && !self.busy.get() && !self.engine_busy.get() {
            self.fetch_local_engines(ui);
        }

        window.present();
    }

    fn build_settings_menu(
        self: &Rc<Self>,
        ui: &Rc<Desktop>,
    ) -> (
        gtk::MenuButton,
        gtk::Popover,
        gtk::Button,
        gtk::Button,
        gtk::Switch,
        gtk::SpinButton,
        gtk::DropDown,
    ) {
        let popover = gtk::Popover::new();
        popover.add_css_class("spodpi-about-popover");

        let root = gtk::Box::new(gtk::Orientation::Vertical, 10);
        root.set_width_request(296);
        root.set_margin_top(12);
        root.set_margin_bottom(12);
        root.set_margin_start(14);
        root.set_margin_end(14);

        let settings_heading = label("Güncelleme ayarları");
        settings_heading.add_css_class("spodpi-about-menu-heading");
        root.append(&settings_heading);

        let choices = ui.preferences.borrow();
        let auto_switch = gtk::Switch::builder()
            .active(choices.auto_check)
            .valign(gtk::Align::Center)
            .build();
        let interval = gtk::SpinButton::with_range(1.0, 168.0, 1.0);
        interval.set_value(f64::from(choices.update_interval_hours.clamp(1, 168)));
        let channel = dropdown(
            &ui.strings,
            &["stable", "beta"],
            u32::from(choices.channel == Channel::Beta),
        );
        drop(choices);

        root.append(&popover_row(&ui.strings.get("auto-update"), &auto_switch));
        root.append(&popover_row(&ui.strings.get("channel"), &channel));
        root.append(&popover_row(&ui.strings.get("interval"), &interval));

        root.append(&gtk::Separator::new(gtk::Orientation::Horizontal));

        let engine_heading = label("DPI motorları");
        engine_heading.add_css_class("spodpi-about-menu-heading");
        root.append(&engine_heading);

        let zapret_button = popover_action_button("Zapret (nfqws) Kur / Güncelle");
        let byedpi_button = popover_action_button("ByeDPI (ciadpi) Kur / Güncelle");
        root.append(&zapret_button);
        root.append(&byedpi_button);

        root.append(&gtk::Separator::new(gtk::Orientation::Horizontal));

        let data_heading = label("Profil verileri");
        data_heading.add_css_class("spodpi-about-menu-heading");
        root.append(&data_heading);

        let data_button = popover_action_button(&ui.strings.get("updates-data"));
        let rollback_button = popover_action_button(&ui.strings.get("updates-rollback"));
        root.append(&data_button);
        root.append(&rollback_button);

        popover.set_child(Some(&root));

        let menu_btn = gtk::MenuButton::builder()
            .icon_name("view-more-symbolic")
            .tooltip_text("Güncelleme ayarları ve araçlar")
            .popover(&popover)
            .build();
        menu_btn.add_css_class("flat");
        menu_btn.add_css_class("spodpi-about-menu-btn");

        // Connect settings controls.
        let weak_ui = Rc::downgrade(ui);
        let updates = self.clone();
        auto_switch.connect_state_set(move |_, active| {
            if let Some(ui) = weak_ui.upgrade() {
                ui.preferences.borrow_mut().auto_check = active;
                ui.save();
                if active {
                    updates.check(&ui, false);
                }
            }
            glib::Propagation::Proceed
        });

        let weak_ui = Rc::downgrade(ui);
        interval.connect_value_changed(move |input| {
            if let Some(ui) = weak_ui.upgrade() {
                ui.preferences.borrow_mut().update_interval_hours =
                    input.value_as_int().clamp(1, 168) as u32;
                ui.save();
            }
        });

        let weak_ui = Rc::downgrade(ui);
        let updates = self.clone();
        channel.connect_selected_notify(move |choice| {
            if let Some(ui) = weak_ui.upgrade() {
                let selected = if choice.selected() == 0 {
                    Channel::Stable
                } else {
                    Channel::Beta
                };
                ui.preferences.borrow_mut().channel = selected;
                ui.save();
                updates.dismiss();
                updates.sync_view(&ui);
                if ui.preferences.borrow().auto_check {
                    updates.check(&ui, false);
                }
            }
        });

        let weak_ui = Rc::downgrade(ui);
        let updates = self.clone();
        let pop = popover.clone();
        zapret_button.connect_clicked(move |_| {
            pop.popdown();
            if let Some(ui) = weak_ui.upgrade() {
                updates.install_engine(&ui, "nfqws");
            }
        });

        let weak_ui = Rc::downgrade(ui);
        let updates = self.clone();
        let pop = popover.clone();
        byedpi_button.connect_clicked(move |_| {
            pop.popdown();
            if let Some(ui) = weak_ui.upgrade() {
                updates.install_engine(&ui, "ciadpi");
            }
        });

        let weak_ui = Rc::downgrade(ui);
        let pop = popover.clone();
        data_button.connect_clicked(move |_| {
            pop.popdown();
            if let Some(ui) = weak_ui.upgrade() {
                catalog_action(&ui, true);
            }
        });

        let weak_ui = Rc::downgrade(ui);
        let pop = popover.clone();
        rollback_button.connect_clicked(move |_| {
            pop.popdown();
            if let Some(ui) = weak_ui.upgrade() {
                catalog_action(&ui, false);
            }
        });

        (
            menu_btn,
            popover,
            zapret_button,
            byedpi_button,
            auto_switch,
            interval,
            channel,
        )
    }

    fn fetch_local_engines(self: &Rc<Self>, ui: &Rc<Desktop>) {
        let backend = ui.backend.clone();
        let updates = self.clone();
        ui.work(
            async move {
                let engines = backend
                    .call::<_, Vec<(String, String)>>("Engines", &())
                    .await
                    .unwrap_or_default();
                Ok(engines)
            },
            move |ui, result| {
                if let Ok(engines) = result
                    && !updates.engines_loaded.get()
                    && !updates.engine_busy.get()
                {
                    updates.engines_loaded.set(true);
                    updates
                        .engine_text
                        .replace(format_engines_summary(&engines));
                    updates.sync_view(ui);
                }
            },
        );
    }

    fn sync_view(&self, ui: &Desktop) {
        let available = self.available.borrow();
        let has_update = available.is_some();
        if let Some((_, release)) = available.as_ref() {
            self.about_btn.add_css_class("spodpi-update-badge");
            self.about_btn.set_tooltip_text(Some(&format!(
                "Yeni sürüm mevcut ({}) · Spodpi Hakkında",
                release.version
            )));
        } else {
            self.about_btn.remove_css_class("spodpi-update-badge");
            self.about_btn
                .set_tooltip_text(Some("Spodpi Hakkında ve Güncellemeler"));
        }

        let Some(view) = self.view.borrow().as_ref().map(|v| {
            (
                v.check_button.clone(),
                v.status_label.clone(),
                v.offer_card.clone(),
                v.offer_title.clone(),
                v.offer_notes.clone(),
                v.install_button.clone(),
                v.later_button.clone(),
                v.channel_value.clone(),
                v.engine_value.clone(),
                v.zapret_button.clone(),
                v.byedpi_button.clone(),
                v.auto_switch.clone(),
                v.interval_spin.clone(),
                v.channel_dropdown.clone(),
            )
        }) else {
            return;
        };

        let (
            check_button,
            status_label,
            offer_card,
            offer_title,
            offer_notes,
            install_button,
            later_button,
            channel_value,
            engine_value,
            zapret_button,
            byedpi_button,
            auto_switch,
            interval_spin,
            channel_dropdown,
        ) = view;

        let busy = self.busy.get();
        check_button.set_sensitive(!busy);
        check_button.set_label(&if busy {
            "Denetleniyor…".to_owned()
        } else {
            ui.strings.get("updates-check")
        });

        let status_text = self.status_text.borrow().clone();
        status_label.set_label(&status_text);
        status_label.set_visible(!status_text.is_empty() && !has_update);

        if let Some((_, release)) = available.as_ref() {
            let kind = system::detect_install_kind();
            let action = describe_update_action(&kind);
            let notes_text = match &action.guidance {
                Some(guidance) if !release.notes.trim().is_empty() => {
                    format!("{guidance}\n\n{}", release.notes)
                }
                Some(guidance) => guidance.clone(),
                None => release.notes.clone(),
            };
            offer_title.set_label(&format!(
                "Yeni sürüm mevcut · {} → {}",
                env!("CARGO_PKG_VERSION"),
                release.version
            ));
            offer_notes.set_label(&notes_text);
            offer_notes.set_visible(!notes_text.trim().is_empty());
            install_button.set_label(action.button_label);
            install_button.set_sensitive(!busy);
            later_button.set_sensitive(!busy);
            offer_card.set_visible(true);
        } else {
            offer_card.set_visible(false);
        }

        let (auto_check, interval_hours, cur_channel) = {
            let p = ui.preferences.borrow();
            (
                p.auto_check,
                f64::from(p.update_interval_hours.clamp(1, 168)),
                p.channel,
            )
        };
        if auto_switch.is_active() != auto_check {
            auto_switch.set_active(auto_check);
        }
        if (interval_spin.value() - interval_hours).abs() > 0.5 {
            interval_spin.set_value(interval_hours);
        }
        let ch_idx = u32::from(cur_channel == Channel::Beta);
        if channel_dropdown.selected() != ch_idx {
            channel_dropdown.set_selected(ch_idx);
        }

        let ch_text = channel_label(cur_channel, &ui.strings);
        channel_value.set_label(&ch_text);

        let eng_text = self.engine_text.borrow().clone();
        if !self.engines_loaded.get() && !self.engine_busy.get() {
            engine_value.set_label("Denetleniyor…");
        } else if eng_text.is_empty() {
            engine_value.set_label("Kurulu motor yok");
        } else {
            engine_value.set_label(&eng_text);
        }

        let eng_busy = self.engine_busy.get();
        zapret_button.set_sensitive(!eng_busy);
        byedpi_button.set_sensitive(!eng_busy);
    }

    fn check(self: &Rc<Self>, ui: &Rc<Desktop>, interactive: bool) {
        if self.busy.replace(true) {
            return;
        }
        self.last_check.set(Some(Instant::now()));
        if interactive {
            self.status_text.replace(ui.strings.get("checking"));
        }
        self.sync_view(ui);
        let backend = ui.backend.clone();
        let channel = ui.preferences.borrow().channel;
        let updates = self.clone();
        ui.work(
            async move {
                let engines = backend
                    .call::<_, Vec<(String, String)>>("Engines", &())
                    .await
                    .unwrap_or_default();
                let client = releases::client()?;
                let engine_checks = async {
                    let mut jobs = tokio::task::JoinSet::new();
                    for (engine, installed) in engines {
                        let repo = match engine.as_str() {
                            "nfqws" => "bol-van/zapret",
                            "ciadpi" => "hufrea/byedpi",
                            _ => continue,
                        };
                        let client = client.clone();
                        jobs.spawn(async move {
                            match releases::latest_engine_with_client(&client, repo).await {
                                Ok(latest) if releases::engine_is_newer(&latest, &installed) => {
                                    format!("{engine} {installed} · yeni sürüm {latest}")
                                }
                                Ok(_) => format!("{engine} {installed}"),
                                Err(_) => {
                                    format!("{engine} {installed} · sürüm denetimi başarısız")
                                }
                            }
                        });
                    }
                    let mut notes = Vec::new();
                    while let Some(job) = jobs.join_next().await {
                        if let Ok(note) = job {
                            notes.push(note);
                        }
                    }
                    notes.sort();
                    notes.join("\n")
                };
                let app_check = async {
                    let config = UpdateConfig::load()?;
                    let release = match &config {
                        Some(config) => {
                            config
                                .check_with_client(
                                    &client,
                                    &env!("CARGO_PKG_VERSION").parse()?,
                                    channel,
                                )
                                .await?
                        }
                        None => None,
                    };
                    Ok::<_, anyhow::Error>((config, release))
                };
                let (app, engines) = tokio::join!(app_check, engine_checks);
                Ok((app, engines))
            },
            move |ui, result| {
                updates.busy.set(false);
                match result {
                    Ok((app, engines)) => {
                        if !updates.engine_busy.get() {
                            updates.engines_loaded.set(true);
                            updates.engine_text.replace(engines);
                        }
                        match app {
                            Ok((Some(config), Some(release)))
                                if channel == ui.preferences.borrow().channel =>
                            {
                                updates.offer(ui, config, release);
                            }
                            Ok((Some(_), _)) => {
                                updates.available.replace(None);
                                if interactive {
                                    updates.status_text.replace(ui.strings.get("latest"));
                                } else {
                                    updates.status_text.replace(String::new());
                                }
                                updates.sync_view(ui);
                            }
                            Ok((None, _)) => {
                                updates.available.replace(None);
                                if interactive {
                                    updates.status_text.replace(ui.strings.get("unconfigured"));
                                } else {
                                    updates.status_text.replace(String::new());
                                }
                                updates.sync_view(ui);
                            }
                            Err(error) => {
                                if interactive {
                                    updates.status_text.replace(error.to_string());
                                }
                                updates.sync_view(ui);
                            }
                        }
                    }
                    Err(error) => {
                        if interactive {
                            updates.status_text.replace(error.to_string());
                        }
                        updates.sync_view(ui);
                    }
                }
            },
        );
    }

    fn offer(&self, ui: &Desktop, config: UpdateConfig, release: Release) {
        self.status_text.replace(format!(
            "{} → {}",
            env!("CARGO_PKG_VERSION"),
            release.version
        ));
        self.available.replace(Some((config, release)));
        self.sync_view(ui);
    }

    fn dismiss(&self) {
        self.available.replace(None);
        self.status_text.replace(String::new());
        if let Some(view) = self.view.borrow().as_ref() {
            view.offer_card.set_visible(false);
            view.status_label.set_visible(false);
        }
        self.about_btn.remove_css_class("spodpi-update-badge");
        self.about_btn
            .set_tooltip_text(Some("Spodpi Hakkında ve Güncellemeler"));
    }

    fn install(self: &Rc<Self>, ui: &Rc<Desktop>) {
        let Some((config, release)) = self.available.borrow().clone() else {
            return;
        };
        let kind = system::detect_install_kind();
        let action = describe_update_action(&kind);
        if !action.can_install_in_app {
            if let Some(guidance) = &action.guidance {
                self.status_text.replace(guidance.clone());
                ui.notify(guidance);
            }
            let url = release.release_url();
            if std::process::Command::new("xdg-open")
                .arg(&url)
                .spawn()
                .is_err()
                && action.guidance.is_none()
            {
                ui.notify(&ui.strings.get("source-update"));
            }
            self.sync_view(ui);
            return;
        }
        if self.busy.replace(true) {
            return;
        }
        self.status_text.replace(ui.strings.get("updating"));
        self.sync_view(ui);
        let updates = self.clone();
        ui.work(
            async move {
                match kind {
                    InstallKind::AppImage(path) => {
                        appimage::install(
                            &path,
                            &release,
                            &config,
                            spodpi_core::ipc::PROTOCOL_VERSION,
                        )
                        .await?;
                        Ok(true)
                    }
                    InstallKind::PackageManaged(PackageManager::Debian)
                    | InstallKind::ManualSystem { .. } => {
                        system::install(&release, &config, spodpi_core::ipc::PROTOCOL_VERSION)
                            .await?;
                        Ok(false)
                    }
                    InstallKind::PackageManaged(other) => {
                        anyhow::bail!(
                            "Bu kurulum {} paket yöneticisi tarafından yönetiliyor; lütfen dağıtım paket yöneticinizle güncelleyin.",
                            other.label_tr()
                        );
                    }
                    InstallKind::Development => {
                        anyhow::bail!(
                            "Geliştirme kurulumunda otomatik sistem güncellemesi desteklenmez"
                        );
                    }
                }
            },
            move |ui, result| {
                updates.busy.set(false);
                match result {
                    Ok(is_appimage) => {
                        updates.available.replace(None);
                        let msg = ui.strings.get(if is_appimage {
                            "updated"
                        } else {
                            "updated-system"
                        });
                        updates.status_text.replace(msg.clone());
                        updates.sync_view(ui);
                        ui.notify(&msg);
                    }
                    Err(error) => {
                        let msg = error.to_string();
                        updates.status_text.replace(msg.clone());
                        updates.sync_view(ui);
                        ui.notify(&msg);
                    }
                }
            },
        );
    }

    fn install_engine(self: &Rc<Self>, ui: &Rc<Desktop>, engine: &'static str) {
        if self.engine_busy.replace(true) {
            return;
        }
        let label_name = if engine == "nfqws" {
            "Zapret"
        } else {
            "ByeDPI"
        };
        self.engine_text
            .replace(format!("{label_name} indiriliyor ve kuruluyor…"));
        self.sync_view(ui);
        let backend = ui.backend.clone();
        let updates_ref = self.clone();
        ui.work(
            async move {
                let version: String = backend.call("InstallEngine", &(engine,)).await?;
                Ok(version)
            },
            move |ui, result| {
                updates_ref.engine_busy.set(false);
                match result {
                    Ok(version) => {
                        ui.notify(&format!("{label_name} v{version} kuruldu ve doğrulandı."));
                        updates_ref.sync_view(ui);
                        updates_ref.check(ui, false);
                    }
                    Err(error) => {
                        updates_ref
                            .engine_text
                            .replace(format!("{label_name} kurulumu başarısız: {error}"));
                        updates_ref.sync_view(ui);
                        ui.notify(&error.to_string());
                    }
                }
            },
        );
    }
}

fn info_card() -> gtk::Box {
    let card = gtk::Box::new(gtk::Orientation::Vertical, 0);
    card.add_css_class("spodpi-about-card");
    card.set_overflow(gtk::Overflow::Hidden);
    card
}

fn card_divider() -> gtk::Box {
    let div = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    div.add_css_class("spodpi-about-divider");
    div
}

fn info_row(title: &str, value: &str) -> (gtk::Box, gtk::Label) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    row.add_css_class("spodpi-about-row");

    let key_lbl = gtk::Label::new(Some(title));
    key_lbl.add_css_class("spodpi-about-row-title");
    key_lbl.set_xalign(0.0);
    key_lbl.set_hexpand(true);
    key_lbl.set_valign(gtk::Align::Center);

    let val_lbl = gtk::Label::new(Some(value));
    val_lbl.add_css_class("spodpi-about-row-value");
    val_lbl.set_xalign(1.0);
    val_lbl.set_valign(gtk::Align::Center);

    row.append(&key_lbl);
    row.append(&val_lbl);
    (row, val_lbl)
}

fn link_row(title: &str, value: &str) -> gtk::Button {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    row.add_css_class("spodpi-about-row");

    let key_lbl = gtk::Label::new(Some(title));
    key_lbl.add_css_class("spodpi-about-row-title");
    key_lbl.set_xalign(0.0);
    key_lbl.set_hexpand(true);
    key_lbl.set_valign(gtk::Align::Center);

    let val_lbl = gtk::Label::new(Some(value));
    val_lbl.add_css_class("spodpi-about-row-value");
    val_lbl.set_xalign(1.0);
    val_lbl.set_valign(gtk::Align::Center);

    let chevron = gtk::Label::new(Some("›"));
    chevron.add_css_class("spodpi-about-chevron");
    chevron.set_valign(gtk::Align::Center);

    row.append(&key_lbl);
    row.append(&val_lbl);
    row.append(&chevron);

    let btn = gtk::Button::builder().child(&row).build();
    btn.add_css_class("flat");
    btn.add_css_class("spodpi-about-row-btn");
    btn
}

fn popover_row(title: &str, widget: &impl IsA<gtk::Widget>) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    row.set_valign(gtk::Align::Center);
    let text = gtk::Label::new(Some(title));
    text.set_xalign(0.0);
    text.set_hexpand(true);
    text.set_wrap(true);
    row.append(&text);
    row.append(widget);
    row
}

fn popover_action_button(title: &str) -> gtk::Button {
    let lbl = gtk::Label::new(Some(title));
    lbl.set_xalign(0.0);
    let btn = gtk::Button::builder().child(&lbl).build();
    btn.add_css_class("flat");
    btn.add_css_class("spodpi-about-menu-action");
    btn
}

fn open_external_url(url: &str) {
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

fn channel_label(channel: Channel, strings: &crate::i18n::Strings) -> String {
    match channel {
        Channel::Stable => strings.get("stable"),
        Channel::Beta => strings.get("beta"),
    }
}

pub(crate) fn install_kind_label(kind: &InstallKind) -> &'static str {
    match kind {
        InstallKind::AppImage(_) => "AppImage",
        InstallKind::PackageManaged(pkg) => pkg.label_tr(),
        InstallKind::ManualSystem { .. } => "Sistem kurulumu",
        InstallKind::Development => "Geliştirme",
    }
}

pub(crate) fn format_engines_summary(engines: &[(String, String)]) -> String {
    let mut items: Vec<String> = engines
        .iter()
        .filter(|(name, _)| matches!(name.as_str(), "nfqws" | "ciadpi"))
        .map(|(name, ver)| format!("{name} {ver}"))
        .collect();
    items.sort();
    items.join(" · ")
}

fn catalog_action(ui: &Rc<Desktop>, install: bool) {
    let backend = ui.backend.clone();
    ui.work(
        async move {
            let proxy = backend;
            if install {
                let config =
                    UpdateConfig::load()?.context("Güncelleme güven yapılandırması eksik")?;
                let catalog = config.download_catalog().await?;
                proxy
                    .call::<_, ()>("InstallCatalog", &(catalog.document, catalog.signature))
                    .await?;
            } else {
                proxy.call::<_, ()>("RollbackCatalog", &()).await?;
            }
            Ok::<_, anyhow::Error>(())
        },
        move |ui, result: Result<()>| match result {
            Ok(()) => {
                ui.refresh_catalog();
                ui.notify(&ui.strings.get(if install {
                    "data-updated"
                } else {
                    "data-rolled-back"
                }));
            }
            Err(error) => ui.notify(&error.to_string()),
        },
    );
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct UpdateActionInfo {
    pub can_install_in_app: bool,
    pub button_label: &'static str,
    pub guidance: Option<String>,
}

pub(crate) fn describe_update_action(kind: &InstallKind) -> UpdateActionInfo {
    match kind {
        InstallKind::AppImage(_) => UpdateActionInfo {
            can_install_in_app: true,
            button_label: "AppImage Güncellemesini Kur",
            guidance: Some(
                "AppImage kurulumu algılandı; yeni sürüm doğrulanıp mevcut dosyanın yerine kurulacaktır."
                    .into(),
            ),
        },
        InstallKind::PackageManaged(PackageManager::Debian) => UpdateActionInfo {
            can_install_in_app: true,
            button_label: "Debian (.deb) Güncellemesini Kur",
            guidance: Some(
                "Debian / APT paketi algılandı; doğrulanmış .deb paketi indirilecek ve kurulacaktır."
                    .into(),
            ),
        },
        InstallKind::ManualSystem { bin_dir } => UpdateActionInfo {
            can_install_in_app: true,
            button_label: "Sistem Güncellemesini Kur",
            guidance: Some(format!(
                "Elle sistem kurulumu ({}) algılandı; daemon ve arayüz birlikte doğrulandıktan sonra güncellenecektir.",
                bin_dir.display()
            )),
        },
        InstallKind::PackageManaged(PackageManager::Pacman) => UpdateActionInfo {
            can_install_in_app: false,
            button_label: "Yayın Sayfasını Aç",
            guidance: Some(
                "Bu kurulum Arch / Pacman paket yöneticisi tarafından yönetiliyor. Elle sistem dosyalarının üzerine yazılmaz; lütfen pacman veya AUR yardımcınızla güncelleyin."
                    .into(),
            ),
        },
        InstallKind::PackageManaged(PackageManager::Rpm) => UpdateActionInfo {
            can_install_in_app: false,
            button_label: "Yayın Sayfasını Aç",
            guidance: Some(
                "Bu kurulum RPM / DNF paket yöneticisi tarafından yönetiliyor. Elle sistem dosyalarının üzerine yazılmaz; lütfen dnf veya rpm ile güncelleyin."
                    .into(),
            ),
        },
        InstallKind::PackageManaged(PackageManager::Nix) => UpdateActionInfo {
            can_install_in_app: false,
            button_label: "Yayın Sayfasını Aç",
            guidance: Some(
                "Bu kurulum Nix paket yöneticisi tarafından yönetiliyor (/nix/store salt okunurdur). Lütfen Nix flake veya sistem yapılandırmanız üzerinden güncelleyin."
                    .into(),
            ),
        },
        InstallKind::Development => UpdateActionInfo {
            can_install_in_app: false,
            button_label: "Yayın Sayfasını Aç",
            guidance: Some(
                "Geliştirme veya kaynak kurulumu algılandı; otomatik kurulum yerine yayın sayfası açılacaktır."
                    .into(),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn install_kind_guidance_blocks_manual_overwrite_for_pacman_rpm_and_nix() {
        for (pkg, needle) in [
            (PackageManager::Pacman, "Pacman"),
            (PackageManager::Rpm, "RPM"),
            (PackageManager::Nix, "Nix"),
        ] {
            let info = describe_update_action(&InstallKind::PackageManaged(pkg));
            assert!(
                !info.can_install_in_app,
                "{pkg:?} must not overwrite manually"
            );
            assert_eq!(info.button_label, "Yayın Sayfasını Aç");
            let guidance = info.guidance.expect("guidance expected");
            assert!(guidance.contains(needle), "missing {needle} in {guidance}");
        }

        let deb = describe_update_action(&InstallKind::PackageManaged(PackageManager::Debian));
        assert!(deb.can_install_in_app);
        assert!(deb.button_label.contains(".deb"));

        let manual = describe_update_action(&InstallKind::ManualSystem {
            bin_dir: PathBuf::from("/usr/local/bin"),
        });
        assert!(manual.can_install_in_app);
        assert!(manual.guidance.unwrap().contains("/usr/local/bin"));

        let appimg = describe_update_action(&InstallKind::AppImage(PathBuf::from(
            "/home/u/Spodpi.AppImage",
        )));
        assert!(appimg.can_install_in_app);
        assert!(appimg.button_label.contains("AppImage"));

        let dev = describe_update_action(&InstallKind::Development);
        assert!(!dev.can_install_in_app);
    }

    #[test]
    fn install_kind_labels_and_engine_summary_are_formatted_cleanly() {
        assert_eq!(
            install_kind_label(&InstallKind::PackageManaged(PackageManager::Pacman)),
            "Arch / Pacman"
        );
        assert_eq!(
            install_kind_label(&InstallKind::AppImage(PathBuf::from("/tmp/a.AppImage"))),
            "AppImage"
        );
        assert_eq!(
            install_kind_label(&InstallKind::ManualSystem {
                bin_dir: PathBuf::from("/usr/bin"),
            }),
            "Sistem kurulumu"
        );
        assert_eq!(install_kind_label(&InstallKind::Development), "Geliştirme");

        let summary = format_engines_summary(&[
            ("nfqws".into(), "72.13".into()),
            ("ciadpi".into(), "0.17.3".into()),
            ("other".into(), "1.0".into()),
        ]);
        assert_eq!(summary, "ciadpi 0.17.3 · nfqws 72.13");
    }
}
