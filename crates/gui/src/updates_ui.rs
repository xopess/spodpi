use crate::desktop::{Desktop, button, dropdown, label, row};
use adw::{
    glib,
    gtk::{self, prelude::*},
};
use anyhow::{Context, Result};
use spodpi_updater::{
    appimage,
    releases::{self, Channel, Release, UpdateConfig},
    system,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

struct Updates {
    available: RefCell<Option<(UpdateConfig, Release)>>,
    busy: Cell<bool>,
    last_check: Cell<Option<Instant>>,
    status: gtk::Label,
    notes: gtk::Label,
    engine_status: gtk::Label,
    install_button: gtk::Button,
    later_button: gtk::Button,
}

pub fn mount(ui: &Rc<Desktop>, page: &gtk::Box) {
    let choices = ui.preferences.borrow();
    let auto = gtk::CheckButton::with_label(&ui.strings.get("auto-update"));
    auto.set_active(choices.auto_check);
    let interval = gtk::SpinButton::with_range(1.0, 168.0, 1.0);
    interval.set_value(f64::from(choices.update_interval_hours));
    let channel = dropdown(
        &ui.strings,
        &["stable", "beta"],
        u32::from(choices.channel == Channel::Beta),
    );
    drop(choices);
    page.append(&auto);
    page.append(&row(&ui.strings.get("interval"), &interval));
    page.append(&row(&ui.strings.get("channel"), &channel));
    let check = button(&ui.strings, "updates-check");
    page.append(&check);
    let status = label(&format!("Spodpi {}", env!("CARGO_PKG_VERSION")));
    page.append(&status);
    let notes = label("");
    notes.set_selectable(true);
    page.append(&notes);
    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let install_button = button(&ui.strings, "updates-install");
    let later_button = button(&ui.strings, "updates-later");
    install_button.set_visible(false);
    later_button.set_visible(false);
    actions.append(&install_button);
    actions.append(&later_button);
    page.append(&actions);
    page.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
    let engine_status = label("");
    page.append(&engine_status);
    let data = button(&ui.strings, "updates-data");
    let rollback = button(&ui.strings, "updates-rollback");
    page.append(&data);
    page.append(&rollback);

    let state = Rc::new(Updates {
        available: RefCell::new(None),
        busy: Cell::new(false),
        last_check: Cell::new(None),
        status,
        notes,
        engine_status,
        install_button,
        later_button,
    });
    let weak = Rc::downgrade(ui);
    let updates = state.clone();
    check.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            updates.check(&ui);
        }
    });
    let weak = Rc::downgrade(ui);
    let updates = state.clone();
    auto.connect_toggled(move |toggle| {
        if let Some(ui) = weak.upgrade() {
            ui.preferences.borrow_mut().auto_check = toggle.is_active();
            ui.save();
            if toggle.is_active() {
                updates.check(&ui);
            }
        }
    });
    let weak = Rc::downgrade(ui);
    interval.connect_value_changed(move |input| {
        if let Some(ui) = weak.upgrade() {
            ui.preferences.borrow_mut().update_interval_hours = input.value_as_int() as u32;
            ui.save();
        }
    });
    let weak = Rc::downgrade(ui);
    let updates = state.clone();
    channel.connect_selected_notify(move |choice| {
        if let Some(ui) = weak.upgrade() {
            ui.preferences.borrow_mut().channel = if choice.selected() == 0 {
                Channel::Stable
            } else {
                Channel::Beta
            };
            ui.save();
            updates.dismiss();
            if ui.preferences.borrow().auto_check {
                updates.check(&ui);
            }
        }
    });
    let weak = Rc::downgrade(ui);
    let updates = Rc::downgrade(&state);
    state.install_button.connect_clicked(move |_| {
        if let (Some(ui), Some(updates)) = (weak.upgrade(), updates.upgrade()) {
            updates.install(&ui);
        }
    });
    let updates = Rc::downgrade(&state);
    state.later_button.connect_clicked(move |_| {
        if let Some(updates) = updates.upgrade() {
            updates.dismiss();
        }
    });

    let weak = Rc::downgrade(ui);
    data.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            catalog_action(&ui, true);
        }
    });
    let weak = Rc::downgrade(ui);
    rollback.connect_clicked(move |_| {
        if let Some(ui) = weak.upgrade() {
            catalog_action(&ui, false);
        }
    });
    let weak = Rc::downgrade(ui);
    glib::timeout_add_local(Duration::from_secs(60), move || {
        let Some(ui) = weak.upgrade() else {
            return glib::ControlFlow::Break;
        };
        let preferences = ui.preferences.borrow();
        let interval = Duration::from_secs(u64::from(preferences.update_interval_hours) * 3_600);
        if preferences.auto_check
            && state
                .last_check
                .get()
                .is_none_or(|last| last.elapsed() >= interval)
        {
            state.check(&ui);
        }
        glib::ControlFlow::Continue
    });
    // Activate asynchronously after the main loop starts.
    if ui.preferences.borrow().auto_check {
        check.emit_clicked();
    }
}

impl Updates {
    fn check(self: &Rc<Self>, ui: &Rc<Desktop>) {
        if self.busy.replace(true) {
            return;
        }
        self.last_check.set(Some(Instant::now()));
        self.status.set_label(&ui.strings.get("checking"));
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
                        updates.engine_status.set_label(&engines);
                        match app {
                            Ok((Some(config), Some(release)))
                                if channel == ui.preferences.borrow().channel =>
                            {
                                updates.offer(ui, config, release)
                            }
                            Ok((Some(_), _)) => {
                                updates.dismiss();
                                updates.status.set_label(&ui.strings.get("latest"));
                            }
                            Ok((None, _)) => {
                                updates.dismiss();
                                updates.status.set_label(&ui.strings.get("unconfigured"));
                            }
                            Err(error) => updates.status.set_label(&error.to_string()),
                        }
                    }
                    Err(error) => updates.status.set_label(&error.to_string()),
                }
            },
        );
    }

    fn offer(&self, ui: &Desktop, config: UpdateConfig, release: Release) {
        self.status.set_label(&format!(
            "{} → {}",
            env!("CARGO_PKG_VERSION"),
            release.version
        ));
        self.notes.set_label(&release.notes);
        let install = if appimage::current().is_some() || system::is_system_install() {
            "updates-install"
        } else {
            "updates-open-release"
        };
        self.install_button.set_label(&ui.strings.get(install));
        self.install_button.set_visible(true);
        self.later_button.set_visible(true);
        self.available.replace(Some((config, release)));
    }

    fn dismiss(&self) {
        self.install_button.set_visible(false);
        self.later_button.set_visible(false);
        self.notes.set_label("");
        self.available.replace(None);
    }

    fn install(self: &Rc<Self>, ui: &Rc<Desktop>) {
        let Some((config, release)) = self.available.borrow().clone() else {
            return;
        };
        if appimage::current().is_none() && !system::is_system_install() {
            let url = release.release_url();
            if std::process::Command::new("xdg-open").arg(&url).spawn().is_err() {
                ui.notify(&ui.strings.get("source-update"));
            }
            return;
        }
        if self.busy.replace(true) {
            return;
        }
        self.install_button.set_sensitive(false);
        self.later_button.set_sensitive(false);
        self.status.set_label(&ui.strings.get("updating"));
        let appimage_path = appimage::current();
        let updates = self.clone();
        ui.work(
            async move {
                if let Some(path) = appimage_path {
                    appimage::install(
                        &path,
                        &release,
                        &config,
                        spodpi_core::ipc::PROTOCOL_VERSION,
                    )
                    .await?;
                    Ok(true)
                } else {
                    system::install(&release, &config, spodpi_core::ipc::PROTOCOL_VERSION).await?;
                    Ok(false)
                }
            },
            move |ui, result| {
                updates.busy.set(false);
                updates.install_button.set_sensitive(true);
                updates.later_button.set_sensitive(true);
                match result {
                    Ok(is_appimage) => {
                        updates.dismiss();
                        let msg = ui.strings.get(if is_appimage {
                            "updated"
                        } else {
                            "updated-system"
                        });
                        updates.status.set_label(&msg);
                        ui.notify(&msg);
                    }
                    Err(error) => {
                        let msg = error.to_string();
                        updates.status.set_label(&msg);
                        ui.notify(&msg);
                    }
                }
            },
        );
    }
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
