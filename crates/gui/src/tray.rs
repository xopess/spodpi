use anyhow::Result;
use spodpi_core::config::QuickMode;
use std::{
    collections::HashMap,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{mpsc::UnboundedSender, watch};
use zbus::{ObjectPath, OwnedVariant, Variant};

static DNS_ONLY_AVAILABLE: AtomicBool = AtomicBool::new(false);
static DNS_ONLY_WATCH: OnceLock<watch::Sender<bool>> = OnceLock::new();

fn dns_only_watch() -> &'static watch::Sender<bool> {
    DNS_ONLY_WATCH.get_or_init(|| watch::channel(DNS_ONLY_AVAILABLE.load(Ordering::Relaxed)).0)
}

/// Tepsi menüsünde "Mod: Sadece DNS" seçeneğinin görünürlüğünü günceller.
pub fn set_dns_only_available(available: bool) {
    let prev = DNS_ONLY_AVAILABLE.swap(available, Ordering::Relaxed);
    if prev != available {
        let _ = dns_only_watch().send(available);
    }
}

pub fn dns_only_available() -> bool {
    DNS_ONLY_AVAILABLE.load(Ordering::Relaxed)
}

/// Ortak `QuickMode` listesinden hem `TrayState` hem de DNS görünürlüğünü üretir.
#[allow(dead_code)]
pub fn tray_state_from_modes(
    active: bool,
    activating: bool,
    error: bool,
    mode_label: String,
    available_modes: &[QuickMode],
) -> TrayState {
    set_dns_only_available(available_modes.contains(&QuickMode::DnsOnly));
    TrayState {
        active,
        activating,
        error,
        mode_label,
        has_openvpn: available_modes.contains(&QuickMode::OpenVpn),
        has_wireguard: available_modes.contains(&QuickMode::WireGuard),
        has_hybrid: available_modes.contains(&QuickMode::Hybrid),
        has_singbox: available_modes.contains(&QuickMode::SingBox),
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrayState {
    pub active: bool,
    pub activating: bool,
    pub error: bool,
    pub mode_label: String,
    pub has_openvpn: bool,
    pub has_wireguard: bool,
    pub has_hybrid: bool,
    pub has_singbox: bool,
}

pub enum Event {
    Open,
    Toggle,
    QuickMode(u8),
    Quit,
    Availability(bool),
}

type ToolTip = (String, Vec<(i32, i32, Vec<u8>)>, String, String);

struct Item {
    events: UnboundedSender<Event>,
    state: watch::Receiver<TrayState>,
}

#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl Item {
    #[zbus(property)]
    fn id(&self) -> &str {
        "spodpi"
    }

    #[zbus(property)]
    fn category(&self) -> &str {
        "Communications"
    }

    #[zbus(property)]
    fn title(&self) -> &str {
        "Spodpi"
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        if self.state.borrow().error {
            "NeedsAttention"
        } else {
            "Active"
        }
    }

    #[zbus(property)]
    fn icon_name(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<(i32, i32, Vec<u8>)> {
        let s = self.state.borrow();
        let (r, g, b) = if s.error {
            (239u8, 68u8, 68u8)
        } else if s.activating {
            (245, 158, 11)
        } else if !s.active {
            (148, 163, 184)
        } else {
            match s.mode_label.as_str() {
                "Hibrit" => (192, 38, 211),
                "Sadece DNS" => (16, 185, 129),
                "OpenVPN" => (249, 115, 22),
                "WireGuard" => (244, 63, 94),
                "3. Nesil" => (99, 102, 241),
                _ => (59, 130, 246),
            }
        };
        vec![render_tray_dot_argb(22, (r, g, b), s.active)]
    }

    #[zbus(property)]
    fn menu(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked("/MenuBar")
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn tool_tip(&self) -> ToolTip {
        let s = self.state.borrow();
        let subtitle = if s.error {
            "Bağlantı hatası".to_owned()
        } else if s.activating {
            "Bağlanıyor…".to_owned()
        } else if s.active {
            format!("Bağlı · {}", s.mode_label)
        } else {
            "Bağlı değil".to_owned()
        };
        (self.icon_name(), Vec::new(), "Spodpi".to_owned(), subtitle)
    }

    fn activate(&self, _x: i32, _y: i32) {
        let _ = self.events.send(Event::Open);
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {
        let _ = self.events.send(Event::Toggle);
    }

    #[zbus(signal)]
    async fn new_icon(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_tool_tip(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        status: &str,
    ) -> zbus::Result<()>;
}

struct Menu {
    events: UnboundedSender<Event>,
    state: watch::Receiver<TrayState>,
    revision: std::sync::atomic::AtomicU32,
}

type MenuItemTuple = (i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>);

fn str_val(s: &str) -> OwnedVariant {
    Variant::from(s).try_into().unwrap()
}

fn bool_val(b: bool) -> OwnedVariant {
    Variant::from(b).try_into().unwrap()
}

fn menu_leaf(id: i32, label: &str, enabled: bool) -> OwnedVariant {
    let mut props = HashMap::new();
    props.insert("label".to_owned(), str_val(label));
    props.insert("enabled".to_owned(), bool_val(enabled));
    props.insert("visible".to_owned(), bool_val(true));
    let item: MenuItemTuple = (id, props, Vec::new());
    Variant::from(item).try_into().unwrap()
}

fn menu_separator(id: i32) -> OwnedVariant {
    let mut props = HashMap::new();
    props.insert("type".to_owned(), str_val("separator"));
    props.insert("visible".to_owned(), bool_val(true));
    let item: MenuItemTuple = (id, props, Vec::new());
    Variant::from(item).try_into().unwrap()
}

pub(crate) fn quick_mode_menu_entries(
    state: &TrayState,
    dns_only_enabled: bool,
) -> Vec<(i32, &'static str)> {
    let mut entries = Vec::with_capacity(6);
    if state.has_hybrid {
        entries.push((12, "Mod: Hibrit"));
    }
    entries.push((5, "Mod: DPI Aşımı"));
    if dns_only_enabled {
        entries.push((6, "Mod: Sadece DNS"));
    }
    if state.has_openvpn {
        entries.push((7, "Mod: OpenVPN"));
    }
    if state.has_wireguard {
        entries.push((8, "Mod: WireGuard"));
    }
    if state.has_singbox {
        entries.push((13, "Mod: 3. Nesil"));
    }
    entries
}

#[zbus::interface(name = "com.canonical.dbusmenu")]
impl Menu {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> &str {
        "ltr"
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "normal"
    }

    fn get_layout(
        &self,
        _parent_id: i32,
        _recursion_depth: i32,
        _property_names: Vec<String>,
    ) -> (u32, MenuItemTuple) {
        let rev = self.revision.load(std::sync::atomic::Ordering::Relaxed);
        let s = self.state.borrow();
        let status_text = if s.error {
            "Spodpi · Hata".to_owned()
        } else if s.activating {
            "Spodpi · Bağlanıyor…".to_owned()
        } else if s.active {
            format!("Spodpi · Bağlı ({})", s.mode_label)
        } else {
            "Spodpi · Bağlı değil".to_owned()
        };
        let toggle_label = if s.active {
            "Bağlantıyı Kes"
        } else {
            "Bağlan"
        };
        let mut root_props = HashMap::new();
        root_props.insert("children-display".to_owned(), str_val("submenu"));
        let mut children = vec![
            menu_leaf(1, &status_text, false),
            menu_separator(2),
            menu_leaf(3, toggle_label, !s.activating),
            menu_separator(4),
        ];
        for (id, label) in quick_mode_menu_entries(&s, dns_only_available()) {
            children.push(menu_leaf(id, label, !s.activating));
        }
        children.push(menu_separator(9));
        children.push(menu_leaf(10, "Pencereyi Aç", true));
        children.push(menu_leaf(11, "Çıkış", true));
        (rev, (0, root_props, children))
    }

    fn get_group_properties(
        &self,
        _ids: Vec<i32>,
        _property_names: Vec<String>,
    ) -> Vec<(i32, HashMap<String, OwnedVariant>)> {
        Vec::new()
    }

    fn event(&self, id: i32, event_id: &str, _data: Variant<'_>, _timestamp: u32) {
        if event_id != "clicked" {
            return;
        }
        let s = self.state.borrow();
        match id {
            3 => {
                let _ = self.events.send(Event::Toggle);
            }
            5 => {
                let _ = self.events.send(Event::QuickMode(0));
            }
            6 if dns_only_available() => {
                let _ = self.events.send(Event::QuickMode(1));
            }
            7 if s.has_openvpn => {
                let _ = self.events.send(Event::QuickMode(2));
            }
            8 if s.has_wireguard => {
                let _ = self.events.send(Event::QuickMode(3));
            }
            12 if s.has_hybrid => {
                let _ = self.events.send(Event::QuickMode(4));
            }
            13 if s.has_singbox => {
                let _ = self.events.send(Event::QuickMode(5));
            }
            10 => {
                let _ = self.events.send(Event::Open);
            }
            11 => {
                let _ = self.events.send(Event::Quit);
            }
            _ => (),
        }
    }

    fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    #[zbus(signal)]
    async fn layout_updated(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

fn render_tray_dot_argb(size: i32, rgb: (u8, u8, u8), filled: bool) -> (i32, i32, Vec<u8>) {
    let mut buf = vec![0u8; (size * size * 4) as usize];
    let center = (size as f32 - 1.0) / 2.0;
    let outer_r = size as f32 * 0.44;
    let inner_r = size as f32 * 0.20;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let alpha = if dist <= outer_r {
                let edge = (outer_r - dist).clamp(0.0, 1.0);
                if filled {
                    (edge * 255.0) as u8
                } else if dist >= inner_r {
                    let inner_edge = (dist - inner_r).clamp(0.0, 1.0);
                    (edge.min(inner_edge) * 235.0) as u8
                } else {
                    0
                }
            } else {
                0
            };
            let idx = ((y * size + x) * 4) as usize;
            // StatusNotifierItem expects network byte order ARGB32
            buf[idx] = alpha;
            buf[idx + 1] = ((u16::from(rgb.0) * u16::from(alpha)) / 255) as u8;
            buf[idx + 2] = ((u16::from(rgb.1) * u16::from(alpha)) / 255) as u8;
            buf[idx + 3] = ((u16::from(rgb.2) * u16::from(alpha)) / 255) as u8;
        }
    }
    (size, size, buf)
}

pub async fn serve(
    events: UnboundedSender<Event>,
    mut state_rx: watch::Receiver<TrayState>,
) -> Result<()> {
    let name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
    let connection = zbus::connection::Builder::session()
        .name(name.as_str())
        .serve_at(
            "/StatusNotifierItem",
            Item {
                events: events.clone(),
                state: state_rx.clone(),
            },
        )
        .serve_at(
            "/MenuBar",
            Menu {
                events: events.clone(),
                state: state_rx.clone(),
                revision: std::sync::atomic::AtomicU32::new(1),
            },
        )
        .build()
        .await?;

    let signal_conn = connection.clone();
    let mut dns_rx = dns_only_watch().subscribe();
    tokio::spawn(async move {
        let mut rev = 1u32;
        loop {
            let state_changed = tokio::select! {
                res = state_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    true
                }
                res = dns_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    false
                }
            };
            rev = rev.wrapping_add(1);
            if state_changed {
                let status_str = if state_rx.borrow().error {
                    "NeedsAttention"
                } else {
                    "Active"
                };
                if let Ok(iface) = signal_conn
                    .object_server()
                    .interface::<_, Item>("/StatusNotifierItem")
                    .await
                {
                    let emitter = iface.signal_emitter();
                    let _ = Item::new_icon(emitter).await;
                    let _ = Item::new_tool_tip(emitter).await;
                    let _ = Item::new_status(emitter, status_str).await;
                }
            }
            if let Ok(menu_iface) = signal_conn
                .object_server()
                .interface::<_, Menu>("/MenuBar")
                .await
            {
                menu_iface
                    .get()
                    .await
                    .revision
                    .store(rev, std::sync::atomic::Ordering::Relaxed);
                let _ = Menu::layout_updated(menu_iface.signal_emitter(), rev, 0).await;
            }
        }
    });

    let watcher = zbus::Proxy::new(
        &connection,
        "org.kde.StatusNotifierWatcher",
        "/StatusNotifierWatcher",
        "org.kde.StatusNotifierWatcher",
    )
    .await?;
    let dbus = zbus::fdo::DBusProxy::new(&connection).await?;
    let mut owner = None;
    let mut available = false;
    loop {
        let current = dbus
            .get_name_owner("org.kde.StatusNotifierWatcher".try_into()?)
            .await
            .ok();
        if current.is_some() && current != owner {
            if watcher
                .call::<_, _, ()>("RegisterStatusNotifierItem", &(name.as_str(),))
                .await
                .is_ok()
            {
                owner = current;
            }
        } else if current.is_none() {
            owner = None;
        }
        let registered = owner.is_some()
            && watcher
                .get_property::<bool>("IsStatusNotifierHostRegistered")
                .await
                .unwrap_or(false);
        if registered != available {
            available = registered;
            let _ = events.send(Event::Availability(available));
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_only_menu_entry_is_hidden_when_dns_disabled() {
        let state = TrayState::default();
        let without_dns = quick_mode_menu_entries(&state, false);
        assert_eq!(without_dns, vec![(5, "Mod: DPI Aşımı")]);

        let with_dns = quick_mode_menu_entries(&state, true);
        assert_eq!(
            with_dns,
            vec![(5, "Mod: DPI Aşımı"), (6, "Mod: Sadece DNS")]
        );
    }

    #[test]
    fn tray_state_from_modes_mirrors_quick_mode_availability() {
        let modes = vec![
            QuickMode::Dpi,
            QuickMode::Hybrid,
            QuickMode::WireGuard,
            QuickMode::SingBox,
        ];
        let state = tray_state_from_modes(true, false, false, "Hibrit".into(), &modes);
        assert!(state.has_hybrid);
        assert!(state.has_wireguard);
        assert!(!state.has_openvpn);
        assert!(state.has_singbox);
        assert!(!dns_only_available());

        let entries = quick_mode_menu_entries(&state, dns_only_available());
        assert_eq!(
            entries,
            vec![
                (12, "Mod: Hibrit"),
                (5, "Mod: DPI Aşımı"),
                (8, "Mod: WireGuard"),
                (13, "Mod: 3. Nesil"),
            ]
        );

        let with_dns = vec![QuickMode::Dpi, QuickMode::DnsOnly];
        let state2 = tray_state_from_modes(false, false, false, "DPI Aşımı".into(), &with_dns);
        assert!(dns_only_available());
        assert_eq!(
            quick_mode_menu_entries(&state2, dns_only_available()),
            vec![(5, "Mod: DPI Aşımı"), (6, "Mod: Sadece DNS")]
        );
    }
}
