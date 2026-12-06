use anyhow::Result;
use tokio::sync::mpsc::UnboundedSender;

pub enum Event {
    Open,
    Toggle,
    Availability(bool),
}

struct Item(UnboundedSender<Event>);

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
        "Active"
    }

    #[zbus(property)]
    fn icon_name(&self) -> &str {
        "network-vpn-symbolic"
    }

    fn activate(&self, _x: i32, _y: i32) {
        let _ = self.0.send(Event::Open);
    }
    fn secondary_activate(&self, _x: i32, _y: i32) {
        let _ = self.0.send(Event::Toggle);
    }
}

pub async fn serve(events: UnboundedSender<Event>) -> Result<()> {
    let name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
    let connection = zbus::connection::Builder::session()
        .name(name.as_str())
        .serve_at("/StatusNotifierItem", Item(events.clone()))
        .build()
        .await?;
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
