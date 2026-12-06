use anyhow::{Result, ensure};
use spodpi_core::ipc::{BUS_NAME, INTERFACE, OBJECT_PATH, PROTOCOL_VERSION};
use tokio::sync::Mutex;

#[derive(Default)]
pub struct Backend {
    connection: Mutex<Option<zbus::Connection>>,
}

impl Backend {
    pub async fn proxy(&self) -> Result<zbus::Proxy<'static>> {
        let mut connection = self.connection.lock().await;
        if connection.is_none() {
            *connection = Some(zbus::Connection::system().await?);
        }
        let proxy = zbus::Proxy::new_owned(
            connection.as_ref().expect("system bus initialized").clone(),
            BUS_NAME,
            OBJECT_PATH,
            INTERFACE,
        )
        .await?;
        let version: u32 = proxy.call("ProtocolVersion", &()).await?;
        ensure!(
            version == PROTOCOL_VERSION,
            "Kurulu daemon IPC sürümü bu arayüzle uyumsuz"
        );
        Ok(proxy)
    }
}
