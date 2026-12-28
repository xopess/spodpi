use anyhow::{Context, Result, ensure};
use spodpi_core::ipc::{BUS_NAME, INTERFACE, OBJECT_PATH, PROTOCOL_VERSION};
use tokio::sync::Mutex;

#[derive(Default)]
pub struct Backend {
    cached: Mutex<Option<zbus::Proxy<'static>>>,
}

impl Backend {
    pub async fn reset(&self) {
        let mut cached = self.cached.lock().await;
        cached.take();
    }

    async fn proxy(&self) -> Result<zbus::Proxy<'static>> {
        let mut cached = self.cached.lock().await;
        if let Some(proxy) = cached.as_ref()
            && !proxy.connection().is_closed()
        {
            return Ok(proxy.clone());
        }
        let bus = zbus::Connection::system().await?;
        let service = zbus::Proxy::new(&bus, BUS_NAME, OBJECT_PATH, INTERFACE).await?;
        let reply = service.call_method("ProtocolVersion", &()).await?;
        let version: u32 = reply.body().deserialize()?;
        ensure!(
            version == PROTOCOL_VERSION,
            "Kurulu daemon IPC sürümü bu arayüzle uyumsuz"
        );
        let owner = reply
            .header()
            .sender()
            .context("Daemon bağlantı adı eksik")?
            .to_owned();
        let proxy = zbus::Proxy::new_owned(bus, owner, OBJECT_PATH, INTERFACE).await?;
        *cached = Some(proxy.clone());
        Ok(proxy)
    }

    pub async fn call<B, R>(&self, method: &str, body: &B) -> Result<R>
    where
        B: serde::Serialize + zbus::DynamicType,
        R: for<'d> zbus::wire::DynamicDeserialize<'d>,
    {
        let proxy = self.proxy().await?;
        match proxy.call(method, body).await {
            Ok(reply) => Ok(reply),
            Err(error) => {
                let gone = matches!(&error, zbus::Error::FDO(e) if matches!(**e, zbus::fdo::Error::ServiceUnknown(_) | zbus::fdo::Error::NameHasNoOwner(_)));
                if gone
                    || proxy.connection().is_closed()
                    || matches!(error, zbus::Error::InputOutput(_))
                {
                    let mut cached = self.cached.lock().await;
                    if cached
                        .as_ref()
                        .is_some_and(|p| p.destination() == proxy.destination())
                    {
                        cached.take();
                    }
                    drop(cached);
                    // After an ambiguous disconnect only replay read-only RPCs.
                    if gone
                        || matches!(
                            method,
                            "Status" | "Catalog" | "Engines" | "Logs" | "DnsQueryLog"
                        )
                    {
                        return Ok(self.proxy().await?.call(method, body).await?);
                    }
                }
                Err(error.into())
            }
        }
    }
}
