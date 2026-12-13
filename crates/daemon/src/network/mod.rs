pub mod dns;
pub mod iptables;
pub mod openvpn;
pub mod wireguard;

use crate::process;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct Link {
    pub ifindex: i32,
    ifalias: Option<String>,
}

async fn find_link(name: &str) -> Result<Option<Link>> {
    let output = process::output("ip", &["-j", "link", "show", "dev", name]).await?;
    let error = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && error.contains("does not exist") {
        return Ok(None);
    }
    ensure!(output.status.success(), "ip link: {error}");
    let links: Vec<Link> = serde_json::from_slice(&output.stdout)?;
    Ok(links.into_iter().next())
}

async fn link_index(name: &str) -> Result<i32> {
    Ok(find_link(name)
        .await?
        .context("DNS ağ arayüzü yok")?
        .ifindex)
}

async fn remove_link(name: &str, expected_alias: &str) -> Result<()> {
    let Some(link) = find_link(name).await? else {
        return Ok(());
    };
    ensure!(
        link.ifalias.as_deref() == Some(expected_alias),
        "{name} arayüzü Spodpi'a ait değil"
    );
    process::run("ip", &["link", "delete", "dev", name]).await?;
    Ok(())
}
