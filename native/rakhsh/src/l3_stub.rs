//! Android build stand-in for `l3`: the phone-side client never creates a TUN
//! device itself (Android's VpnService owns the interface and the app uses the
//! SOCKS/HTTP inbound instead), and tun-rs does not expose `DeviceBuilder` on
//! Android. Everything below keeps the same surface as `l3.rs`.

use anyhow::Result;
use std::sync::Arc;

use crate::config::Config;

pub struct L3;

impl L3 {
    pub fn add_lane(&self, _tx: tokio::sync::mpsc::Sender<Vec<u8>>) {}

    pub async fn write_pkt(&self, _pkt: &[u8]) {}
}

pub fn setup(cfg: &Config) -> Result<Option<Arc<L3>>> {
    if cfg.l3_addr.is_some() {
        tracing::warn!(
            "l3_addr is ignored on Android: the VPN interface is managed by the app, use a [[inbound]] proxy instead"
        );
    }
    Ok(None)
}

pub fn describe(cfg: &Config) -> Result<Vec<String>> {
    if cfg.l3_addr.is_some() {
        Ok(vec![
            "layer 3: not available in the Android client (the app owns the VPN interface)"
                .to_string(),
        ])
    } else {
        Ok(Vec::new())
    }
}
