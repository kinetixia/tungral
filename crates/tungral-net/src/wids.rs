// SPDX-License-Identifier: MPL-2.0
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::VecDeque, time::Duration};

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub ssid_hex: String,
    pub bssids: Vec<String>,
    pub frequency_mhz: u16,
    pub akm: String,
    pub gateway_ip: String,
    pub gateway_mac: String,
    pub dhcp: String,
}

impl Baseline {
    pub fn parse(data: &str) -> Result<Self> {
        ensure!(data.len() <= 4096, "Configuration too large");
        let b: Self = serde_json::from_str(data)?;
        let mac = |s: &str| {
            s.len() == 17
                && s.bytes().enumerate().all(|(i, c)| {
                    if i % 3 == 2 {
                        c == b':'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                })
        };
        ensure!(
            mac(&b.gateway_mac)
                && b.bssids.iter().all(|s| mac(s))
                && b.gateway_ip.parse::<std::net::Ipv4Addr>().is_ok()
                && b.dhcp.parse::<std::net::Ipv4Addr>().is_ok()
                && b.akm.parse::<u8>().is_ok()
                && b.frequency_mhz > 0,
            "Invalid radio baseline"
        );
        ensure!(
            !b.bssids.is_empty()
                && !b.ssid_hex.is_empty()
                && b.ssid_hex.len() <= 64
                && b.ssid_hex.len().is_multiple_of(2)
                && b.ssid_hex.bytes().all(|v| v.is_ascii_hexdigit()),
            "Missing or invalid network baseline"
        );
        Ok(b)
    }
}

#[derive(Default, Serialize, Debug)]
pub struct Detector {
    #[serde(skip)]
    recent: VecDeque<Duration>,
    pub alerts: u64,
    pub last: Option<&'static str>,
    pub frames: u64,
}

impl Detector {
    // TSV fields come from tshark. Discard identifiers and raw frames.
    pub fn observe(&mut self, base: &Baseline, line: &str, now: Duration, threshold: usize) {
        let cols: Vec<_> = line.trim_end_matches(['\n', '\r']).split('\t').collect();
        let [kind, ssid, bssid, akm, freq, ip, mac, dhcp] = cols.as_slice() else {
            return;
        };
        self.frames = self.frames.saturating_add(1);
        let known = base.bssids.iter().any(|b| b.eq_ignore_ascii_case(bssid));
        let event = match *kind {
            "0x000c" | "0x000a" | "12" | "10" if known => {
                self.recent
                    .retain(|t| now.saturating_sub(*t) <= Duration::from_secs(10));
                self.recent.push_back(now);
                if self.recent.len() < threshold.clamp(2, 100) {
                    return;
                }
                self.recent.clear();
                "deauth-storm"
            }
            "0x0008" | "0x0005" | "8" | "5" if ssid.eq_ignore_ascii_case(&base.ssid_hex) => {
                if !known {
                    "unknown-bssid"
                } else if *akm != base.akm {
                    "security-change"
                } else if !freq.is_empty() && freq.parse::<u16>().ok() != Some(base.frequency_mhz) {
                    "channel-change"
                } else {
                    return;
                }
            }
            "0x0005" | "5" if known && !ssid.is_empty() => "unexpected-probe-response",
            _ if !ip.is_empty()
                && *ip == base.gateway_ip
                && !mac.eq_ignore_ascii_case(&base.gateway_mac) =>
            {
                "gateway-mac-change"
            }
            _ if !dhcp.is_empty() && *dhcp != base.dhcp => "unknown-dhcp",
            _ => return,
        };
        self.alerts = self.alerts.saturating_add(1);
        self.last = Some(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn events() {
        let base = Baseline::parse(include_str!("../../../configs/wids.json")).unwrap();
        let mut d = Detector::default();
        for t in [1, 12, 13] {
            d.observe(
                &base,
                "0x000c\t\t02:00:00:00:00:01\t\t\t\t\t",
                Duration::from_secs(t),
                2,
            );
            assert_eq!(d.alerts, u64::from(t == 13));
        }
        for (line, event) in [
            (
                "8\t74657374\t00:00:00:00:00:00\t8\t5180\t\t\t",
                "unknown-bssid",
            ),
            (
                "8\t74657374\t02:00:00:00:00:01\t\t5180\t\t\t",
                "security-change",
            ),
            (
                "8\t74657374\t02:00:00:00:00:01\t8\t5200\t\t\t",
                "channel-change",
            ),
            ("\t\t\t\t\t192.0.2.1\tbad\t", "gateway-mac-change"),
            ("\t\t\t\t\t\t\t192.0.2.2", "unknown-dhcp"),
        ] {
            d.observe(&base, line, Duration::ZERO, 2);
            assert_eq!(d.last, Some(event));
        }
        d.observe(&base, "bad", Duration::ZERO, 2);
        assert_eq!(d.alerts, 6);
    }
}
