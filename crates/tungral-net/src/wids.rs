// SPDX-License-Identifier: MPL-2.0
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, VecDeque},
    time::Duration,
};

/// Normalize a baseline name or TShark suite number to the one-byte RSN type.
/// For example, SAE is 8 and FT-SAE is 9. They are distinct authentication methods.
pub fn akm_type(raw: &str) -> Option<u8> {
    let value = raw.trim();
    if value.bytes().all(|c| c.is_ascii_digit()) {
        return value.parse().ok();
    }
    match value.to_ascii_lowercase().as_str() {
        "802.1x" | "eap" | "wpa-eap" => Some(1),
        "psk" | "wpa-psk" => Some(2),
        "ft-eap" | "ft-802.1x" => Some(3),
        "ft-psk" => Some(4),
        "eap-sha256" => Some(5),
        "psk-sha256" => Some(6),
        "sae" => Some(8),
        "ft-sae" => Some(9),
        "owe" => Some(18),
        _ => None,
    }
}

/// The suites of the network: one, or the list an access point in transition mode announces.
fn deserialize_akm<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<u8>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Suite {
        Number(u8),
        Text(String),
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Input {
        One(Suite),
        Many(Vec<Suite>),
    }
    let suites = match Input::deserialize(deserializer)? {
        Input::One(suite) => vec![suite],
        Input::Many(suites) => suites,
    };
    if suites.is_empty() {
        return Err(serde::de::Error::custom("Empty RSN AKM list"));
    }
    suites
        .into_iter()
        .map(|suite| match suite {
            Suite::Number(number) => Ok(number),
            Suite::Text(text) => {
                akm_type(&text).ok_or_else(|| serde::de::Error::custom("Invalid RSN AKM suite"))
            }
        })
        .collect()
}

/// One frequency or, for dual band and mesh networks, a list of them.
fn deserialize_frequencies<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<u16>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Input {
        One(u16),
        Many(Vec<u16>),
    }
    Ok(match Input::deserialize(deserializer)? {
        Input::One(value) => vec![value],
        Input::Many(values) => values,
    })
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub ssid_hex: String,
    pub bssids: Vec<String>,
    #[serde(deserialize_with = "deserialize_frequencies")]
    pub frequency_mhz: Vec<u16>,
    #[serde(deserialize_with = "deserialize_akm")]
    pub akm: BTreeSet<u8>,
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
                && !b.frequency_mhz.is_empty()
                && !b.frequency_mhz.contains(&0),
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
    pub invalid_lines: u64,
}

impl Detector {
    // TSV fields come from tshark. Discard identifiers and raw frames.
    pub fn observe(
        &mut self,
        base: &Baseline,
        line: &str,
        now: Duration,
        threshold: impl Into<Option<usize>>,
    ) {
        let cols: Vec<_> = line.trim_end_matches(['\n', '\r']).split('\t').collect();
        let [kind, ssid, bssid, akm, freq, ip, mac, dhcp, sa, da] = cols.as_slice() else {
            self.invalid_lines = self.invalid_lines.saturating_add(1);
            return;
        };
        self.frames = self.frames.saturating_add(1);
        // TShark joins repeated fields with commas. A second value must not hide behind the first.
        let [bssid, freq, sa, da] =
            [bssid, freq, sa, da].map(|field| field.split(',').next().unwrap_or_default());
        let listed = |address: &str| base.bssids.iter().any(|b| b.eq_ignore_ascii_case(address));
        let known = listed(bssid);
        // TShark 4.4 prints <MISSING> for an empty name. Hidden networks may also send zeros.
        let empty = |name: &str| {
            name == "<MISSING>" || (!name.is_empty() && name.bytes().all(|byte| byte == b'0'))
        };
        let hidden = !ssid.is_empty() && ssid.split(',').all(empty);
        let ours = ssid
            .split(',')
            .any(|name| name.eq_ignore_ascii_case(&base.ssid_hex));
        let event = match *kind {
            "0x000c" | "0x000a" | "12" | "10" if known || listed(sa) || listed(da) => {
                self.recent
                    .retain(|t| now.saturating_sub(*t) <= Duration::from_secs(10));
                self.recent.push_back(now);
                if threshold
                    .into()
                    .is_none_or(|t| self.recent.len() < t.clamp(2, 100))
                {
                    return;
                }
                self.recent.clear();
                "deauth-storm"
            }
            "0x0008" | "0x0005" | "8" | "5" if ours || (known && hidden) => {
                let suites: BTreeSet<_> = akm
                    .split(',')
                    .filter(|suite| !suite.is_empty())
                    .map(akm_type)
                    .collect();
                if !known {
                    "unknown-bssid"
                } else if !suites.into_iter().eq(base.akm.iter().copied().map(Some)) {
                    "security-change"
                } else if !freq.is_empty()
                    && !freq.parse().is_ok_and(|f| base.frequency_mhz.contains(&f))
                {
                    "channel-change"
                } else {
                    return;
                }
            }
            "0x0005" | "5" if known && !ssid.is_empty() => "unexpected-probe-response",
            _ if ip.split(',').any(|ip| ip == base.gateway_ip)
                && mac
                    .split(',')
                    .any(|mac| !mac.eq_ignore_ascii_case(&base.gateway_mac)) =>
            {
                "gateway-mac-change"
            }
            _ if !dhcp.is_empty() && dhcp.split(',').any(|server| server != base.dhcp) => {
                "unknown-dhcp"
            }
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
    fn named_and_numeric_akm_match_the_same_frames() {
        let template = include_str!("../../../configs/wids.json");
        assert_eq!(Baseline::parse(template).unwrap().akm, [8].into());
        let with_akm = |input: &str| {
            let mut config: serde_json::Value = serde_json::from_str(template).unwrap();
            config["akm"] = serde_json::from_str(input).unwrap();
            Baseline::parse(&config.to_string())
        };
        for (name, number) in [
            ("802.1x", 1),
            ("psk", 2),
            ("sae", 8),
            ("SAE", 8),
            ("ft-sae", 9),
            ("owe", 18),
        ] {
            for input in [
                format!(r#""{name}""#),
                format!(r#""{number}""#),
                number.to_string(),
            ] {
                let baseline = with_akm(&input).unwrap();
                assert_eq!(baseline.akm, [number].into());
            }
        }
        for input in [r#""sae""#, r#""SAE""#, r#""8""#, "8"] {
            let baseline = with_akm(input).unwrap();
            let mut d = Detector::default();
            for observed in ["8", "sae", "SaE", "ft-sae", "2", "unknown", ""] {
                let line = format!("8\t74657374\t02:00:00:00:00:01\t{observed}\t5180\t\t\t\t\t");
                let before = d.alerts;
                d.observe(&baseline, &line, Duration::ZERO, 10);
                if matches!(observed, "8" | "sae" | "SaE") {
                    assert_eq!(d.alerts, before);
                } else {
                    assert_eq!(d.alerts, before + 1);
                    assert_eq!(d.last, Some("security-change"));
                }
            }
        }
        for invalid in [r#""bogus""#, r#""""#, r#""256""#, "-1", "256", "null"] {
            assert!(with_akm(invalid).is_err());
        }
    }

    #[test]
    fn a_repeated_field_does_not_hide_the_second_value() {
        let base = Baseline::parse(include_str!("../../../configs/wids.json")).unwrap();
        for (line, event) in [
            (
                "8\t6f74686572,74657374\t02:00:00:00:00:09\t8\t5180\t\t\t\ta\tb",
                "unknown-bssid",
            ),
            (
                "\t\t\t\t\t192.0.2.9,192.0.2.1\t02:00:00:00:00:02,02:00:00:00:00:09\t\ta\tb",
                "gateway-mac-change",
            ),
            ("\t\t\t\t\t\t\t192.0.2.1,192.0.2.66\ta\tb", "unknown-dhcp"),
        ] {
            let mut d = Detector::default();
            d.observe(&base, line, Duration::ZERO, 10);
            assert_eq!(d.last, Some(event), "{line}");
        }
    }

    #[test]
    fn suites_are_compared_as_a_set() {
        let template = include_str!("../../../configs/wids.json");
        let with = |input: &str| {
            let mut config: serde_json::Value = serde_json::from_str(template).unwrap();
            config["akm"] = serde_json::from_str(input).unwrap();
            Baseline::parse(&config.to_string())
        };
        let base = with(r#"["psk", 8]"#).unwrap();
        let mut d = Detector::default();
        for (observed, alerts) in [
            ("2,8", 0),
            ("8,2,8", 0),
            ("2", 1),
            ("8", 2),
            ("2,6", 3),
            ("2,8,9", 4),
            ("2,8,x", 5),
        ] {
            let line = format!("8\t74657374\t02:00:00:00:00:01\t{observed}\t5180\t\t\t\t\t");
            d.observe(&base, &line, Duration::ZERO, 10);
            assert_eq!(d.alerts, alerts, "{observed}");
        }
        for bad in ["[]", r#"["psk", "bogus"]"#, "[256]", "[[8]]"] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn several_frequencies_for_one_network() {
        let template = include_str!("../../../configs/wids.json");
        let with = |input: &str| {
            let mut config: serde_json::Value = serde_json::from_str(template).unwrap();
            config["frequency_mhz"] = serde_json::from_str(input).unwrap();
            Baseline::parse(&config.to_string())
        };
        let base = with("[2412, 5180]").unwrap();
        let mut d = Detector::default();
        for (freq, alerts) in [("2412", 0), ("5180", 0), ("", 0), ("5200", 1), ("x", 2)] {
            let line = format!("8\t74657374\t02:00:00:00:00:01\t8\t{freq}\t\t\t\t\t");
            d.observe(&base, &line, Duration::ZERO, 10);
            assert_eq!(d.alerts, alerts, "{freq}");
        }
        assert_eq!(with("5180").unwrap().frequency_mhz, [5180]);
        for bad in ["[]", "0", "[5180, 0]", "\"5180\"", "[70000]", "null"] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn events() {
        let base = Baseline::parse(include_str!("../../../configs/wids.json")).unwrap();
        let mut d = Detector::default();
        for t in [1, 12, 13] {
            d.observe(
                &base,
                "0x000c\t\t02:00:00:00:00:01\t\t\t\t\t\t\t",
                Duration::from_secs(t),
                2,
            );
            assert_eq!(d.alerts, u64::from(t == 13));
        }
        for (line, event) in [
            (
                "8\t74657374\t00:00:00:00:00:00\t8\t5180\t\t\t\t\t",
                "unknown-bssid",
            ),
            (
                "8\t74657374\t02:00:00:00:00:01\t\t5180\t\t\t\t\t",
                "security-change",
            ),
            (
                "8\t74657374\t02:00:00:00:00:01\t8\t5200\t\t\t\t\t",
                "channel-change",
            ),
            ("\t\t\t\t\t192.0.2.1\tbad\t\t\t", "gateway-mac-change"),
            ("\t\t\t\t\t\t\t192.0.2.2\t\t", "unknown-dhcp"),
        ] {
            d.observe(&base, line, Duration::ZERO, 2);
            assert_eq!(d.last, Some(event));
        }
        d.observe(&base, "bad", Duration::ZERO, 2);
        assert_eq!(d.alerts, 6);
    }
}
