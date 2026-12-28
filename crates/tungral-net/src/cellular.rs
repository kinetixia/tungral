use anyhow::{Result, ensure};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    previous_generation: u8,
    generation: u8,
    null_cipher: bool,
    identity_before_auth: bool,
    known_plmn: bool,
}

// Wejście z lokalnego dekodera modemu, bez numerów abonentów.
pub fn inspect(data: &str) -> Result<Vec<&'static str>> {
    ensure!(data.len() <= 1024, "Za duża obserwacja");
    let o: Observation = serde_json::from_str(data)?;
    ensure!(
        (2..=5).contains(&o.previous_generation) && (2..=5).contains(&o.generation),
        "Nieznana generacja sieci"
    );
    let mut alerts = Vec::new();
    if o.generation == 2 && o.previous_generation > 2 {
        alerts.push("downgrade-2g");
    }
    if o.null_cipher {
        alerts.push("null-cipher");
    }
    if o.identity_before_auth {
        alerts.push("early-identity");
    }
    if !o.known_plmn {
        alerts.push("unknown-plmn");
    }
    Ok(alerts)
}

#[cfg(test)]
mod tests {
    #[test]
    fn passive_signals() {
        let sample = r#"{"previous_generation":4,"generation":2,"null_cipher":true,"identity_before_auth":true,"known_plmn":false}"#;
        assert_eq!(super::inspect(sample).unwrap().len(), 4);
        assert!(super::inspect(&sample.replace('4', "6")).is_err());
        assert!(super::inspect("{}").is_err());
    }
}
