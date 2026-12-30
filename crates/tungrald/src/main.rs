// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
use anyhow::Result;
use std::{
    sync::{Arc, RwLock},
    time::Duration,
};
use zbus::{connection::Builder, interface, object_server::SignalEmitter};
const BUS: &str = "io.github.kinetixia.Tungral1";
const PATH: &str = "/io/github/kinetixia/Tungral1";

#[derive(Clone)]
struct Monitor(Arc<RwLock<String>>);

#[interface(name = "io.github.kinetixia.Tungral1")]
impl Monitor {
    fn status(&self) -> String {
        let cached = self.0.read().unwrap().clone();
        let Ok(mut report) = serde_json::from_str::<serde_json::Value>(&cached) else {
            return cached;
        };
        if report.get("error").is_some() {
            return cached;
        }
        tungral_net::refresh_attestation(&mut report);
        tungral_net::refresh_lsm(&mut report);
        report.to_string()
    }
    fn profile(&self, name: &str) -> zbus::fdo::Result<String> {
        let p = tungral_kernel::profile(name)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(e.to_string()))?;
        serde_json::to_string(&p).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }
    #[zbus(signal)]
    async fn changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

fn snapshot() -> String {
    match tungral_net::status() {
        Ok(report) => report.to_string(),
        Err(e) => {
            eprintln!("Measurement failed: {e}");
            r#"{"schema":1,"error":"status-unavailable"}"#.into()
        }
    }
}

/// Whether two reports say something different. The time of the sample alone is no change.
fn differs(next: &str, last: &str) -> bool {
    let content = |text: &str| {
        let mut report = serde_json::from_str::<serde_json::Value>(text).ok()?;
        report.as_object_mut()?.remove("sample_boot_seconds");
        Some(report)
    };
    content(next) != content(last)
}

async fn serve(session: bool, delay: &mut Duration) -> Result<()> {
    let bus = if session {
        Builder::session()?
    } else {
        Builder::system()?
    };
    let monitor = Monitor(Arc::new(RwLock::new(
        tokio::task::spawn_blocking(snapshot).await?,
    )));
    let connection = tokio::time::timeout(
        Duration::from_secs(10),
        bus.name(BUS)?.serve_at(PATH, monitor.clone())?.build(),
    )
    .await??;
    let emitter = SignalEmitter::new(&connection, PATH)?;
    // Republish the current state after reconnection, including a lost notification.
    let mut notify = true;
    loop {
        if notify {
            tokio::time::timeout(Duration::from_secs(5), Monitor::changed(&emitter)).await??;
        }
        tokio::select! {
            _ = connection.closed() => anyhow::bail!("D-Bus connection closed"),
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
        let next = tokio::task::spawn_blocking(snapshot).await?;
        notify = differs(&next, &monitor.0.read().unwrap());
        // Stored every time, so that the age of the sample shows a daemon that stopped measuring.
        *monitor.0.write().unwrap() = next;
        // Reset only after a full sampling interval to bound repeated disconnects.
        *delay = Duration::from_secs(1);
    }
}

async fn supervise(session: bool) {
    let mut delay = Duration::from_secs(1);
    while let Err(error) = serve(session, &mut delay).await {
        eprintln!(
            "Status service interrupted: {error:#}. Retrying in {}s",
            delay.as_secs()
        );
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tungral_kernel::disable_core_dumps()?;
    let session = match std::env::args().nth(1).as_deref() {
        Some("--session") => true,
        None => false,
        _ => anyhow::bail!("tungrald [--session]"),
    };
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = term.recv() => {},
        _ = tokio::signal::ctrl_c() => {},
        _ = supervise(session) => {},
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_sample_time_alone_is_no_change() {
        let report = |at, score| format!(r#"{{"score":{score},"sample_boot_seconds":{at}}}"#);
        assert!(!super::differs(&report(1, 2), &report(4, 2)));
        assert!(super::differs(&report(1, 2), &report(1, 3)));
    }
}
