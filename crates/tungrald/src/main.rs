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
        self.0.read().unwrap().clone()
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

#[tokio::main]
async fn main() -> Result<()> {
    let bus = match std::env::args().nth(1).as_deref() {
        Some("--session") => Builder::session()?,
        None => Builder::system()?,
        _ => anyhow::bail!("tungrald [--session]"),
    };
    let monitor = Monitor(Arc::new(RwLock::new(snapshot())));
    let connection = bus
        .name(BUS)?
        .serve_at(PATH, monitor.clone())?
        .build()
        .await?;
    let emitter = SignalEmitter::new(&connection, PATH)?;
    let mut timer = tokio::time::interval(Duration::from_secs(3));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            _=term.recv()=>break,
            _=tokio::signal::ctrl_c()=>break,
            _=timer.tick()=>{
                let next=tokio::task::spawn_blocking(snapshot).await?;
                if next!=monitor.status(){
                    *monitor.0.write().unwrap()=next;
                    Monitor::changed(&emitter).await?;
                }
            }
        }
    }
    Ok(())
}
