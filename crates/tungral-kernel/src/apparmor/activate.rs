// SPDX-License-Identifier: MPL-2.0
//! Attach loaded profiles to programs that already run. A service that does not come back confined
//! and working loses its profile again, also for later boots.
use super::{PROFILE_SET, PROGRAMS, inspect, label, saved_policy};
use crate::deployment::history;
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::{Value, json};
use std::{cell::RefCell, path::Path, process::Command, thread, time::Duration};

const SERVICES: [(&str, &str); 2] = [
    ("NetworkManager", "NetworkManager.service"),
    ("bluetoothd", "bluetooth.service"),
];
const BY_HAND: [(&str, &str); 3] = [
    (
        "Xorg",
        "Sign out of the graphical session or restart the display manager.",
    ),
    (
        "pipewire",
        "Sign out, or run `systemctl --user restart pipewire.service wireplumber.service` as each user.",
    ),
    ("weston", "End the Weston session and start it again."),
];
const ATTEMPTS: u32 = 45;

type Run<'a> = dyn FnMut(&[&str]) -> Result<String> + 'a;

/// The overall state and the devices with an active connection.
struct Network {
    state: u8,
    devices: Vec<String>,
}

fn network(run: &mut Run) -> Result<Network> {
    let state = run(&["/usr/bin/nmcli", "-t", "-f", "STATE", "general"])?;
    let state = match state.trim() {
        "connected" => 4,
        "connected (site only)" => 3,
        "connected (local only)" => 2,
        "connecting" => 1,
        "disconnected" | "disconnecting" | "asleep" => 0,
        other => return Err(anyhow!("Unknown network state: {other}")),
    };
    let devices = run(&[
        "/usr/bin/nmcli",
        "-t",
        "-f",
        "DEVICE",
        "connection",
        "show",
        "--active",
    ])?;
    let devices = devices.lines().map(String::from).collect();
    Ok(Network { state, devices })
}

// Active, confined and, for the network service, no worse connected than before.
fn check(
    name: &str,
    unit: &str,
    before: Option<&Network>,
    probe: &mut dyn FnMut(&str) -> Value,
    run: &mut Run,
) -> Result<()> {
    run(&["/usr/bin/systemctl", "is-active", "--quiet", unit])
        .with_context(|| format!("{unit} is not active"))?;
    ensure!(
        probe(name)["state"] == "confined",
        "{unit} does not run confined"
    );
    if let Some(before) = before {
        let now = network(run)?;
        ensure!(
            now.state >= before.state,
            "The network state is worse than before"
        );
        if let Some(lost) = before.devices.iter().find(|d| !now.devices.contains(d)) {
            return Err(anyhow!("{lost} did not reconnect"));
        }
    }
    Ok(())
}

/// Returns where the policy that was loaded is kept.
fn withdraw(name: &str, unit: &str, run: &mut Run) -> Result<String> {
    let file = format!("/etc/apparmor.d/tungral.{name}");
    let link = format!("/etc/apparmor.d/disable/tungral.{name}");
    let dir = saved_policy()?;
    let policy = format!("{dir}/{}.policy", label(name));
    let load = format!("{PROFILE_SET} putback {dir} {}", label(name));
    let saved = run(&[PROFILE_SET, "keep", &dir, &label(name)])
        .and_then(|_| run(&["/usr/bin/test", "-s", &policy]));
    let saved = match saved {
        Ok(_) => format!("The policy that was loaded is saved and can be loaded with `{load}`"),
        Err(e) => format!("The policy that was loaded could not be saved: {e:#}"),
    };
    let unloaded = run(&["/usr/sbin/apparmor_parser", "-R", &file]);
    let disabled = run(&["/usr/bin/ln", "-sfn", &file, &link]);
    let restarted = run(&["/usr/bin/systemctl", "restart", unit]);
    unloaded.and(disabled).and(restarted).map(|_| saved)
}

fn activate_with(probe: &mut dyn FnMut(&str) -> Value, run: &mut Run, pause: &dyn Fn()) -> Value {
    let mut services = Vec::new();
    let mut ok = true;
    for (name, unit) in SERVICES {
        let entry = probe(name);
        let mut detail = None;
        let result = if entry["mode"] != "enforce" {
            "profile_not_loaded"
        } else {
            match entry["state"].as_str() {
                Some("confined") => "confined",
                Some("no_process") => "not_running",
                Some("unconfined") => {
                    let before = (name == "NetworkManager").then(|| network(run)).transpose();
                    match before {
                        Err(e) => {
                            ok = false;
                            detail = Some(format!("Not restarted: {e:#}"));
                            "unknown"
                        }
                        Ok(before) => {
                            let mut outcome =
                                run(&["/usr/bin/systemctl", "restart", unit]).map(drop);
                            if outcome.is_ok() {
                                for attempt in 1.. {
                                    outcome = check(name, unit, before.as_ref(), probe, run);
                                    if outcome.is_ok() || attempt == ATTEMPTS {
                                        break;
                                    }
                                    pause();
                                }
                            }
                            match outcome {
                                Ok(()) => "restarted",
                                Err(e) => {
                                    ok = false;
                                    let undone = match withdraw(name, unit, run) {
                                        Ok(saved) => format!(
                                            "The profile was unloaded and disabled. {saved}. To try \
                                             again: rm /etc/apparmor.d/disable/tungral.{name} && \
                                             apparmor_parser -r /etc/apparmor.d/tungral.{name}"
                                        ),
                                        Err(e) => format!("Withdrawing the profile failed: {e:#}"),
                                    };
                                    let cause = format!("{e:#}");
                                    detail =
                                        Some(format!("{}. {undone}", cause.trim_end_matches('.')));
                                    "failed"
                                }
                            }
                        }
                    }
                }
                _ => {
                    ok = false;
                    "unknown"
                }
            }
        };
        services.push(json!({"profile":label(name),"result":result,"detail":detail}));
    }
    let manual: Vec<_> = BY_HAND
        .iter()
        .filter(|(name, _)| {
            let entry = probe(name);
            entry["mode"] == "enforce" && entry["state"] == "unconfined"
        })
        .map(|(name, action)| json!({"profile":label(name),"action":action}))
        .collect();
    json!({"ok":ok,"services":services,"manual":manual})
}

fn command(argv: &[&str]) -> Result<String> {
    let out = Command::new("/usr/bin/timeout")
        .arg("90s")
        .args(argv)
        .env("LC_ALL", "C")
        .output()?;
    ensure!(
        out.status.success(),
        "{} ({}): {}",
        argv.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Restart the services that run unconfined although their profile is loaded.
pub fn activate() -> Result<Value> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "Activating profiles requires root"
    );
    let mut probe = |name: &str| {
        let at = PROGRAMS.iter().position(|p| p.0 == name);
        at.and_then(|at| inspect(Path::new("/")).get(at).cloned())
            .unwrap_or_default()
    };
    let keys: Vec<String> = SERVICES
        .iter()
        .map(|(name, unit)| format!("{} {unit}", label(name)))
        .collect();
    let report = RefCell::new(Value::Null);
    let recorded = history::recorded(
        "apparmor-activate",
        &keys,
        || {
            *report.borrow_mut() = activate_with(&mut probe, &mut command, &|| {
                thread::sleep(Duration::from_secs(1))
            });
            ensure!(
                report.borrow()["ok"] == true,
                "Not every service is confined"
            );
            Ok(())
        },
        || report.borrow()["ok"].as_bool(),
    );
    let report = report.into_inner();
    // A service that stays unconfined is in the report, which the caller shows.
    if report.is_null() || report["ok"] == true {
        recorded?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    // NetworkManager runs unconfined until its restart. The other programs do not run.
    fn run_case(broken: &str) -> (Value, Vec<String>) {
        let restarted = Cell::new(false);
        let mut calls = Vec::new();
        let mut probe = |name: &str| match name {
            "NetworkManager" if restarted.get() => json!({"mode":"enforce","state":"confined"}),
            "NetworkManager" => json!({"mode":"enforce","state":"unconfined"}),
            "Xorg" => json!({"mode":"enforce","state":"unconfined"}),
            _ => json!({"mode":"enforce","state":"no_process"}),
        };
        let mut run = |argv: &[&str]| {
            let line = argv.join(" ");
            calls.push(line.clone());
            if line.contains("systemctl restart") {
                restarted.set(true);
            }
            if line.contains("is-active") && broken == "unit" {
                return Err(anyhow!("inactive"));
            }
            Ok(match () {
                () if line.ends_with("general") => "connected\n",
                () if restarted.get() && broken == "device" => "lo\n",
                () if line.ends_with("--active") => "enp0s2\nlo\n",
                () => "",
            }
            .to_owned())
        };
        let report = activate_with(&mut probe, &mut run, &|| {});
        (report, calls)
    }

    #[test]
    fn a_confined_and_connected_service_keeps_its_profile() {
        let (report, calls) = run_case("");
        assert_eq!(report["ok"], true, "{report}");
        assert_eq!(report["services"][0]["result"], "restarted");
        assert_eq!(report["services"][1]["result"], "not_running");
        assert_eq!(report["manual"][0]["profile"], "tungral-Xorg");
        assert!(!calls.iter().any(|c| c.contains("apparmor_parser")));
    }

    #[test]
    fn a_service_that_does_not_come_back_loses_the_profile() {
        for broken in ["unit", "device"] {
            let (report, calls) = run_case(broken);
            assert_eq!(report["ok"], false, "{broken}: {report}");
            assert_eq!(report["services"][0]["result"], "failed");
            let end: Vec<_> = calls.iter().rev().take(3).rev().collect();
            assert!(end[0].contains("apparmor_parser -R /etc/apparmor.d/tungral.NetworkManager"));
            assert!(end[1].contains("disable/tungral.NetworkManager"));
            assert!(end[2].ends_with("systemctl restart NetworkManager.service"));
        }
    }
}
