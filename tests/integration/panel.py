#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""Run GTK4 on a private Xvfb display."""
from concurrent.futures import Future
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import time

path = Path(__file__).resolve().parents[2] / "ui/tungral-panel.py"
spec = importlib.util.spec_from_file_location("panel", path)
panel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(panel)
panel.CLI = sys.argv[1]
app = panel.Gtk.Application(application_id="io.github.kinetixia.TungralTest")
app.register()
window = panel.Panel(app)
window.present()
loop = panel.GLib.MainLoop()
panel.GLib.timeout_add(1800, loop.quit)
loop.run()
assert window.report is not None, window.notice.get_text()
assert window.score.get_text() == str(window.report["score"])
assert "energy_measured=" in window.rows["Synthetic workload"].get_text()
assert window.rows["TPM attestation"].get_text() == window.report["attestation_status"]
for homes, visible, said in (
    (["/home/alice"], True, "/home/alice is temporary for this boot"),
    ([], False, "—"),
    (None, True, "Unknown: not reported"),
):
    measured = Future()
    measured.set_result({**window.report, "temporary_homes": homes})
    window.render(measured)
    row = window.rows["Home directory"]
    assert row.get_parent().get_visible() == visible and row.get_text().startswith(said), row.get_text()
for monitors, state, said in (
    ([], "inactive", "inactive"),
    ([{"interface": "mon0", "state": "monitoring", "reason": None, "alerts": 2, "last": "unknown-dhcp"},
      {"interface": "mon1", "state": "failed", "reason": "the unit failed", "alerts": None, "last": None}],
     "failed", "mon0: monitoring  ·  alerts 2, last unknown-dhcp\nmon1: failed  ·  the unit failed"),
):
    measured = Future()
    measured.set_result({**window.report, "wids": monitors, "wids_status": state})
    window.render(measured)
    assert window.rows["Wireless monitor"].get_text() == said, window.rows["Wireless monitor"].get_text()

radio = {"present": True, "switch": True, "hard_blocked": False, "powered": None, "reason": None}
measured = Future()
measured.set_result({**window.report, "radios": {
    "wlan": {**radio, "state": "on", "powered": True},
    "nfc": {**radio, "state": "off", "hard_blocked": True},
    "uwb": {**radio, "state": "unknown", "reason": "permission denied for an rfkill switch"},
}})
window.render(measured)
for kind, sensitive, said in (
    ("wlan", True, "Unblocked, powered"),
    ("nfc", True, "Blocked by hardware"),
    ("uwb", False, "Unknown: permission denied for an rfkill switch"),
    ("gps", False, "Unknown: not reported"),
):
    button = window.radios[kind]
    assert (button.get_sensitive(), button.get_tooltip_text()) == (sensitive, said), button.get_tooltip_text()

def shown(report):
    measured = Future()
    measured.set_result(report)
    window.render(measured)
    return {name: row.get_text() for name, row in window.rows.items()}


base = {**window.report, "sample_boot_seconds": float(Path("/proc/uptime").read_text().split()[0]),
        "errors": [], "lsm_mode": "enforce", "lsm_sample_age_seconds": 2,
        "lsm": {"denied_bpf_load": 4, "denied_ptrace_attach": 0}}
rows = shown(base)
assert rows["BPF LSM"] == "enforce, sample 2 s old", rows
# A state that is not enforced reads as such, with its reasons.
degraded = shown({**base, "lsm": None, "lsm_mode": None, "lsm_sample_age_seconds": None,
                  "lsm_state": "degraded", "lsm_issues": ["HIGH: bpf is not in the active LSM list"]})
assert degraded["BPF LSM"] == "Degraded: not enforced\nHIGH: bpf is not in the active LSM list", degraded
assert window.rows["BPF LSM"].has_css_class("warning")
watched = shown({**base, "lsm_mode": "monitor", "lsm_state": "monitor"})
assert watched["BPF LSM"] == "Monitor mode: nothing is denied\nmonitor, sample 2 s old", watched
assert rows["LSM denials"] == "BPF load 4  ·  ptrace attach 0", rows
assert not window.incomplete_row.get_visible()
rows = shown({**base, "lsm": None, "lsm_sample_age_seconds": 90,
              "errors": [{"check": "lsm_service", "reason": "timed_out"}],
              "profile": {"name": "invalid", "error": "bad file"}})
assert rows["BPF LSM"] == "enforce, sample 90 s old, stale", rows
assert rows["LSM denials"].startswith("Unknown: "), rows
assert rows["Incomplete checks"] == "lsm_service: timed_out\nprofile: bad file", rows
assert window.profile.get_text() == "Profile invalid"
rows = shown({**base, "sample_boot_seconds": base["sample_boot_seconds"] - 60})
assert "(stale, 6" in rows["Interface wg0"] and window.notice.get_text().startswith("Stale:"), rows
assert not any(button.get_sensitive() for button in window.radios.values())
# A report that failed as a whole, and a single missing key.
rows = shown({"schema": 1, "error": "status-unavailable", "source": "daemon", "workload": base["workload"]})
assert rows["Interface wg0"] == "Unknown: status-unavailable", rows
assert rows["Synthetic workload"].startswith(base["workload"]["state"]), rows
assert rows["Incomplete checks"] == "report: status-unavailable", rows
rows = shown({key: value for key, value in base.items() if key != "wg0"})
assert rows["Interface wg0"] == "Unknown: not reported" and rows["BPF LSM"].startswith("enforce"), rows
shown({**base, "source": "daemon"})

window.audit()
assert window.get_visible()
assert window.audit_origin.get_text().startswith("Cached report of tungrald, "), window.audit_origin.get_text()
window.fresh_report()
loop = panel.GLib.MainLoop()
panel.GLib.timeout_add(1500, loop.quit)
loop.run()
assert window.audit_origin.get_text().startswith("Read by tungral status, "), window.audit_origin.get_text()

for confirmed, said in ((True, "Confirmed by the desktop."), (False, "Not confirmed by the desktop."),
                        (None, "No graphical session to confirm it.")):
    text = panel.described({"lock_accepted": True, "lock_confirmed": confirmed, "confirmed": [],
                            "unconfirmed": [], "grid_search": "no_prompt_found"})
    assert text == f"Lock requested. Accepted by logind. {said} No Grid prompt found.", text

# The emergency request starts while every worker is busy, and closing the window keeps it.
with tempfile.TemporaryDirectory() as directory:
    calls, stub = Path(directory, "calls"), Path(directory, "cli")
    report = json.dumps({"lock_accepted": True, "lock_confirmed": None, "confirmed": [],
                         "unconfirmed": [], "grid_search": "no_prompt_found"})
    stub.write_text(f"#!/bin/sh\necho \"$*\" >>{calls}\nsleep 1\necho '{report}'\necho end >>{calls}\n")
    stub.chmod(0o755)
    release = threading.Event()
    for _ in range(2):
        window.pool.submit(release.wait, 10)
    panel.CLI = str(stub)
    started = time.monotonic()
    for _ in range(3):
        window.lock()
    while not calls.exists():
        assert time.monotonic() < started + 0.8, "the request waited for other work"
        time.sleep(0.01)
    assert window.lock_notice.get_text() == "Lock requested."
    follower = window.emergency.thread
    window.close()
    follower.join(10)
    release.set()
    # Three presses during one run: that run and one more.
    assert calls.read_text().splitlines() == ["panic --wipe", "end"] * 2, calls.read_text()
print("GTK OK")
