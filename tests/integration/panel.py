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
    (None, True, "unavailable"),
):
    measured = Future()
    measured.set_result({**window.report, "temporary_homes": homes})
    window.render(measured)
    row = window.rows["Home directory"]
    assert row.get_parent().get_visible() == visible and row.get_text().startswith(said), row.get_text()
window.audit()
assert window.get_visible()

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
