#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""Run GTK4 on a private Xvfb display."""
from concurrent.futures import Future
import importlib.util
from pathlib import Path
import sys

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
window.close()
print("GTK OK")
