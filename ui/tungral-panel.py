#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""Local GTK4 panel. Run D-Bus queries and commands outside the UI thread."""
from concurrent.futures import ThreadPoolExecutor
import json
import resource
from pathlib import Path
import subprocess
import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, Gio, GLib, Gtk

BUS = "io.github.kinetixia.Tungral1"
CLI = "/usr/local/bin/tungral"
RADIOS = {
    "wlan": ("Wi-Fi", "network-wireless-symbolic"),
    "bluetooth": ("Bluetooth", "bluetooth-symbolic"),
    "wwan": ("LTE / 5G", "network-cellular-symbolic"),
    "nfc": ("NFC", "contact-new-symbolic"),
    "uwb": ("UWB", "network-transmit-receive-symbolic"),
}


def status():
    try:
        conn = Gio.bus_get_sync(Gio.BusType.SYSTEM)
        response = conn.call_sync(
            BUS, "/io/github/kinetixia/Tungral1", BUS, "Status", None,
            GLib.VariantType.new("(s)"), Gio.DBusCallFlags.NONE, 1500, None,
        )
        report = json.loads(response.unpack()[0])
    except GLib.Error:
        report = json.loads(subprocess.check_output([CLI, "status", "--json"], timeout=4))

    try:
        report["workload"] = json.loads(subprocess.check_output(
            [CLI, "grid", "decoy", "status", "--json"], timeout=1, stderr=subprocess.DEVNULL
        ))
    except (OSError, ValueError, subprocess.SubprocessError):
        report["workload"] = {"state": "unavailable", "energy_measured": False}
    return report


def label(text, style=""):
    widget = Gtk.Label(label=text, xalign=0)
    if style:
        widget.add_css_class(style)
    return widget


def box(vertical=False, spacing=12, style=""):
    widget = Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL,
                     spacing=spacing)
    if style:
        widget.add_css_class(style)
    return widget


class Panel(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Tungral", default_width=540)
        provider = Gtk.CssProvider()
        css = Path(__file__).parent / "assets" / "obsidian.css"
        provider.load_from_path(str(css if css.exists() else "/usr/local/share/tungral/obsidian.css"))
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        action = Gio.SimpleAction.new("lock", None)
        action.connect("activate", lambda *_: self.lock())
        self.add_action(action)
        self.pool = ThreadPoolExecutor(max_workers=2)
        self.refreshing = False
        self.busy = False
        self.radios = {}
        self.report = None
        root = box(True, 14, "page")
        self.set_child(root)
        header = box()
        brand = label("Tungral", "title")
        brand.set_hexpand(True)
        header.append(brand)
        self.profile = label("Loading…", "profile")
        header.append(self.profile)
        root.append(header)

        summary = box(True, 8, "card")
        scoreline = box()
        self.score = label("—", "score")
        scoreline.append(self.score)
        scoreline.append(label("/ 100    Kernel and boot checks", "subtle"))
        summary.append(scoreline)
        self.meter = Gtk.ProgressBar()
        summary.append(self.meter)
        self.checks = label("Waiting for audit", "subtle")
        summary.append(self.checks)
        root.append(summary)

        body = box()
        for kind, (name, icon) in RADIOS.items():
            button = Gtk.Button(hexpand=True)
            stack = box(True, 6)
            stack.append(Gtk.Image.new_from_icon_name(icon))
            stack.append(Gtk.Label(label=name))
            button.set_child(stack)
            button.set_sensitive(False)
            button.connect("clicked", self.radio, kind)
            body.append(button)
            self.radios[kind] = button
        root.append(body)

        details = box(True, 12, "card")
        self.rows = {}
        for name in ("TPM attestation", "Interface wg0", "WIDS alerts", "LSM file opens", "Synthetic workload",
                     "Home directory"):
            row = box()
            key = label(name, "subtle")
            key.set_hexpand(True)
            row.append(key)
            self.rows[name] = label("—", "value")
            row.append(self.rows[name])
            details.append(row)
        self.rows["Home directory"].set_wrap(True)
        self.rows["Home directory"].set_max_width_chars(42)
        self.home_row = self.rows["Home directory"].get_parent()
        self.home_row.set_visible(False)
        root.append(details)
        self.notice = label("Reading local status…", "notice")
        self.notice.set_wrap(True)
        self.notice.set_max_width_chars(62)
        root.append(self.notice)
        actions = box()
        for name, action in [("Refresh", self.refresh), ("Report", self.audit), ("Lock and clear Grid", self.lock)]:
            button = Gtk.Button(label=name, hexpand=True)
            button.connect("clicked", action)
            if action == self.lock:
                button.add_css_class("lock")
            actions.append(button)
        root.append(actions)
        self.refresh()
        self.timer = GLib.timeout_add_seconds(5, self.refresh)
        self.connect("close-request", self.close_panel)

    def close_panel(self, *_):
        GLib.source_remove(self.timer)
        self.pool.shutdown(wait=False, cancel_futures=True)
        return False

    def refresh(self, *_):
        if not self.refreshing:
            self.refreshing = True
            self.pool.submit(status).add_done_callback(lambda f: GLib.idle_add(self.render, f))
        return True

    def render(self, future):
        self.refreshing = False
        try:
            r = future.result()
            self.profile.set_text(r["profile"]["name"])
            self.score.set_text(str(r["score"]))
            self.meter.set_fraction(r["score"] / 100)
            passed = sum(c["passed"] for c in r["checks"])
            unknown = sum(c["actual"] is None for c in r["checks"])
            self.checks.set_text(f"Passed {passed} of {len(r['checks'])}  ·  unknown {unknown}")
            for kind, button in self.radios.items():
                state = r["radios"].get(kind)
                button.set_sensitive(state is not None and not self.busy)
                if state:
                    button.add_css_class("on")
                else:
                    button.remove_css_class("on")
                button.set_tooltip_text({True: "Unblocked", False: "Blocked", None: "No data"}[state])
            self.rows["TPM attestation"].set_text(r.get("attestation_status", "unavailable"))
            self.rows["Interface wg0"].set_text("Present" if r["wg0"] else "Absent")
            wids = r["wids"]
            info = r.get("wids_status", "unavailable").replace("_", " ")
            if wids is not None:
                info += f"  ·  {wids['alerts']}"
            if wids and wids["last"]:
                info += "  ·  " + wids["last"]
            self.rows["WIDS alerts"].set_text(info)
            self.rows["LSM file opens"].set_text(str((r["lsm"] or {}).get("file", "No measurement")))
            workload = r["workload"]
            self.rows["Synthetic workload"].set_text(
                f"{workload['state']}  ·  energy_measured={str(workload['energy_measured']).lower()}"
            )
            homes = r.get("temporary_homes")
            self.home_row.set_visible(homes != [])
            if homes:
                self.rows["Home directory"].set_text(
                    f"{', '.join(homes)} is temporary for this boot. Files saved there disappear."
                )
            else:
                self.rows["Home directory"].set_text("unavailable" if homes is None else "—")
            if self.report is None:
                self.notice.set_text("Highlighted radios are unblocked according to rfkill.")
            self.report = r
        except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError, GLib.Error) as err:
            self.report = None
            self.profile.set_text("No measurement")
            self.score.set_text("—")
            self.checks.set_text("No data")
            self.meter.set_fraction(0)
            for row in self.rows.values():
                row.set_text("—")
            for button in self.radios.values():
                button.set_sensitive(False)
                button.remove_css_class("on")
            self.notice.set_text(str(err)[:160])
        return False

    def radio(self, _, kind):
        if self.report and not self.busy:
            target = "off" if self.report["radios"][kind] else "on"
            self.busy = True
            self.run(["radio", kind, target])

    def lock(self, *_):
        self.run(["panic", "--wipe"])

    def run(self, args):
        def done(f):
            if args[0] == "radio":
                self.busy = False
            try:
                result = f.result()
                details = " ".join(line.strip() for line in (result.stdout, result.stderr) if line.strip())
                if args[0] == "panic" and result.stdout:
                    report = json.loads(result.stdout)
                    details = (f"Lock accepted: {report['lock_accepted']}. "
                               f"Confirmed: {report['confirmed']}. Unconfirmed: {report['unconfirmed']}. "
                               f"{report.get('lock_error') or ''} {report.get('grid_error') or ''} "
                               f"{'; '.join(report.get('unreached') or [])}")
                outcome = "Request accepted" if result.returncode == 0 else "Request failed"
                self.notice.set_text(f"{outcome}. {details[:300]}")
            except (OSError, KeyError, ValueError, subprocess.SubprocessError) as err:
                self.notice.set_text(str(err))
            self.refresh()
            return False

        self.pool.submit(subprocess.run, [CLI, *args], capture_output=True, text=True,
                         timeout=15).add_done_callback(lambda f: GLib.idle_add(done, f))

    def audit(self, *_):
        if not self.report:
            return
        window = Gtk.Window(title="Local audit", transient_for=self, default_width=650, default_height=500)
        scroll = Gtk.ScrolledWindow()
        view = Gtk.TextView(editable=False, monospace=True)
        view.get_buffer().set_text(json.dumps(self.report, ensure_ascii=False, indent=2))
        scroll.set_child(view)
        window.set_child(scroll)
        window.present()


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    app = Gtk.Application(application_id="io.github.kinetixia.TungralPanel")
    app.connect("activate", lambda a: (a.get_active_window() or Panel(a)).present())
    app.set_accels_for_action("win.lock", ["<Ctrl><Alt><Shift>p"])
    sys.exit(app.run(sys.argv))
