#!/usr/bin/python3
"""Lokalny panel GTK4. Odczyty D-Bus i polecenia poza wątkiem interfejsu."""
from concurrent.futures import ThreadPoolExecutor
import json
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
        return json.loads(response.unpack()[0])
    except GLib.Error:
        return json.loads(subprocess.check_output([CLI, "status", "--json"], timeout=4))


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
        self.profile = label("Odczyt…", "profile")
        header.append(self.profile)
        root.append(header)

        summary = box(True, 8, "card")
        scoreline = box()
        self.score = label("—", "score")
        scoreline.append(self.score)
        scoreline.append(label("/ 100    OpSec Score", "subtle"))
        summary.append(scoreline)
        self.meter = Gtk.ProgressBar()
        summary.append(self.meter)
        self.checks = label("Oczekiwanie na audyt", "subtle")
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
        for name in ("Atestacja TPM", "Interfejs wg0", "Alerty WIDS", "Otwarcia plików LSM"):
            row = box()
            key = label(name, "subtle")
            key.set_hexpand(True)
            row.append(key)
            self.rows[name] = label("—", "value")
            row.append(self.rows[name])
            details.append(row)
        root.append(details)
        self.notice = label("Odczyt stanu lokalnego…", "notice")
        self.notice.set_wrap(True)
        self.notice.set_max_width_chars(62)
        root.append(self.notice)
        actions = box()
        for name, action in [("Odśwież", self.refresh), ("Raport", self.audit), ("Zablokuj sesje", self.lock)]:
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
            self.checks.set_text(f"Spełnione {passed} z {len(r['checks'])}  ·  brak danych dla {unknown}")
            for kind, button in self.radios.items():
                state = r["radios"].get(kind)
                button.set_sensitive(state is not None and not self.busy)
                if state:
                    button.add_css_class("on")
                else:
                    button.remove_css_class("on")
                button.set_tooltip_text({True: "Odblokowane", False: "Zablokowane", None: "Brak danych"}[state])
            self.rows["Atestacja TPM"].set_text("Zgodna" if r["attestation"] is True else "Brak potwierdzenia")
            self.rows["Interfejs wg0"].set_text("Obecny" if r["wg0"] else "Brak")
            wids = r["wids"]
            info = "Brak pomiaru" if wids is None else str(wids["alerts"])
            if wids and wids["last"]:
                info += "  ·  " + wids["last"]
            self.rows["Alerty WIDS"].set_text(info)
            self.rows["Otwarcia plików LSM"].set_text(str((r["lsm"] or {}).get("file", "Brak pomiaru")))
            if self.report is None:
                self.notice.set_text("Stan radia według rfkill. Kolor oznacza odblokowany nadajnik.")
            self.report = r
        except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError, GLib.Error) as err:
            self.report = None
            self.profile.set_text("Brak pomiaru")
            self.score.set_text("—")
            self.checks.set_text("Brak danych")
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
        self.run(["panic"])

    def run(self, args):
        def done(f):
            if args[0] == "radio":
                self.busy = False
            try:
                result = f.result()
                self.notice.set_text("Wysłano żądanie." if result.returncode == 0 else
                                     result.stderr.strip()[:160] or "Odmowa systemu")
            except (OSError, subprocess.SubprocessError) as err:
                self.notice.set_text(str(err))
            self.refresh()
            return False

        self.pool.submit(subprocess.run, [CLI, *args], capture_output=True, text=True,
                         timeout=15).add_done_callback(lambda f: GLib.idle_add(done, f))

    def audit(self, *_):
        if not self.report:
            return
        window = Gtk.Window(title="Audyt lokalny", transient_for=self, default_width=650, default_height=500)
        scroll = Gtk.ScrolledWindow()
        view = Gtk.TextView(editable=False, monospace=True)
        view.get_buffer().set_text(json.dumps(self.report, ensure_ascii=False, indent=2))
        scroll.set_child(view)
        window.set_child(scroll)
        window.present()


if __name__ == "__main__":
    app = Gtk.Application(application_id="io.github.kinetixia.TungralPanel")
    app.connect("activate", lambda a: (a.get_active_window() or Panel(a)).present())
    app.set_accels_for_action("win.lock", ["<Ctrl><Alt><Shift>p"])
    sys.exit(app.run(sys.argv))
