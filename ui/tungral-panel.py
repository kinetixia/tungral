#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""Local GTK4 panel. Run D-Bus queries and commands outside the UI thread."""
from concurrent.futures import ThreadPoolExecutor
import json
import resource
from pathlib import Path
import subprocess
import sys
import threading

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
    "gps": ("GPS", "find-location-symbolic"),
}
# The daemon samples every 3 seconds. An older report is no longer the present state.
STALE = 15
# tungral status exits with this when a check could not be made. Its report still stands.
INCOMPLETE = 3


def cli_report():
    result = subprocess.run([CLI, "status", "--json"], capture_output=True, timeout=10)
    if result.returncode not in (0, INCOMPLETE):
        raise subprocess.CalledProcessError(result.returncode, result.args, result.stdout, result.stderr)
    return {**json.loads(result.stdout), "source": "cli"}


def status():
    try:
        conn = Gio.bus_get_sync(Gio.BusType.SYSTEM)
        response = conn.call_sync(
            BUS, "/io/github/kinetixia/Tungral1", BUS, "Status", None,
            GLib.VariantType.new("(s)"), Gio.DBusCallFlags.NONE, 1500, None,
        )
        report = {**json.loads(response.unpack()[0]), "source": "daemon"}
    except GLib.Error:
        report = cli_report()

    try:
        report["workload"] = json.loads(subprocess.check_output(
            [CLI, "grid", "decoy", "status", "--json"], timeout=1, stderr=subprocess.DEVNULL
        ))
    except (OSError, ValueError, subprocess.SubprocessError):
        report["workload"] = {"state": "unavailable", "energy_measured": False}
    return report


def sample_age(report):
    """Seconds since the report was taken, None when that cannot be told."""
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
        return max(0, int(uptime - report["sample_boot_seconds"]))
    except (OSError, KeyError, TypeError, ValueError, IndexError):
        return None


def known(report, read):
    """The value read from the report, or that it is unknown and why."""
    try:
        return read(report)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        return f"Unknown: {report.get('error') or 'not reported'}"


def lsm_mode(report):
    """The pinned state needs root, so the daemon's report only has the loader's sample."""
    mode, age = report["lsm_mode"], report["lsm_sample_age_seconds"]
    if mode is None:
        text = "Unknown: no sample of the loader"
    else:
        text = f"{mode}, sample {age} s old" + (", stale" if age > STALE else "")
    pins = report.get("lsm_pins")
    text = f"{text}\npinned: {pins.splitlines()[0]}" if pins else text
    state = report.get("lsm_state")
    if state == "degraded":
        return "\n".join(["Degraded: not enforced", *(report.get("lsm_issues") or [])])
    return f"Monitor mode: nothing is denied\n{text}" if state == "monitor" else text


def lsm_denials(report):
    sample = report["lsm"]
    if sample is None:
        return "Unknown: no current sample of the loader"
    return f"BPF load {sample['denied_bpf_load']}  ·  ptrace attach {sample['denied_ptrace_attach']}"


def problems(report):
    """Every check that the report says could not be made."""
    found = [f"report: {report['error']}"] if report.get("error") else []
    found += [f"{e.get('check')}: {e.get('reason')}" for e in report.get("errors") or []]
    profile = report.get("profile") or {}
    if profile.get("error") and not any(line.startswith("profile: ") for line in found):
        found.append(f"profile: {profile['error']}")
    return found


ROWS = {
    "TPM attestation": lambda r: r["attestation_status"],
    "Interface wg0": lambda r: "Present" if r["wg0"] else "Absent",
    "Wireless monitor": lambda r: monitor(r),
    "BPF LSM": lsm_mode,
    "LSM denials": lsm_denials,
    "Synthetic workload": lambda r: (f"{r['workload']['state']}  ·  "
                                     f"energy_measured={str(r['workload']['energy_measured']).lower()}"),
}


def origin(report):
    age = sample_age(report)
    taken = "of unknown age" if age is None else f"{age} s old"
    if report.get("source") == "daemon":
        return f"Cached report of tungrald, {taken}."
    return f"Read by tungral status, {taken}."


def monitor(report):
    """One line per monitored interface, or the overall state when there is none."""
    lines = []
    for item in report.get("wids") or []:
        line = f"{item['interface']}: {item['state'].replace('_', ' ')}"
        if item["alerts"]:
            line += f"  ·  alerts {item['alerts']}, last {item['last']}"
        if item["reason"]:
            line += f"  ·  {item['reason']}"
        lines.append(line)
    return "\n".join(lines) or report["wids_status"].replace("_", " ")


def radio_text(radio):
    """What is known about one kind of radio, and why something is not."""
    if not radio:
        return "Unknown: not reported"
    text = {"on": "Unblocked", "off": "Blocked", "absent": "No device",
            "no_switch": "Present, no rfkill switch to control it", "unknown": "Unknown"}[radio["state"]]
    if radio["hard_blocked"]:
        text += " by hardware"
    if radio["powered"] is not None:
        text += ", powered" if radio["powered"] else ", not powered"
    if radio["reason"]:
        text += f": {radio['reason']}"
    return text


def described(report):
    """One sentence per claim of the report. A missing confirmation never reads as one."""
    text = ["Lock requested.",
            "Accepted by logind." if report["lock_accepted"] is True else "Not accepted by logind."]
    text.append({True: "Confirmed by the desktop.", False: "Not confirmed by the desktop.",
                 None: "No graphical session to confirm it."}[report["lock_confirmed"]])
    search = report["grid_search"]
    if search == "no_prompt_found":
        text.append("No Grid prompt found.")
    else:
        if search == "incomplete":
            text.append("Not every place could be searched for Grid prompts.")
        text.append(f"Grid prompts confirmed: {len(report['confirmed'])}, "
                    f"unconfirmed: {len(report['unconfirmed'])}.")
    errors = [report.get(key) for key in ("lock_error", "grid_error", "gpg_agent_error")]
    return " ".join(text + [e for e in errors if e] + (report.get("unreached") or []))


class Emergency:
    """The emergency request has its own path: it waits for no other work and outlives the window.
    Presses during a run are answered by one further run."""

    def __init__(self, show):
        self.show = show
        self.guard = threading.Lock()
        self.thread = None
        self.again = False

    def press(self):
        with self.guard:
            if self.thread:
                self.again = True
                return
            started = self.start()
            # Not a daemon: the interpreter waits for it after the window has closed.
            self.thread = threading.Thread(target=self.follow, args=(started,))
            self.thread.start()

    def start(self):
        try:
            # A session of its own, so that ending the panel does not end the request.
            return subprocess.Popen([CLI, "panic", "--wipe"], stdin=subprocess.DEVNULL, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    start_new_session=True)
        except OSError as err:
            return err

    def follow(self, process):
        while True:
            if isinstance(process, OSError):
                self.show(f"Lock request failed to start: {process}")
            else:
                try:
                    out, errors = process.communicate(timeout=15)
                except subprocess.TimeoutExpired:
                    self.show("Lock requested. No report yet.")
                    out, errors = process.communicate()
                try:
                    self.show(described(json.loads(out)))
                except (KeyError, TypeError, ValueError):
                    self.show(f"Lock requested. No readable report. {errors.strip()}")
            with self.guard:
                if not self.again:
                    self.thread = None
                    return
                self.again = False
                process = self.start()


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
        self.emergency = Emergency(lambda text: GLib.idle_add(self.tell_emergency, text))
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
        for name in (*ROWS, "Home directory", "Incomplete checks"):
            row = box()
            key = label(name, "subtle")
            key.set_hexpand(True)
            row.append(key)
            self.rows[name] = label("—", "value")
            row.append(self.rows[name])
            details.append(row)
        for row in self.rows.values():
            row.set_wrap(True)
            row.set_max_width_chars(42)
        self.home_row = self.rows["Home directory"].get_parent()
        self.home_row.set_visible(False)
        self.incomplete_row = self.rows["Incomplete checks"].get_parent()
        self.incomplete_row.set_visible(False)
        root.append(details)
        self.notice = label("Reading local status…", "notice")
        self.notice.set_wrap(True)
        self.notice.set_max_width_chars(62)
        root.append(self.notice)
        # Its own line, which refreshes and radio results do not overwrite.
        self.lock_notice = label("", "notice")
        self.lock_notice.set_wrap(True)
        self.lock_notice.set_max_width_chars(62)
        self.lock_notice.set_visible(False)
        root.append(self.lock_notice)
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
            self.show_report(r)
        except (OSError, KeyError, TypeError, ValueError, AttributeError, subprocess.SubprocessError,
                GLib.Error) as err:
            self.report = None
            self.profile.set_text("No measurement")
            self.score.set_text("—")
            self.checks.set_text("No data")
            self.meter.set_fraction(0)
            for row in self.rows.values():
                row.set_text("Unknown: no report")
            for button in self.radios.values():
                button.set_sensitive(False)
                button.remove_css_class("on")
            self.notice.set_text(str(err)[:160])
        return False

    def show_report(self, r):
        age = sample_age(r)
        old = age is not None and age > STALE
        suffix = f" (stale, {age} s old)" if old else ""
        name = known(r, lambda r: r["profile"]["name"])
        self.profile.set_text("Profile invalid" if name == "invalid" else name)
        score = r.get("score")
        self.score.set_text("—" if score is None else str(score))
        self.meter.set_fraction((score or 0) / 100)
        self.checks.set_text(known(r, lambda r: (
            f"Passed {sum(c['passed'] for c in r['checks'])} of {len(r['checks'])}  ·  "
            f"unknown {sum(c['actual'] is None for c in r['checks'])}")) + suffix)
        for kind, button in self.radios.items():
            radio = (r.get("radios") or {}).get(kind)
            state = (radio or {}).get("state")
            button.set_sensitive(state in ("on", "off") and not self.busy and not old)
            if state == "on":
                button.add_css_class("on")
            else:
                button.remove_css_class("on")
            button.set_tooltip_text(radio_text(radio) + suffix)
        for row, read in ROWS.items():
            self.rows[row].set_text(known(r, read) + suffix)
        if r.get("lsm_state") in ("degraded", "monitor"):
            self.rows["BPF LSM"].add_css_class("warning")
        else:
            self.rows["BPF LSM"].remove_css_class("warning")
        homes = r.get("temporary_homes")
        self.home_row.set_visible(homes != [])
        if homes:
            text = f"{', '.join(homes)} is temporary for this boot. Files saved there disappear."
        else:
            text = "Unknown: not reported" if homes is None else "—"
        self.rows["Home directory"].set_text(text + suffix)
        found = problems(r)
        self.incomplete_row.set_visible(bool(found))
        self.rows["Incomplete checks"].set_text("\n".join(found) + suffix)
        if old:
            self.notice.set_text(f"Stale: this report is {age} s old.")
        elif age is None:
            self.notice.set_text("The age of this report is unknown.")
        elif self.report is None or self.notice.get_text().startswith(("Stale:", "The age")):
            self.notice.set_text("Highlighted radios are unblocked according to rfkill.")
        self.report = r

    def radio(self, _, kind):
        if self.report and not self.busy:
            target = "off" if self.report["radios"][kind]["state"] == "on" else "on"
            self.busy = True
            self.run(["radio", kind, target])

    def lock(self, *_):
        self.tell_emergency("Lock requested.")
        self.emergency.press()

    def tell_emergency(self, text):
        self.lock_notice.set_text(text[:400])
        self.lock_notice.set_visible(True)
        return False

    def run(self, args):
        def done(f):
            self.busy = False
            try:
                result = f.result()
                details = " ".join(line.strip() for line in (result.stdout, result.stderr) if line.strip())
                outcome = "Request accepted" if result.returncode == 0 else "Request failed"
                self.notice.set_text(f"{outcome}. {details[:300]}")
            except (OSError, subprocess.SubprocessError) as err:
                self.notice.set_text(str(err))
            self.refresh()
            return False

        self.pool.submit(subprocess.run, [CLI, *args], capture_output=True, text=True,
                         timeout=15).add_done_callback(lambda f: GLib.idle_add(done, f))

    def audit(self, *_):
        if not self.report:
            return
        window = Gtk.Window(title="Local audit", transient_for=self, default_width=650, default_height=500)
        page = box(True, 8, "audit")
        header = box()
        self.audit_origin = label("", "subtle")
        self.audit_origin.set_wrap(True)
        self.audit_origin.set_hexpand(True)
        header.append(self.audit_origin)
        fresh = Gtk.Button(label="Fresh report")
        fresh.connect("clicked", self.fresh_report)
        header.append(fresh)
        page.append(header)
        scroll = Gtk.ScrolledWindow(vexpand=True)
        self.audit_view = Gtk.TextView(editable=False, monospace=True)
        scroll.set_child(self.audit_view)
        page.append(scroll)
        window.set_child(page)
        self.show_audit(self.report)
        window.present()

    def show_audit(self, report):
        self.audit_origin.set_text(origin(report))
        self.audit_view.get_buffer().set_text(json.dumps(report, ensure_ascii=False, indent=2))

    def fresh_report(self, *_):
        def done(f):
            try:
                self.show_audit(f.result())
            except (OSError, ValueError, TypeError, subprocess.SubprocessError) as err:
                self.audit_origin.set_text(f"No fresh report, the one below is unchanged: {err}"[:300])
            return False

        self.audit_origin.set_text("Reading a fresh report…")
        self.pool.submit(cli_report).add_done_callback(lambda f: GLib.idle_add(done, f))


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    app = Gtk.Application(application_id="io.github.kinetixia.TungralPanel")
    app.connect("activate", lambda a: (a.get_active_window() or Panel(a)).present())
    app.set_accels_for_action("win.lock", ["<Ctrl><Alt><Shift>p"])
    sys.exit(app.run(sys.argv))
