"""Run one default-scheduler one_year on a dedicated 1280 x 800 game window.

Linux, English UI, UI scale 1, standalone private test installation.
Use a private X11 display with XTEST enabled, no desktop or window manager.
Each invocation creates a new profile and keeps all its files in the lab.
"""
import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from patcher import ORIGINAL, RELEASE, V17, V18, V19, V20, install
from . import content
from .snapshots import digest, read_save

IMAGES = {"stock": ORIGINAL, "v9": RELEASE, "v17": V17, "v18": V18, "v19": V19, "v20": V20}
OPTIONS = ("-loadrandomseed", "-nointro", "-nosound", "-debug_mode", "-continuelastsave")
PROFILE = Path("home/.local/share/Paradox Interactive/Stellaris")
CPU_STAT = Path("/sys/fs/cgroup/cpu.stat")
LOGS = ("game", "error", "event_data", "ai")


def capture_logs(profile, run, boundary):
    """Preserve full prefixes privately so every interval can be audited."""
    target = run / boundary
    target.mkdir()
    for name in LOGS:
        shutil.copyfile(profile / "logs" / (name + ".log"), target / (name + ".log"))


def timings(profile):
    logs = (profile / "logs").glob("*.log")
    return [line for log in logs for line in log.read_bytes().splitlines()
            if b"Performance run took" in line]


def wait(process, check, label, *, timeout=300, interval=1):
    end = time.monotonic() + timeout
    while process.poll() is None and time.monotonic() < end:
        if value := check():
            return value
        time.sleep(interval)
    raise RuntimeError(f"Did not observe {label}, process status {process.poll()}")


class Window:
    def __init__(self, process):
        # Keep X11 optional for source-only checks and offline analysis.
        from Xlib import X, display
        self.process = process
        self.display = display.Display()
        self.root = self.display.screen().root
        pid = self.display.intern_atom("_NET_WM_PID")

        def game():
            for child in self.root.query_tree().children:
                if child.get_wm_name() == "Stellaris":
                    owner = child.get_full_property(pid, X.AnyPropertyType)
                    if owner and owner.value[0] == process.pid:
                        return child

        self.window = wait(process, game, "Stellaris X11 window")
        self.window.set_input_focus(X.RevertToParent, X.CurrentTime)
        self.display.sync()
        self.geometry = self.window.get_geometry()
        if (self.geometry.width, self.geometry.height) != (1280, 800):
            raise ValueError("measurement requires 1280 x 800")

    def event(self, kind, detail=0, **coords):
        from Xlib.ext import xtest
        xtest.fake_input(self.display, kind, detail, **coords)
        self.display.sync()

    def move(self, x, y):
        from Xlib import X
        self.event(X.MotionNotify, x=x + self.geometry.x, y=y + self.geometry.y)
        time.sleep(.25)

    def click(self, x, y):
        from Xlib import X
        self.move(x, y)
        self.event(X.ButtonPress, 1)
        time.sleep(.1)
        self.event(X.ButtonRelease, 1)
        time.sleep(2)

    def press(self, key):
        from Xlib import X, XK
        code = self.display.keysym_to_keycode(XK.string_to_keysym(key))
        self.event(X.KeyPress, code)
        time.sleep(.04)
        self.event(X.KeyRelease, code)

    def type_text(self, word):
        from Xlib import X, XK
        shift = self.display.keysym_to_keycode(XK.string_to_keysym("Shift_L"))
        for char in word:
            if char == "_":
                self.event(X.KeyPress, shift)
                self.press("minus")
                self.event(X.KeyRelease, shift)
            else:
                self.press({" ": "space", ".": "period"}.get(char, char))
            time.sleep(.02)
        time.sleep(1)

    def text(self, region, segmentation):
        # Capture only the relevant label, never the shared desktop.
        capture = subprocess.check_output([
            "import", "-window", str(self.window.id), "-crop", region, "+repage", "png:-"])
        gray = subprocess.run([
            "convert", "png:-", "-resize", "400%", "-colorspace", "Gray",
            "-contrast-stretch", "5%x2%", "-negate", "png:-"],
            input=capture, capture_output=True, check=True)
        result = subprocess.run(["tesseract", "stdin", "stdout", "--psm", str(segmentation)],
                                input=gray.stdout, capture_output=True, check=True)
        return result.stdout.decode().strip()

    def load(self, profile, date):
        log = profile / "logs/time.log"

        def version_label():
            return re.search(r"4\.6\.2 \(9281\)", self.text("300x26+351+745", 7))

        version = wait(self.process, version_label, "version and checksum", interval=3)
        self.click(1019, 670)  # Close release notes
        self.click(142, 273)   # Load Game
        time.sleep(2)
        self.click(467, 182)   # Load Latest Save (only input in this profile)
        self.move(840, 584)
        wait(self.process, lambda: b"Recalc cached data" in log.read_bytes(), "save load")

        def ready():
            text = self.text("118x36+1117+0", 6)
            return date in text and "Paused" in text

        wait(self.process, ready, "paused start date", interval=3)
        time.sleep(6)
        return version[0]

    def save(self, profile, name):
        self.press("Escape")
        time.sleep(2)
        self.click(640, 172)
        self.type_text(name)
        self.press("Return")
        path = wait(self.process, lambda: next((profile / "save games").glob(f"*/{name}.sav"), None),
                    name, timeout=45)
        time.sleep(2)
        self.press("Escape")
        time.sleep(2)
        self.move(840, 585)
        return read_save(path)

    def measure(self, profile, run):
        self.press("grave")
        time.sleep(2)
        self.type_text("one_year")
        capture_logs(profile, run, "before")
        # The cgroup deltas bracket command dispatch through log detection.
        # Only the engine's unique performance line measures the year.
        (run / "before.txt").write_bytes(CPU_STAT.read_bytes())
        self.press("Return")
        lines = wait(self.process, lambda: timings(profile), "one_year time", timeout=7200)
        (run / "after.txt").write_bytes(CPU_STAT.read_bytes())
        capture_logs(profile, run, "after")
        line, = lines
        print(line.decode(), flush=True)
        time.sleep(3)
        self.press("grave")
        time.sleep(2)
        self.click(666, 431)  # Run Finished, OK

    def observe_content(self, root, profile):
        packages = content.catalog(root)
        (profile / "ayadlc.txt").write_text(content.script(packages))
        self.press("grave")
        time.sleep(2)
        self.type_text("run ayadlc.txt")
        self.press("Return")
        log = profile / "logs/game.log"
        wait(self.process, lambda: b"AYA_DLC_END" in log.read_bytes(), "DLC diagnostics")
        self.press("grave")
        time.sleep(2)
        return content.parse(log.read_bytes(), (profile / "logs/error.log").read_bytes(), packages)

    def quit(self):
        self.press("Escape")
        time.sleep(2)
        self.click(648, 451)
        self.click(735, 516)
        self.process.wait(timeout=45)
        self.display.close()


def launch(game, version, fixture, run, *, platform=False, diagnose=False):
    source = read_save(fixture / "ayabase.sav")
    install.checked(game, ORIGINAL)
    run.mkdir(mode=0o700, parents=True)
    profile = run / PROFILE
    resume = json.loads((fixture / "continue_game.json").read_bytes())
    title = Path(resume["title"])
    if len(title.parts) != 3 or title.parts[0] != "save games" or title.name != "ayabase" or ".." in title.parts:
        raise ValueError("expected a local ayabase save")
    target = (profile / title).with_suffix(".sav")
    target.parent.mkdir(parents=True)
    shutil.copyfile(fixture / "ayabase.sav", target)
    for filename in ("settings.txt", "continue_game.json"):
        shutil.copyfile(fixture / filename, profile / filename)
    dlc_load = fixture / "dlc_load.json"
    if dlc_load.exists():
        shutil.copyfile(dlc_load, profile / "dlc_load.json")
    else:
        (profile / "dlc_load.json").write_text('{"disabled_dlcs":[],"enabled_mods":[]}')
    home = run / "home"
    (run / "run").mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(home), XDG_RUNTIME_DIR=str(run / "run"),
               XDG_DATA_HOME=str(home / ".local/share"), XDG_CACHE_HOME=str(home / ".cache"),
               XDG_CONFIG_HOME=str(home / ".config"), SDL_AUDIODRIVER="dummy",
               SDL_VIDEODRIVER="x11", LIBGL_ALWAYS_SOFTWARE="1", LP_NUM_THREADS="2",
               LD_LIBRARY_PATH=str(game.parent))
    options = OPTIONS
    if platform:
        # Preserve the existing platform client's home and runtime, but
        # keep this game's profile and local saves inside the trial.
        env["HOME"] = os.environ["HOME"]
        env["XDG_RUNTIME_DIR"] = os.environ["XDG_RUNTIME_DIR"]
        options = (*OPTIONS, f"-userdir={profile}")
    product = Path(__file__).resolve().parents[1] / "build" / version / "stellaris"
    image = nullcontext(game) if version == "stock" else install.stage(
        game.parent, product, IMAGES[version], 0o500)
    with image as path, (run / "run.log").open("wb") as output:
        with subprocess.Popen([path, *options], cwd=game.parent, env=env,
                              stdout=output, stderr=subprocess.STDOUT) as process:
            try:
                (run / "pid").write_text(str(process.pid))
                # SDL can replace its temporary window during initialization.
                # Bind the controller only after the final one is present.
                startup = profile / "logs/time.log"
                wait(process, lambda: startup.exists() and b"Startup real time" in startup.read_bytes(),
                     "application startup")
                window = Window(process)
                version_label = window.load(profile, source.date)
                start = window.save(profile, "ayastart")
                if (start.date, start.tick, start.dlcs, start.galaxy) != (
                        source.date, source.tick, source.dlcs, source.galaxy):
                    raise ValueError("loaded save differs in content, galaxy or time")
                meta = dict(image=install.identity(path)[0], save=source.image, version=version_label,
                            options=OPTIONS, platform=platform,
                            content=json.loads((profile / "dlc_load.json").read_bytes()),
                            settings=digest((fixture / "settings.txt").read_bytes()))
                (run / "inputs.json").write_text(json.dumps(meta, indent=2))
                print("Loaded", version, start.state, flush=True)
                if diagnose:
                    enabled = window.observe_content(game.parent, profile)
                    (run / "enabled.json").write_text(json.dumps(enabled, indent=2))
                    print("Enabled", enabled["host"], enabled["local"], flush=True)
                    window.quit()
                    return
                window.measure(profile, run)
                end = window.save(profile, "ayaend")
                print("Saved", end.date, end.tick, end.state, flush=True)
                window.quit()
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        process.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("game", type=Path)
    parser.add_argument("version", choices=IMAGES)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("run", type=Path)
    parser.add_argument("--platform", action="store_true", help="Use an existing platform client")
    parser.add_argument("--diagnose", action="store_true", help="Probe DLC instead of timing")
    args = parser.parse_args()
    os.environ["OMP_THREAD_LIMIT"] = "1"
    launch(args.game.resolve(), args.version, args.fixture.resolve(), args.run.resolve(),
           platform=args.platform, diagnose=args.diagnose)
