"""Turn the opt-in macOS input shaper on and off, and read its status.

The shaper (macos/input-shaper) is a separate signed app. On writes its control file and loads a per-user
LaunchAgent; off writes the file, unloads the agent and removes its plist, so nothing runs or starts at login while
it is off. Neither file holds input. The shaper itself also exits when the file says off.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
import time

LABEL = "dev.egress-guard.input-shaper"
APP_NAME = "Egress Input Shaper.app"
CONTROL = "input-shaper.json"
STATUS = "input-shaper-status.json"
HOTKEY = "Control-Option-Command-Period"
STATES = {"shaping", "needs_permission", "pass_through", "off"}


class InputShaper:
    def __init__(self, state: Path, home: Path | None = None, run=subprocess.run, uid: int | None = None):
        self.state = Path(state)
        self.home = Path(home) if home is not None else Path.home()
        self.run = run
        self.uid = os.getuid() if uid is None else uid

    @property
    def binary(self) -> Path:
        return self.state / "input-shaper" / APP_NAME / "Contents/MacOS/egress-input-shaper"

    @property
    def agent(self) -> Path:
        return self.home / "Library/LaunchAgents" / f"{LABEL}.plist"

    def _read(self, name: str) -> dict:
        try:
            with (self.state / name).open("rb") as handle:
                data = handle.read(4097)
            value = json.loads(data) if len(data) <= 4096 else {}
        except (OSError, ValueError):
            return {}
        return value if isinstance(value, dict) else {}

    def _write(self, name: str, value: dict) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=f".{name}.", dir=self.state)
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(json.dumps(value, sort_keys=True) + "\n")
            os.replace(temporary, self.state / name)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def status(self) -> dict:
        installed = self.binary.is_file()
        enabled = self._read(CONTROL).get("enabled") is True
        report = self._read(STATUS)
        state = report.get("state") if report.get("state") in STATES else None
        detail = report.get("detail") if isinstance(report.get("detail"), str) else ""
        if not installed:
            state, detail = "not_installed", "Build and install it with macos/input-shaper/build.sh --install."
        elif not enabled:
            state = "off"
            detail = detail if report.get("state") == "off" and detail else "Input shaping is off."
        elif state in (None, "off"):
            state, detail = "starting", "Starting the input shaper."
        return {"installed": installed, "enabled": enabled, "state": state, "detail": detail[:300], "hotkey": HOTKEY,
                "can_enable": installed and not enabled, "can_disable": enabled}

    def set_enabled(self, enabled: bool) -> dict:
        if enabled and not self.binary.is_file():
            raise ValueError("Install the input shaper first: macos/input-shaper/build.sh --install.")
        self._write(CONTROL, {"enabled": enabled, "changed": time.time(), "by": "control-center"})
        domain = f"gui/{self.uid}"
        if enabled:
            self.agent.parent.mkdir(parents=True, exist_ok=True)
            plist = {
                "Label": LABEL,
                "ProgramArguments": [str(self.binary), "run", "--state", str(self.state)],
                "RunAtLoad": True,
                "KeepAlive": {"SuccessfulExit": False},
                "ProcessType": "Interactive",
                "ThrottleInterval": 10,
                "StandardOutPath": "/dev/null",
                "StandardErrorPath": "/dev/null",
            }
            fd, temporary = tempfile.mkstemp(prefix=".input-shaper.", dir=self.agent.parent)
            try:
                with os.fdopen(fd, "wb") as handle:
                    plistlib.dump(plist, handle)
                os.chmod(temporary, 0o644)
                os.replace(temporary, self.agent)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
            self.run(["launchctl", "bootout", f"{domain}/{LABEL}"], capture_output=True, check=False)
            loaded = self.run(["launchctl", "bootstrap", domain, str(self.agent)], capture_output=True, check=False)
            if loaded.returncode != 0:
                # Leave the switch off, or status would read "starting" for good with no way to retry.
                self._write(CONTROL, {"enabled": False, "changed": time.time(), "by": "control-center"})
                self.agent.unlink(missing_ok=True)
                raise ValueError("macOS did not start the input shaper. Check that the app is installed.")
            return {"message": "Input shaping is on. The first time, allow Egress Input Shaper in System Settings → "
                               "Privacy & Security → Accessibility. " + HOTKEY + " turns it off."}
        self.run(["launchctl", "bootout", f"{domain}/{LABEL}"], capture_output=True, check=False)
        try:
            self.agent.unlink()
        except FileNotFoundError:
            pass
        return {"message": "Input shaping is off. Chrome gets your input unchanged."}
