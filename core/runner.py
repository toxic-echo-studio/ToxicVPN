"""Ustrukturyzowany wywolywacz toxicvpn-helper (direct / sudo -n / pkexec + async).
EN: Structured toxicvpn-helper runner (direct / sudo -n / pkexec + async)."""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

from core.constants import CONVENIENT_COMMANDS, HELPER_PATH, PKEXEC_ONLY_COMMANDS


@dataclasses.dataclass
class ExecResult:
    """Surowy wynik wykonania podprocesu.
    EN: Raw subprocess execution result."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


@dataclasses.dataclass
class RunnerResult:
    """Ujednolicony wynik wywolania podkomendy toxicvpn-helper.
    EN: Unified result of a toxicvpn-helper subcommand invocation."""

    ok: bool
    command: str
    data: Optional[dict[str, Any]]
    error_code: Optional[str]
    message: str
    exit_code: int
    transport: str
    cancelled: bool = False


def _error_log_path() -> Path:
    """Sciezka logu ostatnich bledow helpera (XDG cache).
    EN: Path of the last helper errors log (XDG cache)."""
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "toxicvpn" / "last_error.log"


def _log_failure(command: str, args: Sequence[str], result: "RunnerResult") -> None:
    """Dopisuje blad helpera do logu (bez sekretow: tylko komenda, argumenty, kod i komunikat).
    EN: Appends a helper failure to the log (no secrets: only command, args, code and message)."""
    if result.ok or result.cancelled:
        return
    try:
        path = _error_log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size > 256 * 1024:
            path.write_text("", encoding="utf-8")
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        line = (
            f"{stamp} cmd={command} args={list(args)} transport={result.transport} "
            f"exit={result.exit_code} code={result.error_code} msg={result.message}\n"
        )
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass


def _default_exec(argv: list[str], stdin_text: Optional[str] = None) -> ExecResult:
    try:
        proc = subprocess.run(
            argv,
            input=stdin_text,
            capture_output=True,
            text=True,
            shell=False,
            check=False,
        )
        return ExecResult(proc.returncode, proc.stdout, proc.stderr)
    except OSError as exc:
        return ExecResult(127, "", str(exc))


def _try_parse_helper_json(stdout: str) -> Optional[dict[str, Any]]:
    text = stdout.strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return None
    if isinstance(obj, dict) and "ok" in obj and "command" in obj:
        return obj
    return None


class HelperRunner:
    """Bezpieczny klient CLI dla /usr/libexec/toxicvpn-helper.
    EN: Secure CLI client for /usr/libexec/toxicvpn-helper."""

    def __init__(
        self,
        helper_path: str = HELPER_PATH,
        cmd_runner: Callable[[list[str], Optional[str]], ExecResult] = _default_exec,
    ) -> None:
        self.helper_path = helper_path
        self.cmd_runner = cmd_runner

    def _result_from_payload(
        self,
        command: str,
        payload: dict[str, Any],
        exit_code: int,
        transport: str,
    ) -> RunnerResult:
        if payload.get("ok") is True:
            return RunnerResult(
                ok=True,
                command=str(payload.get("command", command)),
                data=payload.get("data"),
                error_code=None,
                message="",
                exit_code=exit_code,
                transport=transport,
                cancelled=False,
            )
        return RunnerResult(
            ok=False,
            command=str(payload.get("command", command)),
            data=None,
            error_code=str(payload.get("error_code", "INTERNAL_ERROR")),
            message=str(payload.get("message", "Blad helpera.")),
            exit_code=exit_code,
            transport=transport,
            cancelled=False,
        )

    def run_helper(
        self,
        command: str,
        args: Sequence[str] = (),
        *,
        stdin_json: Optional[dict[str, Any]] = None,
        try_sudo: bool = True,
        allow_pkexec: bool = True,
    ) -> RunnerResult:
        """Uruchamia podkomende helpera i loguje niepowodzenia.
        EN: Runs a helper subcommand and logs failures."""
        result = self._run_helper_impl(
            command, args, stdin_json=stdin_json, try_sudo=try_sudo, allow_pkexec=allow_pkexec
        )
        _log_failure(command, args, result)
        return result

    def _run_helper_impl(
        self,
        command: str,
        args: Sequence[str] = (),
        *,
        stdin_json: Optional[dict[str, Any]] = None,
        try_sudo: bool = True,
        allow_pkexec: bool = True,
    ) -> RunnerResult:
        """Uruchamia podkomende toxicvpn-helper z poprawnym routingiem transportu.
        EN: Runs a toxicvpn-helper subcommand with proper transport routing."""
        full_args = [self.helper_path, command, *list(args)]
        stdin_text = json.dumps(stdin_json) if stdin_json is not None else None

        # 1. version -> zawsze bez roota (direct)
        if command == "version":
            res = self.cmd_runner(full_args, stdin_text)
            payload = _try_parse_helper_json(res.stdout)
            if payload is not None:
                return self._result_from_payload(command, payload, res.returncode, "direct")
            return RunnerResult(
                ok=False,
                command=command,
                data=None,
                error_code="HELPER_ERROR",
                message=res.stderr.strip() or f"Blad wywolania helpera (exit {res.returncode}).",
                exit_code=res.returncode,
                transport="direct",
            )

        # 2. Podkomendy trybu wygodnego: najpierw sudo -n, potem ewentualny fallback na pkexec
        if command in CONVENIENT_COMMANDS:
            if try_sudo:
                sudo_res = self.cmd_runner(["sudo", "-n", *full_args], stdin_text)
                sudo_payload = _try_parse_helper_json(sudo_res.stdout)
                if sudo_payload is not None:
                    # Helper wykonal sie przez sudo -n (sukces lub kontrolowany blad logiczny)
                    return self._result_from_payload(command, sudo_payload, sudo_res.returncode, "sudo")

            if not allow_pkexec:
                return RunnerResult(
                    ok=False,
                    command=command,
                    data=None,
                    error_code="AUTH_REQUIRED",
                    message="Wymagane uwierzytelnienie administratora (tryb wygodny nieaktywny).",
                    exit_code=1,
                    transport="sudo",
                )

        # 3. PKEXEC_ONLY_COMMANDS lub fallback po nieudanym sudo -n
        if command in PKEXEC_ONLY_COMMANDS and not allow_pkexec:
            return RunnerResult(
                ok=False,
                command=command,
                data=None,
                error_code="AUTH_REQUIRED",
                message="Podkomenda wymaga uwierzytelnienia przez Polkit (pkexec).",
                exit_code=1,
                transport="pkexec",
            )

        pk_res = self.cmd_runner(["pkexec", *full_args], stdin_text)
        pk_payload = _try_parse_helper_json(pk_res.stdout)
        if pk_payload is not None:
            return self._result_from_payload(command, pk_payload, pk_res.returncode, "pkexec")

        if pk_res.returncode in (126, 127):
            return RunnerResult(
                ok=False,
                command=command,
                data=None,
                error_code="AUTH_CANCELLED",
                message="Uwierzytelnienie administratora zostalo anulowane lub odrzucone.",
                exit_code=pk_res.returncode,
                transport="pkexec",
                cancelled=True,
            )

        return RunnerResult(
            ok=False,
            command=command,
            data=None,
            error_code="HELPER_ERROR",
            message=pk_res.stderr.strip() or f"Nieoczekiwany blad pkexec/helper (exit {pk_res.returncode}).",
            exit_code=pk_res.returncode,
            transport="pkexec",
        )

    def run_helper_async(
        self,
        command: str,
        args: Sequence[str] = (),
        *,
        on_done: Callable[[RunnerResult], None],
        dispatch_fn: Optional[Callable[[Callable[[], Any]], Any]] = None,
        stdin_json: Optional[dict[str, Any]] = None,
        try_sudo: bool = True,
        allow_pkexec: bool = True,
    ) -> threading.Thread:
        """Uruchamia wywolanie w watku roboczym i przekazuje wynik przez dispatch_fn (np. GLib.idle_add).
        EN: Runs the call in a worker thread and passes the result via dispatch_fn (e.g., GLib.idle_add)."""

        def _worker() -> None:
            result = self.run_helper(
                command,
                args,
                stdin_json=stdin_json,
                try_sudo=try_sudo,
                allow_pkexec=allow_pkexec,
            )
            if dispatch_fn is not None:
                dispatch_fn(lambda: on_done(result))
            else:
                on_done(result)

        thread = threading.Thread(target=_worker, name=f"toxicvpn-helper-{command}", daemon=True)
        thread.start()
        return thread

    # --------------------------------------------------------------------------
    # Metody fasadowe dla wszystkich podkomend
    # --------------------------------------------------------------------------
    def version(self) -> RunnerResult:
        return self.run_helper("version")

    def status(
        self,
        profile: Optional[str] = None,
        *,
        try_sudo: bool = True,
        allow_pkexec: bool = True,
    ) -> RunnerResult:
        args = [profile] if profile else []
        return self.run_helper("status", args, try_sudo=try_sudo, allow_pkexec=allow_pkexec)

    def up(self, profile: str, *, try_sudo: bool = True, allow_pkexec: bool = True) -> RunnerResult:
        return self.run_helper("up", [profile], try_sudo=try_sudo, allow_pkexec=allow_pkexec)

    def down(self, profile: str, *, try_sudo: bool = True, allow_pkexec: bool = True) -> RunnerResult:
        return self.run_helper("down", [profile], try_sudo=try_sudo, allow_pkexec=allow_pkexec)

    def switch(self, profile: str, *, try_sudo: bool = True, allow_pkexec: bool = True) -> RunnerResult:
        return self.run_helper("switch", [profile], try_sudo=try_sudo, allow_pkexec=allow_pkexec)

    def reapply(self, profile: str, *, try_sudo: bool = True, allow_pkexec: bool = True) -> RunnerResult:
        return self.run_helper("reapply", [profile], try_sudo=try_sudo, allow_pkexec=allow_pkexec)

    def save(self, profile: str, payload: dict[str, Any]) -> RunnerResult:
        return self.run_helper("save", [profile], stdin_json=payload, try_sudo=False, allow_pkexec=True)

    def adopt_scan(self) -> RunnerResult:
        return self.run_helper("adopt", ["scan"], try_sudo=False, allow_pkexec=True)

    def adopt_import(
        self,
        profile: str,
        source_filename: str,
        settings: Optional[dict[str, Any]] = None,
    ) -> RunnerResult:
        payload: dict[str, Any] = {"source_filename": source_filename, "settings": settings}
        return self.run_helper("adopt", ["import", profile], stdin_json=payload, try_sudo=False, allow_pkexec=True)

    def delete(self, profile: str, mode: str = "archive") -> RunnerResult:
        return self.run_helper("delete", [profile, mode], try_sudo=False, allow_pkexec=True)

    def restore(self, profile: str, mode: str, value: Optional[str] = None) -> RunnerResult:
        args = [profile, mode] if value is None else [profile, mode, str(value)]
        return self.run_helper("restore", args, try_sudo=False, allow_pkexec=True)

    def autostart(self, profile: str, enabled: bool) -> RunnerResult:
        return self.run_helper(
            "autostart",
            [profile, "on" if enabled else "off"],
            try_sudo=False,
            allow_pkexec=True,
        )

    def convenient(self, enabled: bool) -> RunnerResult:
        return self.run_helper(
            "convenient",
            ["on" if enabled else "off"],
            try_sudo=False,
            allow_pkexec=True,
        )

    def emergency_reset(self) -> RunnerResult:
        return self.run_helper("emergency-reset", (), try_sudo=False, allow_pkexec=True)
