"""`shell.exec` — command execution inside the workspace jail (plan §14).

Deliberately built last of the MVP tools: it is only safe because
`PermissionGuard` (mode ceiling + destructive-command policy) and `Workspace`
(cwd jail) already exist and are tested. It is invisible below `--mode agent`.

Design choices that are security decisions, not style:

* **argv lists, never `shell=True`.** The shell-string path (when the user opts
  into it) runs an explicit ``/bin/sh -c`` argv, so there is exactly one place in
  the codebase where a string becomes a command, and it is auditable.
* **Environment is built from an allowlist**, not filtered from `os.environ`.
  A denylist misses the next credential variable someone invents.
* **New session / process group**, so a cancel or timeout can terminate the
  group we created. Detached descendants are not contained by process groups.
* **Nonblocking pipe ownership** stays in the spawning thread, so neither a
  stalled pipe nor an exceptional capture setup can leak agent reader threads.
* **No PTY.** A pty would add an escape-sequence channel and Windows complexity
  for no MVP benefit; interactive commands are refused instead.
"""

from __future__ import annotations

import logging
import os
import selectors
import shlex
import signal
import subprocess
import time
from pathlib import Path

from pydantic import BaseModel, Field, model_validator

from gemma_cyber.agent.errors import CommandTimeout, PermissionDenied, ToolError, UserCancelled
from gemma_cyber.agent.permissions import (
    INTERACTIVE_COMMANDS,
    REPL_COMMANDS,
    dangerous_command_rule,
)
from gemma_cyber.agent.tools.base import Tool, ToolContext
from gemma_cyber.agent.types import SideEffect, ToolResult

__all__ = ["ShellArgs", "ShellExecTool", "build_child_env"]

log = logging.getLogger(__name__)

#: The only variables a child process inherits. Everything else is dropped,
#: including anything added to the parent environment in the future.
ENV_ALLOWLIST = frozenset(
    {"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TZ", "TMPDIR",
     "TEMP", "TMP", "VIRTUAL_ENV", "PWD", "COLUMNS", "LINES", "SYSTEMROOT",
     "COMSPEC", "PATHEXT"}
)

#: Prefixes/suffixes that must never reach a child even if something widens the
#: allowlist later. Defence in depth over the allowlist above.
ENV_DENY_SUBSTRINGS = (
    "AWS_", "SSH_", "GPG_", "GNUPG", "AZURE_", "GOOGLE_", "GCP_", "DOCKER_",
    "KUBE", "NPM_TOKEN", "API_KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD",
    "PASSWD", "CREDENTIAL", "SESSION_KEY", "PRIVATE_KEY",
)

_MAX_ARGV = 64
_MAX_COMMAND_CHARS = 4000
#: Bound both the TERM grace period and direct-child reaping. Pipe ownership
#: is synchronous and nonblocking on supported POSIX hosts.
_GROUP_TERM_GRACE_S = 0.25
_REAP_GRACE_S = 0.5
_POLL_S = 0.1
_READ_CHUNK = 65_536

def _stream_char_budget(ctx: ToolContext) -> int:
    """Characters of each stream shown to the model (see `_format`)."""
    return max(1024, ctx.max_output_bytes // 2)


def _capture_limit_bytes(ctx: ToolContext) -> int:
    """Bytes kept per stream: enough for the char budget even if all 4-byte UTF-8."""
    return 4 * _stream_char_budget(ctx)


class _Capture:
    """What one pipe produced: the first capped bytes, and how many there were."""

    __slots__ = ("data", "total")

    def __init__(self) -> None:
        self.data = bytearray()
        self.total = 0

    def append(self, chunk: bytes, limit: int) -> None:
        self.total += len(chunk)
        room = limit - len(self.data)
        if room > 0:
            self.data.extend(chunk[:room])

    @property
    def truncated(self) -> bool:
        return self.total > len(self.data)


def _decode(data: bytes | bytearray) -> str:
    """Bytes -> text with the same newline handling `text=True` used to give."""
    return data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def build_child_env(parent: dict[str, str] | None = None, *, workspace_root: Path | None = None
                    ) -> dict[str, str]:
    """Construct the child environment from scratch (plan §14).

    Built by allowlist *and* re-checked against the denylist, so a future edit
    that adds a broad entry cannot silently start leaking credentials.
    """
    source = dict(os.environ if parent is None else parent)
    child: dict[str, str] = {}
    for key, value in source.items():
        if key in ENV_ALLOWLIST or key.startswith("LC_"):
            if any(marker in key.upper() for marker in ENV_DENY_SUBSTRINGS):
                continue
            child[key] = value
    child.setdefault("PATH", os.defpath)
    if workspace_root is not None:
        child["PWD"] = str(workspace_root)
    # Reduce the amount of escape-sequence output we have to strip afterwards.
    # The sanitiser still runs; this just lowers the noise.
    child["NO_COLOR"] = "1"
    child["CLICOLOR"] = "0"
    child["GEMMA4_AGENT"] = "1"
    return child


class ShellArgs(BaseModel):
    """Exactly one of ``argv`` or ``command``; ``argv`` is strongly preferred."""

    argv: list[str] | None = Field(
        default=None,
        description="Command and arguments as a list, e.g. [\"pytest\", \"-q\"]. Preferred.",
    )
    command: str | None = Field(
        default=None,
        description="A shell command string. Only use when you need a pipe or "
                    "redirect; prefer argv otherwise.",
    )
    cwd: str | None = Field(
        default=None, description="Working directory, relative to the workspace root."
    )
    timeout_s: float | None = Field(default=None, gt=0, le=600)

    @model_validator(mode="after")
    def _exactly_one(self) -> ShellArgs:
        if bool(self.argv) == bool(self.command):
            raise ValueError("provide exactly one of argv or command")
        if self.argv is not None and len(self.argv) > _MAX_ARGV:
            raise ValueError(f"argv has more than {_MAX_ARGV} elements")
        if self.argv is not None and not all(isinstance(a, str) and a for a in self.argv):
            raise ValueError("argv entries must be non-empty strings")
        if self.command is not None and len(self.command) > _MAX_COMMAND_CHARS:
            raise ValueError(f"command is longer than {_MAX_COMMAND_CHARS} characters")
        return self

    @property
    def raw_command(self) -> str:
        """The single string the destructive-command policy is evaluated against."""
        if self.command is not None:
            return self.command
        return shlex.join(self.argv or [])

    @property
    def uses_shell_string(self) -> bool:
        return self.command is not None


class ShellExecTool(Tool):
    name = "shell.exec"
    description = (
        "Run a command inside the workspace. Requires agent mode and, unless "
        "allowlisted, explicit approval. Not a terminal: no interactive programs, "
        "no input, output is captured and capped."
    )
    input_model = ShellArgs
    side_effect = SideEffect.PROCESS
    timeout_s = 60.0
    requires_confirm = True
    mutating = True
    path_fields = ("cwd",)
    command_field = "raw_command"

    def run(self, args: BaseModel, ctx: ToolContext) -> ToolResult:
        assert isinstance(args, ShellArgs)

        # The guard already applied this policy. Re-checking here means a future
        # caller that forgets the guard still cannot run `rm -rf /`.
        if rule := dangerous_command_rule(args.raw_command):
            raise PermissionDenied(f"command refused by policy [{rule}]")

        if args.uses_shell_string and not ctx.extra.get("allow_shell_string", True):
            raise PermissionDenied(
                "shell-string commands are disabled in noninteractive mode. "
                "Pass an argv list instead."
            )

        argv = self._build_argv(args)
        self._reject_interactive(args)

        cwd = ctx.workspace.resolve_in_jail(args.cwd) if args.cwd else ctx.workspace.root
        if not cwd.is_dir():
            raise ToolError(f"cwd is not a directory: {args.cwd}")

        timeout = min(args.timeout_s or ctx.shell_timeout_s, ctx.shell_timeout_s)
        env = build_child_env(workspace_root=ctx.workspace.root)

        return self._spawn(argv, cwd=cwd, env=env, timeout=timeout, ctx=ctx, args=args)

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _build_argv(args: ShellArgs) -> list[str]:
        if args.argv:
            return list(args.argv)
        # The one place a string becomes a command. Explicit `/bin/sh -c` rather
        # than `shell=True`: same semantics, one obvious audit point.
        shell = "/bin/sh" if os.name != "nt" else os.environ.get("COMSPEC", "cmd.exe")
        flag = "-c" if os.name != "nt" else "/c"
        return [shell, flag, args.command or ""]

    @staticmethod
    def _reject_interactive(args: ShellArgs) -> None:
        """Refuse what cannot work without a terminal (plan §14).

        Split deliberately: pagers and editors are always refused, but an
        interpreter is only interactive when it was given nothing to run —
        `python -c "..."` is a normal batch command an agent should be able to
        use, while a bare `python` would block forever on a closed stdin.
        """
        if args.argv:
            tokens = list(args.argv)
        else:
            try:
                tokens = shlex.split(args.command or "")
            except ValueError:
                return
        program = Path(tokens[0]).name.lower() if tokens else ""
        rest = tokens[1:]
        if program in REPL_COMMANDS and (not rest or "-i" in rest):
            raise ToolError(
                f"{program!r} with no program to run would wait for interactive input. "
                f"Give it something to execute (for example `{program} -c ...`)."
            )
        if program in INTERACTIVE_COMMANDS:
            raise ToolError(
                f"{program!r} needs an interactive terminal, which this tool does not "
                "provide. Use a non-interactive equivalent (for example `git log -n 20 "
                "--no-pager` instead of a pager)."
            )
        if program == "ssh" and "BatchMode=yes" not in (args.raw_command or ""):
            raise ToolError("ssh is refused unless it is non-interactive (BatchMode=yes)")

    def _spawn(
        self, argv: list[str], *, cwd: Path, env: dict[str, str], timeout: float,
        ctx: ToolContext, args: ShellArgs,
    ) -> ToolResult:
        if os.name != "posix":
            # Windows job-object/tree containment and pipe polling are not yet
            # supported. Do not start a command we cannot safely supervise.
            raise ToolError("shell.exec requires supported POSIX process supervision")
        if ctx.cancel.is_cancelled():
            raise UserCancelled("command cancelled")

        started = time.monotonic()
        try:
            process = subprocess.Popen(  # noqa: S603 - argv list, never shell=True
                argv, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True, bufsize=0,
            )
        except FileNotFoundError as exc:
            raise ToolError(f"command not found: {argv[0]}") from exc
        except PermissionError as exc:
            raise ToolError(f"not executable: {argv[0]}") from exc
        except OSError as exc:
            raise ToolError(f"could not start command: {exc.strerror}") from exc

        out, err = _Capture(), _Capture()
        limit = _capture_limit_bytes(ctx)
        deadline = started + timeout
        finished = False
        try:
            assert process.stdout is not None and process.stderr is not None
            # This thread owns both pipes, and os.read never blocks. Even a
            # surviving detached writer cannot retain our file descriptors or
            # leave a daemon thread behind after an aborted call.
            with selectors.DefaultSelector() as selector:
                for stream, capture in ((process.stdout, out), (process.stderr, err)):
                    fd = stream.fileno()
                    os.set_blocking(fd, False)
                    selector.register(fd, selectors.EVENT_READ, capture)

                while True:
                    if ctx.cancel.is_cancelled():
                        raise UserCancelled("command cancelled")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise CommandTimeout(f"command exceeded {timeout:.0f}s")
                    wait = min(_POLL_S, remaining)
                    if not selector.get_map():
                        # Both streams hit EOF. Wait for the direct child with
                        # a short bound so cancellation stays responsive.
                        try:
                            process.wait(timeout=wait)
                        except subprocess.TimeoutExpired:
                            continue
                        finished = True
                        break
                    for key, _ in selector.select(timeout=wait):
                        try:
                            chunk = os.read(key.fd, _READ_CHUNK)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            selector.unregister(key.fd)
                        else:
                            key.data.append(chunk, limit)
        except OSError as exc:
            raise ToolError("command output capture failed") from exc
        finally:
            try:
                if not finished:
                    self._terminate(process)
            finally:
                # No concurrent buffered reader holds a stream lock.
                for owned_pipe in (process.stdout, process.stderr):
                    if owned_pipe is not None:
                        owned_pipe.close()

        duration_ms = int((time.monotonic() - started) * 1000)
        return self._format(process.returncode, out, err, args, ctx, duration_ms)

    @staticmethod
    def _terminate(process: subprocess.Popen[bytes]) -> None:
        """Signal only the group created at spawn, then reap the direct child."""
        if process.returncode is not None:
            # An already reaped leader's group identity is no longer assured.
            return
        # start_new_session made the child PID our group ID. Do not query the
        # leader's current PGID or poll/reap it between TERM and KILL: it may
        # already have exited while ordinary descendants are still alive.
        try:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            else:
                try:
                    time.sleep(_GROUP_TERM_GRACE_S)
                finally:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        except OSError:
            # Group signalling failed. At least attempt direct-child cleanup.
            try:
                process.kill()
            except OSError:
                log.warning("direct command termination failed")
        finally:
            try:
                process.wait(timeout=_REAP_GRACE_S)
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                    process.wait(timeout=_REAP_GRACE_S)
                except (OSError, subprocess.TimeoutExpired):
                    log.warning("command leader could not be reaped after termination")

    def _format(
        self, code: int | None, out: _Capture, err: _Capture, args: ShellArgs,
        ctx: ToolContext, duration_ms: int,
    ) -> ToolResult:
        """Streams stay labelled; the pipeline strips escapes and caps the total."""
        half = _stream_char_budget(ctx)
        parts = [f"$ {args.raw_command}", f"exit code: {code}"]
        for label, capture in (("stdout", out), ("stderr", err)):
            text = _decode(capture.data)
            if not text.strip():
                continue
            section = f"--- {label} ---\n" + text[:half]
            if capture.truncated or len(text) > half:
                section += (
                    f"\n... [{label} truncated: {capture.total} bytes produced, "
                    "only the start is shown]"
                )
            parts.append(section)
        if len(parts) == 2:
            parts.append("(no output)")

        result = ToolResult(
            call_id="", name=self.name, ok=True, content="\n".join(parts),
            duration_ms=duration_ms,
        )
        result.metadata = {
            "exit_code": code,
            "command": args.raw_command,
            "stdout_bytes": out.total,
            "stderr_bytes": err.total,
            "output_truncated": out.truncated or err.truncated,
        }
        return result
