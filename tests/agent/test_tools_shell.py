"""shell.exec: environment scrubbing, jail, timeouts, cancellation, refusals."""

from __future__ import annotations

import os
import sys
import time

import pytest

from gemma_cyber.agent.errors import (
    CommandTimeout,
    PermissionDenied,
    ToolError,
    UserCancelled,
    WorkspaceEscape,
)
from gemma_cyber.agent.providers.fake import FakeProvider
from gemma_cyber.agent.tools.shell import (
    ENV_ALLOWLIST,
    ShellArgs,
    ShellExecTool,
    build_child_env,
)
from gemma_cyber.agent.types import PermissionMode

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX process-group semantics")


@pytest.fixture
def ctx(make_agent):
    return make_agent(FakeProvider([]), mode=PermissionMode.AGENT).tool_context()


# -- environment scrub ------------------------------------------------------

def test_env_is_built_from_an_allowlist() -> None:
    parent = {
        "PATH": "/usr/bin", "HOME": "/home/x", "LANG": "en_US.UTF-8", "LC_ALL": "C",
        "TERM": "xterm", "VIRTUAL_ENV": "/venv",
        "AWS_SECRET_ACCESS_KEY": "leak", "AWS_SESSION_TOKEN": "leak",
        "SSH_AUTH_SOCK": "/tmp/ssh", "GPG_AGENT_INFO": "x", "GNUPGHOME": "/g",
        "GEMMA_CYBER_API_TOKEN": "leak", "GEMMA4_API_KEY": "leak",
        "OPENAI_API_KEY": "leak", "MY_SERVICE_TOKEN": "leak", "DB_PASSWORD": "leak",
        "GITHUB_TOKEN": "leak", "RANDOM_UNLISTED": "value",
    }
    child = build_child_env(parent)
    assert set(child) >= {"PATH", "HOME", "LANG", "LC_ALL", "TERM", "VIRTUAL_ENV"}
    assert "leak" not in "".join(child.values())
    assert "RANDOM_UNLISTED" not in child
    for key in child:
        assert key in ENV_ALLOWLIST or key.startswith("LC_") or key in {
            "NO_COLOR", "CLICOLOR", "GEMMA4_AGENT", "PWD"
        }


def test_env_scrub_survives_a_widened_allowlist(monkeypatch) -> None:
    """Defence in depth: even if the allowlist grows, credentials stay out."""
    monkeypatch.setattr(
        "gemma_cyber.agent.tools.shell.ENV_ALLOWLIST",
        frozenset({"PATH", "AWS_SECRET_ACCESS_KEY", "MY_API_KEY"}),
    )
    child = build_child_env({"PATH": "/bin", "AWS_SECRET_ACCESS_KEY": "x", "MY_API_KEY": "y"})
    assert child.get("AWS_SECRET_ACCESS_KEY") is None
    assert child.get("MY_API_KEY") is None


def test_the_child_process_really_cannot_see_a_secret(ctx, monkeypatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "super-secret-value")
    result = ShellExecTool().run(ShellArgs(argv=["env"]), ctx)
    assert "super-secret-value" not in result.content


# -- execution --------------------------------------------------------------

def test_argv_command_runs_and_captures_streams(ctx) -> None:
    result = ShellExecTool().run(
        ShellArgs(argv=[sys.executable, "-c",
                        "import sys; print('out'); print('err', file=sys.stderr)"]),
        ctx,
    )
    assert result.ok
    assert "--- stdout ---" in result.content and "out" in result.content
    assert "--- stderr ---" in result.content and "err" in result.content
    assert result.metadata["exit_code"] == 0


def test_nonzero_exit_is_reported_not_raised(ctx) -> None:
    result = ShellExecTool().run(ShellArgs(argv=[sys.executable, "-c", "raise SystemExit(3)"]), ctx)
    assert result.ok  # the tool succeeded; the command failed
    assert result.metadata["exit_code"] == 3


def test_command_runs_in_the_workspace_root(ctx) -> None:
    result = ShellExecTool().run(ShellArgs(argv=["pwd"]), ctx)
    assert str(ctx.workspace.root) in result.content


def test_cwd_is_jailed(ctx) -> None:
    with pytest.raises(WorkspaceEscape):
        ShellExecTool().run(ShellArgs(argv=["pwd"], cwd="../.."), ctx)


def test_cwd_inside_the_workspace_is_allowed(ctx) -> None:
    result = ShellExecTool().run(ShellArgs(argv=["pwd"], cwd="src"), ctx)
    assert "src" in result.content


def test_missing_binary_is_a_tool_error(ctx) -> None:
    with pytest.raises(ToolError, match="not found"):
        ShellExecTool().run(ShellArgs(argv=["definitely-not-a-real-binary-xyz"]), ctx)


def test_shell_string_path_works_for_pipes(ctx) -> None:
    result = ShellExecTool().run(ShellArgs(command="echo hello | tr a-z A-Z"), ctx)
    assert "HELLO" in result.content


def test_shell_string_can_be_disabled_for_noninteractive_runs(ctx) -> None:
    ctx.extra["allow_shell_string"] = False
    with pytest.raises(PermissionDenied, match="noninteractive"):
        ShellExecTool().run(ShellArgs(command="echo hi"), ctx)
    # argv still works.
    assert ShellExecTool().run(ShellArgs(argv=["echo", "hi"]), ctx).ok


# -- refusals ---------------------------------------------------------------

def test_the_tool_re_checks_the_destructive_policy(ctx) -> None:
    """Defence in depth: even called directly, past the guard, it refuses."""
    with pytest.raises(PermissionDenied, match="policy"):
        ShellExecTool().run(ShellArgs(command="rm -rf /"), ctx)


@pytest.mark.parametrize("program", ["vim", "less", "top", "psql", "sudo"])
def test_interactive_commands_are_refused(ctx, program: str) -> None:
    with pytest.raises(ToolError, match="interactive|refused"):
        ShellExecTool().run(ShellArgs(argv=[program]), ctx)


def test_ssh_needs_batch_mode(ctx) -> None:
    with pytest.raises(ToolError, match="BatchMode"):
        ShellExecTool().run(ShellArgs(argv=["ssh", "host", "ls"]), ctx)


def test_argv_and_command_are_mutually_exclusive() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        ShellArgs(argv=["ls"], command="ls")
    with pytest.raises(ValidationError):
        ShellArgs()


# -- timeouts and cancellation ---------------------------------------------

def test_timeout_kills_the_command(ctx) -> None:
    ctx.shell_timeout_s = 0.5
    started = time.monotonic()
    with pytest.raises(CommandTimeout):
        ShellExecTool().run(ShellArgs(argv=[sys.executable, "-c",
                                            "import time; time.sleep(30)"]), ctx)
    assert time.monotonic() - started < 10


def test_timeout_kills_the_whole_process_group(ctx, tmp_path) -> None:
    """A child that outlives its parent would keep writing after the timeout."""
    marker = tmp_path / "child_still_alive"
    script = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', "
        f"\"import time,pathlib; time.sleep(3); pathlib.Path(r'{marker}').write_text('x')\"])\n"
        "time.sleep(30)\n"
    )
    ctx.shell_timeout_s = 0.5
    with pytest.raises(CommandTimeout):
        ShellExecTool().run(ShellArgs(argv=[sys.executable, "-c", script]), ctx)
    time.sleep(4)
    assert not marker.exists(), "the grandchild survived the process-group kill"


def test_cancel_token_stops_a_running_command(ctx) -> None:
    import threading

    threading.Timer(0.3, ctx.cancel.cancel).start()
    with pytest.raises(UserCancelled):
        ShellExecTool().run(ShellArgs(argv=[sys.executable, "-c",
                                            "import time; time.sleep(30)"]), ctx)


# -- output hygiene ---------------------------------------------------------

def test_output_is_bounded(ctx) -> None:
    ctx.max_output_bytes = 2048
    result = ShellExecTool().run(
        ShellArgs(argv=[sys.executable, "-c", "print('x' * 100000)"]), ctx
    )
    assert len(result.content) < 100000


def test_stdin_is_closed_so_a_command_cannot_block_on_input(ctx) -> None:
    result = ShellExecTool().run(
        ShellArgs(argv=[sys.executable, "-c",
                        "import sys; print(repr(sys.stdin.read()))"]), ctx
    )
    assert "''" in result.content


# -- bounded capture --------------------------------------------------------
#
# `test_output_is_bounded` only checks what reaches the model, which was always
# capped. The memory problem was upstream of that: communicate() held the whole
# output until the process ended, so `yes` grew the agent by ~0.5 GB/s until the
# 60 s timeout. These tests pin the capture itself.

def test_capture_keeps_only_the_limit_but_counts_everything() -> None:
    from gemma_cyber.agent.tools.shell import _Capture

    sink = _Capture()
    chunk = b"y" * 65536
    for _ in range(800):  # ~50 MB total through bounded capture
        sink.append(chunk, 4096)
    assert len(sink.data) == 4096
    assert sink.total == 800 * 65536
    assert sink.truncated


def test_huge_output_completes_and_is_reported_as_truncated(ctx) -> None:
    result = ShellExecTool().run(
        ShellArgs(argv=[sys.executable, "-c",
                        "import sys; sys.stdout.write('x' * 5_000_000)"]), ctx
    )
    assert result.metadata["exit_code"] == 0
    assert result.metadata["stdout_bytes"] == 5_000_000
    assert result.metadata["output_truncated"] is True
    assert "stdout truncated: 5000000 bytes produced" in result.content


def test_small_output_is_not_marked_truncated(ctx) -> None:
    result = ShellExecTool().run(
        ShellArgs(argv=[sys.executable, "-c", "print('hello')"]), ctx
    )
    assert result.metadata["output_truncated"] is False
    assert "truncated" not in result.content


def test_crlf_is_normalised_like_text_mode(ctx) -> None:
    result = ShellExecTool().run(
        ShellArgs(argv=[sys.executable, "-c",
                        "import sys; sys.stdout.write('a\\r\\nb\\n')"]), ctx
    )
    assert "--- stdout ---\na\nb" in result.content


def test_runaway_output_does_not_grow_the_agent_process(ctx) -> None:
    """End to end: an endless writer until the timeout. The old code grew this
    process by roughly 0.5 GB per second of output; now it must stay flat."""
    import resource

    def peak_mib() -> float:
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024

    before = peak_mib()
    ctx.shell_timeout_s = 1.5
    with pytest.raises(CommandTimeout):
        ShellExecTool().run(ShellArgs(argv=[
            sys.executable, "-c",
            "import sys\nwhile True: sys.stdout.write('y' * 65536)",
        ]), ctx)
    assert peak_mib() - before < 128, "shell.exec buffered the child's output in memory"


def test_a_descendant_that_escapes_the_kill_cannot_hang_the_tool(ctx, tmp_path) -> None:
    """A setsid'd descendant survives the process-group kill and keeps stdout and
    stderr open. Closing those pipes from this thread blocked on the lock the
    reader holds inside read1(), so a 0.5 s timeout took as long as the
    descendant lived (found in review of #4; reproduced at 8 s for an 8 s sleeper)."""
    import signal
    import threading

    pid_file = tmp_path / "escaped.pid"
    script = (
        "import pathlib, subprocess, sys\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'],"
        " start_new_session=True)\n"
        f"pathlib.Path(r'{pid_file}').write_text(str(child.pid))\n"
    )
    ctx.shell_timeout_s = 0.5
    # Warm up code paths before checking our pipe and reader ownership.
    ShellExecTool().run(ShellArgs(argv=[sys.executable, "-c", "print('warm-up')"]), ctx)
    baseline_fds = len(os.listdir("/dev/fd"))
    baseline_threads = set(threading.enumerate())
    started = time.monotonic()
    try:
        with pytest.raises(CommandTimeout):
            ShellExecTool().run(ShellArgs(argv=[sys.executable, "-c", script]), ctx)
        assert pid_file.is_file(), "fixture must have started its bounded sleeper"
        assert time.monotonic() - started < 5, "shell.exec waited for the escaped descendant"
        assert len(os.listdir("/dev/fd")) <= baseline_fds, "aborted call retained pipes"
        assert set(threading.enumerate()) <= baseline_threads, "aborted call retained readers"
    finally:
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_pipes_are_closed_after_every_run(ctx) -> None:
    """Repeated runs close their owned pipes; no file descriptor leak."""
    def open_fds() -> int:
        return len(os.listdir("/dev/fd"))

    tool = ShellExecTool()
    tool.run(ShellArgs(argv=[sys.executable, "-c", "print('warm-up')"]), ctx)
    before = open_fds()
    for _ in range(20):
        tool.run(ShellArgs(argv=[sys.executable, "-c", "print('x')"]), ctx)
    assert open_fds() - before <= 2


def test_termination_escalates_owned_group_before_reaping(monkeypatch) -> None:
    """Mock group signals: a reaped direct child must not cut escalation short."""
    import signal
    from unittest.mock import MagicMock

    from gemma_cyber.agent.tools import shell

    process = MagicMock()
    process.pid = 12345
    process.returncode = None
    operations: list[tuple[int, signal.Signals] | str] = []
    monkeypatch.setattr(shell.os, "killpg", lambda pid, sig: operations.append((pid, sig)))
    monkeypatch.setattr(shell.time, "sleep", lambda _seconds: None)
    process.wait.side_effect = lambda **_kwargs: operations.append("wait")
    ShellExecTool._terminate(process)
    assert operations == [(12345, signal.SIGTERM), (12345, signal.SIGKILL), "wait"]
    process.poll.assert_not_called()


def test_already_reaped_leader_is_not_signalled(monkeypatch) -> None:
    from unittest.mock import MagicMock

    from gemma_cyber.agent.tools import shell

    process = MagicMock(returncode=0)
    killpg = MagicMock()
    monkeypatch.setattr(shell.os, "killpg", killpg)
    ShellExecTool._terminate(process)
    killpg.assert_not_called()
    process.kill.assert_not_called()


def test_capture_setup_failure_terminates_child_and_closes_pipes(ctx, monkeypatch) -> None:
    """Fail during supervision setup, after spawning only a benign sleeper."""
    from gemma_cyber.agent.tools import shell

    real_popen = shell.subprocess.Popen
    children = []

    def capture_proc(*args, **kwargs):
        child = real_popen(*args, **kwargs)
        children.append(child)
        return child

    def setup_error(*_args, **_kwargs):
        raise OSError("synthetic selector setup failure")

    monkeypatch.setattr(shell.subprocess, "Popen", capture_proc)
    monkeypatch.setattr(shell.selectors, "DefaultSelector", setup_error)
    with pytest.raises(ToolError, match="output capture failed"):
        ShellExecTool().run(ShellArgs(argv=[sys.executable, "-c", "import time; time.sleep(5)"]), ctx)
    assert len(children) == 1
    child = children[0]
    assert child.returncode is not None
    assert child.stdout is not None and child.stderr is not None
    assert child.stdout.closed and child.stderr.closed


def test_cancelled_before_spawn_creates_no_child(ctx, monkeypatch) -> None:
    from unittest.mock import MagicMock

    from gemma_cyber.agent.tools import shell

    popen = MagicMock()
    monkeypatch.setattr(shell.subprocess, "Popen", popen)
    ctx.cancel.cancel()
    with pytest.raises(UserCancelled):
        ShellExecTool().run(ShellArgs(argv=[sys.executable, "-c", "print('not run')"]), ctx)
    popen.assert_not_called()


def test_unsupported_process_supervision_fails_closed(ctx, monkeypatch) -> None:
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from gemma_cyber.agent.tools import shell

    popen = MagicMock()
    monkeypatch.setattr(shell, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(shell.subprocess, "Popen", popen)
    args = ShellArgs(argv=[sys.executable, "-c", "print('not run')"])
    with pytest.raises(ToolError, match="POSIX process supervision"):
        ShellExecTool()._spawn(
            args.argv or [], cwd=ctx.workspace.root, env={}, timeout=1.0, ctx=ctx, args=args
        )
    popen.assert_not_called()
