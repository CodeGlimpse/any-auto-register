"""Exercise only the local admin CLI; never import server or account workflows."""
import getpass as stdlib_getpass
import importlib.util
from io import StringIO
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock
import warnings

import pytest
from sqlalchemy.exc import OperationalError


@pytest.fixture
def admin_cli(monkeypatch):
    auth = ModuleType("api.auth")
    auth.initialize_admin = Mock()
    monkeypatch.setitem(sys.modules, auth.__name__, auth)
    db = ModuleType("core.db")
    db.engine = SimpleNamespace(
        dialect=SimpleNamespace(name="sqlite"),
        url=SimpleNamespace(database="fixture.sqlite", query={}),
    )
    monkeypatch.setitem(sys.modules, db.__name__, db)
    script = Path(__file__).resolve().parents[1] / "scripts" / "init_admin.py"
    spec = importlib.util.spec_from_file_location("isolated_admin_cli", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    stdin = Mock()
    stdin.isatty.return_value = True
    monkeypatch.setattr(module, "sys", SimpleNamespace(stdin=stdin))
    return module, stdin, auth.initialize_admin


@pytest.mark.parametrize("fallback_at", [1, 2])
def test_password_prompt_never_reads_echoed_input(admin_cli, monkeypatch, fallback_at):
    module, stdin, initialize = admin_cli
    synthetic_password = "synthetic-admin-only-input"
    stdin.readline.return_value = synthetic_password + "\n"
    stream = StringIO()
    monkeypatch.setattr(stdlib_getpass, "sys", SimpleNamespace(stdin=stdin, stderr=stream))
    hidden_attempts = []

    def prompt(label):
        hidden_attempts.append(label)
        if len(hidden_attempts) == fallback_at:
            return stdlib_getpass.fallback_getpass(label, stream)
        return synthetic_password

    monkeypatch.setattr(module, "getpass", prompt)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", stdlib_getpass.GetPassWarning)
        with pytest.raises(SystemExit, match="Cannot hide password input"):
            module.main([])
    assert len(hidden_attempts) == fallback_at
    assert stream.getvalue() == ""
    stdin.readline.assert_not_called()
    initialize.assert_not_called()


def test_noninteractive_input_never_prompts(admin_cli, monkeypatch):
    module, stdin, initialize = admin_cli
    stdin.isatty.return_value = False
    prompt = Mock()
    monkeypatch.setattr(module, "getpass", prompt)
    with pytest.raises(SystemExit, match="interactive local terminal"):
        module.main([])
    prompt.assert_not_called()
    initialize.assert_not_called()


def test_mismatched_hidden_entries_do_not_initialize(admin_cli, monkeypatch):
    module, _, initialize = admin_cli
    monkeypatch.setattr(module, "getpass", Mock(side_effect=["synthetic-one", "synthetic-two"]))
    with pytest.raises(SystemExit, match="Passwords do not match"):
        module.main([])
    initialize.assert_not_called()


def test_matching_hidden_entries_initialize_once(admin_cli, monkeypatch, capsys):
    module, _, initialize = admin_cli
    synthetic_password = "synthetic-admin-only-input"
    prompt = Mock(return_value=synthetic_password)
    monkeypatch.setattr(module, "getpass", prompt)
    module.main([])
    assert prompt.call_count == 2
    initialize.assert_called_once_with(synthetic_password)
    assert capsys.readouterr().out.strip() == "Management password initialized."


@pytest.mark.parametrize("abort", [EOFError, KeyboardInterrupt])
@pytest.mark.parametrize("prompt_number", [1, 2])
def test_canceling_a_hidden_prompt_never_initializes(admin_cli, monkeypatch, abort, prompt_number):
    module, stdin, initialize = admin_cli
    responses = ["synthetic-admin-only-input"] * (prompt_number - 1) + [abort()]
    prompt = Mock(side_effect=responses)
    monkeypatch.setattr(module, "getpass", prompt)
    with pytest.raises((SystemExit, EOFError, KeyboardInterrupt)) as raised:
        module.main([])
    assert isinstance(raised.value, SystemExit)
    assert str(raised.value) == "Canceled; no administrator password was initialized."
    assert raised.value.__suppress_context__
    assert prompt.call_count == prompt_number
    stdin.readline.assert_not_called()
    initialize.assert_not_called()


@pytest.mark.parametrize(
    "persistence_error",
    [
        OSError("synthetic-private-location"),
        OperationalError(
            "synthetic admin write",
            {"digest": "synthetic-derived-digest"},
            OSError("synthetic-private-location"),
        ),
    ],
    ids=["filesystem", "sqlalchemy"],
)
def test_persistence_failure_hides_internal_details(admin_cli, monkeypatch, capsys, persistence_error):
    module, _, initialize = admin_cli
    synthetic_password = "synthetic-admin-only-input"
    monkeypatch.setattr(module, "getpass", Mock(return_value=synthetic_password))
    initialize.side_effect = persistence_error
    with pytest.raises((SystemExit, OSError, OperationalError)) as caught:
        module.main([])
    assert isinstance(caught.value, SystemExit)
    assert caught.value.__suppress_context__
    detail = str(caught.value)
    assert "Unable to confirm administrator initialization." in detail
    assert "write access" in detail and "administrator schema" in detail
    assert "synthetic" not in detail
    assert "Management password initialized." not in capsys.readouterr().out
    initialize.assert_called_once_with(synthetic_password)


def test_existing_initialized_refusal_remains_actionable(admin_cli, monkeypatch, capsys):
    module, _, initialize = admin_cli
    monkeypatch.setattr(module, "getpass", Mock(return_value="synthetic-admin-only-input"))
    initialize.side_effect = ValueError("Administrator password is already initialized.")
    with pytest.raises(SystemExit, match="Administrator password is already initialized."):
        module.main([])
    assert capsys.readouterr().out == ""
    initialize.assert_called_once()


@pytest.mark.parametrize(
    ('interactive', 'expected'),
    [
        (False, 'Run initialization from an interactive local terminal.'),
        (True, 'Database unavailable; verify the configured application database.'),
    ],
)
def test_invalid_database_configuration_fails_before_hidden_prompt(tmp_path, interactive, expected):
    import os
    import subprocess

    # Preserve the real CLI and database engine imports. Only the terminal flag
    # is controlled so this remains deterministic without an actual console.
    guard = '''
import getpass
import runpy
import sys

def no_prompt(*args, **kwargs):
    raise AssertionError('Invalid configuration must not prompt for a password.')

def deny_io(event, args):
    if event == 'sqlite3.connect' or event.startswith('socket.'):
        raise AssertionError('Invalid configuration must not open a database or socket.')

getpass.getpass = no_prompt
terminal = sys.argv[1]
sys.stdin.isatty = lambda: terminal == 'tty'
sys.argv = ["init_admin"]
sys.addaudithook(deny_io)
runpy.run_module('scripts.init_admin', run_name='__main__')
'''
    root = Path(__file__).resolve().parents[1]
    env = {
        'DATABASE_URL': 'sqlite://synthetic-invalid-host/synthetic-private-fixture.sqlite',
        'PYTHONPATH': str(root),
        'PYTHONDONTWRITEBYTECODE': '1',
    }
    for name in ('PATH', 'SystemRoot'):
        if name in os.environ:
            env[name] = os.environ[name]
    completed = subprocess.run(
        [sys.executable, '-c', guard, 'tty' if interactive else 'pipe'],
        cwd=tmp_path, env=env, text=True, capture_output=True, timeout=10,
    )
    assert completed.returncode == 1
    assert completed.stdout == ''
    assert completed.stderr.strip() == expected
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("url", [
    "sqlite://",
    "sqlite:///:memory:",
    "sqlite:///file:synthetic-memory-db?mode=memory&cache=shared&uri=true",
    "sqlite:///file::memory:?cache=shared&uri=true",
    "sqlite:///file::memory:?cache=shared&uri=T",
    "sqlite:///file:synthetic-memory-db?mode=memory&uri=y",
])
def test_initializer_refuses_in_memory_sqlite_before_prompt(tmp_path, url):
    import os
    import subprocess

    guard = """
import getpass
import runpy
import sys

def no_prompt(*args, **kwargs):
    raise AssertionError("An ephemeral database must not prompt for a password.")

def deny_io(event, args):
    if event == "sqlite3.connect" or event.startswith("socket."):
        raise AssertionError("An ephemeral database must be refused without connecting.")

getpass.getpass = no_prompt
sys.stdin.isatty = lambda: True
sys.addaudithook(deny_io)
runpy.run_module("scripts.init_admin", run_name="__main__")
"""
    root = Path(__file__).resolve().parents[1]
    env = {"DATABASE_URL": url, "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"}
    for name in ("PATH", "SystemRoot"):
        if name in os.environ:
            env[name] = os.environ[name]
    result = subprocess.run(
        [sys.executable, "-c", guard], cwd=tmp_path, env=env,
        text=True, capture_output=True, timeout=10,
    )
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr.strip() == "Administrator initialization requires a persistent SQLite database, not an in-memory one."
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("filename", [
    "file:fixture.sqlite?mode=rwc&uri=Y",
    "file:fixture.sqlite?mode=rwc&uri=true",
    "fixture.sqlite?uri=FALSE",
])
def test_initializer_persists_only_the_configured_sqlite_file(tmp_path, filename):
    import os
    import sqlite3
    import subprocess

    # Only the console input is replaced. The actual CLI must initialize the
    # configured SQLite file and be able to read it after process exit.
    guard = """
import getpass
import runpy
import sys

def deny_network(event, args):
    if event.startswith("socket."):
        raise AssertionError("Local initialization must not open a socket.")

getpass.getpass = lambda *args, **kwargs: "synthetic-admin-persistence-only"
sys.stdin.isatty = lambda: True
sys.addaudithook(deny_network)
runpy.run_module("scripts.init_admin", run_name="__main__")
"""
    root = Path(__file__).resolve().parents[1]
    env = {
        "DATABASE_URL": "sqlite:///" + filename,
        "HOME": str(tmp_path),
        "PYTHONPATH": str(root),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for name in ("PATH", "SystemRoot"):
        if name in os.environ:
            env[name] = os.environ[name]
    result = subprocess.run(
        [sys.executable, "-c", guard], cwd=tmp_path, env=env,
        text=True, capture_output=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "Management password initialized."
    db_file = tmp_path / "fixture.sqlite"
    assert sorted(tmp_path.iterdir()) == [db_file]
    with sqlite3.connect(db_file.as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT count(*) FROM configs WHERE key='auth_password_hash' AND value LIKE 'pbkdf2_sha256$%'").fetchone() == (1,)
        assert db.execute("SELECT kind FROM admin_security_events").fetchall() == [("admin_initialized",)]


@pytest.mark.parametrize("url", [
    "postgresql+pg8000://fixture:synthetic-only@fixture.invalid/fixture_db",
    "mysql+pymysql://fixture:synthetic-only@fixture.invalid/fixture_db",
    "sqlite+aiosqlite:///synthetic-local-fixture.sqlite",
])
def test_initializer_rejects_unsupported_driver_before_engine_or_prompt(tmp_path, url):
    import os
    import subprocess

    guard = """
import getpass
import runpy
import sys

def deny(event, args):
    if event == "sqlite3.connect" or event.startswith("socket."):
        raise AssertionError("An unsupported database URL must not open a database or socket.")
    if event == "import" and args[0] in ("core.db", "pg8000", "pymysql", "aiosqlite"):
        raise AssertionError("An unsupported database URL must not load the configured engine or driver.")

def no_prompt(*args, **kwargs):
    raise AssertionError("An unsupported database URL must not prompt for a password.")

getpass.getpass = no_prompt
sys.stdin.isatty = lambda: True
sys.addaudithook(deny)
runpy.run_module("scripts.init_admin", run_name="__main__")
"""
    root = Path(__file__).resolve().parents[1]
    env = {"DATABASE_URL": url, "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"}
    for name in ("PATH", "SystemRoot"):
        if name in os.environ:
            env[name] = os.environ[name]
    completed = subprocess.run(
        [sys.executable, "-c", guard], cwd=tmp_path, env=env, text=True,
        capture_output=True, timeout=10,
    )
    assert completed.returncode == 1
    assert completed.stdout == ""
    assert completed.stderr.strip() == "Administrator initialization requires a local SQLite database with a synchronous driver."
    assert list(tmp_path.iterdir()) == []

def test_initializer_handles_missing_sync_driver_before_password_prompt(tmp_path):
    import os
    import subprocess

    guard = """
import getpass
import runpy
import sys

def deny(event, args):
    if event == "sqlite3.connect" or event.startswith("socket."):
        raise AssertionError("A missing SQLite driver must not open a database or socket.")

def no_prompt(*args, **kwargs):
    raise AssertionError("A missing SQLite driver must not prompt for a password.")

getpass.getpass = no_prompt
sys.stdin.isatty = lambda: True
sys.modules["sqlcipher3"] = None
sys.modules["pysqlcipher3"] = None
sys.addaudithook(deny)
runpy.run_module("scripts.init_admin", run_name="__main__")
"""
    root = Path(__file__).resolve().parents[1]
    env = {
        "DATABASE_URL": "sqlite+pysqlcipher:///synthetic-local-fixture.sqlite",
        "PYTHONPATH": str(root),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for name in ("PATH", "SystemRoot"):
        if name in os.environ:
            env[name] = os.environ[name]
    result = subprocess.run(
        [sys.executable, "-c", guard], cwd=tmp_path, env=env,
        text=True, capture_output=True, timeout=10,
    )
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr.strip() == "Database unavailable; verify the configured application database."
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("interactive", [False, True])
@pytest.mark.parametrize(("argument", "code", "message"), [
    ("--help", 0, "Initialize the management password"),
    ("--unsupported", 2, "unrecognized arguments"),
])
def test_initializer_parses_help_and_invalid_arguments_before_database_or_prompt(tmp_path, interactive, argument, code, message):
    import os
    import subprocess

    guard = """
import getpass
import runpy
import sys

def deny(event, args):
    if event == "sqlite3.connect" or event.startswith("socket."):
        raise AssertionError("Parsing arguments must not connect to a database or socket.")
    if event == "import" and args[0].split(".")[0] in ("sqlalchemy", "sqlmodel", "core", "api"):
        raise AssertionError("Parsing arguments must not load application or database dependencies.")

def no_prompt(*args, **kwargs):
    raise AssertionError("Parsing arguments must not prompt for a password.")

getpass.getpass = no_prompt
terminal, argument = sys.argv[1:]
sys.stdin.isatty = lambda: terminal == "tty"
sys.argv = ["init_admin", argument]
sys.addaudithook(deny)
runpy.run_module("scripts.init_admin", run_name="__main__")
"""
    root = Path(__file__).resolve().parents[1]
    env = {
        "DATABASE_URL": "sqlite:///synthetic-argv-fixture.sqlite",
        "PYTHONPATH": str(root),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for name in ("PATH", "SystemRoot"):
        if name in os.environ:
            env[name] = os.environ[name]
    result = subprocess.run(
        [sys.executable, "-c", guard, "tty" if interactive else "pipe", argument],
        cwd=tmp_path, env=env, text=True, capture_output=True, timeout=10,
    )
    assert result.returncode == code
    assert "Traceback" not in result.stdout + result.stderr
    if code == 0:
        assert message in result.stdout and not result.stderr
    else:
        assert message in result.stderr and not result.stdout
    assert list(tmp_path.iterdir()) == []
