"""Startup ordering tests for idalib_server (#566), run without IDA.

Verifies that passing a positional ``input_path`` binds the HTTP port before
initial auto-analysis completes, keeps ``ping`` and ``server_health`` responsive
while loading, runs ``initial_load`` ahead of any queued tool calls on the IDA
main thread, and still fails cleanly on missing or unreadable binaries.
"""

from __future__ import annotations

import http.client
import importlib
import importlib.util
import json
import socket
import sys
import threading
import time
import types
from pathlib import Path
from typing import Generic, TypedDict, TypeVar

import pytest


def _load_module_by_path(name: str, rel_path: str):
    path = Path(__file__).resolve().parents[1] / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_jsonrpc(port: int, payload: dict, timeout: float = 2.0) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(
            "POST",
            "/mcp",
            body=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw)
    finally:
        conn.close()


def _wait_for_port(port: int, deadline_sec: float = 3.0) -> bool:
    deadline = time.monotonic() + deadline_sec
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return True
        except OSError:
            time.sleep(0.02)
    return False


@pytest.fixture
def idalib_server_env(monkeypatch):
    """Import idalib_server against real MainThreadPump + real zeromcp McpServer."""
    # Load real MainThreadPump and vendored zeromcp without importing ida_mcp/__init__.py
    mainthread_mod = _load_module_by_path(
        "ida_pro_mcp.ida_mcp.mainthread",
        "src/ida_pro_mcp/ida_mcp/mainthread.py",
    )
    pump = mainthread_mod.MainThreadPump()
    mainthread_mod._pump = pump

    pkg_dir = str(Path(__file__).resolve().parents[1] / "src/ida_pro_mcp/ida_mcp")
    sys.path.insert(0, pkg_dir)
    try:
        from zeromcp import McpHttpRequestHandler, McpServer  # type: ignore
    finally:
        sys.path.remove(pkg_dir)

    mcp_server = McpServer("ida-pro-mcp-test")

    # Track discovery registrations and session opens
    registered: list[dict] = []
    unregistered: list[int] = []
    closed_all: list[bool] = []
    download_urls: list[str] = []

    class FakeSessionManager:
        def __init__(self):
            self.open_handler = None
            self.calls: list[tuple] = []

        def open_binary(self, path, run_auto_analysis=True, session_id=None):
            self.calls.append((Path(path), run_auto_analysis, threading.get_ident()))
            if self.open_handler is not None:
                return self.open_handler(Path(path), run_auto_analysis)
            return "sess-1"

        def list_sessions(self):
            return []

        def close_all_sessions(self):
            closed_all.append(True)

    session_manager = FakeSessionManager()

    # Stub IDA-only modules cleanly
    fake_idapro = types.ModuleType("idapro")
    fake_idapro.enable_console_messages = lambda enabled: None

    fake_ida_mcp = types.ModuleType("ida_pro_mcp.ida_mcp")
    fake_ida_mcp.__path__ = [pkg_dir]
    fake_ida_mcp.MCP_SERVER = mcp_server
    fake_ida_mcp.MCP_UNSAFE = set()

    fake_trace = types.ModuleType("ida_pro_mcp.ida_mcp.trace")
    fake_trace.IDB_NETNODE_NAME = "$ ida_mcp.trace"
    fake_trace.install_tracer = lambda: None
    fake_ida_mcp.trace = fake_trace

    fake_api_core = types.ModuleType("ida_pro_mcp.ida_mcp.api_core")
    fake_api_core.ServerWarmupResult = dict
    fake_api_core.server_warmup = lambda **kwargs: {"ok": True, "steps": [], "health": {}}

    fake_discovery = types.ModuleType("ida_pro_mcp.ida_mcp.discovery")

    def _register_instance(**kwargs):
        registered.append(kwargs)

    def _unregister_instance(port):
        unregistered.append(port)

    fake_discovery.register_instance = _register_instance
    fake_discovery.unregister_instance = _unregister_instance

    fake_http = types.ModuleType("ida_pro_mcp.ida_mcp.http")
    fake_http.IdaMcpHttpRequestHandler = McpHttpRequestHandler

    profile_mod = _load_module_by_path(
        "ida_pro_mcp.ida_mcp.profile",
        "src/ida_pro_mcp/ida_mcp/profile.py",
    )

    fake_rpc = types.ModuleType("ida_pro_mcp.ida_mcp.rpc")
    fake_rpc.configured_download_base_url = lambda: None
    fake_rpc.set_download_base_url = lambda url: download_urls.append(url)
    fake_rpc.tool = mcp_server.tool

    fake_session_mod = types.ModuleType("ida_pro_mcp.idalib_session_manager")
    fake_session_mod.get_session_manager = lambda: session_manager

    # Stub modules in sys.modules for clean import of idalib_server
    monkeypatch.setitem(sys.modules, "idapro", fake_idapro)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp", fake_ida_mcp)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.trace", fake_trace)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.api_core", fake_api_core)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.discovery", fake_discovery)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.http", fake_http)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.mainthread", mainthread_mod)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.profile", profile_mod)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.rpc", fake_rpc)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.idalib_session_manager", fake_session_mod)
    monkeypatch.delitem(sys.modules, "ida_pro_mcp.idalib_server", raising=False)

    # Stub signal.signal so main() can run in either main or worker threads cleanly
    monkeypatch.setattr("signal.signal", lambda sig, handler: None)

    server_mod = importlib.import_module("ida_pro_mcp.idalib_server")

    yield types.SimpleNamespace(
        module=server_mod,
        pump=pump,
        mcp_server=mcp_server,
        session_manager=session_manager,
        registered=registered,
        unregistered=unregistered,
        closed_all=closed_all,
    )

    pump.stop()
    mcp_server.stop()
    sys.modules.pop("ida_pro_mcp.idalib_server", None)


def test_port_binds_before_initial_auto_analysis_completes(idalib_server_env, tmp_path, monkeypatch):
    """Port must accept connections while initial open_binary is still running (#566)."""
    env = idalib_server_env
    binary = tmp_path / "sample.dll"
    binary.write_bytes(b"MZ" + b"\x00" * 64)
    port = _pick_free_port()

    load_started = threading.Event()
    allow_load_finish = threading.Event()
    main_thread_id: list[int] = []

    def slow_open(path: Path, run_auto_analysis: bool) -> str:
        load_started.set()
        assert allow_load_finish.wait(timeout=5.0), "test timed out waiting to finish load"
        return "sess-init"

    env.session_manager.open_handler = slow_open
    monkeypatch.setattr(
        sys,
        "argv",
        ["idalib_server", "--host", "127.0.0.1", "--port", str(port), str(binary)],
    )

    server_errors: list[BaseException] = []

    def run_server():
        main_thread_id.append(threading.get_ident())
        try:
            env.module.main()
        except BaseException as exc:  # noqa: BLE001
            server_errors.append(exc)

    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()

    try:
        # 1. Port must bind immediately, BEFORE allow_load_finish is set.
        assert _wait_for_port(port, deadline_sec=2.0), (
            "HTTP port did not bind while initial auto-analysis was in progress"
        )
        assert load_started.wait(timeout=2.0), "initial load did not start on pump"

        # 2. HTTP ping works immediately while initial auto-analysis is running.
        status, body = _http_jsonrpc(port, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert status == 200
        assert body["result"] == {}

        # 3. Pump reports busy with initial_load and discovery is not registered yet.
        busy = env.pump.busy_status()
        assert busy is not None
        assert busy["tool"] == "initial_load"
        assert env.registered == []

        # 4. A subsequent pump job must execute strictly AFTER initial_load completes.
        order: list[str] = []

        def queued_tool():
            order.append("queued_tool")
            return "ok"

        tool_result: list[str] = []
        tool_thread = threading.Thread(
            target=lambda: tool_result.append(
                env.pump.submit(queued_tool, label="after_load", timeout=5.0)
            ),
            daemon=True,
        )
        tool_thread.start()
        time.sleep(0.05)
        assert tool_result == []

        # Release initial load and verify completion ordering.
        allow_load_finish.set()
        tool_thread.join(timeout=5.0)
        assert tool_result == ["ok"]
        assert order == ["queued_tool"]

        # 5. Discovery registration happens once the database is actually open,
        #    and open_binary ran on the pump (main) thread.
        assert len(env.registered) == 1
        assert env.registered[0]["port"] == port
        assert env.session_manager.calls[0][2] == main_thread_id[0]
        assert env.pump.busy_status() is None
    finally:
        allow_load_finish.set()
        env.pump.stop()
        server_thread.join(timeout=5.0)

    assert not server_errors
    assert port in env.unregistered
    assert env.closed_all == [True]


def test_missing_input_path_fails_before_binding_port(idalib_server_env, tmp_path, monkeypatch):
    """Non-existent input_path must still fail fast before opening the socket."""
    env = idalib_server_env
    missing = tmp_path / "does_not_exist.dll"
    port = _pick_free_port()

    serve_called = []
    monkeypatch.setattr(env.mcp_server, "serve", lambda *a, **kw: serve_called.append(True))
    monkeypatch.setattr(
        sys,
        "argv",
        ["idalib_server", "--host", "127.0.0.1", "--port", str(port), str(missing)],
    )

    with pytest.raises(FileNotFoundError):
        env.module.main()

    assert serve_called == []


def test_initial_load_failure_stops_server_and_propagates_error(
    idalib_server_env, tmp_path, monkeypatch
):
    """If opening the initial binary fails, main() shuts down cleanly and raises."""
    env = idalib_server_env
    binary = tmp_path / "corrupt.dll"
    binary.write_bytes(b"not a valid binary")
    port = _pick_free_port()

    def failing_open(path: Path, run_auto_analysis: bool) -> str:
        raise RuntimeError(f"Failed to open database: {path}")

    env.session_manager.open_handler = failing_open
    monkeypatch.setattr(
        sys,
        "argv",
        ["idalib_server", "--host", "127.0.0.1", "--port", str(port), str(binary)],
    )

    with pytest.raises(RuntimeError, match="Failed to open database"):
        env.module.main()

    assert env.registered == []
    assert env.closed_all == [True]
    assert not env.mcp_server._running


def test_server_health_reports_auto_analysis_not_ready_during_initial_load(monkeypatch):
    """server_health returns auto_analysis_ready=False while initial_load/idb_open runs."""
    mainthread_mod = _load_module_by_path(
        "ida_pro_mcp.ida_mcp.mainthread",
        "src/ida_pro_mcp/ida_mcp/mainthread.py",
    )
    pump = mainthread_mod.MainThreadPump()
    mainthread_mod._pump = pump

    # Load real api_core with lightweight stubs for IDA modules
    ida_stubs = [
        "ida_auto",
        "ida_bytes",
        "idaapi",
        "ida_funcs",
        "ida_hexrays",
        "ida_kernwin",
        "ida_lines",
        "ida_search",
        "ida_segment",
        "idautils",
        "ida_loader",
        "ida_nalt",
        "ida_typeinf",
        "idc",
    ]
    for mod_name in ida_stubs:
        stub = types.ModuleType(mod_name)
        if mod_name == "idaapi":
            stub.get_kernel_version = lambda: "9.1"
            stub.get_imagebase = lambda: 0x140000000
            stub.BADADDR = 0xFFFFFFFFFFFFFFFF
        elif mod_name == "ida_auto":
            stub.auto_is_ok = lambda: True
        elif mod_name == "ida_hexrays":
            stub.init_hexrays_plugin = lambda: False
        elif mod_name == "idc":
            stub.get_idb_path = lambda: "/tmp/sample.i64"
        elif mod_name == "ida_nalt":
            stub.get_root_filename = lambda: "sample.dll"
            stub.get_input_file_path = lambda: "/tmp/sample.dll"
        elif mod_name == "ida_lines":
            stub.SCOLOR_REGCMT = "\x01"
            stub.SCOLOR_RPTCMT = "\x02"
            stub.SCOLOR_AUTOCMT = "\x03"
            stub.SCOLOR_COLLAPSED = "\x04"
        monkeypatch.setitem(sys.modules, mod_name, stub)

    pkg_dir = str(Path(__file__).resolve().parents[1] / "src/ida_pro_mcp/ida_mcp")
    fake_pkg = types.ModuleType("ida_pro_mcp.ida_mcp")
    fake_pkg.__path__ = [pkg_dir]
    fake_rpc = types.ModuleType("ida_pro_mcp.ida_mcp.rpc")
    fake_rpc.tool = lambda f: f
    fake_sync = types.ModuleType("ida_pro_mcp.ida_mcp.sync")
    fake_sync.idasync = lambda f: f
    fake_sync.get_tool_deadline = lambda: None
    _T = TypeVar("_T")

    class _StubFunction(TypedDict):
        addr: str
        name: str
        size: str

    class _StubPage(Generic[_T]):
        pass

    fake_utils = types.ModuleType("ida_pro_mcp.ida_mcp.utils")
    fake_utils.Function = _StubFunction
    fake_utils.Page = _StubPage
    for attr in (
        "ConvertedNumber",
        "EntityQuery",
        "FunctionQuery",
        "Global",
        "Import",
        "ListQuery",
        "NumberConversion",
        "ImportQuery",
        "get_function",
        "normalize_dict_list",
        "normalize_list_input",
        "parse_address",
        "paginate",
        "pattern_filter",
    ):
        setattr(fake_utils, attr, object)

    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp", fake_pkg)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.mainthread", mainthread_mod)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.rpc", fake_rpc)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.sync", fake_sync)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.utils", fake_utils)
    monkeypatch.delitem(sys.modules, "ida_pro_mcp.ida_mcp.api_core", raising=False)

    api_core = importlib.import_module("ida_pro_mcp.ida_mcp.api_core")
    try:
        # While initial_load is queued (even before run() pops it), health reports busy
        # and auto_analysis_ready=False without blocking.
        pump.arm()
        release = threading.Event()
        pump.enqueue(release.wait, label="initial_load")

        health_queued = api_core.server_health()
        assert health_queued["status"] == "busy"
        assert health_queued["busy_tool"] == "initial_load"
        assert health_queued["auto_analysis_ready"] is False

        # Start pump and verify while initial_load is actively running.
        runner = threading.Thread(
            target=pump.run, kwargs={"poll_interval": 0.01}, daemon=True
        )
        runner.start()
        try:
            time.sleep(0.05)
            health_running = api_core.server_health()
            assert health_running["status"] == "busy"
            assert health_running["busy_tool"] == "initial_load"
            assert health_running["auto_analysis_ready"] is False

            # Once initial_load finishes, server_health reports ready.
            release.set()
            for _ in range(100):
                if pump.busy_status() is None:
                    break
                time.sleep(0.01)

            health_ready = api_core.server_health()
            assert health_ready["status"] == "ok"
            assert health_ready["auto_analysis_ready"] is True

            # Non-open tools report busy without claiming auto_analysis_ready=False.
            other_release = threading.Event()
            blocker = threading.Thread(
                target=lambda: pump.submit(other_release.wait, label="decompile", timeout=5.0),
                daemon=True,
            )
            blocker.start()
            try:
                for _ in range(100):
                    if pump.busy_status() is not None:
                        break
                    time.sleep(0.01)
                health_other = api_core.server_health()
                assert health_other["status"] == "busy"
                assert health_other["busy_tool"] == "decompile"
                assert "auto_analysis_ready" not in health_other
            finally:
                other_release.set()
                blocker.join(timeout=5.0)
        finally:
            release.set()
            pump.stop()
            runner.join(timeout=5.0)
    finally:
        sys.modules.pop("ida_pro_mcp.ida_mcp.api_core", None)
