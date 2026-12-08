"""Non-object JSON frames must be answered, not raised, by the supervisor.

main() installs dispatch_supervisor as mcp.registry.dispatch, so every inbound
frame reaches `request_obj.get("method", "")` before any type check. The stdio
read loop only guards BrokenPipeError and KeyboardInterrupt, so a frame that
parses but is not an object ended the connection instead of producing a
JSON-RPC error.
"""

import json
import sys
from io import BytesIO
from pathlib import Path

from ida_pro_mcp import idalib_supervisor as supmod

NON_OBJECT_JSON_FRAMES = (
    b"[1, 2]",
    b'["tools/list"]',
    b'"just a string"',
    b"5",
    b"null",
)


def test_dispatch_supervisor_errors_on_valid_json_that_is_not_an_object():
    for frame in NON_OBJECT_JSON_FRAMES:
        result = supmod.dispatch_supervisor(frame)

        assert isinstance(result, dict), f"{frame!r} returned {result!r}"
        assert "error" in result, f"{frame!r} returned {result!r}"
        assert result["error"]["code"] == -32600, f"{frame!r} -> {result['error']}"


def test_dispatch_supervisor_forwards_the_raw_frame_for_non_objects():
    # Handing the decoded object to the registry would report a -32700 parse
    # error even though the frame parsed fine; it is just not an object.
    result = supmod.dispatch_supervisor(b"[1, 2]")
    assert result["error"]["message"] == "Invalid request: must be a JSON object"


def test_dispatch_supervisor_still_reports_parse_errors_for_broken_json():
    result = supmod.dispatch_supervisor(b"{not json")
    assert "error" in result
    assert result["error"]["code"] == -32700


def test_dispatch_supervisor_keeps_object_requests_on_the_registry_path():
    result = supmod.dispatch_supervisor(b'{"jsonrpc":"2.0","id":1}')
    assert "error" in result
    assert result["error"]["code"] == -32600
    assert "method" in result["error"]["message"]


def test_stdio_connection_survives_a_non_object_frame():
    zeromcp_src = Path(__file__).resolve().parents[1] / "src" / "ida_pro_mcp" / "ida_mcp"
    sys.path.insert(0, str(zeromcp_src))
    try:
        from zeromcp.mcp import McpServer
    finally:
        sys.path.remove(str(zeromcp_src))

    server = McpServer("supervisor-transport-probe")
    server.registry.dispatch = supmod.dispatch_supervisor
    stdout = BytesIO()
    bad_then_good = b"[1, 2]" + b"\n" + b'{"jsonrpc":"2.0","id":9,"method":"nope/nope"}' + b"\n"
    server.stdio(
        stdin=BytesIO(bad_then_good),
        stdout=stdout,
    )

    frames = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(frames) == 2, f"connection died after the first frame: {frames}"
    assert frames[0]["error"]["code"] == -32600
    assert frames[0]["id"] is None
    assert frames[1]["id"] == 9
    assert frames[1]["error"]["code"] == -32601
