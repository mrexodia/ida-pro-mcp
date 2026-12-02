"""Structured parameter validation for tools/call arguments."""

import pathlib
import sys
import unittest
from typing import TypedDict

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mcp_spec_support import McpServer


class ItemOp(TypedDict):
    addr: str


class BatchOp(TypedDict, total=False):
    items: list[ItemOp]


def _server() -> McpServer:
    srv = McpServer("union-param-tests")

    @srv.tool
    def take_addrs(addrs: list[str] | str) -> str:
        """Echo addrs back with its Python type."""
        return f"{type(addrs).__name__}:{addrs}"

    @srv.tool
    def take_items(items: list[dict] | dict) -> str:
        """Echo items back with its Python type."""
        return f"{type(items).__name__}:{items}"

    @srv.tool
    def take_typed_items(items: list[ItemOp] | ItemOp) -> str:
        """Echo typed items back with its Python type."""
        return f"{type(items).__name__}:{items}"

    @srv.tool
    def take_batch(batch: BatchOp) -> str:
        """Echo TypedDict batch back with its Python type."""
        return f"{type(batch).__name__}:{batch}"

    @srv.tool
    def take_dict(args: dict) -> str:
        """Echo dict args back with its Python type."""
        return f"{type(args).__name__}:{args}"

    return srv


class UnionParamTests(unittest.TestCase):
    def setUp(self):
        self.srv = _server()

    def _dispatch(self, name: str, **arguments):
        resp = self.srv.registry.dispatch(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        return resp["result"]

    def _call(self, name: str, **arguments):
        result = self._dispatch(name, **arguments)
        self.assertFalse(result.get("isError"), result)
        return result["structuredContent"]["result"]

    def test_str_union_keeps_numeric_string(self):
        self.assertEqual(self._call("take_addrs", addrs="4670"), "str:4670")

    def test_str_union_keeps_json_looking_string(self):
        self.assertEqual(
            self._call("take_addrs", addrs='["0x10"]'), 'str:["0x10"]'
        )

    def test_non_str_union_accepts_list(self):
        self.assertEqual(
            self._call("take_items", items=[{"addr": "0x10"}]),
            "list:[{'addr': '0x10'}]",
        )

    def test_non_str_union_rejects_json_string(self):
        result = self._dispatch("take_items", items='[{"addr": "0x10"}]')
        self.assertTrue(result.get("isError"), result)
        self.assertIn("got str", result["content"][0]["text"])

    def test_typed_dict_union_accepts_list_and_dict(self):
        self.assertEqual(
            self._call("take_typed_items", items=[{"addr": "0x10"}]),
            "list:[{'addr': '0x10'}]",
        )
        self.assertEqual(
            self._call("take_typed_items", items={"addr": "0x10"}),
            "dict:{'addr': '0x10'}",
        )

    def test_typed_dict_union_rejects_json_string(self):
        result = self._dispatch("take_typed_items", items='[{"addr": "0x10"}]')
        self.assertTrue(result.get("isError"), result)
        self.assertIn("got str", result["content"][0]["text"])

    def test_plain_typed_dict_rejects_json_string(self):
        self.assertEqual(
            self._call("take_batch", batch={"items": [{"addr": "0x10"}]}),
            "dict:{'items': [{'addr': '0x10'}]}",
        )
        result = self._dispatch("take_batch", batch='{"items": [{"addr": "0x10"}]}')
        self.assertTrue(result.get("isError"), result)
        self.assertIn("got str", result["content"][0]["text"])

    def test_plain_dict_rejects_json_string(self):
        self.assertEqual(
            self._call("take_dict", args={"a": 1}),
            "dict:{'a': 1}",
        )
        result = self._dispatch("take_dict", args='{"a": 1}')
        self.assertTrue(result.get("isError"), result)
        self.assertIn("got str", result["content"][0]["text"])

    def test_structured_param_schemas_do_not_advertise_string(self):
        resp = self.srv.registry.dispatch(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        tools = {t["name"]: t["inputSchema"]["properties"] for t in resp["result"]["tools"]}
        typed_union_types = [v.get("type") for v in tools["take_typed_items"]["items"]["anyOf"]]
        self.assertEqual(typed_union_types, ["array", "object"])
        self.assertEqual(tools["take_batch"]["batch"]["type"], "object")
        self.assertEqual(tools["take_dict"]["args"]["type"], "object")


if __name__ == "__main__":
    unittest.main()
