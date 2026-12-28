#!/usr/bin/env python3
"""Deterministic golden fixture generator for the Fyre Technology Compatibility Kit (fyre-tck).

Produces bit-for-bit reproducible binary (.bin) and declarative (.json) fixtures matching:
  - crane-mock (FYRE_WIRE_V2, magic 0x46595202 / LE bytes 02 52 59 46)
  - Fyre Client Specification v2.0.0
  - VML 2.2.0 & VSS 1.2.0

Zero external dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import struct
import zlib
from pathlib import Path
from typing import Any, Callable, Iterator, NamedTuple
from xml.etree import ElementTree
from xml.sax.saxutils import escape

CLIENT_SPEC_VERSION = "2.0.0"
VML_SPEC_VERSION = "2.2.0"
VSS_SPEC_VERSION = "1.2.0"
WIRE_VERSION = 2
WIRE_MAGIC = 0x46595202
WIRE_MAGIC_HEX = "02525946"  # Little-endian
OUTSIDE = 0x7FFFFFFF  # What CRANE_EVENT_BEFOREUNLOAD has as the `entry_index` of a page outside of the history
MIB = 1024 * 1024
BEARER_TOKEN = "0123456789abcdef" * 4  # Of a server for MCP. A real one is random.
U64_MAX = (1 << 64) - 1  # 18446744073709551615


# ---------------------------------------------------------------------------
# FYRE_WIRE_V2 Encoder (matches crane-mock/src/wire.zig bit-for-bit)
# ---------------------------------------------------------------------------


class WireEncoder:
    """Strict little-endian FYRE_WIRE_V2 binary encoder."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def to_bytes(self) -> bytes:
        return bytes(self._buf)

    def write_u8(self, v: int) -> None:
        assert 0 <= v <= 0xFF
        self._buf.append(v)

    def write_bool(self, v: bool) -> None:
        self.write_u8(1 if v else 0)

    def write_u16(self, v: int) -> None:
        self._buf.extend(struct.pack("<H", v))

    def write_u32(self, v: int) -> None:
        self._buf.extend(struct.pack("<I", v))

    def write_i32(self, v: int) -> None:
        self._buf.extend(struct.pack("<i", v))

    def write_u64(self, v: int) -> None:
        self._buf.extend(struct.pack("<Q", v))

    def write_i64(self, v: int) -> None:
        self._buf.extend(struct.pack("<q", v))

    def write_f64(self, v: float) -> None:
        self._buf.extend(struct.pack("<d", v))

    def write_raw(self, data: bytes) -> None:
        self._buf.extend(data)

    def write_bytes(self, data: bytes) -> None:
        self.write_u32(len(data))
        self._buf.extend(data)

    def write_str(self, s: str) -> None:
        raw = s.encode("utf-8")
        self.write_bytes(raw)

    def write_opt_str(self, s: str | None) -> None:
        if s is None:
            self.write_u8(0)
        else:
            self.write_u8(1)
            self.write_str(s)

    def write_opt_bytes(self, b: bytes | None) -> None:
        if b is None:
            self.write_u8(0)
        else:
            self.write_u8(1)
            self.write_bytes(b)

    def write_opt_u64(self, v: int | None) -> None:
        if v is None:
            self.write_u8(0)
        else:
            self.write_u8(1)
            self.write_u64(v)

    def write_opt_i32(self, v: int | None) -> None:
        if v is None:
            self.write_u8(0)
        else:
            self.write_u8(1)
            self.write_i32(v)

    def write_opt_f64(self, v: float | None) -> None:
        if v is None:
            self.write_u8(0)
        else:
            self.write_u8(1)
            self.write_f64(v)

    def write_str_list(self, items: list[str]) -> None:
        self.write_u32(len(items))
        for item in items:
            self.write_str(item)

    def write_opt_str_list(self, items: list[str] | None) -> None:
        if items is None:
            self.write_u8(0)
        else:
            self.write_u8(1)
            self.write_str_list(items)

    def write_kv_list(self, items: list[dict[str, str]]) -> None:
        self.write_u32(len(items))
        for kv in items:
            self.write_str(kv["key"])
            self.write_str(kv["value"])

    def write_control_state(self, cs: dict[str, Any]) -> None:
        tag_name = cs["kind"]
        if tag_name == "none":
            self.write_u8(0)
        elif tag_name == "text":
            self.write_u8(1)
            self.write_str(cs["value"])
            self.write_opt_i32(cs.get("selection_start"))
            self.write_opt_i32(cs.get("selection_end"))
        elif tag_name == "checked":
            self.write_u8(2)
            self.write_bool(bool(cs["value"]))
        elif tag_name == "selection":
            self.write_u8(3)
            self.write_str_list(cs["values"])
        elif tag_name == "numeric":
            self.write_u8(4)
            self.write_f64(float(cs["value"]))
            self.write_opt_f64(cs.get("min"))
            self.write_opt_f64(cs.get("max"))
            self.write_opt_f64(cs.get("step"))
        elif tag_name == "date":
            self.write_u8(5)
            self.write_str(cs["value"])
        elif tag_name == "multi_date":
            self.write_u8(6)
            self.write_str_list(cs["values"])
        elif tag_name == "color":
            self.write_u8(7)
            self.write_str(cs["value"])
        elif tag_name == "files":
            self.write_u8(8)
            self.write_str_list(cs["values"])
        elif tag_name == "json":
            self.write_u8(9)
            self.write_str(cs["value"])
        else:
            raise ValueError(f"Unknown ControlState kind: {tag_name}")

    def write_subtree_node(self, root: dict[str, Any]) -> None:
        """Iterative pre-order encoding (zero recursion, safe at 2,000+ depth)."""
        stack: list[dict[str, Any]] = [root]
        while stack:
            node = stack.pop()
            self.write_u64(node["id"])
            self.write_u8(node["kind"])
            self.write_str(node.get("tag_name", ""))
            self.write_str(node.get("text_value", ""))
            self.write_kv_list(node.get("attributes", []))
            self.write_control_state(node.get("control_state", {"kind": "none"}))
            self.write_u32(node.get("interaction_states", 0))
            self.write_opt_str_list(node.get("resolved_style_statements"))
            self.write_u8(node["prepared_modifiers"])
            children = node.get("children", [])
            self.write_u32(len(children))
            for child in reversed(children):
                stack.append(child)

    def write_render_op(self, op: dict[str, Any]) -> None:
        op_type = op["op"]
        if op_type == "reset_document":
            self.write_u8(0)
            self.write_str(op["url"])
            self.write_opt_str(op["title"])
            self.write_bool(op["is_from_cache"])
            self.write_bool(op["clears_saved_templates"])
            self.write_u32(len(op["templates"]))
            for template in op["templates"]:
                self.write_u8(template["kind"])
                self.write_u8(template["presentation"])
                self.write_subtree_node(template["root"])
            self.write_subtree_node(op["root"])
        elif op_type == "insert_subtree":
            self.write_u8(1)
            self.write_u64(op["parent_id"])
            self.write_opt_u64(op.get("previous_sibling_id"))
            self.write_subtree_node(op["node"])
        elif op_type == "remove_node":
            self.write_u8(2)
            self.write_u64(op["node_id"])
        elif op_type == "set_attribute":
            self.write_u8(3)
            self.write_u64(op["node_id"])
            self.write_str(op["name"])
            self.write_str(op["value"])
        elif op_type == "remove_attribute":
            self.write_u8(4)
            self.write_u64(op["node_id"])
            self.write_str(op["name"])
        elif op_type == "set_text":
            self.write_u8(5)
            self.write_u64(op["node_id"])
            self.write_str(op["text"])
        elif op_type == "set_control_state":
            self.write_u8(6)
            self.write_u64(op["node_id"])
            self.write_control_state(op["state"])
            self.write_u64(op["acknowledged_edit_revision"])
        elif op_type == "set_focus":
            self.write_u8(7)
            self.write_opt_u64(op.get("node_id"))
        elif op_type == "set_interaction_states":
            self.write_u8(8)
            self.write_u64(op["node_id"])
            self.write_u32(op["states"])
        elif op_type == "scroll_to":
            self.write_u8(9)
            self.write_u64(op["node_id"])
            self.write_f64(op["x"])
            self.write_f64(op["y"])
            self.write_bool(op["animated"])
        elif op_type == "scroll_into_view":
            self.write_u8(10)
            self.write_u64(op["node_id"])
            self.write_u8(op["anchor"])
            self.write_bool(op["animated"])
        elif op_type == "set_resolved_styles":
            self.write_u8(11)
            self.write_u64(op["node_id"])
            self.write_opt_str_list(op.get("statements"))
        elif op_type == "set_interned_styles":
            self.write_u8(12)
            self.write_u64(op["node_id"])
            indices = op["indices"]
            self.write_u32(len(indices))
            for idx in indices:
                self.write_u32(idx)
        elif op_type == "set_prepared_modifiers":
            self.write_u8(13)
            self.write_u64(op["node_id"])
            self.write_u8(op["prepared_modifiers"])
        else:
            raise ValueError(f"Unknown RenderOp type: {op_type}")

    def write_render_commit(self, commit: dict[str, Any]) -> None:
        self.write_u32(WIRE_MAGIC)
        self.write_u64(commit["tab_id"])
        self.write_u64(commit["sequence"])
        self.write_u64(commit["timestamp_ns"])
        self.write_opt_str(commit["animation"])
        self.write_str_list(commit["style_table"])
        ops = commit["ops"]
        self.write_u32(len(ops))
        for op in ops:
            self.write_render_op(op)

    def write_input_event(self, ev: dict[str, Any]) -> None:
        tag = ev["tag"]
        self.write_u8(tag)
        if tag == 0:  # activate
            self.write_u64(ev["node_id"])
        elif tag == 1:  # edit_control
            self.write_u64(ev["node_id"])
            self.write_control_state(ev["state"])
            self.write_u64(ev["edit_revision"])
            self.write_bool(ev["is_final"])
            self.write_bool(ev["is_from_user"])
        elif tag == 2:  # key
            self.write_opt_u64(ev["node_id"])
            self.write_str(ev["key"])
            self.write_str(ev["code"])
            self.write_bool(ev["is_down"])
            self.write_u32(ev["modifiers"])
        elif tag == 3:  # ime
            self.write_u64(ev["node_id"])
            self.write_u8(ev["phase"])
            self.write_str(ev["text"])
        elif tag == 4:  # focus
            self.write_opt_u64(ev["node_id"])
        elif tag == 5:  # hover
            self.write_u64(ev["node_id"])
            self.write_bool(ev["is_hovering"])
        elif tag == 6:  # custom_event
            self.write_u64(ev["node_id"])
            self.write_str(ev["name"])
            self.write_opt_str(ev["detail_json"])
            self.write_bool(ev["is_from_user"])
        elif tag == 7:  # set_validity
            self.write_u64(ev["node_id"])
            self.write_opt_str(ev["message"])
        else:
            raise ValueError(f"Unsupported InputEvent tag (only 0..7 allowed): {tag}")

    def write_navigation_event(self, ev: dict[str, Any]) -> None:
        self.write_u64(ev["tab_id"])
        self.write_u8(ev["kind"])
        self.write_str(ev["url"])
        self.write_opt_str(ev["title"])
        self.write_i32(ev["entry_index"])
        self.write_str(ev["entry_key"])
        self.write_u8(ev["presentation_hint"])
        self.write_bool(ev["is_restored"])
        self.write_opt_u64(ev["source_node_id"])

    def write_dialog_request(self, request: dict[str, Any]) -> None:
        self.write_u64(request["id"])
        self.write_u64(request["tab_id"])
        self.write_u8(request["kind"])
        self.write_str(request["origin"])
        self.write_str(request["message"])
        self.write_str(request["default_text"])

    def write_console_message(self, console: dict[str, Any]) -> None:
        self.write_u64(console["tab_id"])
        self.write_u8(console["level"])
        self.write_str(console["message"])

    def write_navigation_failure(self, failure: dict[str, Any]) -> None:
        self.write_u64(failure["tab_id"])
        self.write_str(failure["url"])
        self.write_str(failure["message"])
        self.write_opt_i32(failure["status_code"])
        self.write_bool(failure["is_offline"])

    def write_navigation_started(self, started: dict[str, Any]) -> None:
        self.write_u64(started["tab_id"])
        self.write_str(started["url"])
        self.write_opt_str(started["entry_key"])
        self.write_u8(started["presentation_hint"])
        self.write_opt_u64(started["source_node_id"])

    def write_navigation_aborted(self, aborted: dict[str, Any]) -> None:
        self.write_u64(aborted["tab_id"])
        self.write_u8(aborted["reason"])

    def write_connection_state(self, state: dict[str, Any]) -> None:
        self.write_u8(state["tag"])
        if state["kind"] == "disconnected":
            self.write_opt_str(state["reason"])
        elif state["kind"] == "error":
            self.write_navigation_failure(state["failure"])

    def write_open_url(self, request: dict[str, Any]) -> None:
        self.write_u64(request["tab_id"])
        self.write_str(request["url"])
        self.write_u8(request["target"])
        self.write_bool(request["has_user_activation"])
        self.write_opt_str(request["window_name"])
        self.write_str(request["window_features"])

    def write_call(self, call: dict[str, Any]) -> None:
        self.write_u64(call["id"])
        self.write_u64(call["tab_id"])
        self.write_u64(call["node_id"])
        self.write_str(call["origin"])
        self.write_str(call["url"])
        self.write_bool(call["has_user_activation"])
        self.write_str(call["target"])
        self.write_str(call["method"])
        self.write_str(call["argument_json"])

    def write_measure(self, measure: dict[str, Any]) -> None:
        self.write_u64(measure["tab_id"])
        self.write_u8(measure["mode"])

    def write_request_cancelled(self, cancelled: dict[str, Any]) -> None:
        self.write_u64(cancelled["tab_id"])
        self.write_u8(cancelled["kind"])
        self.write_u64(cancelled["id"])

    def write_hover(self, hover: dict[str, Any]) -> None:
        self.write_u64(hover["tab_id"])
        self.write_bool(hover["is_wanted"])

    def write_invalid_controls(self, invalid: dict[str, Any]) -> None:
        self.write_u64(invalid["tab_id"])
        self.write_u32(len(invalid["controls"]))
        for control in invalid["controls"]:
            self.write_u64(control["node_id"])
            self.write_str(control["message"])

    def write_dismiss(self, dismiss: dict[str, Any]) -> None:
        self.write_u64(dismiss["tab_id"])
        self.write_u64(dismiss["node_id"])
        self.write_opt_str(dismiss["return_value"])

    def write_before_unload(self, page: dict[str, Any]) -> None:
        self.write_u64(page["tab_id"])
        self.write_i32(page["entry_index"])

    def write_tab_destroyed(self, tab: dict[str, Any]) -> None:
        self.write_u64(tab["tab_id"])

    def write_activated(self, activated: dict[str, Any]) -> None:
        self.write_u64(activated["tab_id"])
        self.write_u64(activated["node_id"])

    def write_refreshed(self, refreshed: dict[str, Any]) -> None:
        self.write_u64(refreshed["tab_id"])
        self.write_u64(refreshed["node_id"])
        self.write_bool(refreshed["has_waited"])

    def write_file_offer(self, file: dict[str, Any]) -> None:
        self.write_u64(file["id"])
        self.write_u64(file["tab_id"])
        self.write_str(file["url"])
        self.write_str(file["name"])
        self.write_str(file["type"])
        self.write_opt_u64(file["size"])
        self.write_bool(file["is_attachment"])
        self.write_bool(file["has_user_activation"])

    def write_file_progress(self, progress: dict[str, Any]) -> None:
        self.write_u64(progress["id"])
        self.write_u64(progress["tab_id"])
        self.write_u64(progress["received"])
        self.write_u8(progress["state"])

    def write_file_response(self, response: dict[str, Any]) -> None:
        self.write_opt_str(response["path"])

    def write_devtools_options(self, options: dict[str, Any]) -> None:
        self.write_bool(options["enabled"])
        self.write_str(options["host"])
        self.write_u16(options["port"])
        self.write_bool(options["enable_mcp"])
        self.write_u16(options["mcp_port"])

    def write_devtools_info(self, info: dict[str, Any]) -> None:
        self.write_bool(info["active"])
        self.write_str(info["inspector_url"])
        self.write_str(info["frontend_url"])
        self.write_str(info["mcp_url"])
        self.write_str(info["bearer_token"])
        self.write_u16(info["port"])

    def write_web_frame(self, frame: dict[str, Any]) -> None:
        for name in ("url", "policy", "referrer_policy"):
            self.write_str(frame[name])

    def write_resource_request(self, request: dict[str, Any]) -> None:
        self.write_u64(request["id"])
        self.write_u64(request["node_id"])
        self.write_u8(request["kind"])
        self.write_str(request["url"])
        self.write_str(request["accept"])
        self.write_opt_u64(request["max_bytes"])
        self.write_opt_str(request["known_version"])
        self.write_bool(request["range"] is not None)
        if request["range"]:
            self.write_u64(request["range"]["offset"])
            self.write_opt_u64(request["range"]["length"])

    def write_resource_event(self, event: dict[str, Any]) -> None:
        self.write_u64(event["id"])
        self.write_u64(event["tab_id"])
        self.write_u8(event["part"])
        if event["part_name"] == "answer":
            self.write_str(event["url"])
            self.write_u16(event["status"])
            self.write_str(event["type"])
            self.write_opt_u64(event["size"])
            self.write_u64(event["offset"])
            self.write_opt_str(event["version"])
            self.write_bool(event["can_be_kept"])
        elif event["part_name"] == "bytes":
            self.write_bytes(bytes.fromhex(event["bytes_hex"]))
        elif event["part_name"] == "failure":
            self.write_u8(event["reason"])

    def write_client_profile(self, profile: dict[str, Any]) -> None:
        self.write_str(profile["dialect"])
        self.write_str(profile["media_type"])
        self.write_kv_list(profile["params"])

    def write_dialect_capabilities(self, caps: dict[str, Any]) -> None:
        self.write_str(caps["dialect"])
        self.write_str_list(caps["elements"])
        self.write_str_list(caps["modifiers"])
        self.write_bool(caps["has_signature_probe"])

    def write_reachability_state(self, state: dict[str, Any]) -> None:
        self.write_bool(state["is_connected"])
        self.write_bool(state["is_expensive"])
        self.write_bool(state["is_constrained"])
        self.write_str(state["interface_kind"])

    def write_dialog_response(self, response: dict[str, Any]) -> None:
        self.write_bool(response["accepted"])
        self.write_opt_str(response["text"])

    def write_call_response(self, response: dict[str, Any]) -> None:
        self.write_u8(response["tag"])
        if response["kind"] == "value":
            self.write_str(response["json"])
        elif response["kind"] == "error":
            self.write_str(response["name"])
            self.write_str(response["message"])
        else:
            self.write_bytes(bytes.fromhex(response["data_hex"]))

    def write_font_face_payload(self, ff: dict[str, Any]) -> None:
        self.write_u64(ff["tab_id"])
        self.write_u64(ff["node_id"])
        self.write_str(ff["family"])
        self.write_u16(ff["weight"])
        self.write_u8(ff["style"])
        self.write_u8(ff["display"])
        self.write_opt_str(ff.get("src_url"))
        raw_bytes = bytes.fromhex(ff["font_bytes_hex"]) if ff.get("font_bytes_hex") is not None else None
        self.write_opt_bytes(raw_bytes)

    def write_css_env(self, env: dict[str, float]) -> None:
        self.write_f64(env["safe_area_top"])
        self.write_f64(env["safe_area_right"])
        self.write_f64(env["safe_area_bottom"])
        self.write_f64(env["safe_area_left"])
        self.write_f64(env["keyboard_height"])

    def write_element_definition_spec(self, spec: dict[str, Any]) -> None:
        self.write_str(spec["tag_name"])
        self.write_str_list(spec.get("observed_attributes", []))
        self.write_u8(spec.get("form_role", 0))
        self.write_str_list(spec.get("form_role_attributes", []))
        self.write_u8(spec.get("control_state_schema", 0))
        self.write_str(spec.get("value_alias", ""))
        self.write_str_list(spec.get("value_attributes", []))
        self.write_str_list(spec.get("presence_attributes", []))
        self.write_opt_str(spec.get("default_value"))
        self.write_bool(bool(spec.get("value_is_secret", False)))
        self.write_bool(bool(spec.get("sends_each_member", False)))
        self.write_str_list(spec.get("min_attributes", []))
        self.write_str_list(spec.get("max_attributes", []))
        self.write_str_list(spec.get("step_attributes", []))
        self.write_opt_str(spec.get("default_min"))
        self.write_opt_str(spec.get("default_max"))
        state_attributes = spec.get("state_attributes", [])
        self.write_u32(len(state_attributes))
        for item in state_attributes:
            self.write_u8(item["state"])
            self.write_str(item["name"])
            self.write_opt_str(item["value"])
        self.write_str_list(spec.get("link_attributes", []))
        self.write_u8(spec.get("link_opens", 0))
        self.write_str(spec.get("selection_start_attribute", ""))
        self.write_str(spec.get("selection_end_attribute", ""))
        self.write_str(spec.get("default_aria_role", ""))
        self.write_str_list(spec.get("template_slots", []))
        self.write_bool(bool(spec.get("context_specific_modifiers", False)))
        self.write_str_list(spec.get("js_properties", []))
        self.write_str_list(spec.get("js_methods", []))
        self.write_str_list(spec.get("dispatched_events", []))

    def write_dialect_manifest(self, manifest: dict[str, Any]) -> None:
        self.write_u32(WIRE_MAGIC)
        self.write_str(manifest["dialect"])
        self.write_str(manifest["content_type"])
        self.write_str(manifest["vss_media_type"])
        elements = manifest["elements"]
        self.write_u32(len(elements))
        for el in elements:
            self.write_element_definition_spec(el)
        self.write_str_list(manifest["modifiers"])
        self.write_str_list(manifest["attribute_references"])
        self.write_str_list(manifest["prepared_modifiers"])
        self.write_str_list(manifest["file_modifiers"])
        self.write_str_list(manifest["native_functions"])
        self.write_str_list(manifest["capability_ids"])
        self.write_kv_list(manifest["validation_messages"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def write_bin(path: Path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Suite 1: Wire Protocol Fixtures (fixtures/wire/)
# ---------------------------------------------------------------------------


def element(node_id: int, tag_name: str, children: list[dict[str, Any]] | None = None, **fields: Any) -> dict[str, Any]:
    return {
        "id": node_id,
        "kind": 1,
        "tag_name": tag_name,
        "text_value": "",
        "attributes": [],
        "control_state": {"kind": "none"},
        "interaction_states": 0,
        "resolved_style_statements": None,
        "prepared_modifiers": 0,
        "children": children or [],
        **fields,
    }


def state_attribute(state: str, name: str, value: str | None = None) -> dict[str, Any]:
    """An attribute that says something about its element (client-spec 3.4)."""
    names = [
        "disabled",
        "required",
        "multiline",
        "checked",
        "selected",
        "multiple",
        "read_only",
        "placeholder",
        "day_only",
        "time_only",
        "opaque",
        "seconds",
    ]
    return {"state": names.index(state), "state_name": state, "name": name, "value": value}


def body(node_id: int, children: list[dict[str, Any]], **fields: Any) -> dict[str, Any]:
    """The root of every page."""
    return element(node_id, "body", children, **fields)


def utf16_length(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2


def text(node_id: int, value: str) -> dict[str, Any]:
    return element(node_id, "", kind=2, text_value=value)


def generate_wire_suite(out_dir: Path) -> dict[str, Any]:
    wire_dir = out_dir / "wire"
    wire_dir.mkdir(parents=True, exist_ok=True)

    valid_entries: list[dict[str, Any]] = []
    invalid_entries: list[dict[str, Any]] = []

    def encode(write: Callable[[WireEncoder, Any], None], record: Any) -> bytes:
        enc = WireEncoder()
        write(enc, record)
        return enc.to_bytes()

    def add_valid(name: str, kind: str, raw: bytes, fields: dict[str, Any], event_kind: int | None = None) -> None:
        """Write one fixture. `event_kind` is the host event (crane_mock_event_kind) whose payload it is."""
        sha = write_bin(wire_dir / f"{name}.bin", raw)
        head = {"record_kind": kind}
        if event_kind is not None:
            head["event_kind"] = event_kind
        size = {"byte_length": len(raw), "sha256": sha}
        doc = {"schema_version": 1, "wire_version": WIRE_VERSION, **head}
        if kind in ("RenderCommit", "DialectManifest"):
            doc["magic_hex"] = WIRE_MAGIC_HEX
        write_json(wire_dir / f"{name}.json", {**doc, **fields, **size})
        valid_entries.append({"name": name, "bin": f"{name}.bin", "json": f"{name}.json", **head, **size})

    def add_bundle(
        name: str,
        kind: str,
        write: Callable[[WireEncoder, Any], None],
        records: list[dict[str, Any]],
        event_kind: int | None = None,
        **notes: Any,
    ) -> None:
        """Write several records of one kind into one file, each with its length in front."""
        frames = [encode(write, record) for record in records]
        bundle = WireEncoder()
        bundle.write_u32(len(frames))
        for frame in frames:
            bundle.write_bytes(frame)
        fields = {
            "framing": "u32_count_plus_u32_len_prefixed_frames",
            **notes,
            "count": len(frames),
            "records": [
                {**record, "byte_length": len(frame), "hex": frame.hex()} for record, frame in zip(records, frames)
            ],
        }
        add_valid(name, f"{kind}Bundle", bundle.to_bytes(), fields, event_kind)

    def add_invalid(name: str, kind: str, raw: bytes, expected_errors: list[str], reason: str) -> None:
        sha = write_bin(wire_dir / f"{name}.bin", raw)
        invalid_entries.append({
            "name": name,
            "bin": f"{name}.bin",
            "record_kind": kind,
            "expected_errors": expected_errors,
            "reason": reason,
            "byte_length": len(raw),
            "sha256": sha,
        })

    # -----------------------------------------------------------------------
    # SubtreeNode and ControlState
    # -----------------------------------------------------------------------

    # Every NodeKind, every InteractionStates bit, and absent, empty and filled style lists
    subtree = element(1, "", kind=0, children=[
        element(2, "swiftui+vml", kind=4),
        element(3, "", kind=3, text_value=" A comment "),
        element(
            4,
            "Button",
            attributes=[{"key": "showSheet", "value": ""}, {"key": "aria-label", "value": "Größer 🚀"}],
            interaction_states=0x3F,
            resolved_style_statements=["padding(16)", "font(.headline)"],
            prepared_modifiers=2,
            children=[text(5, "Bigger")],
        ),
        element(6, "template", kind=6, children=[
            element(7, "", kind=5, children=[element(8, "Divider", resolved_style_statements=[])]),
        ]),
    ])
    add_valid("subtree_node", "SubtreeNode", encode(WireEncoder.write_subtree_node, subtree), subtree)

    add_bundle("control_states_all_10_tags", "ControlState", WireEncoder.write_control_state, [
        {"tag": 0, "kind": "none"},
        {"tag": 1, "kind": "text", "value": "Fyre 🚀", "selection_start": 5, "selection_end": 7},
        {"tag": 2, "kind": "checked", "value": True},
        {"tag": 3, "kind": "selection", "values": ["inbox", "archive"]},
        {"tag": 4, "kind": "numeric", "value": -2.5, "min": -10.0, "max": 10.0, "step": None},
        {"tag": 5, "kind": "date", "value": "2026-12-24T18:30:00Z"},
        {"tag": 6, "kind": "multi_date", "values": ["2026-12-24", "2026-12-31"]},
        {"tag": 7, "kind": "color", "value": "#FF9500"},
        {"tag": 8, "kind": "files", "values": ["k3v9x1", "m7c2q4"]},
        {"tag": 9, "kind": "json", "value": '{"low":20,"high":80}'},
    ])

    # -----------------------------------------------------------------------
    # RenderCommit (host event 1)
    # -----------------------------------------------------------------------

    def add_commit(name: str, commit: dict[str, Any]) -> None:
        raw = encode(WireEncoder.write_render_commit, commit)
        add_valid(name, "RenderCommit", raw, commit, event_kind=1)

    add_commit("render_commit_basic", {
        "tab_id": 1,
        "sequence": 1,
        "timestamp_ns": 1734192000000000000,
        "animation": None,
        "style_table": ["padding(16)", "foregroundStyle(#007AFF)", "cornerRadius(12)"],
        "ops": [
            {
                "op": "reset_document",
                "tag": 0,
                "url": "https://app.example/",
                "title": None,
                "is_from_cache": True,
                "clears_saved_templates": False,
                "templates": [],
                "root": body(
                    1,
                    attributes=[{"key": "class", "value": "home"}],
                    resolved_style_statements=["padding(16)"],
                    children=[
                        element(
                            2,
                            "Text",
                            [text(3, "Hello Fyre")],
                            resolved_style_statements=["font(.headline)"],
                            prepared_modifiers=1,
                        ),
                        element(
                            4,
                            "TextField",
                            attributes=[{"key": "placeholder", "value": "Name"}],
                            control_state={"kind": "text", "value": "", "selection_start": 0, "selection_end": 0},
                            interaction_states=4,
                        ),
                        element(
                            5,
                            "Toggle",
                            attributes=[{"key": "role", "value": "switch"}],
                            control_state={"kind": "checked", "value": False},
                        ),
                    ],
                ),
            },
            {"op": "set_attribute", "tag": 3, "node_id": 1, "name": "data-theme", "value": "dark"},
            {
                "op": "set_control_state",
                "tag": 6,
                "node_id": 4,
                "state": {"kind": "text", "value": "Fyre 🚀", "selection_start": 7, "selection_end": 7},
                "acknowledged_edit_revision": 42,
            },
            {
                "op": "set_control_state",
                "tag": 6,
                "node_id": 5,
                "state": {"kind": "checked", "value": True},
                "acknowledged_edit_revision": 0,
            },
            {"op": "set_interned_styles", "tag": 12, "node_id": 1, "indices": [0, 2]},
        ],
    })

    add_commit("render_commit_animation", {
        "tab_id": 1,
        "sequence": 2,
        "timestamp_ns": 1734192000016000000,
        "animation": ".bouncy",
        "style_table": [],
        "ops": [
            {
                "op": "insert_subtree",
                "tag": 1,
                "parent_id": 1,
                "previous_sibling_id": 2,
                "node": element(9, "Text", [text(10, "New")], resolved_style_statements=["transition(.slide)"]),
            },
        ],
    })

    # Every operation once, and those with an optional field also without it. A client can apply this commit.
    add_commit("render_commit_all_14_ops", {
        "tab_id": 3,
        "sequence": 1,
        "timestamp_ns": 1,
        "animation": None,
        "style_table": ["padding(8)", "bold()"],
        "ops": [
            {
                "op": "reset_document",
                "tag": 0,
                "url": "https://app.example/ops",
                "title": "All operations",
                "is_from_cache": False,
                "clears_saved_templates": False,
                "templates": [],
                "root": body(9, [
                    element(1, "VStack", attributes=[{"key": "spacing", "value": "12"}], children=[
                        element(2, "Text", [text(3, "Before")]),
                        element(4, "Slider", control_state={
                            "kind": "numeric", "value": 1.0, "min": 0.0, "max": 5.0, "step": 0.5,
                        }),
                        element(5, "ScrollView", [element(6, "Text")]),
                    ]),
                ]),
            },
            {
                "op": "insert_subtree",
                "tag": 1,
                "parent_id": 1,
                "previous_sibling_id": 2,
                "node": element(7, "Label", resolved_style_statements=["italic()"]),
            },
            {
                "op": "insert_subtree",
                "tag": 1,
                "parent_id": 1,
                "previous_sibling_id": None,
                "node": element(8, "Divider"),
            },
            {"op": "remove_node", "tag": 2, "node_id": 8},
            {"op": "set_attribute", "tag": 3, "node_id": 1, "name": "alignment", "value": "leading"},
            {"op": "remove_attribute", "tag": 4, "node_id": 1, "name": "spacing"},
            {"op": "set_text", "tag": 5, "node_id": 3, "text": "After"},
            {
                "op": "set_control_state",
                "tag": 6,
                "node_id": 4,
                "state": {"kind": "numeric", "value": 2.5, "min": None, "max": None, "step": None},
                "acknowledged_edit_revision": 3,
            },
            {"op": "set_focus", "tag": 7, "node_id": 4},
            {"op": "set_focus", "tag": 7, "node_id": None},
            {"op": "set_interaction_states", "tag": 8, "node_id": 4, "states": 0x11},
            {"op": "scroll_to", "tag": 9, "node_id": 5, "x": 0.0, "y": 120.5, "animated": True},
            {"op": "scroll_into_view", "tag": 10, "node_id": 6, "anchor": 5, "animated": False},
            {"op": "set_resolved_styles", "tag": 11, "node_id": 2, "statements": ["font(.title)"]},
            {"op": "set_resolved_styles", "tag": 11, "node_id": 7, "statements": None},
            {"op": "set_interned_styles", "tag": 12, "node_id": 1, "indices": [1, 0]},
            {"op": "set_prepared_modifiers", "tag": 13, "node_id": 1, "prepared_modifiers": 3},
        ],
    })

    def screen(first_id: int, message: str) -> dict[str, Any]:
        label = element(first_id + 1, "Text", [text(first_id + 2, message)], resolved_style_statements=["bold()"])
        return element(first_id, "VStack", [label], resolved_style_statements=[])

    add_commit("render_commit_lifecycle_templates", {
        "tab_id": 1,
        "sequence": 5,
        "timestamp_ns": 1734192001000000000,
        "animation": None,
        "style_table": [],
        "ops": [
            {
                "op": "reset_document",
                "tag": 0,
                "url": "https://app.example/orders",
                "title": "Orders",
                "is_from_cache": False,
                "clears_saved_templates": True,
                "templates": [
                    {"kind": 0, "kind_name": "launch", "presentation": 0, "root": screen(100, "Welcome")},
                    {"kind": 1, "kind_name": "connecting", "presentation": 1, "root": screen(110, "Connecting")},
                    {"kind": 2, "kind_name": "disconnected", "presentation": 1, "root": screen(120, "Offline")},
                    {"kind": 3, "kind_name": "error", "presentation": 2, "root": screen(130, "Something broke")},
                ],
                "root": body(1, [element(2, "List")]),
            },
        ],
    })

    add_commit("render_commit_u64_max", {
        "tab_id": U64_MAX,
        "tab_id_str": str(U64_MAX),
        "sequence": U64_MAX,
        "sequence_str": str(U64_MAX),
        "timestamp_ns": U64_MAX,
        "timestamp_ns_str": str(U64_MAX),
        "animation": None,
        "style_table": [],
        "ops": [
            {
                "op": "reset_document",
                "tag": 0,
                "url": "https://app.example/",
                "title": None,
                "is_from_cache": False,
                "clears_saved_templates": False,
                "templates": [],
                "root": body(1, [element(U64_MAX, "Slider", id_str=str(U64_MAX))]),
            },
            {
                "op": "set_control_state",
                "tag": 6,
                "node_id": U64_MAX,
                "node_id_str": str(U64_MAX),
                "state": {"kind": "numeric", "value": 99.5, "min": 0.0, "max": 100.0, "step": 0.5},
                "acknowledged_edit_revision": U64_MAX,
                "acknowledged_edit_revision_str": str(U64_MAX),
            },
        ],
    })

    # 2,000 nested elements. The JSON only describes them, because many JSON parsers refuse such a depth.
    depth = 2000
    chain = text(depth + 1, "deep-leaf-2000")
    for level in range(depth, 1, -1):
        chain = element(level, "VStack", [chain])
    chain = body(1, [chain])
    deep_url = "https://app.example/deep"
    deep_commit = {
        "tab_id": 1,
        "sequence": 1,
        "timestamp_ns": 0,
        "animation": None,
        "style_table": [],
        "ops": [
            {
                "op": "reset_document",
                "url": deep_url,
                "title": None,
                "is_from_cache": False,
                "clears_saved_templates": False,
                "templates": [],
                "root": chain,
            },
        ],
    }
    add_valid(
        "deep_tree_2000",
        "RenderCommit",
        encode(WireEncoder.write_render_commit, deep_commit),
        {
            "tab_id": 1,
            "sequence": 1,
            "timestamp_ns": 0,
            "op_count": 1,
            "op_kind": "reset_document",
            "url": deep_url,
            "depth": depth,
            "total_nodes": depth + 1,
            "root_id": 1,
            "root_tag": "body",
            "leaf_id": depth + 1,
            "leaf_kind": 2,
            "leaf_text": "deep-leaf-2000",
        },
        event_kind=1,
    )

    # -----------------------------------------------------------------------
    # InputEvent
    # -----------------------------------------------------------------------

    def typed(value: str) -> dict[str, Any]:
        end = utf16_length(value)
        return {"kind": "text", "value": value, "selection_start": end, "selection_end": end}

    add_bundle(
        "input_events_all_8_tags",
        "InputEvent",
        WireEncoder.write_input_event,
        [
            {"tag": 0, "kind": "activate", "node_id": 42},
            {
                "tag": 1,
                "kind": "edit_control",
                "node_id": 4,
                "state": typed("hello"),
                "edit_revision": 7,
                "is_final": True,
                "is_from_user": True,
            },
            {
                "tag": 2,
                "kind": "key",
                "node_id": 4,
                "key": "Enter",
                "code": "Enter",
                "is_down": True,
                "modifiers": 9,
            },
            {"tag": 3, "kind": "ime", "node_id": 4, "phase": 1, "phase_name": "update", "text": "にほん"},
            {"tag": 4, "kind": "focus", "node_id": None},
            {"tag": 5, "kind": "hover", "node_id": 42, "is_hovering": True},
            {
                "tag": 6,
                "kind": "custom_event",
                "node_id": 99,
                "name": "dismiss",
                "detail_json": '{"reason":"escape"}',
                "is_from_user": True,
            },
            # A control says itself that what the user has entered is wrong
            {"tag": 7, "kind": "set_validity", "node_id": 4, "message": "The lower price is above the upper one."},
        ],
        allowed_tags=[0, 1, 2, 3, 4, 5, 6, 7],
        forbidden_tags=[8],
    )

    def edit(value: str, revision: int, is_final: bool) -> dict[str, Any]:
        return {
            "tag": 1,
            "kind": "edit_control",
            "node_id": 4,
            "state": typed(value),
            "edit_revision": revision,
            "is_final": is_final,
            "is_from_user": True,
        }

    def ime(phase: int, phase_name: str, value: str) -> dict[str, Any]:
        return {"tag": 3, "kind": "ime", "node_id": 4, "phase": phase, "phase_name": phase_name, "text": value}

    def custom_event(node_id: int, name: str, is_from_user: bool) -> dict[str, Any]:
        return {
            "tag": 6,
            "kind": "custom_event",
            "node_id": node_id,
            "name": name,
            "detail_json": None,
            "is_from_user": is_from_user,
        }

    # A user focuses a text field, sees a hint appear, types, composes twice and presses Return
    add_bundle("input_events_text_editing", "InputEvent", WireEncoder.write_input_event, [
        {"tag": 2, "kind": "key", "node_id": None, "key": "Tab", "code": "Tab", "is_down": False, "modifiers": 0},
        {"tag": 4, "kind": "focus", "node_id": 4},
        custom_event(5, "hintShown", False),
        edit("H", 1, False),
        ime(0, "start", ""),
        ime(1, "update", "に"),
        ime(3, "cancel", ""),
        ime(0, "start", ""),
        ime(2, "end", "日"),
        edit("H日", 2, False),
        edit("H日", 3, True),
        custom_event(4, "submit", True),
    ])

    # -----------------------------------------------------------------------
    # Host events 2 to 11
    # -----------------------------------------------------------------------

    navigation = {
        "tab_id": 1,
        "kind": 1,
        "kind_name": "same_document_push",
        "url": "https://app.example/orders/5#items",
        "title": "Order 5",
        "entry_index": 2,
        "entry_key": "entry-2",
        "presentation_hint": 1,
        "presentation_hint_name": "push",
        "is_restored": False,
        "source_node_id": 12,
    }
    add_valid(
        "host_event_navigation",
        "NavigationEvent",
        encode(WireEncoder.write_navigation_event, navigation),
        navigation,
        event_kind=2,
    )
    back = {
        "tab_id": 1,
        "kind": 0,
        "kind_name": "committed",
        "url": "https://app.example/orders",
        "title": "Orders",
        "entry_index": 1,
        "entry_key": "entry-1",
        "presentation_hint": 0,
        "presentation_hint_name": "none",
        "is_restored": True,
        "source_node_id": None,
    }
    add_valid(
        "host_event_navigation_restored",
        "NavigationEvent",
        encode(WireEncoder.write_navigation_event, back),
        back,
        event_kind=2,
    )

    dialog = {
        "id": 9,
        "tab_id": 1,
        "kind": 2,
        "kind_name": "prompt",
        "origin": "https://app.example",
        "message": "What is your name?",
        "default_text": "Ada",
    }
    add_valid(
        "host_event_dialog_request",
        "DialogRequest",
        encode(WireEncoder.write_dialog_request, dialog),
        dialog,
        event_kind=3,
    )
    # Whether to leave the page, and whether to send a form a second time. The client has the words for both
    for name, kind, kind_name in (
        ("host_event_dialog_beforeunload", 3, "beforeunload"),
        ("host_event_dialog_send_again", 4, "send a form again"),
    ):
        question = {**dialog, "id": 10, "kind": kind, "kind_name": kind_name, "message": "", "default_text": ""}
        add_valid(name, "DialogRequest", encode(WireEncoder.write_dialog_request, question), question, event_kind=3)

    console = {"tab_id": 2, "level": 3, "level_name": "warning", "message": "Unknown option: größe"}
    add_valid(
        "host_event_console",
        "ConsoleMessage",
        encode(WireEncoder.write_console_message, console),
        console,
        event_kind=4,
    )

    failure = {
        "tab_id": 1,
        "url": "https://app.example/orders",
        "message": "Service Unavailable",
        "status_code": 503,
        "is_offline": False,
    }
    add_valid(
        "host_event_navigation_failure",
        "NavigationFailure",
        encode(WireEncoder.write_navigation_failure, failure),
        failure,
        event_kind=5,
    )

    offline = {**failure, "message": "No connection", "status_code": None, "is_offline": True}
    add_bundle(
        "host_event_connection_state",
        "ConnectionState",
        WireEncoder.write_connection_state,
        [
            {"tag": 0, "kind": "launch"},
            {"tag": 1, "kind": "connecting"},
            {"tag": 2, "kind": "connected"},
            {"tag": 3, "kind": "disconnected", "reason": "The server went away"},
            {"tag": 4, "kind": "error", "failure": offline},
        ],
        event_kind=6,
    )

    raw_sfnt = bytes([
        0x00, 0x01, 0x00, 0x00,  # TrueType sfnt version 1.0
        0xFF, 0xFE, 0x80, 0xC0,  # Deliberately invalid UTF-8 bytes
        0x00, 0x0C, 0x00, 0x80,
        0x00, 0x03, 0x00, 0x40,
        0xDE, 0xAD, 0xBE, 0xEF,
    ])
    font_face = {
        "tab_id": 1,
        "node_id": 77,
        "family": "FyreSans",
        "weight": 600,
        "style": 0,
        "style_name": "normal",
        "display": 2,
        "display_name": "swap",
        "src_url": "https://cdn.fyre.dev/fonts/fyre-sans-semibold.ttf",
        "font_bytes_len": len(raw_sfnt),
        "font_bytes_hex": raw_sfnt.hex(),
        "font_bytes_is_valid_utf8": False,
    }
    add_valid(
        "font_face_binary",
        "FontFacePayload",
        encode(WireEncoder.write_font_face_payload, font_face),
        font_face,
        event_kind=7,
    )
    # The page has written no address, or one that is not valid. The client sends `error` to the element
    without_address = {
        "tab_id": 1,
        "node_id": 78,
        "family": "FyreSans",
        "weight": 400,
        "style": 1,
        "style_name": "italic",
        "display": 0,
        "display_name": "auto",
        "src_url": None,
        "font_bytes_hex": None,
    }
    add_valid(
        "font_face_without_address",
        "FontFacePayload",
        encode(WireEncoder.write_font_face_payload, without_address),
        without_address,
        event_kind=7,
    )

    open_url = {
        "tab_id": 1,
        "url": "https://news.example/today",
        "target": 0,
        "target_name": "browser",
        "has_user_activation": True,
        "window_name": None,
        "window_features": "",
    }
    add_valid("host_event_open_url", "OpenURL", encode(WireEncoder.write_open_url, open_url), open_url, event_kind=8)
    # The same window shows every address with this name
    in_a_window = {
        **open_url,
        "url": "https://app.example/orders/5/print",
        "target": 1,
        "target_name": "new window",
        "window_name": "print",
        "window_features": "width=400,height=600",
    }
    raw_window = encode(WireEncoder.write_open_url, in_a_window)
    add_valid("host_event_open_url_in_a_window", "OpenURL", raw_window, in_a_window, event_kind=8)

    call = {
        "id": 12,
        "tab_id": 1,
        "node_id": 0,
        "origin": "https://app.example",
        "url": "https://app.example/orders/5",
        "has_user_activation": True,
        "target": "fyre.clipboard",
        "method": "write",
        "argument_json": '{"text":"Order 5"}',
    }
    raw_call = encode(WireEncoder.write_call, call)
    add_valid("host_event_call", "Call", raw_call, call, event_kind=9)

    measure = {"tab_id": 1, "mode": 2, "mode_name": "until stopped"}
    add_valid("host_event_measure", "Measure", encode(WireEncoder.write_measure, measure), measure, event_kind=10)

    dialog_cancelled = {"tab_id": 1, "kind": 0, "kind_name": "dialog", "id": 9}
    call_cancelled = {"tab_id": 1, "kind": 1, "kind_name": "call", "id": 12}
    add_bundle(
        "host_event_request_cancelled",
        "RequestCancelled",
        WireEncoder.write_request_cancelled,
        [dialog_cancelled, call_cancelled],
        event_kind=11,
    )

    hovers = [{"tab_id": 1, "is_wanted": True}, {"tab_id": 2, "is_wanted": False}]
    add_bundle("host_event_hover", "Hover", WireEncoder.write_hover, hovers, event_kind=12)

    wrong_controls = [
        {"node_id": 21, "message": "Fülle dieses Feld aus."},
        {"node_id": U64_MAX, "message": "Der Name „Ada“ ist vergeben."},
    ]
    add_bundle(
        "host_event_invalid_controls",
        "InvalidControls",
        WireEncoder.write_invalid_controls,
        # After the second one, the message on the screen goes
        [{"tab_id": 1, "controls": wrong_controls}, {"tab_id": 1, "controls": []}],
        event_kind=13,
    )
    add_bundle(
        "host_event_dismiss",
        "Dismiss",
        WireEncoder.write_dismiss,
        [{"tab_id": 1, "node_id": 30, "return_value": value} for value in ("delete", "", None)],
        event_kind=14,
    )

    add_bundle(
        "host_event_beforeunload",
        "BeforeUnload",
        WireEncoder.write_before_unload,
        # The page at this entry can ask, and then none
        [{"tab_id": 1, "entry_index": 2}, {"tab_id": 1, "entry_index": -1}],
        event_kind=15,
    )
    destroyed = {"tab_id": 2}
    add_valid(
        "host_event_tab_destroyed", "TabDestroyed", encode(WireEncoder.write_tab_destroyed, destroyed), destroyed, event_kind=16
    )

    invoice = {
        "id": 14,
        "tab_id": 1,
        "url": "https://app.example/invoices/42",
        "name": "Rechnung für März.pdf",
        "type": "application/pdf",
        "size": 5 * 1024 * MIB,
        "is_attachment": True,
        "has_user_activation": True,
    }
    # The server says little about this one, and nobody has tapped for it
    unknown = {
        **invoice,
        "id": 15,
        "url": "https://app.example/",
        "name": "",
        "type": "application/octet-stream",
        "size": None,
        "is_attachment": False,
        "has_user_activation": False,
    }
    add_bundle("host_event_file", "FileOffer", WireEncoder.write_file_offer, [invoice, unknown], event_kind=17)
    file_states = ("loading", "complete", "broken off", "cannot be written")
    add_bundle(
        "host_event_file_progress",
        "FileProgress",
        WireEncoder.write_file_progress,
        [
            {"id": 14, "tab_id": 1, "received": received, "state": state, "state_name": file_states[state]}
            for state, received in enumerate((4097 * MIB, invoice["size"], 0, 65536))
        ],
        event_kind=18,
    )

    # A link for a push, and then a step back to a page that the engine does not have any more
    started = [
        {"tab_id": 1, "url": "https://app.example/report", "entry_key": None, "presentation_hint": 1, "source_node_id": 21},
        {"tab_id": 1, "url": "https://app.example/", "entry_key": "entry-1", "presentation_hint": 0, "source_node_id": None},
    ]
    add_bundle("host_event_navigation_started", "NavigationStarted", WireEncoder.write_navigation_started, started, event_kind=19)
    reasons = ("superseded", "stopped", "no page", "file", "failure", "other website")
    add_bundle(
        "host_event_navigation_aborted",
        "NavigationAborted",
        WireEncoder.write_navigation_aborted,
        [{"tab_id": 1, "reason": reason, "reason_name": name} for reason, name in enumerate(reasons)],
        event_kind=20,
    )

    # An image from its first byte to its last one, the answer to a request for a part of a video, and each way to get no file
    about = {"id": 21, "tab_id": 1}
    image = {"url": "https://cdn.example/a.png", "status": 200, "type": "image/png", "size": 3, "offset": 0}
    part = {"url": "https://cdn.example/film.mp4", "status": 206, "type": "video/mp4", "size": 5 * 1024 * MIB, "offset": 65536}
    parts = [
        {**about, "part": 0, "part_name": "answer", **image, "version": "If-None-Match https://cdn.example/a.png 1", "can_be_kept": True},
        {**about, "part": 1, "part_name": "bytes", "bytes_hex": "00fffe"},
        {**about, "part": 2, "part_name": "end"},
        {**about, "id": 22, "part": 0, "part_name": "answer", **part, "version": None, "can_be_kept": False},
    ]
    failures = ("no answer", "not allowed", "too large", "damaged")
    parts += [{**about, "part": 3, "part_name": "failure", "reason": i, "reason_name": name} for i, name in enumerate(failures)]
    add_bundle("host_event_resource", "ResourceEvent", WireEncoder.write_resource_event, parts, event_kind=21)
    activated = {"tab_id": 1, "node_id": 21}
    add_valid("host_event_activated", "Activated", encode(WireEncoder.write_activated, activated), activated, event_kind=22)
    add_bundle("host_event_refreshed", "Refreshed", WireEncoder.write_refreshed, [{**activated, "has_waited": has_waited} for has_waited in (True, False)], event_kind=23)

    # -----------------------------------------------------------------------
    # Everything else that a client sends
    # -----------------------------------------------------------------------

    profile = {
        "dialect": "swiftui",
        "media_type": "text/swiftui+vml",
        "params": [
            {"key": "target", "value": "ios"},
            {"key": "os", "value": "26.0"},
            {"key": "color-scheme", "value": "dark"},
            {"key": "reduced-motion", "value": "false"},
            {"key": "tz", "value": "America/New_York"},
        ],
    }
    add_valid("client_profile", "ClientProfile", encode(WireEncoder.write_client_profile, profile), profile)

    capabilities = {
        "dialect": "swiftui",
        "elements": ["VStack", "Text", "Link"],
        "modifiers": ["padding", "font"],
        "has_signature_probe": True,
    }
    add_valid(
        "dialect_capabilities",
        "DialectCapabilities",
        encode(WireEncoder.write_dialect_capabilities, capabilities),
        capabilities,
    )

    css_env = {
        "safe_area_top": 59.0,
        "safe_area_right": 0.0,
        "safe_area_bottom": 34.0,
        "safe_area_left": 12.5,
        "keyboard_height": 336.25,
    }
    add_valid(
        "css_env_physical",
        "CSSEnv",
        encode(WireEncoder.write_css_env, css_env),
        {"field_order": list(css_env), **css_env},
    )

    reachability = {
        "is_connected": True,
        "is_expensive": True,
        "is_constrained": False,
        "interface_kind": "cellular",
    }
    add_valid(
        "reachability_state",
        "ReachabilityState",
        encode(WireEncoder.write_reachability_state, reachability),
        reachability,
    )

    dialog_response = {"accepted": True, "text": "Grace"}
    add_valid(
        "dialog_response",
        "DialogResponse",
        encode(WireEncoder.write_dialog_response, dialog_response),
        dialog_response,
    )

    add_bundle("call_responses_all_3_tags", "CallResponse", WireEncoder.write_call_response, [
        {"tag": 0, "kind": "value", "json": '{"text":"Grüße 🚀"}'},
        {"tag": 1, "kind": "error", "name": "NotAllowedError", "message": "This call needs a tap"},
        {"tag": 2, "kind": "bytes", "data_hex": "00fffe80c0"},
    ])

    # Where the engine writes the file, and that the client does not want it
    paths = ("/private/var/tmp/files/14/file", None)
    add_bundle("file_responses", "FileResponse", WireEncoder.write_file_response, [{"path": path} for path in paths])

    # The servers of a debug build. Only the one for MCP has a token.
    wanted_servers = {"enabled": True, "host": "127.0.0.1", "port": 9222, "enable_mcp": False, "mcp_port": 0}
    add_bundle("devtools_options", "DevToolsOptions", WireEncoder.write_devtools_options, [
        wanted_servers,
        {**wanted_servers, "host": "::1", "port": 0, "enable_mcp": True, "mcp_port": 9333},
        {**wanted_servers, "enabled": False, "host": "", "port": 0},
    ])
    servers = {"active": True, "inspector_url": "ws://127.0.0.1:9222/devtools/page/1", "frontend_url": "http://127.0.0.1:9222/", "port": 9222}
    add_bundle("devtools_infos", "DevToolsInfo", WireEncoder.write_devtools_info, [
        {**servers, "mcp_url": "", "bearer_token": ""},
        {**servers, "mcp_url": "http://127.0.0.1:9333/mcp", "bearer_token": BEARER_TOKEN},
        {"active": False, "inspector_url": "", "frontend_url": "", "mcp_url": "", "bearer_token": "", "port": 0},
    ])

    # One of each kind. The client still has the image, takes only some types of fonts, and wants the parts of a video. The playlist of a
    # stream holds its key itself.
    wanted = {"id": 21, "node_id": 14, "accept": "", "max_bytes": 32 * MIB, "known_version": None, "range": None}
    add_bundle("resource_requests", "ResourceRequest", WireEncoder.write_resource_request, [
        {**wanted, "kind": 0, "kind_name": "image", "url": "../a.png", "known_version": "If-None-Match https://cdn.example/a.png 1"},
        {**wanted, "kind": 1, "kind_name": "font", "url": "https://cdn.example/a.ttf", "node_id": 0, "accept": "font/ttf, font/otf"},
        {**wanted, "kind": 2, "kind_name": "model", "url": "/chair.usdz"},
        {**wanted, "kind": 3, "kind_name": "video", "url": "/film.mp4", "max_bytes": None, "range": {"offset": 5 * 1024 * MIB, "length": 2}},
        {**wanted, "kind": 3, "kind_name": "video", "url": "/film.mp4", "max_bytes": None, "range": {"offset": 0, "length": None}},
        {**wanted, "kind": 4, "kind_name": "part", "url": "data:application/octet-stream;base64,MDEyMzQ1Njc4OWFiY2RlZg=="},
    ])

    # A website inside of a page. Most pages say nothing about them.
    website = "https://parcels.example/track/42?a=1#map"
    add_bundle("web_frames", "WebFrame", WireEncoder.write_web_frame, [
        {"url": website, "policy": "", "referrer_policy": ""},
        {"url": website, "policy": "frame-src 'self' https:, frame-src https://parcels.example; sandbox allow-scripts", "referrer_policy": "no-referrer"},
    ])

    def definition(tag_name: str, **fields: Any) -> dict[str, Any]:
        return {
            "tag_name": tag_name,
            "observed_attributes": [],
            "form_role": 0,
            "form_role_attributes": [],
            "control_state_schema": 0,
            "value_alias": "",
            "value_attributes": [],
            "presence_attributes": [],
            "default_value": None,
            "value_is_secret": False,
            "sends_each_member": False,
            "min_attributes": [],
            "max_attributes": [],
            "step_attributes": [],
            "default_min": None,
            "default_max": None,
            "state_attributes": [],
            "link_attributes": [],
            "link_opens": 0,
            "selection_start_attribute": "",
            "selection_end_attribute": "",
            "default_aria_role": "",
            "template_slots": [],
            "context_specific_modifiers": False,
            "js_properties": [],
            "js_methods": [],
            "dispatched_events": [],
            **fields,
        }

    # PascalCase <Link> and <Title> are elements of the dialect, not the reserved tags of the envelope
    manifest_record = {
        "dialect": "swiftui",
        "content_type": "text/swiftui+vml",
        "vss_media_type": "text/swiftui+vss",
        "elements": [
            definition("VStack", observed_attributes=["spacing", "alignment"], default_aria_role="group"),
            definition(
                "Link",
                observed_attributes=["destination"],
                link_attributes=["destination"],
                link_opens=2,
                default_aria_role="link",
                template_slots=["label"],
                js_properties=["destination"],
                dispatched_events=["click"],
            ),
            definition(
                "Title",
                observed_attributes=["aria-level"],
                default_aria_role="heading",
                context_specific_modifiers=True,
            ),
            definition(
                "TextField",
                observed_attributes=["placeholder", "disabled"],
                form_role=2,
                control_state_schema=1,
                value_alias="text",
                state_attributes=[
                    state_attribute("required", "required"),
                    state_attribute("multiline", "axis", "vertical"),
                    state_attribute("read_only", "readonly"),
                    state_attribute("placeholder", "placeholder"),
                    state_attribute("placeholder", "prompt"),
                ],
                selection_start_attribute="selectionStart",
                selection_end_attribute="selectionEnd",
                default_aria_role="textbox",
                template_slots=["label"],
                js_properties=["value", "disabled"],
                js_methods=["focus", "blur"],
                dispatched_events=["input", "change", "submit"],
            ),
            definition(
                "SecureField",
                observed_attributes=["placeholder", "disabled"],
                form_role=2,
                control_state_schema=1,
                value_alias="text",
                value_is_secret=True,
                default_aria_role="textbox",
                js_properties=["value"],
            ),
            definition(
                "Slider",
                observed_attributes=["min", "max", "step", "disabled"],
                form_role=2,
                control_state_schema=4,
                # `in="0...100"` holds both ends
                min_attributes=["min", "Minimum"],
                max_attributes=["max", "Maximum"],
                step_attributes=["step"],
                # The range without any of them
                default_min="0",
                default_max="1",
                default_aria_role="slider",
                js_properties=["value", "disabled"],
                dispatched_events=["input", "change"],
            ),
            # An element that the app adds. It says nothing about a smallest value and a step
            definition(
                "RatingControl",
                control_state_schema=4,
                value_attributes=["Value"],
                max_attributes=["MaxRating"],
            ),
            # Another one, which speaks like WinUI. `IsEnabled` is the opposite of `disabled`, and two words mean `multiple`
            definition(
                "OrderList",
                control_state_schema=3,
                value_attributes=["SelectedItems"],
                state_attributes=[
                    state_attribute("disabled", "IsEnabled", "False"),
                    state_attribute("multiple", "SelectionMode", "Multiple"),
                    state_attribute("multiple", "SelectionMode", "Extended"),
                    state_attribute("checked", "IsChecked"),
                    state_attribute("selected", "IsSelected"),
                ],
            ),
            definition(
                "Toggle",
                form_role=2,
                control_state_schema=2,
                value_alias="isOn",
                default_aria_role="switch",
            ),
            # It is open as long as the page does not say anything else
            definition("Section", control_state_schema=2, value_attributes=["isExpanded"], default_value="true"),
            # A control of an app with a value of its own, which a form sends member by member
            definition("PriceRange", form_role=2, control_state_schema=9, sends_each_member=True),
            definition("WebForm", form_role=1),
            definition("Button", form_role=3, default_aria_role="button"),
            definition("NavigationLink", link_attributes=["destination"], link_opens=1, default_aria_role="link", dispatched_events=["click"]),
            # Always has several lines
            definition(
                "TextEditor",
                form_role=2,
                control_state_schema=1,
                value_alias="text",
                state_attributes=[state_attribute("multiline", "")],
            ),
            # Without a value, it has the moment when it came into the page
            definition(
                "DatePicker",
                form_role=2,
                control_state_schema=5,
                value_alias="selection",
                default_value="now",
                state_attributes=[
                    state_attribute("day_only", "displayedComponents", "date"),
                    state_attribute("day_only", "displayedComponents", ".date"),
                    state_attribute("time_only", "displayedComponents", "hourAndMinute"),
                    state_attribute("time_only", "displayedComponents", "hourMinuteAndSecond"),
                    state_attribute("seconds", "displayedComponents", "hourMinuteAndSecond"),
                ],
            ),
            definition(
                "ColorPicker",
                form_role=2,
                control_state_schema=7,
                value_alias="selection",
                default_value="#000000",
                state_attributes=[state_attribute("opaque", "supportsOpacity", "false")],
            ),
            # Without one of these attributes, it only arranges its rows and is no control
            definition(
                "List",
                form_role=2,
                form_role_attributes=["value", "selection"],
                control_state_schema=3,
                value_alias="selection",
                default_aria_role="list",
            ),
            # The user chooses files with it, and it needs no modifier for that. Its files are in no ControlState
            definition(
                "PhotosPicker",
                form_role=2,
                control_state_schema=8,
                default_aria_role="button",
                dispatched_events=["input", "change"],
            ),
        ],
        "modifiers": [
            "padding",
            "foregroundStyle",
            "cornerRadius",
            "font",
            "sheet",
            "digitalCrownRotation",
            "scaleEffect",
            "rotationEffect",
        ],
        "attribute_references": ["sheet.isPresented", "digitalCrownRotation.0"],
        "prepared_modifiers": ["scaleEffect", "rotationEffect"],
        "file_modifiers": ["fileImporter", "photosPicker"],
        "native_functions": ["hapticFeedback"],
        "capability_ids": ["fyre.clipboard", "fyre.filePicker", "fyre.files", "fyre.share", "fyre.haptics"],
        "validation_messages": [
            {"key": "valueMissing", "value": "Fill out this field."},
            {"key": "tooShort", "value": "Use at least {minlength} characters. There are only {length}."},
        ],
    }
    add_valid(
        "dialect_manifest_basic",
        "DialectManifest",
        encode(WireEncoder.write_dialect_manifest, manifest_record),
        manifest_record,
    )

    # -----------------------------------------------------------------------
    # Invalid / Adversarial Wire Fixtures (ALL MUST BE REJECTED CLEANLY)
    # -----------------------------------------------------------------------

    def commit_head(style_count: int = 0) -> WireEncoder:
        """A RenderCommit of tab 1 up to and including the length of its style table."""
        enc = WireEncoder()
        enc.write_u32(WIRE_MAGIC)
        enc.write_u64(1)  # tab_id
        enc.write_u64(1)  # sequence
        enc.write_u64(0)  # timestamp_ns
        enc.write_opt_str(None)  # animation
        enc.write_u32(style_count)
        return enc

    def reset_head(template_count: int = 0) -> WireEncoder:
        """A RenderCommit up to the root of its only operation, a reset_document."""
        enc = commit_head()
        enc.write_u32(1)  # op_count
        enc.write_u8(0)  # reset_document
        enc.write_str("https://app.example/")
        enc.write_opt_str(None)  # title
        enc.write_bool(False)  # is_from_cache
        enc.write_bool(False)  # clears_saved_templates
        enc.write_u32(template_count)
        return enc

    empty_commit = commit_head()
    empty_commit.write_u32(0)  # op_count
    after_magic = empty_commit.to_bytes()[4:]
    add_invalid(
        "invalid_magic",
        "RenderCommit",
        struct.pack("<I", 0xDEADBEEF) + after_magic,
        ["InvalidMagic"],
        "Magic bytes EF BE AD DE do not match FYRE_WIRE_V2 magic 02 52 59 46 (0x46595202).",
    )
    add_invalid(
        "invalid_magic_v1",
        "RenderCommit",
        struct.pack("<I", 0x46595201) + after_magic,
        ["InvalidMagic"],
        "Magic bytes 01 52 59 46 belong to FYRE_WIRE_V1. A client and an engine speak one version only.",
    )

    enc = WireEncoder()
    enc.write_u8(8)  # There is no event that changes an attribute
    enc.write_u64(10)
    enc.write_str("isPresented")
    enc.write_str("false")
    add_invalid(
        "invalid_input_tag_8_attribute_mutation",
        "InputEvent",
        enc.to_bytes(),
        ["InvalidTag"],
        "InputEvent tag 8 is unknown; only tags 0..7 are valid, and none of them changes an attribute.",
    )

    add_invalid(
        "invalid_open_url_target",
        "OpenURL",
        encode(WireEncoder.write_open_url, {**open_url, "target": 2}),
        ["InvalidTag"],
        "OpenURL target 2 is unknown; only 0 (browser) and 1 (new window) are valid.",
    )

    add_invalid(
        "invalid_request_cancelled_kind",
        "RequestCancelled",
        encode(WireEncoder.write_request_cancelled, {**call_cancelled, "kind": 2}),
        ["InvalidTag"],
        "RequestCancelled kind 2 is unknown; only 0 (dialog) and 1 (call) are valid.",
    )

    add_invalid(
        "invalid_file_state",
        "FileProgress",
        encode(WireEncoder.write_file_progress, {"id": 14, "tab_id": 1, "received": 0, "state": 4}),
        ["InvalidTag"],
        "The state 4 of a file is unknown; only 0 (loading) to 3 (cannot be written) are valid.",
    )

    add_invalid(
        "invalid_abort_reason",
        "NavigationAborted",
        encode(WireEncoder.write_navigation_aborted, {"tab_id": 1, "reason": 6}),
        ["InvalidTag"],
        "The reason 6 is unknown; only 0 (superseded) to 5 (other website) are valid.",
    )

    add_invalid(
        "invalid_resource_kind",
        "ResourceRequest",
        encode(WireEncoder.write_resource_request, {**wanted, "kind": 5, "url": "/a"}),
        ["InvalidTag"],
        "The kind 5 of a file is unknown; only 0 (image) to 4 (part) are valid.",
    )

    add_invalid(
        "invalid_resource_part",
        "ResourceEvent",
        encode(WireEncoder.write_resource_event, {**about, "part": 4, "part_name": "unknown"}),
        ["InvalidTag"],
        "The part 4 of a file is unknown; only 0 (answer) to 3 (failure) are valid.",
    )

    add_invalid(
        "invalid_resource_failure",
        "ResourceEvent",
        encode(WireEncoder.write_resource_event, {**about, "part": 3, "part_name": "failure", "reason": 4}),
        ["InvalidTag"],
        "The reason 4 is unknown; only 0 (no answer) to 3 (damaged) are valid.",
    )

    unknown_state = {**state_attribute("placeholder", "PlaceholderText"), "state": 12}
    add_invalid(
        "invalid_element_state",
        "DialectManifest",
        encode(
            WireEncoder.write_dialect_manifest,
            {**manifest_record, "elements": [definition("TextBox", state_attributes=[unknown_state])]},
        ),
        ["InvalidTag"],
        "The state 12 of an attribute is unknown; only 0 (disabled) to 11 (seconds) are valid.",
    )

    add_invalid(
        "invalid_form_role",
        "DialectManifest",
        encode(
            WireEncoder.write_dialect_manifest,
            {**manifest_record, "elements": [definition("TextBox", form_role=4)]},
        ),
        ["InvalidTag"],
        "The form_role 4 is unknown; only 0 (none), 1 (form), 2 (control) and 3 (button) are valid.",
    )

    add_invalid(
        "invalid_control_state_schema",
        "DialectManifest",
        encode(
            WireEncoder.write_dialect_manifest,
            {**manifest_record, "elements": [definition("TextBox", form_role=2, control_state_schema=10)]},
        ),
        ["InvalidTag"],
        "The control_state_schema 10 is unknown; only 0 (none) to 9 (json) are valid.",
    )

    add_invalid(
        "invalid_link_opens",
        "DialectManifest",
        encode(
            WireEncoder.write_dialect_manifest,
            {**manifest_record, "elements": [definition("Link", link_attributes=["destination"], link_opens=3)]},
        ),
        ["InvalidTag"],
        "The link_opens 3 is unknown; only 0 (in place), 1 (push) and 2 (in the browser) are valid.",
    )

    enc = WireEncoder()
    enc.write_u8(3)
    enc.write_str("{}")
    add_invalid(
        "invalid_call_response_tag_3",
        "CallResponse",
        enc.to_bytes(),
        ["InvalidTag"],
        "CallResponse tag 3 is unknown; only 0 (value), 1 (error) and 2 (bytes) are valid.",
    )

    enc = commit_head(style_count=1)
    enc.write_bytes(b"bad\xff\xfeutf8")  # Invalid UTF-8 inside str field
    enc.write_u32(0)  # op_count
    add_invalid(
        "invalid_utf8_in_string",
        "RenderCommit",
        enc.to_bytes(),
        ["InvalidUtf8"],
        "Contains invalid UTF-8 bytes 0xFF 0xFE inside a UTF-8 str field in style_table.",
    )

    too_many = ["LimitExceeded", "UnexpectedEof"]
    raw = commit_head(style_count=0xFFFFFFFF).to_bytes()
    add_invalid(
        "oom_prealloc_bomb_str_list",
        "RenderCommit",
        raw,
        too_many,
        f"{len(raw)}-byte frame declaring style_table count=0xFFFFFFFF (~76 GiB preallocation bomb).",
    )

    enc = commit_head()
    enc.write_u32(0xFFFFFFFF)  # op_count
    raw = enc.to_bytes()
    add_invalid(
        "oom_prealloc_bomb_ops",
        "RenderCommit",
        raw,
        too_many,
        f"Tiny {len(raw)}-byte frame declaring op_count=0xFFFFFFFF.",
    )

    leaf = encode(WireEncoder.write_subtree_node, body(1, []))
    add_invalid(
        "oom_prealloc_bomb_children",
        "RenderCommit",
        reset_head().to_bytes() + leaf[:-4] + struct.pack("<I", 0xFFFFFFFF),  # child_count comes last
        too_many,
        "Tiny frame declaring SubtreeNode child_count=0xFFFFFFFF.",
    )

    add_invalid(
        "oom_prealloc_bomb_templates",
        "RenderCommit",
        reset_head(template_count=0xFFFFFFFF).to_bytes(),
        too_many,
        "Tiny frame declaring template_count=0xFFFFFFFF in a reset_document.",
    )

    add_invalid(
        "trailing_bytes",
        "RenderCommit",
        reset_head().to_bytes() + leaf + b"\xff",
        ["TrailingBytes"],
        "Valid RenderCommit followed by 1 unconsumed trailing byte (0xFF).",
    )

    enc = reset_head()
    enc.write_u64(1)  # node id
    enc.write_u8(1)  # kind = element
    enc.write_u32(4)  # tag_name length = 4 ("body")
    enc.write_raw(b"bo")  # Truncated mid-string!
    add_invalid(
        "truncated_frame",
        "RenderCommit",
        enc.to_bytes(),
        ["UnexpectedEof"],
        "Truncated mid-SubtreeNode tag_name field (declared 4 bytes, only 2 remain).",
    )

    add_invalid(
        "truncated_call",
        "Call",
        raw_call[: raw_call.index(b"write")],
        ["UnexpectedEof"],
        "A Call that ends after the length of its method name.",
    )

    manifest = {
        "schema_version": 1,
        "wire_version": WIRE_VERSION,
        "magic_u32": WIRE_MAGIC,
        "magic_hex_le": WIRE_MAGIC_HEX,
        "client_spec_version": CLIENT_SPEC_VERSION,
        "valid": valid_entries,
        "invalid": invalid_entries,
    }
    write_json(wire_dir / "manifest.json", manifest)
    return manifest


# ---------------------------------------------------------------------------
# Suite 2: NodeStore Sequence & Atomicity (fixtures/store/)
# ---------------------------------------------------------------------------


def generate_store_scenarios() -> list[dict[str, Any]]:
    """Repair after lost commits, and commits that are applied as a whole or not at all (4.2, 4.4)."""

    def page(state: str) -> dict[str, Any]:
        """The nodes of the page below, as a client holds them, with the given `state` attribute."""
        return {
            "1": {"attributes": {"state": state}, "text": "", "styles": None, "children": [2]},
            "2": {"attributes": {}, "text": "", "styles": None, "children": [3]},
            "3": {"attributes": {}, "text": "Hello", "styles": None, "children": []},
        }

    def reset(state: str) -> dict[str, Any]:
        root = body(1, [element(2, "Text", [text(3, "Hello")])], attributes=[{"key": "state", "value": state}])
        return {
            "op": "reset_document",
            "url": "https://app.example/",
            "title": None,
            "is_from_cache": False,
            "clears_saved_templates": False,
            "templates": [],
            "root": root,
        }

    def set_state(state: str) -> dict[str, Any]:
        return {"op": "set_attribute", "node_id": 1, "name": "state", "value": state}

    def after(result: str, sequence: int, resyncs: int, nodes: dict[str, Any]) -> dict[str, Any]:
        return {
            "result": result,
            "last_applied_sequence": sequence,
            "last_applied_sequence_str": str(sequence),
            "resync_requests": resyncs,
            "nodes": nodes,
        }

    def commit(
        sequence: int, ops: list[dict[str, Any]], expected: dict[str, Any], style_table: list[str] | None = None
    ) -> dict[str, Any]:
        return {
            "commit": {
                "sequence": sequence,
                "sequence_str": str(sequence),
                "style_table": style_table or [],
                "ops": ops,
            },
            "expected": expected,
        }

    def wait(milliseconds: int, expected: dict[str, Any]) -> dict[str, Any]:
        expected.pop("result")
        return {"wait_ms": milliseconds, "expected": expected}

    first_copy = commit(1, [reset("first")], after("applied", 1, 0, page("first")))

    scenarios = [
        {
            "id": "first_copy_may_have_any_number",
            "description": "The first copy of a tab sets the number from which the client counts on.",
            "steps": [
                commit(7, [reset("first")], after("applied", 7, 0, page("first"))),
                commit(8, [set_state("second")], after("applied", 8, 0, page("second"))),
            ],
        },
        {
            "id": "first_commit_must_be_a_copy",
            "description": "Without a page there is nothing to change, so the client asks for a copy.",
            "steps": [
                commit(1, [set_state("lost")], after("refused", 0, 1, {})),
                commit(2, [reset("first")], after("applied", 2, 1, page("first"))),
            ],
        },
        {
            "id": "copy_with_a_newer_number_is_accepted",
            "description": "A copy may skip numbers. That is no gap, and the client asks for nothing.",
            "steps": [
                first_copy,
                commit(5, [reset("copy")], after("applied", 5, 0, page("copy"))),
                commit(6, [set_state("next")], after("applied", 6, 0, page("next"))),
            ],
        },
        {
            "id": "copy_with_an_old_number_is_ignored",
            "description": "A copy that is not newer than the page is ignored.",
            "steps": [
                commit(5, [reset("first")], after("applied", 5, 0, page("first"))),
                commit(5, [reset("same")], after("ignored", 5, 0, page("first"))),
                commit(3, [reset("old")], after("ignored", 5, 0, page("first"))),
                commit(6, [set_state("next")], after("applied", 6, 0, page("next"))),
            ],
        },
        {
            "id": "repeated_number_is_ignored",
            "description": "A commit with a number that has been applied changes nothing and asks for nothing.",
            "steps": [
                first_copy,
                commit(2, [set_state("second")], after("applied", 2, 0, page("second"))),
                commit(2, [set_state("repeated")], after("ignored", 2, 0, page("second"))),
                commit(1, [set_state("older")], after("ignored", 2, 0, page("second"))),
                commit(3, [set_state("third")], after("applied", 3, 0, page("third"))),
            ],
        },
        {
            "id": "one_gap_leads_to_one_request",
            "description": "After a gap the client drops everything until the copy arrives, even the missing commit. A later gap leads to a new request.",
            "steps": [
                first_copy,
                commit(3, [set_state("third")], after("refused", 1, 1, page("first"))),
                commit(4, [set_state("fourth")], after("dropped", 1, 1, page("first"))),
                commit(2, [set_state("second")], after("dropped", 1, 1, page("first"))),
                commit(5, [reset("copy")], after("applied", 5, 1, page("copy"))),
                commit(6, [set_state("sixth")], after("applied", 6, 1, page("sixth"))),
                commit(8, [set_state("eighth")], after("refused", 6, 2, page("sixth"))),
            ],
        },
        {
            "id": "copy_after_a_gap_only_needs_a_newer_number",
            "description": "The copy is compared with the last applied number, not with the one that showed the gap.",
            "steps": [
                first_copy,
                commit(9, [set_state("ninth")], after("refused", 1, 1, page("first"))),
                commit(4, [reset("copy")], after("applied", 4, 1, page("copy"))),
                commit(5, [set_state("fifth")], after("applied", 5, 1, page("fifth"))),
            ],
        },
        {
            "id": "copy_must_start_with_reset_document",
            "description": "A commit with a reset_document further back is no copy, so it needs the next number.",
            "steps": [
                first_copy,
                commit(3, [set_state("third"), reset("late")], after("refused", 1, 1, page("first"))),
            ],
        },
        {
            "id": "asks_again_after_5_seconds",
            "description": "Without a copy, the client asks again after 5 seconds. After the copy it stops asking.",
            "steps": [
                first_copy,
                commit(3, [set_state("third")], after("refused", 1, 1, page("first"))),
                wait(4000, after("", 1, 1, page("first"))),
                wait(2000, after("", 1, 2, page("first"))),
                commit(4, [set_state("fourth")], after("dropped", 1, 2, page("first"))),
                commit(5, [reset("copy")], after("applied", 5, 2, page("copy"))),
                wait(6000, after("", 5, 2, page("copy"))),
            ],
        },
        {
            "id": "undecodable_commit_leads_to_one_request",
            "description": "A commit that cannot be decoded is like a missing one. `undecodable_commit` names a file in fixtures/wire/, which is made for tab 1. A test sends its bytes with crane_mock_host_emit_event, because crane_mock_host_emit_commit drops them.",
            "steps": [
                first_copy,
                {
                    "undecodable_commit": "truncated_frame.bin",
                    "expected": after("refused", 1, 1, page("first")),
                },
                commit(3, [set_state("third")], after("dropped", 1, 1, page("first"))),
                commit(4, [reset("copy")], after("applied", 4, 1, page("copy"))),
            ],
        },
        {
            "id": "zero_after_u64_max_is_refused",
            "description": "After the highest number comes 1. 0 is never valid.",
            "steps": [
                commit(U64_MAX, [reset("first")], after("applied", U64_MAX, 0, page("first"))),
                commit(0, [set_state("zero")], after("refused", U64_MAX, 1, page("first"))),
                commit(1, [reset("copy")], after("applied", 1, 1, page("copy"))),
            ],
        },
        {
            "id": "whole_commit_is_applied_in_order",
            "description": "An operation can use what an earlier one in the same commit has added.",
            "steps": [
                first_copy,
                commit(
                    2,
                    [
                        {
                            "op": "insert_subtree",
                            "parent_id": 1,
                            "previous_sibling_id": 2,
                            "node": element(4, "Divider"),
                        },
                        {"op": "set_attribute", "node_id": 4, "name": "id", "value": "line"},
                        {"op": "set_interned_styles", "node_id": 4, "indices": [1, 0]},
                        {"op": "remove_node", "node_id": 2},
                    ],
                    after("applied", 2, 0, {
                        "1": {"attributes": {"state": "first"}, "text": "", "styles": None, "children": [4]},
                        "4": {
                            "attributes": {"id": "line"},
                            "text": "",
                            "styles": ["bold()", "padding(8)"],
                            "children": [],
                        },
                    }),
                    style_table=["padding(8)", "bold()"],
                ),
            ],
        },
    ]

    def insert(parent_id: int, previous_sibling_id: int | None) -> dict[str, Any]:
        return {
            "op": "insert_subtree",
            "parent_id": parent_id,
            "previous_sibling_id": previous_sibling_id,
            "node": element(4, "Divider"),
        }

    unknown = 99
    unknown_node_ops: list[dict[str, Any]] = [
        {"op": "remove_node", "node_id": unknown},
        {"op": "set_attribute", "node_id": unknown, "name": "a", "value": "b"},
        {"op": "remove_attribute", "node_id": unknown, "name": "a"},
        {"op": "set_text", "node_id": unknown, "text": "Bye"},
        {
            "op": "set_control_state",
            "node_id": unknown,
            "state": {"kind": "checked", "value": True},
            "acknowledged_edit_revision": 0,
        },
        {"op": "set_focus", "node_id": unknown},
        {"op": "set_interaction_states", "node_id": unknown, "states": 1},
        {"op": "scroll_to", "node_id": unknown, "x": 0.0, "y": 10.0, "animated": False},
        {"op": "scroll_into_view", "node_id": unknown, "anchor": 0, "animated": False},
        {"op": "set_resolved_styles", "node_id": unknown, "statements": ["bold()"]},
        {"op": "set_interned_styles", "node_id": unknown, "indices": [0]},
        {"op": "set_prepared_modifiers", "node_id": unknown, "prepared_modifiers": 1},
    ]
    bad_ops = [
        (f"unknown_node_in_{op['op']}", "The operation names a node that the client does not have.", [op])
        for op in unknown_node_ops
    ] + [
        ("unknown_parent", "The parent of the new node does not exist.", [insert(unknown, None)]),
        ("unknown_previous_sibling", "The sibling before the new node does not exist.", [insert(1, unknown)]),
        ("previous_sibling_of_another_parent", "Node 3 is not a child of node 1.", [insert(1, 3)]),
        ("parent_that_cannot_have_children", "Node 3 is a text.", [insert(3, None)]),
        (
            "index_outside_of_the_style_table",
            "The style table has one entry, so 1 is no index of it.",
            [{"op": "set_interned_styles", "node_id": 2, "indices": [0, 1]}],
        ),
        (
            "node_removed_earlier_in_the_commit",
            "Node 3 is gone together with its parent when the second operation names it.",
            [{"op": "remove_node", "node_id": 2}, {"op": "set_text", "node_id": 3, "text": "Bye"}],
        ),
    ]
    for scenario_id, description, ops in bad_ops:
        scenarios.append({
            "id": scenario_id,
            "description": f"{description} The client keeps its tree, undoes the operations before it, and asks once.",
            "steps": [
                first_copy,
                commit(
                    2,
                    [set_state("half")] + ops + [set_state("whole")],
                    after("refused", 1, 1, page("first")),
                    style_table=["bold()"],
                ),
                commit(3, [set_state("third")], after("dropped", 1, 1, page("first"))),
                commit(4, [reset("copy")], after("applied", 4, 1, page("copy"))),
            ],
        })
    return scenarios


def generate_typing_scenarios() -> list[dict[str, Any]]:
    """What a text control shows when answers are late (4.4, item 5)."""

    def state(value: str, cursor: int | None) -> dict[str, Any]:
        end = utf16_length(value) if cursor is None else cursor
        return {"kind": "text", "value": value, "selection_start": end, "selection_end": end}

    def showing(text: str, sent: int | None = None, cursor: int | None = None) -> dict[str, Any]:
        """`sent` is the edit_revision of the edit_control that the client sends in this step."""
        end = utf16_length(text) if cursor is None else cursor
        return {"text": text, "selection_utf16": [end, end], "sent_edit_revision": sent}

    def types(text: str, sent: int) -> dict[str, Any]:
        return {"user_types": text, "expected": showing(text, sent)}

    def answer(
        revision: int, value: str, expected: dict[str, Any], cursor: int | None = None, node_id: int = 4
    ) -> dict[str, Any]:
        return {
            "receives": {
                "op": "set_control_state",
                "node_id": node_id,
                "state": state(value, cursor),
                "acknowledged_edit_revision": revision,
            },
            "expected": expected,
        }

    def selecting(text: str, start: int, end: int) -> dict[str, Any]:
        return {**showing(text), "selection_utf16": [start, end]}

    def by_itself(value: str, selection: tuple[int, int] | None, expected: dict[str, Any]) -> dict[str, Any]:
        """A value that answers no edit, because a script has set it."""
        start, end = selection or (None, None)
        step = answer(0, value, expected)
        step["receives"]["state"] |= {"selection_start": start, "selection_end": end}
        return step

    def copy_of_page(value: str, node_id: int = 4) -> dict[str, Any]:
        field = element(node_id, "TextField", control_state=state(value, None))
        return {
            "op": "reset_document",
            "url": "https://app.example/",
            "title": None,
            "is_from_cache": False,
            "clears_saved_templates": False,
            "templates": [],
            "root": body(1, [field]),
        }

    def full_copy(value: str, expected: dict[str, Any], node_id: int = 4) -> dict[str, Any]:
        return {"receives": copy_of_page(value, node_id), "expected": expected}

    def commit(sequence: int, ops: list[dict[str, Any]], result: str, expected: dict[str, Any]) -> dict[str, Any]:
        """Used where commit 2 is lost, so the client has always asked for one copy."""
        return {
            "receives_commit": {"sequence": sequence, "sequence_str": str(sequence), "ops": ops},
            "expected": {**expected, "result": result, "resync_requests": 1},
        }

    # The page is commit 1. Commit 2 has the answer to edit 3, and is lost.
    abc = showing("abc")
    typed_and_lost = [
        types("a", 1),
        types("ab", 2),
        types("abc", 3),
        commit(3, [{"op": "set_attribute", "node_id": 1, "name": "busy", "value": "true"}], "refused", abc),
    ]

    def composes(phase: str, text: str, expected: dict[str, Any]) -> dict[str, Any]:
        return {"ime": phase, "text": text, "expected": expected}

    return [
        {
            "id": "late_answer_is_ignored",
            "description": "An answer to an older edit never replaces newer text. The answer to the newest edit does.",
            "steps": [
                types("a", 1),
                types("ab", 2),
                answer(1, "A", showing("ab")),
                answer(2, "AB", showing("AB")),
                types("ABc", 3),
            ],
        },
        {
            "id": "correction_that_equals_an_older_text",
            "description": "The page allows two characters. Its answer to the third one is a text that the user has typed before, and it is shown all the same, because only the number counts.",
            "steps": [
                types("1", 1),
                types("12", 2),
                types("123", 3),
                answer(1, "1", showing("123")),
                answer(2, "12", showing("123")),
                answer(3, "12", showing("12")),
            ],
        },
        {
            "id": "same_text_leaves_the_cursor_alone",
            "description": "Moving the cursor is no edit, and an answer with the text that the user sees does not move it back.",
            "steps": [
                types("Hi 🚀", 1),
                {"user_moves_cursor_to": 1, "expected": showing("Hi 🚀", cursor=1)},
                answer(1, "Hi 🚀", showing("Hi 🚀", cursor=1)),
            ],
        },
        {
            "id": "page_selects_text",
            "description": "A page can select text with a value that it sends by itself and that has positions. None of this is an edit. A new text without positions puts the cursor at its end.",
            "steps": [
                types("Hi 🚀", 1),
                by_itself("Hi 🚀", (0, 2), selecting("Hi 🚀", 0, 2)),
                answer(1, "Hi 🚀", selecting("Hi 🚀", 0, 2)),
                by_itself("Hi 🚀", None, selecting("Hi 🚀", 0, 2)),
                by_itself("Hello", None, showing("Hello")),
            ],
        },
        {
            "id": "page_sets_the_value_by_itself",
            "description": "0 is always shown, even before the newest edit has been answered.",
            "steps": [types("a", 1), types("ab", 2), answer(0, "", showing("")), types("c", 3)],
        },
        {
            "id": "attribute_alone_changes_nothing",
            "description": "A control takes its value only from its ControlState. The attribute that changes with it is only there for selectors and attr().",
            "steps": [
                types("a", 1),
                answer(1, "a", showing("a")),
                {
                    "receives": {"op": "set_attribute", "node_id": 4, "name": "value", "value": "new"},
                    "expected": showing("a"),
                },
                answer(0, "new", showing("new")),
            ],
        },
        {
            "id": "full_copy_does_not_replace_unanswered_text",
            "description": "The copy has the element under the same node ID. The client waits for the answer to the newest edit.",
            "steps": [
                types("a", 1),
                answer(1, "a", showing("a")),
                types("ab", 2),
                full_copy("a", showing("ab")),
                answer(2, "AB", showing("AB")),
                types("ABc", 3),
            ],
        },
        {
            "id": "lost_answer_comes_with_the_full_copy",
            "description": "The commit with the answer to edit 3 is lost. The copy brings the answer again, after reset_document.",
            "steps": [
                *typed_and_lost,
                commit(4, [copy_of_page("ABC"), answer(3, "ABC", {})["receives"]], "applied", showing("ABC")),
                types("ABCd", 4),
            ],
        },
        {
            "id": "full_copy_without_the_lost_answer",
            "description": "The same without the answer. The value in the copy alone does not replace the text of the user.",
            "steps": [*typed_and_lost, commit(4, [copy_of_page("ABC")], "applied", abc)],
        },
        {
            "id": "full_copy_with_an_older_answer",
            "description": "The engine has only heard of edit 2 when it sends the copy. The client goes on waiting for the answer to edit 3.",
            "steps": [
                *typed_and_lost,
                commit(4, [copy_of_page("AB"), answer(2, "AB", {})["receives"]], "applied", abc),
                commit(5, [answer(3, "ABC", {})["receives"]], "applied", showing("ABC")),
            ],
        },
        {
            "id": "full_copy_after_the_newest_answer",
            "description": "Nothing is open, so the value in the copy is shown. The numbers go on.",
            "steps": [
                types("a", 1),
                answer(1, "a", showing("a")),
                full_copy("b", showing("b")),
                types("bc", 2),
            ],
        },
        {
            "id": "full_copy_with_another_element",
            "description": "Another node ID is another element, with its own text and its own numbers.",
            "steps": [types("a", 1), full_copy("new", showing("new"), node_id=9), types("news", 1)],
        },
        {
            "id": "number_of_an_element_that_comes_back",
            "description": "The page has waited in the engine, but the client has dropped its elements. So element 9 is new to the client, and the engine knows its edit 7. The client goes on counting from there.",
            "steps": [
                types("a", 1),
                full_copy("tea", showing("tea"), node_id=9),
                answer(7, "tea", showing("tea"), node_id=9),
                types("teapot", 8),
                answer(7, "tea", showing("teapot"), node_id=9),
                answer(8, "Teapot", showing("Teapot"), node_id=9),
            ],
        },
        {
            "id": "answer_waits_for_the_composed_word",
            "client": "waits_for_the_word",
            "description": "The word changes the text, so it is a new edit, and the answer to the old one is no longer shown. `text` includes the word that is being composed.",
            "steps": [
                types("x", 1),
                composes("start", "", showing("x")),
                composes("update", "に", showing("xに")),
                answer(1, "X", showing("xに")),
                composes("end", "日", showing("x日", 2)),
                answer(2, "X日", showing("X日")),
            ],
        },
        {
            "id": "answer_is_shown_after_a_cancelled_word",
            "client": "waits_for_the_word",
            "description": "The text has not changed, so the answer that has waited is still the newest.",
            "steps": [
                types("x", 1),
                composes("start", "", showing("x")),
                composes("update", "に", showing("xに")),
                answer(1, "X", showing("xに")),
                composes("cancel", "", showing("X")),
            ],
        },
        {
            "id": "value_of_the_page_waits_for_the_composed_word",
            "client": "waits_for_the_word",
            "description": "A value with 0 waits, too, and is shown even if the word has changed the text.",
            "steps": [
                types("x", 1),
                composes("start", "", showing("x")),
                composes("update", "に", showing("xに")),
                answer(0, "", showing("xに")),
                composes("end", "日", showing("", 2)),
            ],
        },
        {
            "id": "answer_waits_for_the_composed_word_sent_early",
            "client": "sends_unfinished_words",
            "description": "Each change of the word is an edit. The answer to the last unfinished word waits, and is no longer shown because the word has changed again.",
            "steps": [
                types("x", 1),
                composes("start", "", showing("x")),
                composes("update", "に", showing("xに", 2)),
                answer(1, "X", showing("xに")),
                answer(2, "Xに", showing("xに")),
                composes("end", "日", showing("x日", 3)),
                answer(3, "X日", showing("X日")),
            ],
        },
        {
            "id": "answer_to_the_finished_word_sent_early",
            "client": "sends_unfinished_words",
            "description": "The word ends as the engine already knows it, so there is no new edit, and the answer that has waited is the newest.",
            "steps": [
                types("x", 1),
                composes("start", "", showing("x")),
                composes("update", "日", showing("x日", 2)),
                answer(2, "X日", showing("x日")),
                composes("end", "日", showing("X日")),
            ],
        },
        {
            "id": "cancelled_word_sent_early",
            "client": "sends_unfinished_words",
            "description": "The engine knows the unfinished word, so removing it is an edit, too.",
            "steps": [
                types("x", 1),
                composes("start", "", showing("x")),
                composes("update", "に", showing("xに", 2)),
                answer(2, "Xに", showing("xに")),
                composes("cancel", "", showing("x", 3)),
                answer(3, "X", showing("X")),
            ],
        },
        {
            "id": "value_of_the_page_waits_for_the_composed_word_sent_early",
            "client": "sends_unfinished_words",
            "description": "A value with 0 waits, too, and is shown even if the word has changed the text.",
            "steps": [
                types("x", 1),
                composes("start", "", showing("x")),
                composes("update", "に", showing("xに", 2)),
                answer(0, "", showing("xに")),
                composes("end", "日", showing("", 3)),
            ],
        },
    ]


def generate_store_suite(out_dir: Path) -> dict[str, Any]:
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Declarative conformance vectors for FyreNodeStore commit sequencing, u64 wraparound, atomic rollback, and unidirectional control state reconciliation.",
        "cases": [
            {
                "id": "seq_zero_rejected",
                "description": "Sequence 0 is reserved/invalid and MUST be rejected with zero store mutation.",
                "initial_last_sequence": 0,
                "initial_nodes": [],
                "commits": [
                    {
                        "sequence": 0,
                        "sequence_str": "0",
                        "ops": [
                            {
                                "op": "reset_document",
                                "root": {"id": 1, "kind": 1, "tag_name": "body", "children": []},
                            }
                        ],
                    }
                ],
                "expected": {
                    "accepted": False,
                    "diagnostic": "FYRE-BRIDGE-001",
                    "request_resync": True,
                    "last_applied_sequence": 0,
                    "root_id": None,
                    "node_count": 0,
                },
            },
            {
                "id": "seq_duplicate_ignored",
                "description": "Re-sending sequence 1 after sequence 1 was applied MUST be treated as an idempotent no-op without mutating store state.",
                "initial_last_sequence": 0,
                "commits": [
                    {
                        "sequence": 1,
                        "sequence_str": "1",
                        "ops": [
                            {
                                "op": "reset_document",
                                "root": {
                                    "id": 1,
                                    "kind": 1,
                                    "tag_name": "body",
                                    "attributes": [{"key": "title", "value": "first"}],
                                    "children": [],
                                },
                            }
                        ],
                    },
                    {
                        "sequence": 1,
                        "sequence_str": "1",
                        "ops": [
                            {
                                "op": "set_attribute",
                                "node_id": 1,
                                "name": "title",
                                "value": "duplicate-should-not-apply",
                            }
                        ],
                    },
                ],
                "expected": {
                    "first_commit_accepted": True,
                    "second_commit_action": "ignore_duplicate",
                    "last_applied_sequence": 1,
                    "node_attributes": {"1": {"title": "first"}},
                },
            },
            {
                "id": "seq_gap_rejected_no_mutation",
                "description": "Receiving sequence 3 when last applied sequence is 1 MUST reject the commit, request resync, and leave store state untouched.",
                "initial_last_sequence": 0,
                "commits": [
                    {
                        "sequence": 1,
                        "sequence_str": "1",
                        "ops": [
                            {
                                "op": "reset_document",
                                "root": {
                                    "id": 1,
                                    "kind": 1,
                                    "tag_name": "body",
                                    "attributes": [{"key": "state", "value": "clean"}],
                                    "children": [],
                                },
                            }
                        ],
                    },
                    {
                        "sequence": 3,
                        "sequence_str": "3",
                        "ops": [
                            {
                                "op": "set_attribute",
                                "node_id": 1,
                                "name": "state",
                                "value": "corrupted-by-gap",
                            }
                        ],
                    },
                ],
                "expected": {
                    "first_commit_accepted": True,
                    "second_commit_accepted": False,
                    "diagnostic": "FYRE-BRIDGE-001",
                    "request_resync": True,
                    "last_applied_sequence": 1,
                    "node_attributes": {"1": {"state": "clean"}},
                },
            },
            {
                "id": "seq_u64_max_wraps_to_1",
                "description": "After applying sequence u64::MAX (18446744073709551615), the next expected sequence wraps to 1 (NOT rejected as stale).",
                "initial_last_sequence": U64_MAX,
                "initial_last_sequence_str": str(U64_MAX),
                "initial_tree": {
                    "id": 1,
                    "kind": 1,
                    "tag_name": "body",
                    "attributes": [{"key": "step", "value": "max"}],
                    "children": [],
                },
                "steps": [
                    {
                        "name": "accept_wrap_to_one",
                        "commit": {
                            "sequence": 1,
                            "sequence_str": "1",
                            "ops": [
                                {"op": "set_attribute", "node_id": 1, "name": "step", "value": "wrapped-1"}
                            ],
                        },
                        "expected_accepted": True,
                        "expected_last_sequence": 1,
                        "expected_last_sequence_str": "1",
                        "expected_attr_step": "wrapped-1",
                    },
                ],
            },
            {
                "id": "atomic_batch_rollback_duplicate_id",
                "description": "A commit containing [SetAttribute(1, 'k', 'v'), InsertSubtree(parent=1, node_id=1)] MUST fail atomically and roll back 'k'='v'.",
                "setup_commit": {
                    "sequence": 1,
                    "ops": [
                        {
                            "op": "reset_document",
                            "root": {"id": 1, "kind": 1, "tag_name": "body", "attributes": [], "children": []},
                        }
                    ],
                },
                "failing_commit": {
                    "sequence": 2,
                    "ops": [
                        {"op": "set_attribute", "node_id": 1, "name": "k", "value": "v"},
                        {
                            "op": "insert_subtree",
                            "parent_id": 1,
                            "previous_sibling_id": None,
                            "node": {"id": 1, "kind": 1, "tag_name": "Text", "children": []},
                        },
                    ],
                },
                "expected": {
                    "accepted": False,
                    "diagnostic": "FYRE-BRIDGE-001",
                    "request_resync": True,
                    "last_applied_sequence": 1,
                    "node_1_has_attr_k": False,
                    "node_1_child_count": 0,
                },
            },
            {
                "id": "atomic_batch_rollback_cycle",
                "description": "Inserting a subtree referencing an existing ancestor node ID (cycle) or containing intra-subtree duplicate IDs MUST fail atomically with zero mutation.",
                "setup_commit": {
                    "sequence": 1,
                    "ops": [
                        {
                            "op": "reset_document",
                            "root": {
                                "id": 1,
                                "kind": 1,
                                "tag_name": "body",
                                "attributes": [],
                                "children": [
                                    {"id": 2, "kind": 1, "tag_name": "HStack", "attributes": [], "children": []}
                                ],
                            },
                        }
                    ],
                },
                "subcases": [
                    {
                        "name": "ancestor_reference_cycle",
                        "failing_commit": {
                            "sequence": 2,
                            "ops": [
                                {"op": "set_attribute", "node_id": 2, "name": "mutated", "value": "true"},
                                {
                                    "op": "insert_subtree",
                                    "parent_id": 2,
                                    "previous_sibling_id": None,
                                    "node": {
                                        "id": 3,
                                        "kind": 1,
                                        "tag_name": "VStack",
                                        "children": [
                                            {"id": 1, "kind": 1, "tag_name": "VStack", "children": []}
                                        ],
                                    },
                                },
                            ],
                        },
                        "expected": {
                            "accepted": False,
                            "diagnostic": "FYRE-BRIDGE-001",
                            "last_applied_sequence": 1,
                            "node_2_has_attr_mutated": False,
                            "node_3_exists": False,
                        },
                    },
                    {
                        "name": "intra_subtree_duplicate_id",
                        "failing_commit": {
                            "sequence": 2,
                            "ops": [
                                {"op": "set_attribute", "node_id": 2, "name": "mutated", "value": "true"},
                                {
                                    "op": "insert_subtree",
                                    "parent_id": 2,
                                    "previous_sibling_id": None,
                                    "node": {
                                        "id": 10,
                                        "kind": 1,
                                        "tag_name": "VStack",
                                        "children": [
                                            {"id": 10, "kind": 1, "tag_name": "Text", "children": []}
                                        ],
                                    },
                                },
                            ],
                        },
                        "expected": {
                            "accepted": False,
                            "diagnostic": "FYRE-BRIDGE-001",
                            "last_applied_sequence": 1,
                            "node_2_has_attr_mutated": False,
                            "node_10_exists": False,
                        },
                    },
                ],
            },
            {
                "id": "unidirectional_no_local_attr_mutation",
                "description": "Control state edits increment local edit_revision and emit InputEvent.EditControl without mutating DOM attributes locally; SetControlState reconciles via acknowledged_edit_revision.",
                "node_id": 4,
                "initial_attributes": {"value": "initial", "data-open": "false"},
                "local_edits": [
                    {"edit_revision": 1, "text": "H", "selection_utf16": [1, 1]},
                    {"edit_revision": 2, "text": "Hi", "selection_utf16": [2, 2]},
                ],
                "invariants_after_local_edits": {
                    "dom_attributes_unchanged": {"value": "initial", "data-open": "false"},
                    "emitted_input_event_tags": [1, 1],
                    "forbidden_input_event_tags": [8],
                },
                "reconciliation_steps": [
                    {
                        "name": "stale_echo_ignored",
                        "incoming_op": {
                            "op": "set_control_state",
                            "node_id": 4,
                            "state": {"kind": "text", "value": "H", "selection_start": 1, "selection_end": 1},
                            "acknowledged_edit_revision": 1,
                        },
                        "expected_displayed_text": "Hi",
                        "expected_selection_utf16": [2, 2],
                    },
                    {
                        "name": "matching_ack_preserves_cursor",
                        "incoming_op": {
                            "op": "set_control_state",
                            "node_id": 4,
                            "state": {"kind": "text", "value": "Hi", "selection_start": 2, "selection_end": 2},
                            "acknowledged_edit_revision": 2,
                        },
                        "expected_displayed_text": "Hi",
                        "expected_selection_utf16": [2, 2],
                    },
                    {
                        "name": "server_override_rev_zero_wins",
                        "incoming_op": {
                            "op": "set_control_state",
                            "node_id": 4,
                            "state": {"kind": "text", "value": "SERVER_RESET", "selection_start": 12, "selection_end": 12},
                            "acknowledged_edit_revision": 0,
                        },
                        "expected_displayed_text": "SERVER_RESET",
                        "expected_selection_utf16": [12, 12],
                    },
                ],
            },
        ],
        "scenarios_description": "One new tab each. A client runs the steps in order: it receives `commit`, or a commit that it cannot decode, or `wait_ms` pass. After each step it compares everything in `expected`. The commits leave out tab_id, timestamp_ns and animation. `resync_requests` counts from the start of the scenario.",
        "results": {
            "applied": "The whole commit is in the tree",
            "ignored": "The number has already been applied. Nothing changes",
            "refused": "Nothing changes. The client emits FYRE-BRIDGE-001 and calls requestResync(tabID)",
            "dropped": "Nothing changes, and there is no new request, because the client waits for a copy",
        },
        "scenarios": generate_store_scenarios(),
        "typing_description": "Each one starts with an empty text field, node 4 below node 1, that the user has just focused. `user_types` is the whole text after the edit. `receives` is an operation from the engine. `receives_commit` is a whole commit where its number matters, after the page itself as commit 1; `result` and `resync_requests` mean the same as in `scenarios`. `ime` is the phase of a composition at the end of the text, with the composed word in `text`. A client can send an unfinished word or wait until it is finished. Where that makes a difference, `client` says for which of the two the scenario is, and the client runs only its own. After each step the client compares what the user sees, and the edit_revision of the edit_control that it has sent, or null.",
        "typing_scenarios": generate_typing_scenarios(),
    }
    write_json(out_dir / "store" / "sequence_and_atomicity.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 3: VSS Conformance (fixtures/vss/)
# ---------------------------------------------------------------------------


def generate_attr_and_order_cases() -> list[dict[str, Any]]:
    """What `attr()` inserts, and the order in which modifiers run (VSS 7.1, 8.3 and 11)."""

    def case(
        case_id: str,
        description: str,
        children: list[str],
        vss: str | None,
        resolved: dict[str, list[str]],
        attribute_references: list[str] | None = None,
        elements: list[dict[str, Any]] | None = None,
        **expected: Any,
    ) -> dict[str, Any]:
        doc: dict[str, Any] = {"id": case_id, "description": description}
        if elements is not None:
            doc["elements"] = elements
        if attribute_references is not None:
            doc["attribute_references"] = attribute_references
        doc["vml"] = "<VStack>\n" + "".join(f"  {child}\n" for child in children) + "</VStack>\n"
        doc["vss"] = vss
        doc["expected"] = {"resolved_styles_by_id": resolved, **expected}
        return doc

    def text_control(tag_name: str, value_attributes: list[str], is_secret: bool) -> dict[str, Any]:
        """What the manifest says about an element whose value is a text."""
        return {
            "tag_name": tag_name,
            "control_state_schema": 1,
            "value_attributes": value_attributes,
            "value_is_secret": is_secret,
        }

    form_elements = [
        {"tag_name": "WebForm", "form_role": 1},
        {"tag_name": "TextField", "form_role": 2, "control_state_schema": 1, "value_alias": "text"},
        {"tag_name": "Toggle", "form_role": 2, "control_state_schema": 2, "value_alias": "isOn"},
        {
            "tag_name": "Slider",
            "form_role": 2,
            "control_state_schema": 4,
            "min_attributes": ["min"],
            "max_attributes": ["max"],
        },
        {
            "tag_name": "List",
            "form_role": 2,
            "form_role_attributes": ["value", "selection"],
            "control_state_schema": 3,
            "value_alias": "selection",
        },
        {"tag_name": "Button", "form_role": 3},
    ]

    # The value of the attribute as VML writes it, and what `attr()` inserts without a type
    without_type = {
        "whole": ("14", "14"),
        "negative": ("-3", "-3"),
        "plus": ("+2", "+2"),
        "fraction": ("1.50", "1.50"),
        "exponent": ("-1.5E-2", "-0.015"),
        "thousand": ("1e3", "1000"),
        "half": (".5", "0.5"),
        "point_at_the_end": ("5.", '"5."'),
        "too_large": ("1e400", '"1e400"'),
        "true": ("true", "true"),
        "false": ("false", "false"),
        "text": ("Orders", '"Orders"'),
        "empty": ("", '""'),
        "capitals": ("True", '"True"'),
        "unit": ("12px", '"12px"'),
        "hex": ("0x10", '"0x10"'),
        "not_a_number": ("NaN", '"NaN"'),
        "date": ("2026-12-24", '"2026-12-24"'),
        "space": (" 14 ", '" 14 "'),
        "quotes": ("Say &quot;hi&quot; \\ bye", '"Say \\"hi\\" \\\\ bye"'),
        "code": ("bold()", '"bold()"'),
    }
    typed = {
        "number": ("-2.5", "-2.5"),
        "integer": ("3", "3"),
        "length": ("16", "16"),
        "string": ("14", '"14"'),
        "color": ("#FF3B30", "#FF3B30"),
        "angle": ("45deg", "45deg"),
    }
    # A name, and values with code of SwiftUI
    words = {
        "color_name": "teal",
        "color_function": "rgb(255 0 0 / 50%)",
        "word": "leading",
        "member": ".teal",
        "call": ".teal.opacity(0.5)",
        "color_of_swift": "Color.teal",
        "list": "[.teal]",
    }
    # The value, and what type(number), type(integer) and type(length) insert. 7 is the fallback.
    numbers = {
        "half": (".5", "0.5", "7", "0.5"),
        "thousand": ("1e3", "1000", "7", "1000"),
        "exponent": ("-1.5E-2", "-0.015", "7", "-0.015"),
        "trailing_zero": ("1.50", "1.50", "7", "1.50"),
        "digits_and_sign": ("-3", "-3", "-3", "-3"),
        "pixels": (".5px", "7", "7", "0.5"),
        "point_at_the_end": ("5.", "7", "7", "7"),
        "too_large": ("1e400", "7", "7", "7"),
    }
    misfits = {
        "number": "12px",
        "integer": "1.5",
        "length": "wide",
        "color": "12",
        "ident": "two words",
        "angle": "wide",
        "boolean": "yes",
    }
    booleans = {
        "empty": ("", "true"),
        "true": ("true", "true"),
        "one": ("1", "true"),
        "name": ("compact", "true"),
        "false": ("false", "false"),
        "zero": ("0", "false"),
        "yes": ("yes", None),
        "capitals": ("TRUE", None),
        "other_name": ("disabled", None),
    }

    # A hidden field, and whether its value is a secret
    hidden_fields = {
        "without": ("", False),
        "empty": (' hidden=""', True),
        "true": (' hidden="true"', True),
        "one": (' hidden="1"', True),
        "name": (' hidden="hidden"', True),
        "false": (' hidden="false"', False),
        "zero": (' hidden="0"', False),
        "yes": (' hidden="yes"', False),
    }

    inline_elements = [
        '<Text id="text" data-pad="8" title="Orders" style="padding(attr(data-pad)).bold(); accessibilityLabel(attr(title))">A</Text>',
        '<Text id="missing" style="padding(attr(data-pad)); italic()">B</Text>',
        '<Text id="sheet" show="false" style="sheet(isPresented: attr(show), content: :details)">C</Text>',
        '<Image id="image" style="frame(width: 40).resizable()"/>',
    ]
    inline_expected = {
        "attribute_references": ["sheet.isPresented"],
        "resolved": {
            "text": ["padding(8)", "bold()", 'accessibilityLabel("Orders")'],
            "missing": ["italic()"],
            "sheet": ["sheet(isPresented: attr(show), content: :details)"],
            "image": ["frame(width: 40)", "resizable()"],
        },
        "applied_styles_by_id": {
            "text": ["bold()", "padding(8)", 'accessibilityLabel("Orders")'],
            "missing": ["italic()"],
            "sheet": ["sheet(isPresented: attr(show), content: :details)"],
            "image": ["resizable()", "frame(width: 40)"],
        },
        "expects_diagnostic": True,
    }

    return [
        case(
            "attr_without_a_type",
            "Numbers, true and false are inserted, and everything else as a quoted string. The engine writes a number without an exponent and with a digit before the point.",
            [f'<Text id="{name}" data-value="{value}">A</Text>' for name, (value, _) in without_type.items()],
            "Text { tag(attr(data-value)); }\n",
            {name: [f"tag({inserted})"] for name, (_, inserted) in without_type.items()},
        ),
        case(
            "title_that_is_a_number",
            "The parameter of navigationTitle takes a text, so the client reads the number, true or false as the text that is written there. `text_arguments_by_id` is what the user sees.",
            [
                f'<VStack id="{name}" title="{title}" style="navigationTitle(attr(title))"/>'
                for name, title in (("year", "2026"), ("version", "1.50"), ("word", "true"))
            ],
            None,
            {
                "year": ["navigationTitle(2026)"],
                "version": ["navigationTitle(1.50)"],
                "word": ["navigationTitle(true)"],
            },
            text_arguments_by_id={"year": "2026", "version": "1.50", "word": "true"},
        ),
        case(
            "true_and_false_as_numbers",
            "The parameter of disabled takes true or false, so the client reads 1 and 0 like them. `boolean_arguments_by_id` is what the client uses.",
            [
                f'<Button id="{name}" locked="{value}" style="disabled(attr(locked))"/>'
                for name, value in (("one", "1"), ("zero", "0"), ("true", "true"), ("false", "false"))
            ],
            None,
            {
                "one": ["disabled(1)"],
                "zero": ["disabled(0)"],
                "true": ["disabled(true)"],
                "false": ["disabled(false)"],
            },
            boolean_arguments_by_id={"one": True, "zero": False, "true": True, "false": False},
        ),
        case(
            "attr_types",
            "A type can stand in angle brackets, as in CSS, or without them. A bare number is a length.",
            [f'<Text id="{name}" class="{name}" data-value="{value}">A</Text>' for name, (value, _) in typed.items()],
            "".join(
                f".{name} {{ tag(attr(data-value type(<{name}>))); tag(attr(data-value type({name}))); }}\n"
                for name in typed
            ),
            {name: [f"tag({inserted})"] * 2 for name, (_, inserted) in typed.items()},
        ),
        {
            **case(
                "attr_with_a_word",
                "An attribute holds data and no code. A color is one of CSS. The engine writes a word as the dialect writes a value with this name, in SwiftUI with a dot. There is no type for everything else.",
                [f'<Text id="{name}" data-value="{value}">A</Text>' for name, value in words.items()],
                "Text { color(attr(data-value type(<color>))); word(attr(data-value type(<ident>))); any(attr(data-value type(*))); opacity(0.5); }\n",
                {
                    "color_name": ["color(teal)", "word(.teal)", "opacity(0.5)"],
                    "color_function": ["color(rgb(255 0 0 / 50%))", "opacity(0.5)"],
                    "word": ["word(.leading)", "opacity(0.5)"],
                    "member": ["opacity(0.5)"],
                    "call": ["opacity(0.5)"],
                    "color_of_swift": ["opacity(0.5)"],
                    "list": ["opacity(0.5)"],
                },
                expects_diagnostic=True,
            ),
            "dialect": "swiftui",
        },
        case(
            "attr_numbers_are_written_out",
            "An integer has only digits and a sign. Any other number is inserted without an exponent and with a digit before the point. As an angle, a number is one of degrees.",
            [f'<Text id="{name}" data-value="{value}">A</Text>' for name, (value, *_) in numbers.items()],
            "Text { number(attr(data-value type(<number>), 7)); integer(attr(data-value type(<integer>), 7)); length(attr(data-value type(<length>), 7)); angle(attr(data-value type(<angle>), 7)); }\n",
            {
                name: [f"number({number})", f"integer({integer})", f"length({length})", "angle(7)" if number == "7" else f"angle({number}deg)"]
                for name, (_, number, integer, length) in numbers.items()
            },
        ),
        case(
            "attr_types_in_a_style_attribute",
            "An attribute holds no `<`, so the type stands without angle brackets there.",
            [
                f'<Text id="{name}" data-value="{value}" style="tag(attr(data-value type({name})))">A</Text>'
                for name, (value, _) in typed.items()
            ],
            None,
            {name: [f"tag({inserted})"] for name, (_, inserted) in typed.items()},
        ),
        case(
            "attr_value_that_does_not_fit_the_type",
            "With a fallback the fallback is inserted. Without one only this statement is skipped.",
            [f'<Text id="{name}" class="{name}" data-value="{value}">A</Text>' for name, value in misfits.items()],
            "".join(
                f".{name} {{ tag(attr(data-value type(<{name}>), 7)); tag(attr(data-value type(<{name}>))); opacity(0.5); }}\n"
                for name in misfits
            ),
            {name: ["tag(7)", "opacity(0.5)"] for name in misfits},
            expects_diagnostic=True,
        ),
        case(
            "attr_boolean",
            "The type boolean knows an empty value, true, 1, the name of the attribute, false and 0. Everything else does not fit.",
            [f'<Button id="{name}" compact="{value}"/>' for name, (value, _) in booleans.items()]
            + ['<Button id="absent"/>'],
            "Button { disabled(attr(compact type(<boolean>))); hidden(attr(compact type(boolean), false)); }\n",
            {
                name: [f"disabled({result})", f"hidden({result})"] if result else ["hidden(false)"]
                for name, (_, result) in booleans.items()
            }
            | {"absent": ["hidden(false)"]},
            expects_diagnostic=True,
        ),
        {
            **case(
                "length_with_a_unit",
                "px is the unit of length of the dialect, so the engine leaves it out. A unit that only another dialect has does not fit.",
                [
                    '<Text id="bare" data-pad="12">A</Text>',
                    '<Text id="pixels" data-pad="12px">B</Text>',
                    '<Text id="jetpack" data-pad="16.dp">C</Text>',
                ],
                "Text { padding(attr(data-pad type(<length>))); frame(width: attr(data-pad type(<length>), 7)); }\n",
                {
                    "bare": ["padding(12)", "frame(width: 12)"],
                    "pixels": ["padding(12)", "frame(width: 12)"],
                    "jetpack": ["frame(width: 7)"],
                },
                expects_diagnostic=True,
            ),
            "dialect": "swiftui",
        },
        case(
            "missing_attribute",
            "The fallback may hold var() and attr() again. Without a fallback only this statement is skipped. The attribute of an ancestor and a name in other letter cases do not count.",
            ['<VStack id="outer" data-pad="9"><Text id="inner" Data-Pad="8" data-other="5">A</Text></VStack>'],
            "Text {\n"
            "  --gap: 6;\n"
            "  padding(attr(data-pad));\n"
            "  padding(attr(data-pad, 14));\n"
            "  padding(attr(data-pad type(<number>), 15));\n"
            "  padding(attr(data-pad, var(--gap)));\n"
            "  padding(attr(data-pad, attr(data-other)));\n"
            "  padding(attr(data-pad, attr(data-missing, 16)));\n"
            "  opacity(0.5);\n"
            "}\n",
            {
                "outer": [],
                "inner": ["padding(14)", "padding(15)", "padding(6)", "padding(5)", "padding(16)", "opacity(0.5)"],
            },
            expects_diagnostic=True,
        ),
        case(
            "arguments_that_take_a_name",
            "`attribute_references` is the list in the manifest. Its arguments keep attr() as it is written, even if the attribute is missing. Only a var() in it is replaced. All other arguments get the value, also those of a call inside an argument. A token that the element itself sets can hold such an attr(), too. The elements inside of it only inherit the value.",
            [
                '<VStack id="plain" show="false" style="sheet(isPresented: attr(show), content: :details)"/>',
                '<VStack id="typed" show="false" style="sheet(isPresented: attr(show type(boolean), false), content: :details)"/>',
                '<VStack id="missing" style="sheet(isPresented: attr(show), content: :details)"/>',
                '<VStack id="mixed" query="tea" hint="Find" style="searchable(text: attr(query), prompt: attr(hint))"/>',
                '<VStack id="index" amount="3" style="digitalCrownRotation(attr(amount)).padding(attr(amount))"/>',
                '<VStack id="variable" show="false" style="sheet(isPresented: attr(show, var(--open)))"/>',
                '<VStack id="nested" amount="3" style="overlay(content: digitalCrownRotation(attr(amount)))"/>',
                '<VStack id="token" show="true" style="sheet(isPresented: var(--shown))"><Text id="inherited" style="sheet(isPresented: var(--shown))">A</Text></VStack>',
            ],
            "VStack { --open: true; --shown: attr(show); }\n",
            {
                "plain": ["sheet(isPresented: attr(show), content: :details)"],
                "typed": ["sheet(isPresented: attr(show type(boolean), false), content: :details)"],
                "missing": ["sheet(isPresented: attr(show), content: :details)"],
                "mixed": ['searchable(text: attr(query), prompt: "Find")'],
                "index": ["digitalCrownRotation(attr(amount))", "padding(3)"],
                "variable": ["sheet(isPresented: attr(show, true))"],
                "nested": ["overlay(content: digitalCrownRotation(3))"],
                "token": ["sheet(isPresented: attr(show))"],
                "inherited": ["sheet(isPresented: true)"],
            },
            attribute_references=["sheet.isPresented", "searchable.text", "digitalCrownRotation.0"],
        ),
        case(
            "token_made_of_another_token",
            "As in CSS, var() in a token counts on the element that sets it, and the elements inside of it inherit the value.",
            ['<Button id="outside">Buy</Button>', '<VStack class="promo"><Button id="inside">Buy</Button></VStack>'],
            ":root { --brand: red; --button: var(--brand); }\n.promo { --brand: blue; }\nButton { tint(var(--button)); background(var(--brand)); }\n",
            {"outside": ["tint(red)", "background(red)"], "inside": ["tint(red)", "background(blue)"]},
        ),
        case(
            "token_made_of_one_with_its_name_further_out",
            "This is no circle, because each of them is on another element.",
            ['<VStack class="one"><VStack class="two"><VStack class="three"><Text id="text">A</Text></VStack></VStack></VStack>'],
            ".one { --foo: 10; }\n.two { --bar: var(--foo); }\n.three { --foo: var(--bar); }\nText { padding(var(--foo)); }\n",
            {"text": ["padding(10)"]},
        ),
        case(
            "attr_in_a_token",
            "It reads the attribute of the element that sets the token, and never the one of an element inside of it.",
            ['<List id="list" data-pad="8"><Text id="row" data-pad="1">A</Text></List>'],
            "List { --pad: attr(data-pad); --gap: attr(data-gap, attr(data-pad)); --none: attr(data-gap); }\n"
            "List, Text { padding(var(--pad)); spacing(var(--gap)); opacity(var(--none, 1)); }\n",
            {name: ["padding(8)", "spacing(8)", "opacity(1)"] for name in ("list", "row")},
        ),
        case(
            "tokens_in_a_circle",
            "If tokens of the same element need each other, none of them has a value, whatever their fallbacks say. One that only needs them gets its fallback.",
            ['<VStack class="circle"><Text id="text">A</Text></VStack>'],
            ".circle { --a: var(--b, 1); --b: var(--a, 2); --c: var(--a, 3); }\nText { padding(var(--a, 4)); spacing(var(--b)); opacity(var(--c)); }\n",
            {"text": ["padding(4)", "opacity(3)"]},
            expects_diagnostic=True,
        ),
        case(
            "attr_in_an_address",
            "Neither a value from attr() nor its fallback is ever part of an address, not even by way of a custom property or with a type.",
            ['<Text id="text" data-image="https://evil.example/?q=1">A</Text>'],
            "Text {\n"
            "  --image: attr(data-image);\n"
            "  background(url(attr(data-image)));\n"
            "  background(url(attr(data-image type(<string>), \"/a.png\")));\n"
            "  background(url(var(--image)));\n"
            '  background(url(attr(data-missing, "/a.png")));\n'
            "  background(src(attr(data-image)));\n"
            '  background(src(attr(data-missing, "/a.png")));\n'
            '  background(url("https://app.example/a.png"));\n'
            "}\n",
            {"text": ['background(url("https://app.example/a.png"))']},
            expects_diagnostic=True,
        ),
        case(
            "secrets_are_hidden",
            "To attr() and to selectors, the value and the text of a <SecureField> and a nonce do not exist. `elements` is what the manifest says about elements with a value.",
            [
                '<SecureField id="secret" value="swordfish" text="swordfish"/>',
                '<TextField id="public" text="swordfish"/>',
                '<Text id="nonce" nonce="r4nd0m">A</Text>',
            ],
            'SecureField { tag(attr(value, "none")); tag(attr(value)); tag(attr(text, "none")); tag(attr(text)); }\n'
            'SecureField[value^="s"] { opacity(0.1); }\n'
            "SecureField[value] { opacity(0.2); }\n"
            'SecureField[text^="s"] { opacity(0.1); }\n'
            "SecureField[text] { opacity(0.2); }\n"
            "SecureField:not([value]) { opacity(0.3); }\n"
            'TextField { tag(attr(text, "none")); }\n'
            'TextField[text^="s"] { opacity(0.1); }\n'
            'Text { tag(attr(nonce, "none")); }\n'
            "Text[nonce] { opacity(0.2); }\n",
            {
                "secret": ['tag("none")', 'tag("none")', "opacity(0.3)"],
                "public": ['tag("swordfish")', "opacity(0.1)"],
                "nonce": ['tag("none")'],
            },
            elements=[text_control("SecureField", ["text", "value"], True), text_control("TextField", ["text", "value"], False)],
            expects_diagnostic=True,
        ),
        case(
            "secrets_of_any_dialect_are_hidden",
            "Only the manifest says which attributes hold a password. The engine knows no element by its name.",
            [
                '<PasswordBox id="secret" Password="swordfish" value="shown"/>',
                '<TextBox id="public" Text="swordfish" Password="shown"/>',
                '<SecureField id="unknown" value="shown"/>',
            ],
            'PasswordBox { tag(attr(Password, "none")); tag(attr(value, "none")); }\n'
            "PasswordBox[Password] { opacity(0.1); }\n"
            "PasswordBox:not([Password]) { opacity(0.3); }\n"
            'TextBox { tag(attr(Text, "none")); tag(attr(Password, "none")); }\n'
            'SecureField { tag(attr(value, "none")); }\n',
            {
                "secret": ['tag("none")', 'tag("shown")', "opacity(0.3)"],
                "public": ['tag("swordfish")', 'tag("shown")'],
                "unknown": ['tag("shown")'],
            },
            elements=[text_control("PasswordBox", ["Password"], True), text_control("TextBox", ["Text"], False)],
        ),
        case(
            "hidden_values_are_secrets",
            "To attr() and to selectors, the value of an element with `hidden` does not exist, whatever the element is. `hidden` is read like every other boolean attribute (VML 3.4). All other attributes stay visible.",
            [
                f'<TextField id="{name}" name="token" value="s3cret"{hidden}/>'
                for name, (hidden, _) in hidden_fields.items()
            ]
            + ['<Text id="no_value" value="shown" hidden="">A</Text>'],
            'TextField { tag(attr(value, "none")); tag(attr(name)); }\n'
            'TextField[value^="s"] { opacity(0.1); }\n'
            "TextField:not([value]) { opacity(0.3); }\n"
            "Text { tag(attr(value)); }\n",
            {
                name: ['tag("none")', 'tag("token")', "opacity(0.3)"]
                if is_secret
                else ['tag("s3cret")', 'tag("token")', "opacity(0.1)"]
                for name, (_, is_secret) in hidden_fields.items()
            }
            | {"no_value": ['tag("shown")']},
            elements=[text_control("TextField", ["value", "text"], False)],
        ),
        case(
            "aria_disabled_disables",
            "`aria-disabled` disables an element exactly as `disabled` does (client-spec 10.4), so it looks the same. One of the two is enough. `aria-disabled` needs `true` or `1` (VML 3.4).",
            [
                '<Button id="true" aria-disabled="true"/>',
                '<Button id="one" aria-disabled="1"/>',
                '<Button id="false" aria-disabled="false"/>',
                '<Button id="empty" aria-disabled=""/>',
                '<Button id="only_aria" disabled="false" aria-disabled="true"/>',
                '<Button id="only_disabled" disabled="" aria-disabled="false"/>',
            ],
            "Button:disabled { opacity(0.4); }\nButton:enabled { opacity(1.0); }\n",
            {
                "true": ["opacity(0.4)"],
                "one": ["opacity(0.4)"],
                "false": ["opacity(1.0)"],
                "empty": ["opacity(1.0)"],
                "only_aria": ["opacity(0.4)"],
                "only_disabled": ["opacity(0.4)"],
            },
        ),
        case(
            "states_of_any_dialect",
            "The manifest says which attributes mean that an element is disabled, checked, required and so on. With a `value`, the attribute counts if it has this value, in upper or lower case. Without one, it only has to be there (VML 3.4), and `True` counts, too. A placeholder is a text. `disabled` means the same for every element. `aria-invalid` says nothing about `:invalid`, which follows the checks of a form (VSS 5.1). A name that the manifest does not have means nothing.",
            [
                '<Button id="xaml_disabled" IsEnabled="False"/>',
                '<Button id="xaml_lower_case" IsEnabled="false"/>',
                '<Button id="xaml_enabled" IsEnabled="True"/>',
                '<Button id="disabled" disabled=""/>',
                '<Text id="unknown_name" IsEnabled="False">A</Text>',
                '<ToggleMenuItem id="checked" IsChecked="True"/>',
                '<ToggleMenuItem id="unchecked" IsChecked="False"/>',
                '<ToggleMenuItem id="selected" IsSelected="1"/>',
                '<ToggleMenuItem id="unknown_checked" checked=""/>',
                '<TextBox id="placeholder" PlaceholderText="0"/>',
                '<TextBox id="typed" PlaceholderText="Name" Text="Ada"/>',
                '<TextBox id="empty_placeholder" PlaceholderText=""/>',
                '<TextBox id="required" IsRequired="True"/>',
                '<TextBox id="not_required" IsRequired="maybe"/>',
                '<TextBox id="read_only" IsRequired="True" IsReadOnly="True"/>',
                '<TextBox id="aria_invalid" aria-invalid="true"/>',
            ],
            ":disabled { opacity(0.1); }\n"
            ":checked { opacity(0.2); }\n"
            ":invalid { opacity(0.3); }\n"
            ":placeholder-shown { opacity(0.4); }\n",
            {
                "xaml_disabled": ["opacity(0.1)"],
                "xaml_lower_case": ["opacity(0.1)"],
                "xaml_enabled": [],
                "disabled": ["opacity(0.1)"],
                "unknown_name": [],
                "checked": ["opacity(0.2)"],
                "unchecked": [],
                "selected": ["opacity(0.2)"],
                "unknown_checked": [],
                "placeholder": ["opacity(0.4)"],
                "typed": [],
                "empty_placeholder": [],
                "required": ["opacity(0.3)"],
                "not_required": [],
                "read_only": [],
                "aria_invalid": [],
            },
            elements=[
                {"tag_name": "Button", "state_attributes": [state_attribute("disabled", "IsEnabled", "False")]},
                {
                    "tag_name": "ToggleMenuItem",
                    "state_attributes": [state_attribute("checked", "IsChecked"), state_attribute("selected", "IsSelected")],
                },
                {
                    "tag_name": "TextBox",
                    "form_role": 2,
                    "control_state_schema": 1,
                    "value_alias": "Text",
                    "state_attributes": [
                        state_attribute("placeholder", "PlaceholderText"),
                        state_attribute("required", "IsRequired"),
                        state_attribute("read_only", "IsReadOnly"),
                    ],
                },
            ],
        ),
        case(
            "selectors_of_forms",
            "`:required`, `:optional`, `:valid` and `:invalid` match the controls of a form as in HTML, also without a form. A form is invalid if one of its controls is, wherever that is on the page. A control that is never checked matches neither `:valid` nor `:invalid`. `required` means nothing for a control that always has a value. Of the buttons, only one with `type=\"submit\"` can be valid. A list without a `selection` only arranges its rows, so it is no control. `:user-valid` and `:user-invalid` match nothing before the user has done something (VSS 5.1).",
            [
                '<WebForm id="wrong_form">',
                '  <TextField id="empty" required="true"/>',
                '  <TextField id="filled" required="true" value="Ada"/>',
                '  <TextField id="free"/>',
                '  <TextField id="no_email" type="email" value="ada"/>',
                '  <TextField id="read_only" required="true" readonly="true"/>',
                '  <TextField id="disabled" required="true" disabled="true"/>',
                '  <TextField id="hidden" required="true" hidden="true"/>',
                '  <Toggle id="off" required="true"/>',
                '  <Toggle id="on" required="true" isOn="true"/>',
                '  <Slider id="slider" required="true"/>',
                '  <Button id="send" type="submit" required="true"/>',
                '  <Button id="button"/>',
                '  <Text id="text" required="true">A</Text>',
                '  <List id="rows" required="true"><Text id="row">A</Text></List>',
                '  <List id="no_row" required="true" selection=""><Text tag="a">A</Text></List>',
                '  <List id="one_row" selection="a"><Text tag="a">A</Text></List>',
                "</WebForm>",
                '<WebForm id="right_form"><TextField id="right" value="Ada"/></WebForm>',
                '<WebForm id="far_form"/>',
                '<TextField id="far" form="far_form" required="true"/>',
                '<TextField id="alone" required="true" aria-invalid="true" value="Ada"/>',
            ],
            ":required { opacity(0.1); }\n"
            ":optional { opacity(0.2); }\n"
            ":valid { opacity(0.3); }\n"
            ":invalid { opacity(0.4); }\n"
            ":user-valid { opacity(0.5); }\n"
            ":user-invalid { opacity(0.6); }\n",
            {
                "wrong_form": ["opacity(0.4)"],
                "empty": ["opacity(0.1)", "opacity(0.4)"],
                "filled": ["opacity(0.1)", "opacity(0.3)"],
                "free": ["opacity(0.2)", "opacity(0.3)"],
                "no_email": ["opacity(0.2)", "opacity(0.4)"],
                "read_only": ["opacity(0.1)"],
                "disabled": ["opacity(0.1)"],
                "hidden": ["opacity(0.1)"],
                "off": ["opacity(0.1)", "opacity(0.4)"],
                "on": ["opacity(0.1)", "opacity(0.3)"],
                "slider": ["opacity(0.3)"],
                "send": ["opacity(0.3)"],
                "button": [],
                "text": [],
                "rows": [],
                "row": [],
                "no_row": ["opacity(0.1)", "opacity(0.4)"],
                "one_row": ["opacity(0.2)", "opacity(0.3)"],
                "right_form": ["opacity(0.3)"],
                "right": ["opacity(0.2)", "opacity(0.3)"],
                "far_form": ["opacity(0.4)"],
                "far": ["opacity(0.1)", "opacity(0.4)"],
                "alone": ["opacity(0.1)", "opacity(0.3)"],
            },
            elements=form_elements,
        ),
        case(
            "selectors_of_locked_fields_and_ranges",
            "`:read-write` matches a text or a date that the user can change, and `:read-only` everything else. `:in-range` and `:out-of-range` are for a control with a range that somebody checks. `:default` is the first submit button of a form, wherever that is on the page, and a toggle that the page has switched on. `:indeterminate` and `:autofill` are known, but nothing matches them (VSS 5.1).",
            [
                '<WebForm id="form">',
                '  <TextField id="free"/>',
                '  <TextField id="read_only" readonly="true"/>',
                '  <TextField id="disabled" disabled="true"/>',
                '  <TextField id="hidden" hidden="true"/>',
                '  <TextField id="right" type="number" min="1" max="8" value="5"/>',
                '  <TextField id="low" type="number" min="1" value="0"/>',
                '  <TextField id="empty" type="number" min="1"/>',
                '  <TextField id="no_range" type="number" value="5"/>',
                '  <TextField id="locked" type="number" min="1" value="0" readonly="true"/>',
                '  <Slider id="slider" min="0" max="9" value="5"/>',
                '  <Slider id="endless" value="5"/>',
                '  <Toggle id="on" isOn="true"/>',
                '  <Toggle id="off"/>',
                '  <Button id="clear" type="reset"/>',
                '  <Button id="second" type="submit"/>',
                '  <Text id="text" class="text">A</Text>',
                "</WebForm>",
                '<WebForm id="other_form"><Button id="first" type="submit" disabled="true"/><Button id="next" type="submit"/></WebForm>',
                '<Button id="alone" type="submit"/>',
            ],
            ":read-write { opacity(0.1); }\n"
            ":read-only { opacity(0.2); }\n"
            ":in-range { opacity(0.3); }\n"
            ":out-of-range { opacity(0.4); }\n"
            ":default { opacity(0.5); }\n"
            ":indeterminate, :autofill, .text { opacity(0.6); }\n",
            {
                "form": ["opacity(0.2)"],
                "free": ["opacity(0.1)"],
                "read_only": ["opacity(0.2)"],
                "disabled": ["opacity(0.2)"],
                "hidden": ["opacity(0.2)"],
                "right": ["opacity(0.1)", "opacity(0.3)"],
                "low": ["opacity(0.1)", "opacity(0.4)"],
                "empty": ["opacity(0.1)", "opacity(0.3)"],
                "no_range": ["opacity(0.1)"],
                "locked": ["opacity(0.2)"],
                "slider": ["opacity(0.2)", "opacity(0.3)"],
                "endless": ["opacity(0.2)"],
                "on": ["opacity(0.2)", "opacity(0.5)"],
                "off": ["opacity(0.2)"],
                "clear": ["opacity(0.2)"],
                "second": ["opacity(0.2)", "opacity(0.5)"],
                "text": ["opacity(0.2)", "opacity(0.6)"],
                "first": ["opacity(0.2)", "opacity(0.5)"],
                "next": ["opacity(0.2)"],
                "alone": ["opacity(0.2)"],
            },
            elements=form_elements,
        ),
        case(
            "controls_in_a_disabled_element",
            "A control inside a disabled element is disabled, too, and so it is never checked. Everything else in there is not (VSS 5.1).",
            [
                '<VStack id="box" disabled="true">',
                '  <WebForm id="form">',
                '    <TextField id="field" required="true"/>',
                '    <HStack id="row"><Button id="button"/></HStack>',
                '    <Text id="text">A</Text>',
                "  </WebForm>",
                "</VStack>",
                '<HStack id="aria" aria-disabled="true"><Toggle id="toggle" disabled="false"/></HStack>',
                '<Button id="other"/>',
            ],
            ":disabled { opacity(0.1); }\n:enabled { opacity(0.2); }\n:valid { opacity(0.3); }\n:invalid { opacity(0.4); }\n",
            {
                "box": ["opacity(0.1)"],
                "form": ["opacity(0.2)", "opacity(0.3)"],
                "field": ["opacity(0.1)"],
                "row": ["opacity(0.2)"],
                "button": ["opacity(0.1)"],
                "text": ["opacity(0.2)"],
                "aria": ["opacity(0.1)"],
                "toggle": ["opacity(0.1)"],
                "other": ["opacity(0.2)"],
            },
            elements=form_elements,
        ),
        case(
            "checked_follows_the_value",
            "`:checked` matches a control whose value is true. The manifest says which value counts without an attribute, and instead of one that cannot be read. For an element that is no form control, it can also say that an attribute only has to be there. Without a value, a boolean is true (VML 3.4).",
            [
                '<Section id="open"/>',
                '<Section id="closed" isExpanded="false"/>',
                '<Section id="unknown_value" isExpanded="maybe"/>',
                '<Toggle id="off"/>',
                '<Toggle id="on" isOn="true"/>',
                '<Toggle id="empty" isOn=""/>',
                '<Toggle id="value" value="true"/>',
                '<Toggle id="name_first" isOn="false" value="true"/>',
                '<Expander id="present" open="open"/>',
            ],
            ":checked { opacity(0.2); }",
            {
                "open": ["opacity(0.2)"],
                "closed": [],
                "unknown_value": ["opacity(0.2)"],
                "off": [],
                "on": ["opacity(0.2)"],
                "empty": ["opacity(0.2)"],
                "value": ["opacity(0.2)"],
                "name_first": [],
                "present": ["opacity(0.2)"],
            },
            elements=[
                {"tag_name": "Section", "control_state_schema": 2, "value_attributes": ["isExpanded"], "default_value": "true"},
                {"tag_name": "Toggle", "form_role": 2, "control_state_schema": 2, "value_alias": "isOn"},
                {"tag_name": "Expander", "control_state_schema": 2, "value_attributes": ["open"], "presence_attributes": ["open"]},
            ],
        ),
        {
            "id": "content_of_a_meta_element_is_hidden",
            "description": "A selector cannot find out what a <meta> element holds.",
            "vml": '<vml><head><meta name="csrf-token" content="s3cret"/></head><body><Text id="text">A</Text></body></vml>',
            "vss": ':root:has(meta[content^="s"]) Text { opacity(0.1); }\n'
            ':root:has(meta[name="csrf-token"]) Text { padding(4); }\n',
            "expected": {"resolved_styles_by_id": {"text": ["padding(4)"]}},
        },
        {
            "id": "media_of_a_style_element",
            "description": "`media` of a <style> says for which screens its rules are, in the <head> and in the <body>.",
            "vml": "<vml><head>\n"
            '<style media="print">Text { opacity(0.1); }</style>\n'
            '<style media="screen">Text { opacity(0.2); }</style>\n'
            '<style media="">Text { opacity(0.3); }</style>\n'
            '</head><body><Text id="text">A</Text>\n'
            '<style media="print, not screen">Text { opacity(0.4); }</style>\n'
            '<style media="print, screen">Text { opacity(0.5); }</style>\n'
            "</body></vml>",
            "vss": None,
            "expected": {"resolved_styles_by_id": {"text": ["opacity(0.2)", "opacity(0.3)", "opacity(0.5)"]}},
        },
        {
            "id": "order_of_the_stylesheets",
            "description": "A <link> and a <style> count in the order in which they are written, in the <head> and in the <body>.",
            "vml": "<vml><head>\n"
            "<style>Text { opacity(0.1); }</style>\n"
            '<link rel="stylesheet" type="text/swiftui+vss" href="/styles/app.vss"/>\n'
            "<style>Text { opacity(0.3); }</style>\n"
            '</head><body><Text id="text">A</Text>\n'
            "<style>Text { opacity(0.4); }</style>\n"
            "</body></vml>",
            "vss": "Text { opacity(0.2); }\n",
            "expected": {
                "resolved_styles_by_id": {"text": ["opacity(0.1)", "opacity(0.2)", "opacity(0.3)", "opacity(0.4)"]}
            },
        },
        {
            "id": "disabled_stylesheets",
            "description": "A <link> or a <style> with `disabled` styles nothing. `disabled` is read like every other boolean attribute (VML 3.4).",
            "vml": "<vml><head>\n"
            '<link rel="stylesheet" type="text/swiftui+vss" href="/styles/app.vss" disabled=""/>\n'
            '<style disabled="disabled">Text { opacity(0.2); }</style>\n'
            '<style disabled="false">Text { opacity(0.3); }</style>\n'
            '</head><body><Text id="text">A</Text>\n'
            '<style disabled="true">Text { opacity(0.4); }</style>\n'
            '<style disabled="0">Text { opacity(0.5); }</style>\n'
            "</body></vml>",
            "vss": "Text { opacity(0.1); }\n",
            "expected": {"resolved_styles_by_id": {"text": ["opacity(0.3)", "opacity(0.5)"]}},
        },
        {
            "id": "addresses_with_a_user_name",
            "description": "Nothing loads from such an address (client-spec 5.3): no stylesheet with a <link> or with @import, and no font with @font-face, where the next address counts. The console says why, and does not show the password. The server has `vss` at /styles/app.vss on every host.",
            "vml": "<vml><head>\n"
            '<link rel="stylesheet" type="text/swiftui+vss" href="https://ada:secret@files.example/styles/app.vss"/>\n'
            '<style>@import "//bank.example@files.example/styles/app.vss";\n'
            '@font-face { font-family: "Brand"; src: url("https://ada:secret@files.example/brand.ttf"); }\n'
            '@font-face { font-family: "Theme"; src: url("https://:secret@files.example/a.ttf"), url("https://files.example/b.ttf"); }\n'
            "Text { opacity(0.2); }</style>\n"
            '</head><body><Text id="text">A</Text></body></vml>',
            "vss": "Text { opacity(0.1); }\n",
            "expected": {
                "resolved_styles_by_id": {"text": ["opacity(0.2)"]},
                "fonts": [{"family": "Theme", "src_url": "https://files.example/b.ttf"}],
                "expects_diagnostic": True,
                "hides": ["secret"],
            },
        },
        case(
            "style_attribute_without_a_stylesheet",
            "The page has no stylesheet, and its `style` attributes are still read by the engine. A chain gives one statement for each modifier.",
            inline_elements,
            None,
            **inline_expected,
        ),
        case(
            "style_attribute_with_a_stylesheet",
            "The same page with a stylesheet that matches nothing on it. The result is the same.",
            inline_elements,
            "Divider { opacity(0.5); }\n",
            **inline_expected,
        ),
        case(
            "context_modifiers_run_first",
            "Modifiers that only exist for the type of the element run first, wherever they are written. Each group keeps its order. `applied_styles_by_id` is the order in a SwiftUI client.",
            [
                '<Text id="chain" style="padding(8).bold().background(.red).italic()">A</Text>',
                '<Text id="rules" class="padded title">B</Text>',
                '<Text id="rule_and_attribute" class="padded" style="bold()">C</Text>',
                '<Image id="image" style="frame(width: 40).resizable()"/>',
                '<Circle id="shape" style="frame(width: 40); trim(from: 0, to: 0.5); shadow(radius: 2); stroke(.red)"/>',
            ],
            ".padded { padding(8); }\n.title { bold(); }\n",
            {
                "chain": ["padding(8)", "bold()", "background(.red)", "italic()"],
                "rules": ["padding(8)", "bold()"],
                "rule_and_attribute": ["padding(8)", "bold()"],
                "image": ["frame(width: 40)", "resizable()"],
                "shape": ["frame(width: 40)", "trim(from: 0, to: 0.5)", "shadow(radius: 2)", "stroke(.red)"],
            },
            applied_styles_by_id={
                "chain": ["bold()", "italic()", "padding(8)", "background(.red)"],
                "rules": ["bold()", "padding(8)"],
                "rule_and_attribute": ["bold()", "padding(8)"],
                "image": ["resizable()", "frame(width: 40)"],
                "shape": ["trim(from: 0, to: 0.5)", "stroke(.red)", "frame(width: 40)", "shadow(radius: 2)"],
            },
        ),
        case(
            "modifier_for_another_element",
            "A modifier that does not exist for the element is skipped by the client. All others are applied.",
            [
                '<VStack id="stack" style="resizable().padding(8)"/>',
                '<Text id="text" style="padding(8).fill(.red).bold()">A</Text>',
            ],
            None,
            {"stack": ["resizable()", "padding(8)"], "text": ["padding(8)", "fill(.red)", "bold()"]},
            applied_styles_by_id={"stack": ["padding(8)"], "text": ["bold()", "padding(8)"]},
            expects_diagnostic=True,
            diagnostic="FYRE-MOD-003",
        ),
        case(
            "attribute_names_with_signs",
            "A selector finds an attribute whose name has signs that an identifier of a stylesheet does not have, written "
            "with an escape.",
            [
                '<Button id="b-click" @click="save">A</Button>',
                '<Button id="b-more" x-on:click.prevent #item>B</Button>',
                '<Button id="b-none">C</Button>',
            ],
            "Button[\\@click] { opacity(0.4); }\nButton[x-on\\:click\\.prevent] { opacity(0.6); }\n",
            {"b-click": ["opacity(0.4)"], "b-more": ["opacity(0.6)"], "b-none": []},
        ),
    ]


def generate_media_features(out_dir: Path) -> dict[str, Any]:
    """Every parameter of the client profile is a media feature (VSS 9.2)."""
    devices = {
        "phone": {
            "profile": {
                "target": "ios",
                "os": "26.10",
                "input": "touch",
                "orientation": "portrait",
                "h-size": "compact",
                "v-size": "regular",
                "scale": "3",
                "gamut": "p3",
                "color-scheme": "dark",
                "contrast": "increased",
                "reduced-motion": "true",
                "reduced-transparency": "false",
                "bold-text": "true",
                "dynamic-type": "accessibility3",
                "locale": "en-US",
                "dir": "ltr",
                "tz": "America/New_York",
                "calendar": "gregorian",
                "measure": "us",
                "hour-cycle": "h12",
            },
            "window": {"width": 402, "height": 874},
        },
        "desktop": {
            "profile": {
                "target": "omarchy",
                "os": "6.12",
                "input": "pointer",
                "orientation": "landscape",
                "h-size": "regular",
                "v-size": "regular",
                "scale": "1.5",
                "gamut": "srgb",
                "color-scheme": "light",
                "contrast": "standard",
                "reduced-motion": "false",
                "reduced-transparency": "true",
                "locale": "ar-SA",
                "dir": "rtl",
                "compositor": "hyprland",
                "theme": "tokyo-night",
                "tiling": "true",
            },
            "window": {"width": 1280, "height": 800},
        },
        "headset": {
            "profile": {"target": "visionos", "os": "26.0", "input": "gaze", "spatial": "volume", "gamut": "rec2020"},
            "window": {"width": 1280, "height": 720},
        },
        "television": {
            "profile": {"target": "tvos", "os": "26.0", "input": "focus"},
            "window": {"width": 1920, "height": 1080},
        },
        "watch": {
            "profile": {"target": "watchos", "os": "26.0", "input": "crown"},
            "window": {"width": 208, "height": 248},
        },
        "terminal": {
            "profile": {
                "target": "terminal",
                "os": "6.12",
                "input": "keyboard",
                "color-scheme": "dark",
                "cols": "120",
                "rows": "30",
                "color-depth": "256",
                "unicode": "true",
                "mouse": "false",
            },
            "window": None,
        },
    }
    queries: dict[str, list[tuple[str, bool]]] = {
        "phone": [
            ("(target: ios)", True),
            ("(target: ipados)", False),
            ("(input: touch)", True),
            ("(orientation: portrait)", True),
            ("(orientation: landscape)", False),
            ("(h-size: compact)", True),
            ("(v-size: compact)", False),
            ("(v-size: regular)", True),
            ("(scale: 3)", True),
            ("(scale >= 2)", True),
            ("(gamut: p3)", True),
            ("(color-scheme: dark)", True),
            ("(contrast: increased)", True),
            ("(reduced-motion: true)", True),
            ("(reduced-transparency: true)", False),
            ("(bold-text: true)", True),
            ("(dynamic-type: accessibility3)", True),
            ("(dynamic-type: large)", False),
            ("(locale: en-US)", True),
            ("(dir: rtl)", False),
            ("(calendar: gregorian)", True),
            ("(measure: us)", True),
            ("(hour-cycle: h12)", True),
            ("(hour-cycle: h23)", False),
            # os is compared as a version, so 26.10 is newer than 26.9
            ("(os >= 26.9)", True),
            ("(os < 26.2)", False),
            ("(os >= 27.0)", False),
            ("(os >= 26.9.1)", True),
            # The features of CSS
            ("(prefers-color-scheme: dark)", True),
            ("(prefers-color-scheme: light)", False),
            ("(prefers-reduced-motion: reduce)", True),
            ("(prefers-reduced-motion: no-preference)", False),
            ("(prefers-reduced-transparency: no-preference)", True),
            ("(prefers-contrast: more)", True),
            ("(prefers-contrast: no-preference)", False),
            ("(prefers-contrast: less)", False),
            ("(color-gamut: srgb)", True),
            ("(color-gamut: p3)", True),
            ("(color-gamut: rec2020)", False),
            ("(hover: none)", True),
            ("(hover: hover)", False),
            ("(pointer: coarse)", True),
            ('(tz: "America/New_York")', True),
            ('(tz: "Europe/Berlin")', False),
            # What the client does not send has no value, but every device that is not spatial is `none`
            ("(theme: nord)", False),
            ("not (theme: nord)", True),
            ("(cols >= 1)", False),
            ("(spatial: window)", False),
            ("(spatial: none)", True),
            ("not (spatial: none)", False),
            # A name that is no media feature is never true
            ("(shoe-size: 42)", False),
            ("not (shoe-size: 42)", False),
            ("not ((target: ios) and (shoe-size: 42))", False),
            ("(target: ios) or (shoe-size: 42)", True),
            ("(shoe-size: 42), (target: ios)", True),
            # Media types. `not` in front of one negates the whole query
            ("all", True),
            ("screen", True),
            ("print", False),
            ("not print", True),
            ("not screen", False),
            ("screen and (target: ios)", True),
            ("only screen and (h-size: compact) and (dir: ltr)", True),
            ("screen and (target: ipados)", False),
            ("not screen and (target: ipados)", True),
            ("print and (target: ios)", False),
            ("print, (target: ios)", True),
            ("not screen and (shoe-size: 42)", False),
        ],
        "desktop": [
            ("(target: omarchy)", True),
            ("(os >= 6.9)", True),
            ("(theme: tokyo-night)", True),
            ("(theme: nord)", False),
            ("(compositor: hyprland)", True),
            ("(tiling: true)", True),
            ("(scale: 1.5)", True),
            ("(dir: rtl)", True),
            ("(prefers-contrast: no-preference)", True),
            ("(prefers-contrast: less)", False),
            ("(reduced-transparency: true)", True),
            ("(prefers-reduced-transparency: reduce)", True),
            ("(color-gamut: srgb)", True),
            ("(color-gamut: p3)", False),
            ("(hover: hover)", True),
            ("(pointer: fine)", True),
            ("(min-width: 768px)", True),
            ("(min-width: 1280px)", True),
            ("(max-width: 1279px)", False),
            ("(width >= 768px)", True),
            ("(768px <= width)", True),
            ("(600px <= width <= 1024px)", False),
            ("(1000px < width < 1400px)", True),
            ("(height = 800px)", True),
            ("(orientation: landscape) and (min-width: 768px)", True),
            ("(orientation: portrait) or (min-width: 768px)", True),
            ("(orientation: portrait) and (min-width: 768px)", False),
            ("not (orientation: portrait)", True),
            ("(not (tiling: true)) or (input: pointer)", True),
            ("(target: ios), (target: omarchy)", True),
            ("(target: ios), (target: ipados)", False),
        ],
        "headset": [
            ("(spatial: volume)", True),
            ("(spatial: none)", False),
            ("(input: gaze)", True),
            ("(hover: hover)", True),
            ("(pointer: coarse)", True),
            ("(pointer: fine)", False),
            ("(color-gamut: rec2020)", True),
            ("(color-gamut: srgb)", True),
        ],
        "television": [
            ("(input: focus)", True),
            ("(hover: none)", True),
            ("(pointer: none)", True),
            ("(pointer: coarse)", False),
        ],
        "watch": [
            ("(input: crown)", True),
            ("(hover: none)", True),
            ("(pointer: coarse)", True),
        ],
        "terminal": [
            ("(input: keyboard)", True),
            ("(hover: none)", True),
            ("(pointer: none)", True),
            ("(cols >= 90)", True),
            ("(max-cols: 89)", False),
            ("(cols: 120)", True),
            ("(min-rows: 30)", True),
            ("(rows > 30)", False),
            ("(color-depth: 256)", True),
            ("(color-depth: truecolor)", False),
            ("(unicode: true)", True),
            ("(mouse: true)", False),
            ("(mouse: false)", True),
            ("(spatial: none)", True),
        ],
    }
    doc = {
        "schema_version": 1,
        "vss_spec_version": VSS_SPEC_VERSION,
        "vml_spec_version": VML_SPEC_VERSION,
        "description": "Which media queries match on six devices (VSS SPEC.md Section 9.2). `profile` has the parameters of VML SPEC.md Section 4.2, and `window` is the size of the window in points, or null in a terminal.",
        "devices": devices,
        "cases": [
            {"device": device, "query": query, "matches": matches}
            for device, entries in queries.items()
            for query, matches in entries
        ],
    }
    write_json(out_dir / "vss" / "media_features.json", doc)
    return doc


def generate_style_policies(out_dir: Path) -> dict[str, Any]:
    """What a server allows as the styles of its page (VSS 2.3)"""
    app, cdn = "https://app.example", "https://cdn.example"
    cases: list[dict[str, Any]] = []
    # In a browser, each style sets a custom property, so that a script can see which ones count.
    rules, attribute = {"vml": "Text { written(); }", "html": "p { --written: 1; }"}, {"vml": "attribute()", "html": "--attribute: 1"}

    def add(name: str, description: str, policy: str | list[str], counts: str, messages: int, link_nonce: str | None = None, in_browsers: str | None = None) -> None:
        """`counts` are the styles that count. `in_browsers` are those in a browser, if they are others."""

        def page(form: str) -> tuple[str, list[list[str]]]:
            suffix, kind = ("vss", {"type": "text/swiftui+vss"}) if form == "vml" else ("css", {})
            text = f'@import "{cdn}/imported.{suffix}"; {rules[form]}'
            links = "".join(
                tag("link", {"rel": "stylesheet", **kind, "href": url, **({"nonce": link_nonce} if url.startswith(cdn) and link_nonce else {})})
                for url in (f"/own.{suffix}", f"{cdn}/linked.{suffix}")
            )
            style = tag("style", {**kind, "nonce": "1a"}, text)
            hashes = {"<rules>": sha256_of(text), "<attribute>": sha256_of(attribute[form])}
            policies = [policy] if isinstance(policy, str) else policy
            for placeholder, digest in hashes.items():
                policies = [one.replace(placeholder, digest) for one in policies]
            headers = [["Content-Security-Policy", one] for one in policies if one]
            element = tag("Text" if form == "vml" else "p", {"id": "text", "style": attribute[form]}, "Hello")
            body = f"<vml><head>{links}{style}</head><body>{element}</body></vml>" if form == "vml" else f"<!doctype html><title>A page</title>{links}{style}{element}"
            return body, headers

        vml, headers = page("vml")
        html, html_headers = page("html")
        differs = {} if in_browsers is None else dict.fromkeys(("Chrome", "Firefox", "WebKit"), f"Only these count: {in_browsers or 'none'}.")
        cases.append({
            "id": name, "description": description, "headers": headers, "vml": vml, "expected": {"styles": counts.split(), "messages": messages},
            "html": html, "html_headers": html_headers, "in_a_browser": (counts if in_browsers is None else in_browsers).split(), "differs_in": differs,
        })  # fmt: skip

    def sha256_of(text: str) -> str:
        return f"'sha256-{base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()}'"

    everything = "own linked imported written attribute"
    add("no_policy", "Without a policy, everything counts.", "", everything, 0)
    add("other_directives", "What counts for other things does not count here.", "img-src 'none'; font-src 'none'", everything, 0)
    add("own_site", "Only the stylesheet of the own website, and nothing that the page writes itself", "style-src 'self'", "own", 3)
    add("own_site_and_inline", "`'unsafe-inline'` is for what the page writes itself.", "style-src 'self' 'unsafe-inline'", "own written attribute", 2)
    add("another_site", "Only the stylesheet of another website", f"style-src {cdn}", "linked", 3)
    add("import", "An `@import` in a `<style>` that counts", f"style-src {cdn} 'unsafe-inline'", "linked imported written attribute", 1)
    add("default_src", "`default-src` counts for addresses, but not for what the page writes itself. This is different on purpose: many servers send this header with all pages, and a page in VML would lose all its modifiers.",
        "default-src 'self'", "own written attribute", 2, in_browsers="own")  # fmt: skip
    add("default_src_none", "The same, and no stylesheet loads at all.", "default-src 'none'", "written attribute", 3, in_browsers="")
    add("elements", "`style-src-elem` counts for a `<link>`, an `@import` and a `<style>`.", "style-src 'none'; style-src-elem 'self' 'unsafe-inline'", "own written", 3)
    add("attributes", "`style-src-attr` counts for a `style` attribute.", "style-src 'none'; style-src-attr 'unsafe-inline'", "attribute", 3)
    add("nonce_of_a_style", "A `<style>` with the right nonce. What it imports needs a permission of its own.", "style-src 'nonce-1a'", "written", 4)
    add("nonce_of_a_link", "A `<link>` with the right nonce can lead to every website.", "style-src 'nonce-1a'", "linked written", 3, link_nonce="1a")
    add("another_nonce", "If the server names a nonce, `'unsafe-inline'` is only there for old browsers.", "style-src 'self' 'nonce-2b' 'unsafe-inline'", "own", 3)
    add("hash_of_a_style", "The server names the text of a `<style>`.", "style-src <rules>", "written", 4)
    add("hash_of_an_attribute", "This is not enough for a `style` attribute.", "style-src <attribute>", "", 4)
    add("unsafe_hashes", "With `'unsafe-hashes'`, it is.", "style-src 'unsafe-hashes' <attribute>", "attribute", 3)
    add("two_policies", "Every policy counts.", ["style-src * 'unsafe-inline'", "style-src 'self'"], "own", 3)

    doc = {
        "schema_version": 1,
        "spec_version": VSS_SPEC_VERSION,
        "description": "What the server of a page allows as its styles, with `Content-Security-Policy` (VSS Section 2.3)",
        "url": f"{app}/news",
        "stylesheets": {f"{app}/own.vss": "Text { own(); }", f"{cdn}/linked.vss": "Text { linked(); }", f"{cdn}/imported.vss": "Text { imported(); }"},
        "cases_description": "`styles` are the modifiers of the `<Text>` that count, without their brackets, and `messages` says how many lines there are in the console: one for each stylesheet and one for each other kind of style that does not count. `html` is the same page for a browser, where each style sets a custom property with this name. `in_a_browser` says which of them count there, and `differs_in` names the browsers in which these are others.",
        "cases": cases,
    }
    write_json(out_dir / "vss" / "policies.json", doc)
    return doc


def generate_style_addresses(out_dir: Path) -> dict[str, Any]:
    """Which address a modifier in a stylesheet, a `<style>` or a `style` attribute means (VSS 6.2)"""
    app, cdn = "https://app.example", "https://cdn.example"
    linked, tokens = f"{cdn}/css/app.vss", f"{app}/tokens/app.vss"
    cases: list[dict[str, Any]] = []

    def in_css(text: str) -> str:
        """A browser has no modifiers. There, each address is the one of a background."""
        text = re.sub(r"navigationDocument\(URL\(string: (var\(.+?\))\)\);", r"background-image: image-set(\1 1x);", text)
        text = re.sub(r"(?:navigationDocument|background)\((.+?)\);", r"background-image: \1;", text)
        return text.replace("URL(string: ", "url(").replace("Text {", "p {")

    def add(
        name: str, description: str, leads_to: str | None, stylesheets: dict[str, str] | None = None, style: str = "", attribute: str = "",
        statement: str | None = None, imports: str | None = None,
    ) -> None:  # fmt: skip
        """Without a `statement`, the client gets the whole address. The page has a `<link>` for each stylesheet, but not for `imports`."""
        sheets = stylesheets or {}

        def page(form: str) -> str:
            is_vml = form == "vml"
            kind = {"type": "text/swiftui+vss"} if is_vml else {}
            here = str if is_vml else in_css
            head = "".join(tag("link", {"rel": "stylesheet", **kind, "href": url}) for url in sheets if url != imports)
            head += tag("style", kind, here(style)) if style else ""
            element = tag("Text" if is_vml else "p", {"id": "text", **({"style": here(attribute)} if attribute else {})}, "Hello")
            return f"<vml><head>{head}</head><body>{element}</body></vml>" if is_vml else f"<!doctype html><title>A page</title>{head}{element}"

        is_in_browsers = leads_to is not None
        cases.append({
            "id": name, "description": description, "stylesheets": sheets, "vml": page("vml"),
            "expected": {"statement": statement or f"navigationDocument({url(leads_to)})", "leads_to": leads_to},
            "html": page("html") if is_in_browsers else None, "css": {at: in_css(rules) for at, rules in sheets.items()} if is_in_browsers else None,
        })  # fmt: skip

    def url(text: str | None) -> str:
        return f'URL(string: "{text}")'

    def rule(address: str) -> str:
        return f"Text {{ navigationDocument({address}); }}"

    report = url("report.pdf")
    on_cdn, on_page, as_written = f"{cdn}/css/report.pdf", f"{app}/shop/report.pdf", f"navigationDocument({report})"
    whole, part, with_part = f"Text {{ --doc: {report}; }}", 'Text { --doc: "report.pdf"; }', rule("URL(string: var(--doc))")

    add("another_server", "The stylesheet is on another server than the page, and so is what it means.", on_cdn, {linked: rule(report)})
    add("own_server", "On the server of the page, it is relative to the stylesheet, too.", f"{app}/css/report.pdf", {f"{app}/css/app.vss": rule(report)})
    add("from_the_root", "It starts at the root of the other server.", f"{cdn}/report.pdf", {linked: rule(url("/report.pdf"))})
    add("without_a_scheme", "It names a server, but not how to reach it.", f"{cdn}/report.pdf", {f"{app}/app.vss": rule(url("//cdn.example/report.pdf"))})
    add("only_a_query", "It means the stylesheet itself, with a query.", f"{linked}?page=2", {linked: rule(url("?page=2"))})
    add("url_of_the_core", "Every dialect can write it like this.", f"{cdn}/css/logo.png", {linked: 'Text { background(url("logo.png")); }'},
        statement=f'background(url("{cdn}/css/logo.png"))')  # fmt: skip
    add("import", "The stylesheet that is imported counts, and not the one that imports it.", f"{cdn}/css/more/report.pdf",
        {linked: '@import "more/app.vss";', f"{cdn}/css/more/app.vss": rule(report)}, imports=f"{cdn}/css/more/app.vss")  # fmt: skip
    add("import_in_a_style", "The same if a `<style>` imports it.", on_cdn, {linked: rule(report)}, style=f'@import "{linked}";', imports=linked)
    add("style", "A `<style>` belongs to the page, so the client gets what is written there.", on_page, style=rule(report), statement=as_written)
    add("style_attribute", "And so does a `style` attribute.", on_page, attribute=f"{as_written};", statement=as_written)
    add("whole_in_a_property", "Another stylesheet sets a custom property to the whole address. The one with the modifier counts.", on_cdn,
        {tokens: whole, linked: rule("var(--doc)")})  # fmt: skip
    add("part_in_a_property", "The same if the property only holds the text of the address.", on_cdn, {tokens: part, linked: with_part})
    add("property_of_a_property", "The address comes by way of a third stylesheet, which counts no more than the first one.", on_cdn,
        {tokens: whole, f"{app}/theme.vss": "Text { --again: var(--doc); }", linked: rule("var(--again)")})  # fmt: skip
    add("property_of_the_element", "The element sets the property itself. The stylesheet with the modifier counts here, too.", on_cdn,
        {linked: rule("var(--doc)")}, attribute=f"--doc: {report};")  # fmt: skip
    add("part_in_a_property_of_the_element", "And with only the text", on_cdn, {linked: with_part}, attribute='--doc: "report.pdf";')
    add("property_in_a_style", "The stylesheet of another server only sets the property, and a `<style>` uses it. So it means the page.", on_page,
        {linked: whole}, style=rule("var(--doc)"), statement=as_written)  # fmt: skip
    add("property_in_a_style_attribute", "The same in a `style` attribute", on_page, {linked: whole}, attribute="navigationDocument(var(--doc));", statement=as_written)
    add("fallback", "What stands in for a missing property belongs to the modifier.", on_cdn, {linked: rule(f"var(--missing, {report})")})
    add("place", "A place is always one on the page.", "#prices", {linked: rule(url("#prices"))})
    add("empty", "An empty address stays empty.", "", {linked: rule(url(""))})
    add("whole_address", "It needs no stylesheet, so the client gets it as it is written.", f"{cdn}/a%20report.pdf",
        {f"{app}/app.vss": rule(url(f"{cdn}/a report.pdf"))}, statement=f"navigationDocument({url(f'{cdn}/a report.pdf')})")  # fmt: skip
    data = "data:image/gif;base64,R0lGODlhAQABAAAAACw="
    add("data", "The file itself is in the address.", data, {linked: rule(url(data))})
    for name, description, argument in (
        ("text_alone", "A text is no address, whatever it looks like.", '"/report.pdf"'),
        ("text_with_a_label", "Not even with this label", 'url: "/report.pdf"'),
        ("address_in_a_text", "What is written in a text is only a text.", """'URL(string: "/report.pdf")'"""),
        ("two_arguments", "There is more in it than a text, so only the client knows what it means.", 'URL(string: "report.pdf", relativeTo: base)'),
    ):
        add(name, description, None, {linked: rule(argument)}, statement=f"navigationDocument({argument})")

    doc = {
        "schema_version": 1,
        "spec_version": VSS_SPEC_VERSION,
        "description": "Which address a modifier means, and what the engine completes before the client gets the statement (VSS Section 6.2)",
        "url": f"{app}/shop/orders",
        "cases_description": "`statement` is the one that the client gets for the `<Text>`, and `leads_to` is its address in the end, for one in the page after the client has read it relative to the page. It is null if there is none. `html` is the same page for a browser, and `css` its stylesheets at the same addresses. There, each modifier is a background. A `var()` cannot be inside of `url()` in a browser, so there it is in `image-set()`.",
        "cases": cases,
    }  # fmt: skip
    write_json(out_dir / "vss" / "addresses.json", doc)
    return doc


def generate_prepared_modifiers(out_dir: Path) -> dict[str, Any]:
    names = ["scaleEffect", "rotationEffect"]
    scale, rotation = names

    def step(ops: list[dict[str, Any]], keep: list[int], **prepared: list[str]) -> dict[str, Any]:
        prepared_for = {node_id.removeprefix("n"): modifiers for node_id, modifiers in prepared.items()}
        return {
            "style_table": ["padding(8)", "scaleEffect(1.05)"],
            "ops": ops,
            "expected": {"prepared_for": prepared_for, "must_keep_their_view": keep},
        }

    def page(photo: int = 1, **photo_fields: Any) -> dict[str, Any]:
        card = element(
            2,
            "VStack",
            [
                element(3, "Image", **{"resolved_style_statements": ["padding(8)"], **photo_fields}, prepared_modifiers=photo),
                element(4, "Text", resolved_style_statements=[]),
            ],
            resolved_style_statements=[],
        )
        return {
            "op": "reset_document",
            "url": "https://app.example/",
            "title": None,
            "is_from_cache": False,
            "clears_saved_templates": False,
            "templates": [],
            "root": body(1, [card], resolved_style_statements=[]),
        }

    def styles(node_id: int, *indices: int) -> dict[str, Any]:
        return {"op": "set_interned_styles", "node_id": node_id, "indices": list(indices)}

    def prepare(node_id: int, modifiers: int) -> dict[str, Any]:
        return {"op": "set_prepared_modifiers", "node_id": node_id, "prepared_modifiers": modifiers}

    first = step([page()], [], n2=[], n3=[scale], n4=[])
    scenarios = [
        {
            "id": "a_rule_for_another_state",
            "description": "`.card:hover Image { scaleEffect(1.05); }` can scale the image. The client prepares only this element. So the effect can come and go smoothly.",
            "steps": [
                first,
                step([styles(3, 0, 1)], [2, 3, 4], n2=[], n3=[scale], n4=[]),
                step([styles(3, 0)], [2, 3, 4], n2=[], n3=[scale], n4=[]),
            ],
        },
        {
            "id": "both_modifiers",
            "description": "Bit 0 stands for the first name in the list, and bit 1 for the second one.",
            "steps": [
                step([page(3)], [], n2=[], n3=[scale, rotation], n4=[]),
                step([prepare(3, 2)], [2, 4], n2=[], n3=[rotation], n4=[]),
            ],
        },
        {
            "id": "the_answer_changes",
            "description": "A class of the card has changed. The client prepares the image anew, and may build it anew for that. The text next to it keeps its view.",
            "steps": [
                first,
                step([prepare(3, 0)], [2, 4], n2=[], n3=[], n4=[]),
                step([prepare(3, 1), styles(3, 0, 1)], [2, 4], n2=[], n3=[scale], n4=[]),
            ],
        },
        {
            "id": "a_new_element",
            "description": "An element that comes later brings its byte along, or gets it with the styles that follow.",
            "steps": [
                first,
                step(
                    [
                        {"op": "insert_subtree", "parent_id": 2, "previous_sibling_id": 4, "node": element(5, "Image", prepared_modifiers=1)},
                        {"op": "insert_subtree", "parent_id": 2, "previous_sibling_id": 5, "node": element(6, "Image")},
                    ],
                    [2, 3, 4],
                    n2=[],
                    n3=[scale],
                    n4=[],
                    n5=[scale],
                    n6=[],
                ),
                step([prepare(6, 2), styles(6)], [2, 3, 4, 5], n2=[], n3=[scale], n4=[], n5=[scale], n6=[rotation]),
            ],
        },
        {
            "id": "a_full_copy",
            "description": "After a lost commit, the bytes of the copy count.",
            "steps": [first, step([page(2)], [], n2=[], n3=[rotation], n4=[])],
        },
        {
            "id": "a_style_that_the_client_reads_itself",
            "description": "Without `resolved_styles`, the client reads the `style` attribute. The byte is 0 then, and the client prepares the element for what it finds.",
            "steps": [
                step(
                    [page(0, resolved_style_statements=None, attributes=[{"key": "style", "value": "padding(8); scaleEffect(2)"}])],
                    [],
                    n2=[],
                    n3=[scale],
                    n4=[],
                ),
                step(
                    [{"op": "set_attribute", "node_id": 3, "name": "style", "value": "scaleEffect(3)"}],
                    [2, 3, 4],
                    n2=[],
                    n3=[scale],
                    n4=[],
                ),
            ],
        },
        {
            "id": "a_bit_without_a_name",
            "description": "The list has two names. The client ignores all other bits.",
            "steps": [step([page(0xFD)], [], n2=[], n3=[scale], n4=[])],
        },
    ]
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What a client does with `prepared_modifiers` (SPEC.md Sections 3.4 and 4.2). It is only for clients that name modifiers there.",
        "scenarios_description": "Each step is one commit. `prepared_for` says for which modifiers each element is prepared after it, and for no others. A client may always prepare an element that would lose something if it was built anew, such as a `<TextField>`, so there is none here. `must_keep_their_view` lists the elements that the client must not build anew.",
        "prepared_modifiers": names,
        "scenarios": scenarios,
    }
    write_json(out_dir / "vss" / "prepared_modifiers.json", doc)
    return doc


def generate_vss_suite(out_dir: Path) -> dict[str, Any]:
    bomb_lines = ['  --v0: "aaaaaaaaaa";']
    for i in range(1, 21):
        bomb_lines.append(f"  --v{i}: var(--v{i - 1}) var(--v{i - 1});")
    bomb_vss = "VStack {\n" + "\n".join(bomb_lines) + "\n  accessibilityLabel(var(--v20));\n  padding(8);\n}\n"

    doc = {
        "schema_version": 1,
        "vss_spec_version": VSS_SPEC_VERSION,
        "description": "VSS selector case sensitivity, boolean attribute semantics, one-way attr(), var() cycle/bomb caps, @supports probe vectors, and the order of modifiers. `vss` is null if the page has no stylesheet. `fonts` lists the fonts of stylesheets that the client gets with CRANE_EVENT_FONT_FACE. No message in the console contains a text of `hides`.",
        "cases": [
            {
                "id": "pascal_case_link_and_title_styled",
                "description": "PascalCase <Link> and <Title> inside <body> MUST be preserved as UI elements and match Link/Title VSS selectors (never swallowed as lowercase <link>/<title> envelope tags).",
                "vml": (
                    "<!doctype swiftui+vml>\n"
                    "<vml>\n"
                    "  <head>\n"
                    "    <title>Envelope Title</title>\n"
                    "    <link rel=\"stylesheet\" type=\"text/swiftui+vss\" href=\"/styles/app.vss\"/>\n"
                    "  </head>\n"
                    "  <body>\n"
                    "    <VStack>\n"
                    "      <Title id=\"card-title\">Heading</Title>\n"
                    "      <Link id=\"docs-link\" destination=\"https://fyre.dev\">Docs</Link>\n"
                    "    </VStack>\n"
                    "  </body>\n"
                    "</vml>\n"
                ),
                "vss": (
                    "Title { font(.headline); }\n"
                    "Link { foregroundStyle(#007AFF); }\n"
                ),
                "expected": {
                    "envelope_title": "Envelope Title",
                    "envelope_stylesheet_hrefs": ["/styles/app.vss"],
                    "body_elements_present": ["VStack", "Title", "Link"],
                    "resolved_styles_by_id": {
                        "card-title": ["font(.headline)"],
                        "docs-link": ["foregroundStyle(#007AFF)"],
                    },
                },
            },
            {
                "id": "boolean_attr_false_and_zero",
                "description": "disabled='false' and disabled='0' MUST NOT match :disabled; disabled='', disabled='true', and disabled='disabled' MUST match :disabled.",
                "vml": (
                    "<VStack>\n"
                    "  <Button id=\"b-false\" disabled=\"false\">A</Button>\n"
                    "  <Button id=\"b-zero\" disabled=\"0\">B</Button>\n"
                    "  <Button id=\"b-absent\">C</Button>\n"
                    "  <Button id=\"b-empty\" disabled=\"\">D</Button>\n"
                    "  <Button id=\"b-true\" disabled=\"true\">E</Button>\n"
                    "  <Button id=\"b-self\" disabled=\"disabled\">F</Button>\n"
                    "</VStack>\n"
                ),
                "vss": (
                    "Button:disabled { opacity(0.4); }\n"
                    "Button:enabled { opacity(1.0); }\n"
                ),
                "expected": {
                    "resolved_styles_by_id": {
                        "b-false": ["opacity(1.0)"],
                        "b-zero": ["opacity(1.0)"],
                        "b-absent": ["opacity(1.0)"],
                        "b-empty": ["opacity(0.4)"],
                        "b-true": ["opacity(0.4)"],
                        "b-self": ["opacity(0.4)"],
                    }
                },
            },
            {
                "id": "attr_one_way_read_and_fallback",
                "description": "attr(accent type(<color>), #007AFF) resolves dynamically per-element strictly as a one-way downward read on the same element (never inherited from ancestors, never written back).",
                "vml": (
                    "<VStack id=\"parent\" accent=\"#00FF00\">\n"
                    "  <Text id=\"custom\" accent=\"#FF3B30\">Custom</Text>\n"
                    "  <Text id=\"fallback\">Fallback</Text>\n"
                    "</VStack>\n"
                ),
                "vss": "Text { foregroundStyle(attr(accent type(<color>), #007AFF)); }\n",
                "expected": {
                    "resolved_styles_by_id": {
                        "custom": ["foregroundStyle(#FF3B30)"],
                        "fallback": ["foregroundStyle(#007AFF)"],
                    },
                    "must_not_mutate_dom_attributes": True,
                },
            },
            {
                "id": "var_cycle_and_bomb_cap",
                "description": "Mutual var() cycles and exponential billion-laughs var() expansions MUST terminate deterministically within budget caps without hang or OOM.",
                "subcases": [
                    {
                        "name": "mutual_cycle_no_fallback_and_with_fallback",
                        "vml": "<VStack id=\"root\"><Text id=\"t1\">Hi</Text></VStack>",
                        "vss": (
                            "VStack {\n"
                            "  --a: var(--b);\n"
                            "  --b: var(--a);\n"
                            "  padding(var(--a));\n"
                            "  cornerRadius(var(--a, 12));\n"
                            "}\n"
                        ),
                        "expected": {
                            "resolved_styles_by_id": {
                                "root": ["cornerRadius(12)"],
                            },
                            "expects_diagnostic": True,
                        },
                    },
                    {
                        "name": "exponential_billion_laughs_bomb",
                        "vml": "<VStack id=\"bomb\"><Text>Safe</Text></VStack>",
                        "vss": bomb_vss,
                        "expected": {
                            "must_terminate_without_oom": True,
                            "resolved_styles_by_id": {
                                "bomb": ["padding(8)"],
                            },
                            "expects_diagnostic": True,
                            "max_var_total_steps": 256,
                            "max_var_total_budget_bytes": 65536,
                        },
                    },
                ],
            },
            {
                "id": "supports_modifier_probe",
                "description": "@supports (padding(12)) and @supports not (unknownModifier(1)) evaluate truthfully via dialect capabilities and signature probe callback.",
                "dialect": "swiftui",
                "capabilities": {
                    "supported_elements": ["VStack", "Text"],
                    "supported_modifiers": ["padding", "cornerRadius", "opacity"],
                    "has_signature_probe": True,
                    "probe_responses": {
                        "padding(12)": True,
                        "unknownModifier(1)": False,
                    },
                },
                "vml": "<VStack id=\"box\"><Text>Probe</Text></VStack>",
                "vss": (
                    "@supports (padding(12)) { VStack { padding(12); } }\n"
                    "@supports not (unknownModifier(1)) { VStack { cornerRadius(8); } }\n"
                    "@supports (unknownModifier(1)) { VStack { opacity(0.1); } }\n"
                ),
                "expected": {
                    "resolved_styles_by_id": {
                        "box": ["padding(12)", "cornerRadius(8)"],
                    }
                },
            },
            {
                "id": "supports_modifier_with_dots_in_its_name",
                "description": "@supports reads the whole name of a modifier, as a style does. Grid.Column is another modifier than Grid.",
                "dialect": "winui3",
                "capabilities": {
                    "supported_elements": ["Grid", "TextBlock"],
                    "supported_modifiers": ["Grid.Column", "Margin"],
                    "has_signature_probe": True,
                    "probe_responses": {
                        "Grid.Column(1)": True,
                        "Grid.Row(1)": False,
                        "Grid(1)": False,
                    },
                },
                "vml": '<Grid><TextBlock id="side">Side</TextBlock></Grid>',
                "vss": (
                    "@supports (Grid.Column(1)) { TextBlock { Grid.Column(1); } }\n"
                    "@supports not (Grid.Row(1)) { TextBlock { Margin(8); } }\n"
                    "@supports (Grid(1)) { TextBlock { Margin(1); } }\n"
                    "@supports (Grid..Column(1)) { TextBlock { Margin(2); } }\n"
                ),
                "expected": {
                    "resolved_styles_by_id": {
                        "side": ["Grid.Column(1)", "Margin(8)"],
                    }
                },
            },
            *generate_attr_and_order_cases(),
        ],
    }
    write_json(out_dir / "vss" / "vss_conformance.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 4: Security — Addresses & Injection (fixtures/security/)
# ---------------------------------------------------------------------------


def generate_address_cases() -> list[dict[str, Any]]:
    """Which addresses a client may use for what (client-spec 5.3), and which deep links it accepts (4.4)."""
    page = "https://app.example/shop/orders?page=2"
    local_page = "http://localhost:4000/orders"
    sites = ["https://app.example", "https://shop.example:8443"]
    cases = []

    def add(
        case_id: str,
        used_for: str,
        address: str,
        *resolved: str | None,
        allowed: bool = True,
        page: str | None = page,
        redirects: list[str] | None = None,
        sites: list[str] = sites,
    ) -> None:
        """`resolved` has one entry for the address and one for each redirect; None means that it cannot be parsed."""
        is_deep_link = used_for == "deep_link"
        cases.append({
            "id": case_id,
            "page": None if is_deep_link else page,
            "sites": sites,
            "address": address,
            "used_for": used_for,
            "redirects": redirects or [],
            "expected": {
                "allowed": allowed,
                "resolved": list(resolved),
                "diagnostic": None if allowed else "FYRE-NAV-003" if is_deep_link else "FYRE-ATTR-001",
            },
        })

    # Never allowed, whatever the address is used for
    for name, address, resolved in (
        ("javascript", "javascript:alert(1)", "javascript:alert(1)"),
        ("javascript_in_capitals", "JAVASCRIPT:alert(1)", "javascript:alert(1)"),
        ("javascript_with_a_line_break", " java\nscript:alert(1)", "javascript:alert(1)"),
        ("vbscript", "vbscript:msgbox(1)", "vbscript:msgbox(1)"),
        ("file", "file:///etc/passwd", "file:///etc/passwd"),
        ("intent", "intent://scan/#Intent;end", "intent://scan/#Intent;end"),
        ("content", "content://settings/secure", "content://settings/secure"),
        ("data_html", "data:text/html,<b>Hi</b>", "data:text/html,<b>Hi</b>"),
        ("data_svg", "data:image/svg+xml,<svg/>", "data:image/svg+xml,<svg/>"),
        ("no_host", "https://", None),
        ("space_in_the_host", "https://app example/", None),
        ("null_byte_in_the_host", "https://app.example\0.evil.example/", None),
    ):
        for used_for in ("navigation_link", "deep_link", "link", "share_link", "image", "font"):
            add(f"{name}_as_{used_for}", used_for, address, resolved, allowed=False)

    # Written in many ways, all of them ordinary addresses
    cdn = "https://cdn.example/a.png"
    add("name_only", "image", "logo.png", "https://app.example/shop/logo.png")
    add("one_folder_up", "image", "../logo.png", "https://app.example/logo.png")
    add("more_folders_up_than_there_are", "image", "../../../logo.png", "https://app.example/logo.png")
    add("encoded_dots", "image", "/img/a/%2e%2E/logo.png", "https://app.example/img/logo.png")
    add("two_dots_in_a_name", "image", "a..b.png", "https://app.example/shop/a..b.png")
    add("colon_first", "image", ":javascript:a.png", "https://app.example/shop/:javascript:a.png")
    add("host_without_scheme", "image", "//cdn.example/a.png", cdn)
    add("backslashes", "image", "\\\\cdn.example\\a.png", cdn)
    add("white_space_and_line_breaks", "image", "  https://cdn.example/\r\na.png ", cdn)
    add("capitals_and_default_port", "image", "HTTPS://CDN.Example:443/a.png", cdn)
    add("letters_outside_of_ascii", "image", "größe 1.png", "https://app.example/shop/gr%C3%B6%C3%9Fe%201.png")
    add("encoded_line_break", "image", "/a%0d%0ab.png", "https://app.example/a%0d%0ab.png")

    # Pages: only the app's own sites
    add("relative_page", "navigation_link", "../account", "https://app.example/account")
    add("page_of_the_second_site", "navigation_link", "https://shop.example:8443/", "https://shop.example:8443/")
    add("page_host_without_scheme", "navigation_link", "//app.example/help", "https://app.example/help")
    add("page_with_a_user_name", "navigation_link", "https://me@app.example/", "https://me@app.example/", allowed=False)
    add("own_deep_link", "deep_link", "https://app.example/orders/5", "https://app.example/orders/5")
    add("deep_link_with_dots", "deep_link", "https://app.example/a/../orders", "https://app.example/orders")
    add(
        "deep_link_to_a_local_server",
        "deep_link",
        "http://localhost:4000/orders",
        "http://localhost:4000/orders",
        sites=["http://localhost:4000"],
    )
    for name, address, resolved in (
        ("another_site", "https://evil.example/", "https://evil.example/"),
        ("own_site_over_http", "http://app.example/", "http://app.example/"),
        ("user_name", "https://app.example@evil.example/", "https://app.example@evil.example/"),
        ("password", "https://me:secret@app.example/", "https://me:secret@app.example/"),
        ("encoded_null_byte", "https://app.example/%00", "https://app.example/%00"),
        ("null_byte", "https://app.example/a\0b", "https://app.example/a%00b"),
        ("line_break", "https://app.example/a\nb", "https://app.example/ab"),
        ("backslash", "https://app.example\\orders", "https://app.example/orders"),
        ("encoded_backslash", "https://app.example/%5Corders", "https://app.example/%5Corders"),
        ("dots_in_a_custom_scheme", "exampleapp://orders/../admin", "exampleapp://orders/admin"),
        ("encoded_dots_in_a_custom_scheme", "exampleapp://orders/%2e%2e/admin", "exampleapp://orders/admin"),
        ("relative_deep_link", "/orders", None),
    ):
        add(f"deep_link_{name}", "deep_link", address, resolved, allowed=False)

    # Links and shared addresses
    news = "https://news.example/today"
    add("link", "link", news, news)
    add("http_link", "link", "http://news.example/", "http://news.example/")
    add("relative_link", "link", "/help", "https://app.example/help")
    add("mail_link", "link", "mailto:help@app.example", "mailto:help@app.example")
    add("phone_link", "link", "tel:+15551234567", "tel:+15551234567")
    add("link_to_a_custom_scheme", "link", "exampleapp://orders", "exampleapp://orders", allowed=False)
    disguised = "https://bank.example@evil.example/"
    add("link_with_a_user_name", "link", disguised, disguised, allowed=False)
    with_password = "https://me:secret@news.example/"
    add("link_with_a_password", "link", with_password, with_password, allowed=False)
    add("share", "share_link", news, news)
    add("http_share", "share_link", "http://news.example/", "http://news.example/")
    add("relative_share", "share_link", "/orders/5", "https://app.example/orders/5")
    add("share_with_a_user_name", "share_link", disguised, disguised, allowed=False)
    add("mail_share", "share_link", "mailto:help@app.example", "mailto:help@app.example", allowed=False)
    add("phone_share", "share_link", "tel:+15551234567", "tel:+15551234567", allowed=False)

    # Images and fonts
    for media_type in ("image/png", "image/jpeg", "image/gif", "image/webp"):
        data = f"data:{media_type};base64,AA=="
        add(f"data_{media_type.replace('/', '_')}", "image", data, data)
    add("data_image_in_capitals", "image", "DATA:IMAGE/PNG;base64,AA==", "data:IMAGE/PNG;base64,AA==")
    font = "data:font/ttf;base64,AAEAAA=="
    add("data_font", "font", font, font)
    add("data_font_as_image", "image", font, font, allowed=False)
    add("data_image_as_font", "font", "data:image/png;base64,AA==", "data:image/png;base64,AA==", allowed=False)
    image = "data:image/png;base64,AA=="
    add("data_image_as_link", "link", image, image, allowed=False)

    for used_for, file in (("image", "a.png"), ("font", "a.ttf")):

        def load(name: str, address: str, *resolved: str, **options: Any) -> None:
            add(f"{used_for}_{name}", used_for, address, *resolved, **options)

        def refuse(name: str, address: str, *resolved: str, **options: Any) -> None:
            load(name, address, *(resolved or [address]), allowed=False, **options)

        remote, insecure = f"https://cdn.example/{file}", f"http://cdn.example/{file}"
        load("from_another_site", remote, remote)
        refuse("over_http", insecure)
        load("over_http_during_development", insecure, insecure, page=local_page)
        named = f"https://ada:secret@cdn.example/{file}"
        refuse("with_a_user_name", named)
        for name, host in (("ipv4", "127.0.0.1"), ("ipv6", "[::1]")):
            own_page = f"http://{host}:4000/"
            load(f"from_a_local_{name}_server", file, f"{own_page}{file}", page=own_page)

        # The network of the user
        for name, host, *parsed in (
            ("localhost", "localhost"),
            ("loopback", "127.0.0.1"),
            ("loopback_as_a_number", "2130706433", "127.0.0.1"),
            ("loopback_in_hex", "0x7f.1", "127.0.0.1"),
            ("loopback_ipv6", "[::1]"),
            ("private_10", "10.0.0.5"),
            ("private_172", "172.16.0.1"),
            ("private_192", "192.168.0.1"),
            ("private_ipv6", "[fd00::1]"),
            ("private_ipv4_in_ipv6", "[::ffff:192.168.0.1]", "[::ffff:c0a8:1]"),
            ("unspecified", "0.0.0.0"),
            ("unspecified_ipv6", "[::]"),
            ("link_local", "169.254.169.254"),
            ("link_local_ipv6", "[fe80::1]"),
        ):
            refuse(name, f"https://{host}/{file}", f"https://{(parsed or [host])[0]}/{file}")
        load("public_ip_address", f"https://172.32.0.1/{file}", f"https://172.32.0.1/{file}")
        other_port = f"http://localhost:5000/{file}"
        load("other_port_of_the_same_host", other_port, other_port, page=local_page)
        router = "https://192.168.0.1/"
        load("page_in_a_private_network", file, f"{router}{file}", page=router)
        refuse("other_host_in_a_private_network", f"https://192.168.0.2/{file}", page=router)
        refuse("private_during_development", f"http://192.168.0.1/{file}", page=local_page)

        # Redirects
        moved = f"https://cdn2.example/{file}"
        load("redirect", remote, remote, moved, redirects=[moved])
        load("relative_redirect", remote, remote, f"https://cdn.example/new/{file}", redirects=[f"/new/{file}"])
        refuse("redirect_to_http", remote, remote, insecure, redirects=[insecure])
        refuse("redirect_to_a_user_name", remote, remote, named, redirects=[named])
        private = f"https://192.168.0.1/{file}"
        refuse("redirect_to_a_private_network", remote, remote, private, redirects=[private])
        refuse("second_redirect_to_a_private_network", remote, remote, moved, private, redirects=[moved, private])
        refuse("redirect_to_a_file", remote, remote, "file:///etc/passwd", redirects=["file:///etc/passwd"])
    return cases


def generate_security_suite(out_dir: Path) -> dict[str, Any]:
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Which addresses a client may use for what (SPEC.md Sections 4.4 and 5.3). The engine checks those of `navigation_link` and `link` itself, because it follows a link after the tap.",
        "address_cases_description": "`address` is written on `page`, which is null for a deep link. `sites` are the app's own sites. `redirects` are the Location headers that the server sends, one after the other. `resolved` is what the WHATWG URL parser returns for the address and for each redirect, or null. The last entry is the one that is loaded, or refused if `allowed` is false. What a <NavigationLink> to another website does is in fixtures/navigation/own_sites.json.",
        "address_cases": generate_address_cases(),
    }
    write_json(out_dir / "security" / "url_and_injection.json", doc)
    return doc


def generate_debug_server_suite(out_dir: Path) -> dict[str, Any]:
    host_cases = [
        {"id": name, "description": description, "host": host, "in_address": in_address}
        for name, description, host, in_address in (
            ("ipv4", "This computer", "127.0.0.1", "127.0.0.1"),
            ("ipv6", "The same", "::1", "[::1]"),
            ("ipv6_in_brackets", "As it is in an address", "[::1]", "[::1]"),
            ("localhost", "The name of this computer", "localhost", "localhost"),
            ("nothing", "Then it is the first one.", "", "127.0.0.1"),
            ("every_network", "Everybody in the same network could look into the app.", "0.0.0.0", None),
            ("every_network_with_ipv6", "The same", "::", None),
            ("every_network_with_ipv6_in_brackets", "The same", "[::]", None),
            ("an_address_in_the_network", "The address of this computer for the others", "192.168.1.20", None),
            ("a_name", "Nobody knows where it leads.", "app.example", None),
            ("localhost_in_front", "This name belongs to a website.", "localhost.evil.example", None),
            ("an_address_in_front", "And this one", "127.0.0.1.evil.example", None),
            ("with_a_port", "The port has its own field.", "127.0.0.1:9222", None),
        )
    ]
    cases: list[dict[str, Any]] = []

    def add(name: str, description: str, server: str, status: int, headers: dict[str, str | None], opens_a_web_socket: bool = False, **differs_in: str) -> None:
        cases.append({
            "id": f"{server}_{name}",
            "description": description,
            "server": server,
            "opens_a_web_socket": opens_a_web_socket,
            "headers": {key: value for key, value in headers.items() if value is not None},
            "status": status,
            "differs_in": differs_in,
        })

    def asks(name: str, description: str, host: str = "127.0.0.1:9222", status: int = 200, origin: str | None = None) -> None:
        add(name, description, "devtools", status, {"Host": host, "Origin": origin})

    def connects(name: str, description: str, host: str = "127.0.0.1:9222", status: int = 101, origin: str | None = None, **differs_in: str) -> None:
        add(name, description, "devtools", status, {"Host": host, "Origin": origin}, opens_a_web_socket=True, **differs_in)

    asks("the_pages", "What `chrome://inspect` asks first. There is no token, because the DevTools of Chrome cannot send one.")
    connects("a_page", "Then it connects to a page. No website does this, so there is no `Origin`.")
    asks("localhost", "The other name of this computer", "localhost:9222")
    asks("localhost_in_capitals", "The case of the letters does not count.", "LOCALHOST:9222")
    asks("a_name_below_localhost", "It always leads to this computer.", "app.localhost:9222")
    asks("ipv6", "The same with the other loopback address", "[::1]:9222")
    asks("another_port", "Somebody has forwarded the port of a phone to one of this computer.", "127.0.0.1:5000")
    asks("another_address", "DNS rebinding needs a name, and this is a number.", "192.168.1.20:9222")
    foreign = "A website has let its own name lead to this computer (DNS rebinding). For the browser, this is a request to the same website. So it has no `Origin`, and only `Host` gives it away."
    asks("the_name_of_a_website", foreign, "evil.example:9222", 500)
    connects("the_name_of_a_website_for_a_page", "The same with a WebSocket", "evil.example:9222", 500)
    asks("localhost_in_front", "This name belongs to a website, too.", "localhost.evil.example:9222", 500)
    asks("an_address_in_front", "And this one", "127.0.0.1.evil.example:9222", 500)
    asks("a_website", "The website gets an answer, but the browser does not show it to the website: nothing in it allows that.", origin="https://evil.example")
    connects("a_website_for_a_page", "The same rule does not hold for a WebSocket. So the server has to refuse it.", status=403, origin="https://evil.example")
    connects("a_local_website", "Every program can have a website on this computer.", status=403, origin="http://localhost:3000")
    connects("a_page_without_an_origin", "Such as one in a sandbox", status=403, origin="null")
    connects("an_address_with_devtools", "Somebody has typed `devtools://devtools/bundled/inspector.html?ws=...` into the address bar. That does not work with Chrome itself either. `chrome://inspect` is the way.", status=403, origin="devtools://devtools")
    connects("its_own_address", "This server has no website that connects to it.", status=403, origin="http://127.0.0.1:9222", Chrome="Its server can also have the pages of its DevTools, so it allows its own address.")

    def calls(name: str, description: str, status: int = 200, host: str = "127.0.0.1:9333", token: str | None = f"Bearer {BEARER_TOKEN}", origin: str | None = None) -> None:
        add(name, description, "mcp", status, {"Host": host, "Origin": origin, "Authorization": token})

    calls("the_token", "The developer has copied it from the app into the settings of the agent.")
    calls("a_small_letter", "The case of the letters does not count in `Bearer`.", token=f"bearer {BEARER_TOKEN}")
    calls("localhost", "The other name of this computer", host="localhost:9333")
    calls("no_token", "Every program on this computer can reach the port.", 401, token=None)
    calls("another_token", "Such as that of the last start", 401, token=f"Bearer {'fedcba9876543210' * 4}")
    calls("half_of_the_token", "All of it has to be right.", 401, token=f"Bearer {BEARER_TOKEN[:32]}")
    calls("more_than_the_token", "And nothing else", 401, token=f"Bearer {BEARER_TOKEN}0")
    calls("the_token_without_its_scheme", "The header has to say what this is.", 401, token=BEARER_TOKEN)
    calls("the_token_with_another_scheme", "This is no password.", 401, token=f"Basic {BEARER_TOKEN}")
    calls("the_name_of_a_website", "Also with the right token", 403, host="evil.example:9333")
    calls("the_name_of_a_website_without_a_token", "The answer does not say that a token is missing.", 403, host="evil.example:9333", token=None)
    calls("a_website", "Also with the right token", 403, origin="https://evil.example")
    calls("a_website_without_a_token", "The answer does not say that a token is missing.", 403, origin="https://evil.example", token=None)
    calls("a_local_website", "Every program can have a website on this computer.", 403, origin="http://localhost:3000")
    calls("its_own_address", "This server has no website that connects to it.", 403, origin="http://127.0.0.1:9333")
    calls("a_page_without_an_origin", "Such as one in a sandbox", 403, origin="null")

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Which requests the servers of a debug build answer: the one for the DevTools of Chrome, and the one for agents with MCP (SPEC.md Section 11.3). This is only for a client that has such a server itself. A release build has none.",
        "host_cases_description": "`host` is what the developer wants in `DevToolsOptions`. `in_address` is this host in the addresses of the server, or null if there must be no server, because others could reach it. Then `crane_mock_host_start_devtools` returns `CRANE_MOCK_ERR_INVALID_ARGUMENT`, and the client reports `FYRE-DEVTOOLS-001`.",
        "host_cases": host_cases,
        "bearer_token": BEARER_TOKEN,
        "request_cases_description": "`server` is `devtools`, with a `GET` for `/json/list`, or `mcp`, with a `POST` to `/mcp`. If `opens_a_web_socket` is true, it is a WebSocket for a page instead. `headers` are those that count. Everything else is right. `bearer_token` is the one that the server has made. `status` is the answer, and 101 opens the WebSocket. No answer has the header `Access-Control-Allow-Origin`. `differs_in` says where Chrome does something else.",
        "request_cases": cases,
    }
    write_json(out_dir / "security" / "debug_server.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 5: Canonical Capabilities Contract (fixtures/capabilities/)
# ---------------------------------------------------------------------------


def generate_file_answers() -> list[dict[str, Any]]:
    """What a page may learn about a file, from the picker or in the event of a modifier."""
    record = {"id": "k3v9x1", "name": "draft.pdf", "type": "application/pdf", "size": 48213}

    def picked(answer_id: str, valid: bool, **changes: Any) -> dict[str, Any]:
        changed = {key: value for key, value in {**record, **changes}.items() if value is not None}
        return {
            "id": answer_id,
            "from": "fyre.filePicker",
            "answer": {"files": [changed], "cancelled": False},
            "valid": valid,
        }

    def event(answer_id: str, detail: dict[str, Any], valid: bool) -> dict[str, Any]:
        return {"id": answer_id, "from": "custom_event", "answer": detail, "valid": valid}

    photo = {"id": "p7w2z8", "name": "IMG_0001.HEIC", "type": "image/heic", "size": 0}
    return [
        picked("file_record", True),
        picked("unknown_type", True, type=""),
        picked("two_dots_in_the_name", True, name="notes..txt"),
        {
            "id": "cancelled",
            "from": "fyre.filePicker",
            "answer": {"files": [], "cancelled": True},
            "valid": True,
        },
        picked("path_as_the_name", False, name="/Users/ada/Secret Project/draft.pdf"),
        picked("windows_path_as_the_name", False, name="C:\\Users\\ada\\draft.pdf"),
        picked("path_as_the_id", False, id="/tmp/draft.pdf"),
        picked("file_address_as_the_id", False, id="file:///tmp/draft.pdf"),
        picked("file_address_in_uri", False, uri="file:///tmp/draft.pdf"),
        picked("content_address_in_uri", False, uri="content://documents/draft.pdf"),
        picked("additional_path", False, path="/tmp/draft.pdf"),
        picked("mime_type_instead_of_type", False, type=None, mimeType="application/pdf"),
        picked("no_id", False, id=None),
        picked("no_size", False, size=None),
        event("dropped_files", {"files": [record, photo], "text": []}, True),
        event("dropped_text", {"files": [], "text": ["Hello"], "location": {"x": 12.5, "y": 40}}, True),
        event("dropped_file_with_an_address", {"files": [{**photo, "url": "file:///tmp/a.heic"}], "text": []}, False),
    ]


def generate_capabilities_suite(out_dir: Path) -> dict[str, Any]:
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Machine-checkable canonical JSON contract for all 8 Fyre capabilities, and answers with files that are right or wrong (SPEC.md Section 8.2).",
        "canonical_ids": [
            "fyre.clipboard",
            "fyre.filePicker",
            "fyre.files",
            "fyre.share",
            "fyre.haptics",
            "fyre.geolocation",
            "fyre.motion",
            "fyre.notifications",
        ],
        "forbidden_alias_ids": [
            "clipboard",
            "filePicker",
            "file_picker",
            "file-picker",
            "fyre.file_picker",
            "fyre.file-picker",
            "files",
            "fyre.file",
            "share",
            "haptics",
            "location",
            "fyre.location",
            "geolocation",
            "motion",
            "notifications",
            "fyre.notification",
        ],
        "capabilities": {
            "fyre.clipboard": {
                "tier": "A",
                "privacy_isolated_module_required": False,
                "methods": {
                    "read": {
                        "request_properties": {},
                        "response_required": ["text"],
                        "response_types": {"text": ["string", "null"]},
                    },
                    "write": {
                        "request_required": ["text"],
                        "request_types": {"text": ["string"]},
                        "response_required": ["ok"],
                        "response_types": {"ok": ["boolean"]},
                    },
                },
                "forbidden_methods": [],
            },
            "fyre.filePicker": {
                "tier": "A",
                "privacy_isolated_module_required": False,
                "methods": {
                    "pick": {
                        "request_optional": {
                            "accept": "string[]",
                            "multiple": "boolean",
                            "source": "string",
                        },
                        "allowed_sources": ["files", "photos"],
                        "response_required": ["files", "cancelled"],
                        "response_types": {
                            "files": "array<file_record>",
                            "cancelled": ["boolean"],
                        },
                    }
                },
                "forbidden_methods": ["list", "listDirectory", "readdir", "scan"],
                "security_rules": [
                    "User-initiated picker ONLY; arbitrary directory listing ('list') MUST be answered with NotFoundError."
                ],
            },
            "fyre.files": {
                "tier": "A",
                "privacy_isolated_module_required": False,
                "methods": {
                    "read": {
                        "request_required": ["id", "offset", "length"],
                        "request_types": {"id": ["string"], "offset": ["number"], "length": ["number"]},
                        "response": "bytes",
                        "max_bytes": MIB,
                        "rejection_names": ["NotFoundError", "NotReadableError"],
                    },
                    "save": {
                        "request_required": ["name"],
                        "request_optional": {"type": "string", "text": "string", "base64": "string"},
                        "request_exactly_one_of": ["text", "base64"],
                        "request_types": {
                            "name": ["string"],
                            "type": ["string"],
                            "text": ["string"],
                            "base64": ["string"],
                        },
                        "response_required": ["saved"],
                        "response_types": {"saved": ["boolean"]},
                    },
                },
                "forbidden_methods": [],
                "security_rules": [
                    "Registered together with fyre.filePicker. An ID works only for the page that got it, and only while this page is there."
                ],
            },
            "fyre.share": {
                "tier": "A",
                "privacy_isolated_module_required": False,
                "methods": {
                    "share": {
                        "request_optional": {
                            "title": "string",
                            "text": "string",
                            "url": "string",
                        },
                        "response_required": ["shared"],
                        "response_optional": {"cancelled": "boolean"},
                        "response_types": {"shared": ["boolean"], "cancelled": ["boolean"]},
                    }
                },
                "forbidden_methods": [],
                "url_allowed_schemes": ["http", "https"],
                "url_forbidden_schemes": ["file", "javascript", "vbscript", "intent", "content", "data"],
            },
            "fyre.haptics": {
                "tier": "A",
                "privacy_isolated_module_required": False,
                "methods": {
                    "trigger": {
                        "request_required": ["style"],
                        "allowed_styles": [
                            "light",
                            "medium",
                            "heavy",
                            "selection",
                            "success",
                            "warning",
                            "error",
                        ],
                        "response_required": ["ok"],
                        "response_types": {"ok": ["boolean"]},
                    }
                },
                "forbidden_methods": [],
            },
            "fyre.geolocation": {
                "tier": "B",
                "privacy_isolated_module_required": True,
                "methods": {
                    "getCurrentPosition": {
                        "request_optional": {
                            "enableHighAccuracy": "boolean",
                            "timeoutMs": "number",
                        },
                        "response_success_required": ["latitude", "longitude", "accuracy", "timestamp"],
                        "rejection_names": ["NotAllowedError", "NotReadableError"],
                        "require_finite_floats": True,
                        "bounds": {
                            "latitude": [-90.0, 90.0],
                            "longitude": [-180.0, 180.0],
                            "accuracy_min": 0.0,
                        },
                    }
                },
                "forbidden_methods": [],
                "forbidden_stub_coordinates": [
                    {"label": "San Francisco hardcoded stub", "latitude": 37.7749, "longitude": -122.4194, "epsilon": 0.001},
                    {"label": "Denver hardcoded stub", "latitude": 39.7392, "longitude": -104.9903, "epsilon": 0.001},
                    {"label": "Apple Park hardcoded stub", "latitude": 37.3346, "longitude": -122.0090, "epsilon": 0.001},
                ],
                "security_rules": [
                    "MUST reject with NotAllowedError without the permission, and with NotReadableError if there is no position; NEVER fake static coordinates."
                ],
            },
            "fyre.motion": {
                "tier": "B",
                "privacy_isolated_module_required": True,
                "methods": {
                    "requestCurrentMotion": {
                        "request_properties": {},
                        "response_success_required": ["acceleration", "rotationRate", "timestamp"],
                        "acceleration_fields": ["x", "y", "z"],
                        "rotation_rate_fields": ["alpha", "beta", "gamma"],
                        "rejection_names": ["NotAllowedError", "NotReadableError"],
                        "require_finite_floats": True,
                    }
                },
                "forbidden_methods": [],
                "security_rules": [
                    "Every numeric reading MUST be finite (reject NaN/+Inf/-Inf); MUST reject with NotReadableError when no IMU hardware is present."
                ],
            },
            "fyre.notifications": {
                "tier": "B",
                "privacy_isolated_module_required": True,
                "tui_exception": "Terminal OSC 9 / OSC 99 notifications require zero OS permissions and MAY ship in Layer 2.",
                "methods": {
                    "requestPermission": {
                        "request_properties": {},
                        "response_required": ["status"],
                        "allowed_statuses": ["granted", "denied", "undetermined"],
                    },
                    "post": {
                        "request_required": ["title"],
                        "request_optional": {"id": "string", "body": "string"},
                        "response_required": ["delivered"],
                        "response_optional": {"id": "string"},
                        "response_types": {"delivered": ["boolean"], "id": ["string"]},
                    },
                },
                "forbidden_methods": [],
            },
        },
    }
    doc["file_record"] = {
        "description": "The only thing that a page learns about a file. `name` is the last part of the path, `type` is the MIME type or empty, and `size` is the number of bytes.",
        "fields": {"id": "string", "name": "string", "type": "string", "size": "number"},
    }
    doc["file_answers_description"] = "The answer of fyre.filePicker, or the detail of the custom_event of a modifier that takes files. A client must never send one with `valid` false."
    doc["file_answers"] = generate_file_answers()
    write_json(out_dir / "capabilities" / "schemas.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 6: Unidirectional Static-Audit Rules (fixtures/unidirectional/)
# ---------------------------------------------------------------------------


def generate_unidirectional_suite(out_dir: Path) -> dict[str, Any]:
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Static-audit regex rules verifying ZERO forbidden two-way binding identifiers remain in specs, crane-mock, bridges, or client source trees.",
        "scan_extensions": [
            ".zig",
            ".c",
            ".h",
            ".cpp",
            ".cc",
            ".cxx",
            ".hpp",
            ".swift",
            ".kt",
            ".kts",
            ".java",
            ".rs",
            ".go",
            ".qml",
            ".vml",
            ".vss",
            ".md",
        ],
        "exclude_dirs": [
            ".git",
            ".build",
            ".gradle",
            ".zig-cache",
            "zig-out",
            "build",
            "target",
            "dist",
            "node_modules",
            "DerivedData",
            "Pods",
            "vendor",
            "__pycache__",
            ".venv",
        ],
        "exclude_path_globs": [
            "**/invalid_input_tag_7_attribute_mutation*",
            "**/fyre-tck/fixtures/unidirectional/banned_patterns.json",
        ],
        "rules": [
            {
                "id": "no-attribute-mutation-type",
                "pattern": r"\bAttributeMutation\b",
                "reason": "Legacy two-way InputEvent.AttributeMutation (tag 7) is permanently removed and forbidden.",
            },
            {
                "id": "no-mutate-bound-attribute",
                "pattern": r"\bmutateBoundAttribute\b",
                "reason": "Client-side bound DOM attribute mutation violates strict unidirectional data flow.",
            },
            {
                "id": "no-optimistic-attribute-writeback",
                "pattern": r"\bsetOptimisticAttribute\b",
                "reason": "Client-side optimistic DOM attribute writeback is forbidden; use InputEvent.EditControl/CustomEvent.",
            },
            {
                "id": "no-dollar-show-sheet-binding",
                "pattern": r"\$showSheet\b",
                "reason": "Legacy $-prefixed two-way binding syntax ($showSheet) is forbidden; use one-way attr(showSheet) + dismiss event.",
            },
            {
                "id": "no-dollar-query-binding",
                "pattern": r"\$query\b",
                "reason": "Legacy $-prefixed two-way binding syntax ($query) is forbidden; use one-way attr(query) + input/change event.",
            },
            {
                "id": "no-input-event-tag-8",
                "pattern": r"input_event_tag\s*=\s*8\b",
                "reason": "InputEvent tags are strictly 0..7, and none of them changes an attribute. Every other one MUST be rejected as InvalidTag.",
            },
        ],
    }
    write_json(out_dir / "unidirectional" / "banned_patterns.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 7: The App's Own Sites (fixtures/navigation/)
# ---------------------------------------------------------------------------


def generate_own_sites_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example"
    shop = "https://shop.example:8443"
    elsewhere = "https://news.example/today"
    readable, encoded = "https://m\u00fcnchen.example", "https://xn--mnchen-3ya.example"

    def case(
        case_id: str,
        via: str,
        address: str,
        result: str,
        target: int | None = None,
        tap: bool = True,
        diagnostic: str | None = None,
        first_document: bool = False,
        system_has_browser: bool = True,
        sites: list[str] | None = None,
        window_name: str | None = None,
        window_features: str = "",
        open_windows: list[str] | None = None,
    ) -> dict[str, Any]:
        """`target` is the one in CRANE_EVENT_OPEN_URL, or None if the engine sends no such event."""
        name = window_name if target == 1 else None
        event = {"event_kind": 8, "url": address, "target": target, "has_user_activation": tap, "window_name": name, "window_features": window_features}
        return {
            "id": case_id,
            "sites": sites or [app, shop],
            "address": address,
            "via": via,
            "has_user_activation": tap,
            "tab_has_shown_a_document": not first_document,
            "system_has_browser": system_has_browser,
            "window_name": window_name,
            "window_features": window_features,
            "open_windows": open_windows or [],
            "expected": {
                "engine_sends": None if target is None else event,
                "result": result,
                "diagnostic": diagnostic,
                "error_screen": first_document,
            },
        }

    def posted(
        case_id: str, result: str, *answers: tuple[int, str | None], address: str = "https://pay.example/now", needs_ms: int = 0, **more: Any
    ) -> dict[str, Any]:
        """The data goes to another website, or to `address`. Each time that it is sent there is an answer, and the last one decides."""
        made = case(case_id, "form_post", address, result, **more)
        if made["expected"]["engine_sends"]:
            made["expected"]["engine_sends"]["url"] = answers[-1][1]
        return made | {"answers": [{"status": status, "location": location, "needs_ms": needs_ms} for status, location in answers]}

    no_tap = {"tap": False, "diagnostic": "FYRE-NAV-004"}
    slow_checkout = {"address": f"{app}/checkout", "needs_ms": 6_000, "target": 0}
    size = "width=400,height=600"
    cases = [
        case("link_to_an_own_site", "link", f"{app}/orders", "open_outside", target=0),
        case("link_to_an_own_site_without_a_tap", "link", f"{app}/orders", "nothing", target=0, **no_tap),
        case("link_to_another_site", "link", elsewhere, "open_outside", target=0),
        case("link_to_another_site_without_a_tap", "link", elsewhere, "nothing", target=0, **no_tap),
        case("link_to_a_mail_address", "link", "mailto:help@app.example", "open_outside", target=0),
        case("link_to_a_phone_number", "link", "tel:+15551234567", "open_outside", target=0),
        case("link_without_a_browser", "link", elsewhere, "show_address", target=0, system_has_browser=False),
        case("navigation_link_to_an_own_site", "navigation_link", f"{app}/orders", "navigate_tab"),
        case("navigation_link_to_an_own_site_without_a_tap", "navigation_link", f"{app}/orders", "navigate_tab", tap=False),
        case("navigation_link_to_the_second_own_site", "navigation_link", f"{shop}/cart", "navigate_tab"),
        case("navigation_link_to_another_site", "navigation_link", elsewhere, "open_outside", target=0),
        case("navigation_link_to_another_site_without_a_tap", "navigation_link", elsewhere, "nothing", target=0, **no_tap),
        case("navigation_link_to_a_phone_number", "navigation_link", "tel:+15551234567", "open_outside", target=0),
        case("navigation_link_without_a_browser", "navigation_link", elsewhere, "show_address", target=0, system_has_browser=False),
        case("script_to_an_own_site", "script", f"{app}/orders", "navigate_tab"),
        case("script_to_about_blank", "script", "about:blank", "navigate_tab"),
        case("script_to_an_own_site_without_a_tap", "script", f"{app}/orders", "navigate_tab", tap=False),
        case("script_to_another_site", "script", elsewhere, "open_outside", target=0),
        case("script_to_another_site_without_a_tap", "script", elsewhere, "nothing", target=0, **no_tap),
        case("script_without_a_browser", "script", elsewhere, "show_address", target=0, system_has_browser=False),
        case("redirect_to_an_own_site", "redirect", f"{shop}/cart", "navigate_tab"),
        case("redirect_to_an_own_site_without_a_tap", "redirect", f"{shop}/cart", "navigate_tab", tap=False),
        case("redirect_to_another_site", "redirect", elsewhere, "open_outside", target=0),
        case("redirect_to_another_site_without_a_tap", "redirect", elsewhere, "nothing", target=0, **no_tap),
        case(
            "first_address_redirects_to_another_site",
            "redirect",
            elsewhere,
            "nothing",
            target=0,
            first_document=True,
            **no_tap,
        ),
        case("form_with_get_to_an_own_site", "form_get", f"{app}/search?q=cats", "navigate_tab"),
        case("form_with_get_to_an_own_site_without_a_tap", "form_get", f"{app}/search?q=cats", "navigate_tab", tap=False),
        case("form_with_get_to_another_site", "form_get", f"{elsewhere}?q=cats", "open_outside", target=0),
        case("form_with_get_to_another_site_without_a_tap", "form_get", f"{elsewhere}?q=cats", "nothing", target=0, **no_tap),
        case("form_with_get_without_a_browser", "form_get", f"{elsewhere}?q=cats", "show_address", target=0, system_has_browser=False),
        case("form_with_post_to_an_own_site", "form_post", f"{app}/orders", "navigate_tab"),
        case("form_with_post_to_an_own_site_without_a_tap", "form_post", f"{app}/orders", "navigate_tab", tap=False),
        posted("form_with_post_that_comes_back", "navigate_tab", (303, f"{app}/thanks")),
        posted("form_with_post_that_comes_back_without_a_tap", "navigate_tab", (302, f"{app}/thanks"), tap=False),
        posted("form_with_post_that_leads_elsewhere", "open_outside", (303, elsewhere), target=0),
        posted("form_with_post_that_leads_elsewhere_without_a_tap", "nothing", (303, elsewhere), target=0, **no_tap),
        posted("form_with_post_that_a_slow_server_leads_elsewhere", "open_outside", (303, "https://pay.example/42"), **slow_checkout),
        posted("form_with_post_that_a_slow_server_leads_elsewhere_without_a_tap", "nothing", (303, "https://pay.example/42"), **slow_checkout, **no_tap),
        posted("form_with_post_that_is_answered_with_a_page", "nothing", (200, None)),
        posted("form_with_post_that_is_passed_on", "navigate_tab", (307, "https://bank.example/pay"), (303, f"{app}/thanks")),
        posted("form_with_post_that_is_passed_on_to_a_page", "nothing", (308, "https://bank.example/pay"), (200, None)),
        case("window_open_of_an_own_site", "window_open", f"{app}/help", "open_window", target=1),
        case("window_open_of_an_own_site_without_a_tap", "window_open", f"{app}/help", "nothing", target=1, **no_tap),
        case("window_open_of_another_site", "window_open", elsewhere, "open_outside", target=0),
        case("window_open_of_another_site_without_a_tap", "window_open", elsewhere, "nothing", target=0, **no_tap),
        case("window_open_with_a_name", "window_open", f"{app}/print", "open_window", target=1, window_name="print"),
        case(
            "window_open_with_the_name_of_an_open_window",
            "window_open",
            f"{app}/print",
            "show_in_the_window",
            target=1,
            window_name="print",
            open_windows=["print"],
        ),
        case(
            "window_open_with_a_name_in_capitals",
            "window_open",
            f"{app}/print",
            "open_window",
            target=1,
            window_name="Print",
            open_windows=["print"],
        ),
        case("window_open_without_a_name", "window_open", f"{app}/print", "open_window", target=1, open_windows=["print"]),
        case("window_open_of_another_site_with_a_name", "window_open", elsewhere, "open_outside", target=0, window_name="news"),
        case("window_open_with_a_size", "window_open", f"{app}/print", "open_window", target=1, window_name="print", window_features=size),
        case("window_open_with_a_size_and_without_a_name", "window_open", f"{app}/print", "open_window", target=1, window_features=size),
        # The engine changes nothing in the text, not even what makes no sense
        case(
            "window_open_with_other_features",
            "window_open",
            f"{app}/print",
            "open_window",
            target=1,
            window_name="print",
            window_features=" Width = 400px ; popup,,noopener=0",
        ),
        case(
            "window_open_with_a_size_for_an_open_window",
            "window_open",
            f"{app}/print",
            "show_in_the_window",
            target=1,
            window_name="print",
            window_features=size,
            open_windows=["print"],
        ),
        case("window_open_of_another_site_with_a_size", "window_open", elsewhere, "open_outside", target=0, window_features=size),
        # The app decides by itself, so nobody has to tap, and the engine never hears of another site
        case("app_opens_an_own_site", "app", f"{app}/orders", "navigate_tab", tap=False),
        case("app_opens_another_site", "app", elsewhere, "open_outside", tap=False),
        case("app_opens_another_site_without_a_browser", "app", elsewhere, "show_address", tap=False, system_has_browser=False),
        # The check for a link in 5.3
        case(
            "script_to_an_address_with_a_user_name",
            "script",
            "https://app.example@evil.example/",
            "nothing",
            target=0,
            diagnostic="FYRE-ATTR-001",
        ),
        case(
            "window_open_with_a_user_name",
            "window_open",
            "https://me@app.example/help",
            "nothing",
            target=1,
            diagnostic="FYRE-ATTR-001",
        ),
        # The client never sees these addresses, so the engine makes the check. The console says why nothing happens
        case("link_to_an_own_site_with_a_user_name", "link", "https://me@app.example/orders", "nothing"),
        case("link_to_another_site_with_a_user_name", "link", "https://bank.example@evil.example/", "nothing"),
        case("navigation_link_to_an_own_site_with_a_user_name", "navigation_link", "https://me@app.example/orders", "nothing"),
        case("navigation_link_to_another_site_with_a_user_name", "navigation_link", "https://bank.example@evil.example/", "nothing"),
        case("script_to_an_own_site_with_a_user_name", "script", "https://me@app.example/orders", "nothing"),
        case("redirect_to_an_own_site_with_a_user_name", "redirect", "https://me:secret@app.example/orders", "fails"),
        case("form_with_get_to_an_own_site_with_a_user_name", "form_get", "https://me@app.example/search?q=cats", "nothing"),
        case("form_with_get_to_another_site_with_a_user_name", "form_get", "https://bank.example@evil.example/search?q=cats", "nothing"),
        case("form_with_post_to_an_own_site_with_a_user_name", "form_post", "https://:secret@app.example/orders", "nothing"),
        case("form_with_post_to_another_site_with_a_user_name", "form_post", "https://bank.example@evil.example/login", "nothing"),
        posted("form_with_post_that_leads_to_an_own_site_with_a_user_name", "fails", (303, "https://me@app.example/thanks")),
        posted("form_with_post_that_is_passed_on_to_a_user_name", "fails", (307, "https://bank.example@evil.example/pay")),
        # Which addresses belong to an own site
        case("default_port_is_the_same_site", "script", "https://app.example:443/", "navigate_tab"),
        case("host_in_capitals_is_the_same_site", "script", "https://APP.example/", "navigate_tab"),
        case("other_port_is_another_site", "script", "https://app.example:8443/", "open_outside", target=0),
        case("other_scheme_is_another_site", "script", "http://app.example/", "open_outside", target=0),
        case("subdomain_is_another_site", "script", "https://www.app.example/", "open_outside", target=0),
        # A name with other letters than a to z has two forms, and both are the same site
        case("readable_name_of_an_encoded_site", "script", f"{readable}/orders", "navigate_tab", sites=[encoded]),
        case("encoded_name_of_a_readable_site", "script", f"{encoded}/orders", "navigate_tab", sites=[readable]),
        case("readable_name_in_capitals", "script", "https://M\u00dcNCHEN.example/", "navigate_tab", sites=[readable]),
        case("name_without_the_dots", "script", "https://munchen.example/", "open_outside", target=0, sites=[readable]),
        case("own_site_as_a_prefix", "script", "https://app.example.evil.example/", "open_outside", target=0),
        case(
            "local_server",
            "navigation_link",
            "http://localhost:4000/orders",
            "navigate_tab",
            sites=["http://localhost:4000"],
        ),
        case(
            "other_port_of_a_local_server",
            "navigation_link",
            "http://localhost:4001/orders",
            "open_outside",
            target=0,
            sites=["http://localhost:4000"],
        ),
    ]

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Which addresses are the app's own sites, and what happens to an address, depending on what leads to it (SPEC.md Section 9.1).",
        "origins_description": "The site of an address as the WHATWG URL parser writes it, or null if it cannot be an own site. The entries in `sites` are read in the same way, so an app can write them in any form.",
        "origins": [
            {"address": "https://app.example/orders?page=2#top", "origin": "https://app.example"},
            {"address": "https://app.example:443/", "origin": "https://app.example"},
            {"address": "https://app.example:8443/", "origin": "https://app.example:8443"},
            {"address": "HTTPS://App.Example/Orders", "origin": "https://app.example"},
            {"address": f"{readable}/orders", "origin": encoded},
            {"address": f"{encoded}/orders", "origin": encoded},
            {"address": "http://localhost:4000/", "origin": "http://localhost:4000"},
            {"address": "http://localhost:80/", "origin": "http://localhost"},
            {"address": "http://127.0.0.1:4000/", "origin": "http://127.0.0.1:4000"},
            {"address": "http://[::1]:4000/", "origin": "http://[::1]:4000"},
            {"address": "http://app.example/", "origin": None},
            {"address": "http://localhost.evil.example/", "origin": None},
            {"address": "http://192.168.0.10:4000/", "origin": None},
            {"address": "file:///index.vml", "origin": None},
            {"address": "about:blank", "origin": None},
        ],
        "via": {
            "link": "A tap on `<Link>`, also inside of `<Text>`, for which the client sends `activate`. Without a tap, it is `click()` of a script",
            "navigation_link": "The same on `<NavigationLink>`",
            "script": "A script of the page navigates",
            "redirect": "The server or the page redirects",
            "form_get": "A <WebForm> with `get`, with the data in the address",
            "form_post": "A <WebForm> with `post`. `answers` has the status and the `Location` of each answer to the data, and `needs_ms` how long the server needs for it. Without them, a page comes at once. After 307 and 308, the engine sends the data again, to the new address",
            "window_open": "window.open",
            "app": "The app itself opens the address, for example after the user has chosen a menu item of the app",
        },
        "results": {
            "navigate_tab": "The tab shows the address",
            "open_window": "A new window of the app shows the address. An app with a single window shows it in the tab",
            "show_in_the_window": "The window with this name shows the address and comes to the front, because the app has opened it before and it is still there",
            "open_outside": "The system opens the address, a website in its browser",
            "show_address": "The user sees the address, because the system has no browser",
            "nothing": "Nothing opens",
            "fails": "The tab stays where it is, and the client gets CRANE_EVENT_NAVIGATION_FAILURE",
        },
        "expected_description": "An address with a user name or a password is always refused (SPEC.md Section 5.3): by the client if it sees the address, and otherwise by the engine. engine_sends: the CRANE_EVENT_OPEN_URL for the client, or null. Its has_user_activation is true for five seconds after a tap, and false for the first address of a tab. After a redirect, the moment counts when the navigation began, however long the server has needed since. window_name: the name that the page has written, such as `print`, or null for `_blank`. window_features: the third argument of `window.open` as the page has written it, or an empty text. The client passes it on to the app, which decides how a new window looks. A window that is there already stays as it is. open_windows: the names of the windows that the app has opened and that are still there. error_screen: the client also shows the lifecycle screen `error`.",
        "cases": cases,
    }
    write_json(out_dir / "navigation" / "own_sites.json", doc)
    return doc


def leaving_a_page_in_a_browser() -> list[dict[str, Any]]:
    """What a browser does, as the HTML standard says (7.4.2.4 and 8.1.8.1)."""
    cancels, link = "event.preventDefault()", '<a href="/next">Next</a>'
    follows = "document.links[0].click()"
    before, never = "before_the_request", "no"
    file = {"status": 200, "headers": {"Content-Type": "text/csv", "Content-Disposition": "attachment"}, "body": "a,b"}
    nothing = {"status": 204, "headers": {}, "body": ""}

    def case(
        case_id: str,
        what_happens: str | None,
        description: str,
        script: str | None = None,
        user: str | None = None,
        html: str = "",
        hears: str = before,
        asks: bool = True,
        listener: str | None = cancels,
        is_touched: bool | str = True,
        answer: dict[str, Any] | None = None,
        **differs_in: str,
    ) -> dict[str, Any]:
        return {
            "id": case_id,
            "what_happens": what_happens,
            "description": description,
            "html": html,
            "listener": listener,
            "is_touched": is_touched,
            **({"user": user} if user else {"script": script}),
            "answer": answer,
            "the_page_hears_it": hears,
            "the_user_is_asked": asks,
            "differs_in": differs_in,
        }

    to_the_page_itself = '<form action="/page" method="post"></form>'
    return [
        case("a_link", "a_link_to_another_page", "The same as in an app, unless the link is one for a push.", follows, html=link),
        case("location_assign", "a_script_opens_another_page", "The same as in an app.", "location.assign('/next')"),
        case("a_form", "a_form_to_another_page", "The same as in an app.", "document.forms[0].requestSubmit()", html='<form action="/next" method="post"></form>'),
        case("location_replace", "a_script_replaces_the_page", "The same as in an app.", "location.replace('/next')"),
        case("a_link_to_the_page_itself", "a_link_to_the_page_itself", "The same as in an app.", follows, html='<a href="/page">Again</a>'),
        case("a_form_to_the_page_itself", "a_form_to_the_page_itself", "The same as in an app.", "document.forms[0].requestSubmit()", html=to_the_page_itself),
        case("the_back_button", "the_user_goes_back", "The same as in an app.", user="goes_back"),
        case("history_back", "a_script_goes_back", "The same as in an app.", "history.back()"),
        case("the_reload_button", "the_user_reloads", "The same as in an app.", user="reloads"),
        case("location_reload", "a_script_reloads", "The same as in an app.", "location.reload()"),
        case("the_window_closes", "the_user_closes_the_window", "The same as in an app.", user="closes_the_window", hears="without_a_request"),
        case("push_state", "push_state", "The page stays.", "history.pushState(null, '', '/page?2')", hears=never, asks=False),
        case("replace_state", "replace_state", "The page stays.", "history.replaceState(null, '', '/page?2')", hears=never, asks=False),
        case("a_link_within_the_page", "a_link_within_the_page", "The page stays.", follows, html='<a href="#top">Top</a>', hears=never, asks=False),
        case("back_within_the_page", None, "The page stays.", "history.pushState(null, '', '/page?2'); history.back()", hears=never, asks=False),
        case("a_new_window", None, "The page stays.", follows, html='<a href="/next" target="_blank">Next</a>', hears=never, asks=False),
        case("no_content", "no_content", "The page stays, but nobody knows that before the answer is there. The same as in an app.", follows, html=link, answer=nothing),
        case("a_file", "a_file", "The same.", follows, html=link, answer=file),
        case("a_link_with_download", None, "The browser knows beforehand that the page stays.", follows, html='<a href="/next" download>Next</a>', hears=never, asks=False, answer=file),
        case("a_link_to_another_app", "another_app", "The page stays, and an app knows that before. So it asks nothing, because the user would lose nothing. No app has the scheme of this link, so that nothing opens on the computer that runs this.",
             follows, html='<a href="x-fyre-nobody:hello">Another app</a>', hears="without_a_request", WebKit="The page hears nothing"),
        # What a page has to do, so that the user is asked
        case("only_listening", None, "The page does not cancel the event.", follows, html=link, listener="", asks=False),
        case("a_return_value", None, "The old way to cancel the event.", follows, html=link, listener="event.returnValue = 'Stay'"),
        case("an_empty_return_value", None, "Only a text that is not empty counts.", follows, html=link, listener="event.returnValue = ''", asks=False),
        case("a_handler_that_returns_a_text", None, "The oldest way to cancel the event.", follows, html=link, listener="return 'Stay'"),
        # What the user has to do before
        case("untouched", None, "The user has done nothing on the page.", follows, html=link, is_touched=False, asks=False),
        case("only_the_page_before_was_touched", None, "The standard hands the activation on to the next page of the same site. In an app, only this page counts.",
             follows, html=link, is_touched="the_page_before",
             Firefox="Only this page counts, as in an app", WebKit="Only this page counts, as in an app"),
    ]  # fmt: skip


def generate_leaving_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example"
    start, form, done = f"{app}/", f"{app}/form", f"{app}/done"

    def page(url: str, listener: str | None = None, is_touched: bool = True, answers_after_ms: int = 0) -> dict[str, Any]:
        return {"url": url, "listener": listener, "answers_after_ms": answers_after_ms, "is_touched": is_touched}

    below, front = page(start), page(form, "cancels")

    # What a step leads to, one after the other
    hears = {"page_hears": "beforeunload"}

    def server(url: str, method: str = "GET") -> dict[str, Any]:
        return {"server_gets": {"method": method, "url": url}}

    def client(event_kind: int, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": event_kind, **fields}}

    def navigation(url: str, entry: int, kind: int = 0, hint: int = 0, is_restored: bool = False) -> dict[str, Any]:
        return client(2, kind=kind, url=url, entry_index=entry, presentation_hint=hint, is_restored=is_restored)

    def can_ask(entry: int) -> dict[str, Any]:
        return client(15, entry_index=entry)

    question = client(3, kind=3, origin=app, message="", default_text="")
    warning, closed, nobody = client(4, level=3), client(16), can_ask(-1)
    first_page_again, stays = navigation(start, 0, is_restored=True), navigation(form, 1, kind=3)

    # What somebody does
    def link(url: str, hint: int = 0, answers: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {"user": "follows_a_link", "url": url, "presentation_hint": hint, "answers": answers or []}

    def opens(url: str, hint: int = 0, answers: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {"app": "opens", "url": url, "presentation_hint": hint, "answers": answers or []}

    def script(name: str, url: str | None = None, **more: Any) -> dict[str, Any]:
        return {"script": name, **({} if url is None else {"url": url, "answers": []}), **more}

    def back(by: int = 1, waits: bool = True) -> dict[str, Any]:
        return {"user": "goes_back", "by": by, "client_waits": waits}

    def close(waits: bool = True) -> dict[str, Any]:
        return {"user": "closes_the_window", "client_waits": waits}

    def goes_to_another_stack(url: str) -> dict[str, Any]:
        return {"user": "goes_to_another_stack", "url": url}

    other_stack = goes_to_another_stack(start)
    reload = {"user": "reloads", "answers": []}

    def step(action: dict[str, Any], *expected: dict[str, Any]) -> dict[str, Any]:
        return {**action, "expected": list(expected)}

    def answers(is_accepted: bool, *expected: dict[str, Any]) -> dict[str, Any]:
        return step({"user": "answers", "accepted": is_accepted}, *expected)

    def after(milliseconds: int, *expected: dict[str, Any]) -> dict[str, Any]:
        return step({"time_passes_ms": milliseconds}, *expected)

    news = "https://news.example/today"
    report = {"name": "done", "type": "application/pdf", "size": None, "is_attachment": False, "has_user_activation": True}

    def with_answer(status: int, **headers: str) -> dict[str, Any]:
        named = {name.replace("_", "-"): value for name, value in headers.items()}
        return link(done, answers=[{"status": status, "headers": named, "body": ""}])

    # Each way out of a page: what somebody does, and what follows after a yes and after a no
    in_place, itself = [server(done), navigation(done, 2), nobody], navigation(form, 1, hint=2)
    asked: dict[str, tuple[dict[str, Any], list[Any], list[Any]]] = {
        "a_link_to_another_page": (link(done), in_place, []),
        "a_script_opens_another_page": (script("location.assign", done), in_place, []),
        "a_form_to_another_page": (
            {"user": "sends_the_form", "url": done, "answers": []}, [server(done, "POST"), navigation(done, 2), nobody], []
        ),
        "the_app_opens_another_page": (opens(done), in_place, []),
        "a_script_replaces_the_page": (script("location.replace", done), [server(done), navigation(done, 1, hint=2), nobody], []),
        "a_link_to_the_page_itself": (link(form), [server(form), itself, nobody], []),
        "a_form_to_the_page_itself": (
            {"user": "sends_the_form", "url": form, "answers": []}, [server(form, "POST"), navigation(form, 2), nobody], []
        ),
        "the_app_replaces_the_page": (opens(done, hint=2), [server(done), navigation(done, 1, hint=2), nobody], []),
        "the_app_replaces_all_pages": (opens(done, hint=5), [server(done), navigation(done, 0, hint=5), nobody], []),
        "the_user_goes_back": (back(), [first_page_again, nobody], [stays]),
        "a_script_goes_back": (script("history.back", by=1), [first_page_again, nobody], [stays]),
        "the_user_reloads": (reload, [server(form), navigation(form, 1), nobody], []),
        "a_script_reloads": (script("location.reload", answers=[]), [server(form), navigation(form, 1), nobody], []),
        "the_user_closes_the_window": (close(), [closed], []),
        "a_script_closes_the_window": (script("window.close"), [closed], []),
        "no_content": (with_answer(204), [server(done)], []),
        "a_file": (with_answer(200, Content_Type="application/pdf"), [server(done), client(17, url=done, **report)], []),
        "a_failure": (with_answer(500), [server(done), client(5, url=done, status_code=500, is_offline=False)], []),
    }  # fmt: skip
    only_heard: dict[str, tuple[dict[str, Any], list[Any]]] = {
        "a_link_that_pushes": (link(done, hint=1), [server(done), navigation(done, 2, hint=1)]),
        "the_app_opens_a_sheet": (opens(done, hint=3), [server(done), navigation(done, 2, hint=3)]),
        "the_user_goes_to_another_stack": (other_stack, [first_page_again]),
    }
    mail = "mailto:help@app.example"
    silent: dict[str, tuple[dict[str, Any], list[Any]]] = {
        "push_state": (script("history.pushState", f"{form}?page=2"), [navigation(f"{form}?page=2", 2, kind=1)]),
        "replace_state": (script("history.replaceState", f"{form}?page=2"), [navigation(f"{form}?page=2", 1, kind=2)]),
        "a_link_within_the_page": (link(f"{form}#top"), [navigation(f"{form}#top", 2, kind=1)]),
        "another_website": (script("location.assign", news), [client(8, url=news, target=0, has_user_activation=True, window_name=None, window_features="")]),
        "another_app": (script("location.assign", mail), [client(8, url=mail, target=0, has_user_activation=True, window_name=None, window_features="")]),
    }

    scenarios: list[dict[str, Any]] = []

    def add(
        name: str,
        what: str,
        how: str,
        description: str,
        *steps: dict[str, Any],
        pages: list[dict[str, Any]] | None = None,
        entry: int = 1,
        is_script_closable: bool = True,
    ) -> None:
        scenarios.append({
            "id": name,
            "what_happens": what,
            "how_it_ends": how,
            "description": description,
            "pages": pages or [below, front],
            "is_script_closable": is_script_closable,
            "entry_that_can_ask": entry,
            "steps": list(steps),
        })

    hanging, untouched = page(form, "hangs"), page(form, "cancels", is_touched=False)
    for name, (action, leaves, remains) in asked.items():
        add(f"{name}_yes", name, "yes", "The user wants to leave.", step(action, hears, question), answers(True, *leaves))
        add(f"{name}_no", name, "no", "The user wants to stay, so nothing changes.", step(action, hears, question), answers(False, *remains))
        add(f"{name}_hangs", name, "hangs", "The script of the page does not come back. After one second, it no longer counts.",
            step(action, hears), after(999), after(1, warning, *leaves), pages=[below, hanging])  # fmt: skip
        action = {**action, "client_waits": False} if "client_waits" in action else action
        # Whoever taps on something has touched the page.
        if action.get("user") == "sends_the_form":
            action = script("form.submit", action["url"])
        elif action.get("user") == "follows_a_link":
            action = opens(action["url"], action["presentation_hint"], action["answers"])
        add(f"{name}_untouched", name, "untouched", "The user has only done something on the page before, so nobody asks.",
            step(action, hears, warning, *[found for found in leaves if found != nobody]), pages=[below, untouched], entry=-1)  # fmt: skip
    for name, (action, leads_to) in only_heard.items():
        add(name, name, "not_asked", "The page is still there, below the other one or in its stack.", step(action, hears, *leads_to))
        add(f"{name}_hangs", name, "hangs", "It goes on after one second. Nobody knows whether the page would have asked.",
            step(action, hears), after(999), after(1, *leads_to, nobody), pages=[below, hanging])  # fmt: skip
    for name, (action, expected) in silent.items():
        add(name, name, "not_asked", "The page stays, and hears nothing.", step(action, *expected))

    with_draft, listening = page(start, "cancels"), page(form, "does_nothing")
    add("a_page_that_cancels_nothing", "the_user_goes_back", "not_asked",
        "The page listens, so the client has to wait. But the page has nothing to lose.",
        step(back(), hears, first_page_again, nobody), pages=[below, listening])  # fmt: skip
    add("a_page_that_no_longer_listens", "the_user_goes_back", "not_asked",
        "For example after the form has been saved. From then on, the page follows the finger again.",
        step(script("removeEventListener"), nobody), step(back(waits=False), hears, first_page_again))  # fmt: skip
    add("the_first_letter", "the_user_goes_back", "yes", "The client hears it as soon as the user has done something on the page.",
        step({"user": "types"}, can_ask(1)), step(back(), hears, question), answers(True, first_page_again, nobody),
        pages=[below, untouched], entry=-1)  # fmt: skip
    add("a_script_starts_to_listen", "the_user_goes_back", "no", "The user has already done something on the page.",
        step(script("addEventListener", listener="cancels", answers_after_ms=0), can_ask(1)),
        step(back(), hears, question), answers(False, stays), pages=[below, page(form)], entry=-1)  # fmt: skip
    add("a_covered_page_asks", "the_user_closes_the_window", "yes",
        "It runs no script. That it has cancelled the event when it was covered counts.",
        step(close(), hears, question), answers(True, closed), pages=[with_draft, page(form)], entry=0)  # fmt: skip
    add("an_untouched_page_below", "the_user_closes_the_window", "not_asked", "The covered page has cancelled the event, but the user has done nothing on it.",
        step(close(waits=False), hears, warning, closed),
        pages=[page(start, "cancels", is_touched=False), page(form)], entry=-1)  # fmt: skip
    add("one_question_for_all_pages", "the_user_closes_the_window", "yes", "Both pages have something to lose.",
        step(close(), hears, question), answers(True, closed), pages=[with_draft, front])  # fmt: skip
    add("then_the_page_below_can_ask", "the_user_goes_back", "yes", "`entry_index` always names the page that is nearest to the user.",
        step(back(), hears, question), answers(True, first_page_again, can_ask(0)),
        step(close(), hears, closed), pages=[page(start, "does_nothing"), front])  # fmt: skip
    add("back_over_a_covered_page", "the_user_goes_back", "yes", "The user goes back by two pages. The one between them asks.",
        step(back(by=2), hears, question), answers(True, first_page_again, nobody),
        pages=[below, front, page(done)])  # fmt: skip
    add("back_to_a_page_that_can_ask", "the_user_goes_back", "not_asked", "The user does not leave that page, so the client does not wait.",
        step(back(waits=False), hears, navigation(form, 1, is_restored=True)), pages=[below, front, page(done)])  # fmt: skip
    form_again = navigation(form, 1, is_restored=True)
    add("a_page_that_comes_back_asks_again", "the_user_goes_back", "yes", "It is still the same page, with everything that the user has typed.",
        step(link(done, hint=1), hears, server(done), navigation(done, 2, hint=1)), step(back(waits=False), hears, form_again),
        step(back(), hears, question), answers(True, first_page_again, nobody))  # fmt: skip
    leaves_for_another_page = [step(link(done), hears, question), answers(True, server(done), navigation(done, 2), nobody)]
    add("a_page_that_has_made_room_asks_no_more", "the_user_closes_the_window", "not_asked",
        "The user has already said yes to leave the page. \"Back\" would still bring it back as it was, but nobody asks about it a second time.",
        *leaves_for_another_page, step(close(waits=False), hears, closed))  # fmt: skip
    add("until_the_user_comes_back_to_it", "the_user_goes_back", "no", "Then it can ask again.",
        *leaves_for_another_page, step(back(waits=False), hears, form_again, can_ask(1)),
        step(back(), hears, question), answers(False, stays))  # fmt: skip
    add("all_entries_of_the_page", "a_link_to_another_page", "no",
        "A script has added an entry for the same page. The next page would take the place of the whole page, so it asks.",
        step(script("history.pushState", f"{form}?page=2"), navigation(f"{form}?page=2", 2, kind=1)),
        step(link(done), hears, question), answers(False))  # fmt: skip
    add("a_page_that_the_user_has_left_asks_no_more", "the_user_closes_the_window", "not_asked",
        "It is still there for \"forward\", but the user has said yes already.",
        step(back(), hears, question), answers(True, first_page_again, nobody), step(close(waits=False), hears, closed))  # fmt: skip
    add("back_within_the_page", "the_user_goes_back", "no",
        "A script has added an entry for the same page. `entry_index` is the first one, so the client only waits where the page ends.",
        step(script("history.pushState", f"{form}?page=2"), navigation(f"{form}?page=2", 2, kind=1)),
        step(back(waits=False), stays), step(back(), hears, question), answers(False, stays))  # fmt: skip
    add("the_page_still_has_another_entry", "a_script_replaces_the_page", "not_asked",
        "Only the second entry of the page goes. The user can come back to the first one.",
        step(script("history.pushState", f"{form}?page=2"), navigation(f"{form}?page=2", 2, kind=1)),
        step(script("location.replace", done), hears, server(done), navigation(done, 2, hint=2)))  # fmt: skip
    add("a_new_page_drops_the_entry_of_a_page_in_another_stack", "a_link_to_another_page", "not_asked",
        "The other stack still shows the page, so it is not lost. The engine keeps it outside of the history. It still counts when the window closes.",
        step(other_stack, hears, first_page_again),
        step(link(done), hears, server(done), navigation(done, 1), can_ask(OUTSIDE)),
        step(close(), hears, question), answers(False),
        step(goes_to_another_stack(form), hears, navigation(form, 2, is_restored=True), can_ask(2)),
        step(back(), hears, question), answers(False, navigation(form, 2, kind=3)))  # fmt: skip
    add("while_the_question_is_open", "the_user_closes_the_window", "not_asked",
        "The engine ignores everything else that leads out of the page, and no time counts. A step back ends where it has begun. Only `closeTab` with `promptUnload = false` still works.",
        step(close(), hears, question), step(reload), step(script("location.reload", answers=[])), step(back(), stays), after(60_000),
        step({"app": "closes_the_window"}, client(11, kind=0), closed))  # fmt: skip
    script_reloads = script("location.reload", answers=[])
    add("a_script_asks_again_too_soon", "a_script_reloads", "no",
        "Otherwise a script could hold the user with one question after the other. After the next key, it can ask again.",
        step(script_reloads, hears, question), answers(False), step(script_reloads, hears, client(4)),
        step({"user": "types"}), step(script_reloads, hears, question), answers(False))  # fmt: skip
    add("a_page_that_hangs_over_one_with_a_draft", "the_user_closes_the_window", "yes",
        "The user has to be asked about the covered page anyway, so nobody waits for the one in front.",
        step(close(), hears, question), answers(True, closed), pages=[with_draft, hanging])  # fmt: skip
    add("push_state_in_another_stack", "push_state", "not_asked", "The page in the other stack is not lost here either.",
        step(other_stack, hears, first_page_again),
        step(script("history.pushState", f"{start}?page=2"), navigation(f"{start}?page=2", 1, kind=1), can_ask(OUTSIDE)))  # fmt: skip
    add("back_in_another_stack", "the_user_goes_back", "not_asked", "The page that can ask is in the stack of another tab, so the client does not wait.",
        step(goes_to_another_stack(done), hears, navigation(done, 1, is_restored=True)), step(back(waits=False), hears, first_page_again),
        pages=[below, page(done), front], entry=2)  # fmt: skip
    add("a_page_that_sends_its_form_by_itself", "a_form_to_another_page", "not_asked",
        "The page sends its form before it has loaded completely. So the answer takes its place, and the client does not keep it.",
        step({**link(done), "while_it_loads": {"script": "form.submit", "url": form}},
             hears, server(done), navigation(done, 1), hears, server(form, "POST"), navigation(form, 1, hint=2)),
        pages=[below], entry=-1)  # fmt: skip
    add("a_form_in_another_stack", "a_form_to_another_page", "not_asked", "The same after a form.",
        step(other_stack, hears, first_page_again),
        step({"user": "sends_the_form", "url": done, "answers": []}, hears, server(done, "POST"), navigation(done, 1), can_ask(OUTSIDE)))  # fmt: skip
    add("the_window_is_already_gone", "the_user_closes_the_window", "not_asked",
        "No page hears anything. The console says that the covered page has cancelled the event before.",
        step({"app": "closes_the_window"}, warning, closed), pages=[with_draft, front])  # fmt: skip
    add("the_window_is_gone_over_an_untouched_page", "the_user_closes_the_window", "not_asked",
        "The covered page has cancelled the event, but the user has done nothing on it. The console still says that nobody was asked.",
        step({"app": "closes_the_window"}, warning, closed),
        pages=[page(start, "cancels", is_touched=False), page(form)], entry=-1)  # fmt: skip
    add("a_window_that_no_script_can_close", "a_script_closes_the_window", "not_asked", "Nothing happens, and the console says why.",
        step(script("window.close"), client(4)), is_script_closable=False)  # fmt: skip
    add("without_the_user", "the_user_reloads", "not_asked", "The client tries it again by itself, with `retry(tabID, false)`. Nobody can answer, so the page stays.",
        step({"app": "retries", "answers": []}, hears))  # fmt: skip
    broken = {"status": 503, "headers": {}, "body": ""}
    add("another_page_without_the_user", "a_link_to_another_page", "not_asked", "The same after a link that has failed. The server is not asked again.",
        step(link(done, answers=[broken]), hears, question), answers(True, server(done), client(5, url=done, status_code=503, is_offline=False)),
        step({"app": "retries", "answers": []}, hears))  # fmt: skip
    add("a_slow_page", "the_user_goes_back", "yes", "The script needs almost a second. While the user thinks about the answer, no time counts.",
        step(back(), hears), after(899), after(1, question), after(60_000), answers(True, first_page_again, nobody),
        pages=[below, page(form, "cancels", answers_after_ms=900)])  # fmt: skip
    slow, slow_untouched = (page(form, "cancels", is_touched=is_touched, answers_after_ms=900) for is_touched in (True, False))
    add("two_quick_steps_back", "the_user_goes_back", "not_asked",
        "The script of the page still runs when the second step comes. It counts from the page to which the first one leads, as in a browser, so the user gets two pages back. The client shows the first page at once, and the engine comes there, too.",
        step(back(waits=False), hears), step(back(waits=False)), after(899), after(1, warning, first_page_again),
        pages=[below, page(done), slow_untouched], entry=-1)  # fmt: skip
    add("a_page_that_is_too_late", "the_user_goes_back", "not_asked", "The script cancels the event, but after more than a second.",
        step(back(), hears), after(1000, warning, first_page_again, nobody), after(100),
        pages=[below, page(form, "cancels", answers_after_ms=1100)])  # fmt: skip
    failing = {**reload, "answers": [broken]}
    add("the_other_page_does_not_load", "the_user_reloads", "yes", "The user has said yes, but the page is still there. So it can ask again.",
        step(failing, hears, question), answers(True, server(form), client(5, url=form, status_code=503, is_offline=False)),
        step(back(), hears, question), answers(False, stays))  # fmt: skip
    redirect = {"status": 302, "headers": {"Location": done}, "body": ""}
    add("a_reload_that_is_redirected", "the_user_reloads", "not_asked", "The page has the address to which the server has led, also after \"back\" and after the next reload.",
        step({**reload, "answers": [redirect]}, hears, server(form), server(done), navigation(done, 1)),
        step(link(form), hears, server(form), navigation(form, 2)),
        step(back(waits=False), hears, navigation(done, 1, is_restored=True)),
        step(reload, hears, server(done), navigation(done, 1)), pages=[below, page(form)], entry=-1)  # fmt: skip
    many = [page(start), *(page(f"{done}?{number}", is_touched=False) for number in range(1, 130))]
    add("back_over_more_than_a_hundred_pages", "the_user_goes_back", "not_asked",
        "For example to the first page of a stack. The engine keeps at least 200 entries for the user, and builds the page again.",
        step(back(by=129, waits=False), hears, navigation(start, 0)),
        step(link(form), hears, server(form), navigation(form, 1)), pages=many, entry=-1)  # fmt: skip

    def goes(by: int) -> dict[str, Any]:
        return {"app": "goes_through_the_history", "by": by}

    add("two_steps_of_the_app_and_one_question", "the_user_goes_back", "yes",
        "The page has something to lose, and its script still runs when the second step comes. The user is asked once, about both of them.",
        step(goes(-1), hears), step(goes(-1)), after(899), after(1, question), answers(True, first_page_again, nobody),
        pages=[below, page(done), slow], entry=2)  # fmt: skip
    add("a_step_of_the_app_that_is_too_long", "the_user_goes_back", "not_asked",
        "It goes as far as it can. If that is nowhere, the engine says which page stays, because the client can have gone there already.",
        step(goes(-5), hears, first_page_again), step(goes(-1), navigation(start, 0, kind=3)),
        step(goes(5), hears, navigation(form, 1, is_restored=True)), step(goes(1), stays), pages=[below, page(form)], entry=-1)  # fmt: skip
    add("a_step_of_a_script_that_is_too_long", "a_script_goes_back", "not_asked", "Nothing happens, as in a browser.",
        step(script("history.go", by=-5)), step(script("history.go", by=5)), pages=[below, page(form)], entry=-1)  # fmt: skip

    what_happens = {
        "a_link_to_another_page": "The next page takes the place of this one on the screen (`presentation_hint` 0)",
        "a_script_opens_another_page": "The same with location.assign",
        "a_form_to_another_page": "The same with a form",
        "the_app_opens_another_page": "The same with `navigate`, for example for a deep link",
        "a_link_that_pushes": "The next page comes on top of this one (`presentation_hint` 1)",
        "the_app_opens_a_sheet": "The other page comes in a sheet (`presentation_hint` 3)",
        "a_script_replaces_the_page": "location.replace",
        "a_link_to_the_page_itself": "A link to the address of the page itself",
        "a_form_to_the_page_itself": "A form with `post` to the address of the page itself. The answer is an entry of its own, as in browsers",
        "the_app_replaces_the_page": "The other page also takes the place of this one in the history (`presentation_hint` 2)",
        "the_app_replaces_all_pages": "The other page takes the place of all pages (`presentation_hint` 5)",
        "the_user_goes_back": "goHistory(-1), also after closing a sheet",
        "a_script_goes_back": "history.back",
        "the_user_goes_to_another_stack": "returnToEntry with an empty `left`, for example to another tab",
        "the_user_reloads": "reload",
        "a_script_reloads": "location.reload",
        "the_user_closes_the_window": "closeTab with `promptUnload = true`",
        "a_script_closes_the_window": "window.close",
        "no_content": "The server answers with 204, so the page stays. Nobody knows that before",
        "a_file": "The server answers with a file. The same",
        "a_failure": "The server answers with an error and without a page. The same",
        "push_state": "history.pushState",
        "replace_state": "history.replaceState",
        "a_link_within_the_page": "A link to another place on the page",
        "another_website": "A script leads to another website, which the browser opens",
        "another_app": "A script leads to another app, such as the one for mails",
    }
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "When a page hears `beforeunload`, when the user is asked whether to leave it, and what follows (SPEC.md Section 9.5). An engine does exactly what `expected` says. A client finds here what it gets, and when it has to wait.",
        "what_happens": {
            name: {"description": text, "the_page_hears_it": name not in silent, "the_user_can_be_asked": name in asked}
            for name, text in what_happens.items()
        },
        "scenarios_description": "Each one is about one tab. The user has opened `pages` one after the other, each as a push, so the last one lies on top of the others. The page hears the event before the engine asks the server for anything. `listener` says what the script of a page does with `beforeunload`: it `cancels` it, `does_nothing`, or `hangs` and never comes back. It needs `answers_after_ms` for that. Null: it does not listen. `is_touched`: the user has pressed a key on this page. `entry_that_can_ask` is what the last CRANE_EVENT_BEFOREUNLOAD said before the first step, or -1. Each page has a form with `post`, and `url` is its address in `sends_the_form`, where the user presses its button, and in `form.submit`. When the user `follows_a_link`, `presentation_hint` says whether it is one for a push (1) or one in place (0). `answers` are those of the server to the next requests. After them, it always answers with a page. Time only passes with `time_passes_ms`. `client_waits`: the client moves nothing by itself, but asks the engine first. `app` stands for what the client does without the user: it closes the tab with `promptUnload = false`, or calls `retry(tabID, false)`, `goHistory(tabID, by)` or `navigate(tabID, url, presentation_hint)`. For `history.go`, `by` is its number, too. The user `goes_to_another_stack` that shows the page with this `url`. `while_it_loads`: what a script of the new page does before that has loaded completely. An `entry_index` of 2147483647 stands for a page outside of the history (SPEC.md Section 9.1). `expected` lists what happens in this order: the server gets a request, the page hears an event, or the client gets a message. Commits are left out, and `tab_id`, and the text in the console. A message in the console without a `level` can have any.",
        "scenarios": scenarios,
        "browser_cases_description": "What a browser does with the same page on the web. It decides before the request, as an app does, but it knows no push. `the_page_hears_it` says whether the event comes before the request, without one, or not at all. `listener` is what a script does with the `event`. `differs_in` names the browsers that do something else than the standard. `what_happens` is the same in an app.",
        "browser_cases": leaving_a_page_in_a_browser(),
    }
    write_json(out_dir / "navigation" / "leaving.json", doc)
    return doc


def generate_stacks_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example"

    # What a step leads to, one after the other
    hears, popstate = {"page_hears": "beforeunload"}, {"page_hears": "popstate"}

    def server(path: str, method: str = "GET") -> dict[str, Any]:
        return {"server_gets": {"method": method, "url": app + path}}

    def client(event_kind: int, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": event_kind, **fields}}

    def shows(path: str, entry: int, kind: int = 0, hint: int = 0, is_restored: bool = False) -> dict[str, Any]:
        return client(2, kind=kind, url=app + path, entry_index=entry, presentation_hint=hint, is_restored=is_restored)

    def again(path: str, entry: int) -> dict[str, Any]:
        return shows(path, entry, is_restored=True)

    def can_ask(entry: int) -> dict[str, Any]:
        return client(15, entry_index=entry)

    def asks(kind: int = 3) -> dict[str, Any]:
        return client(3, kind=kind, origin=app, message="", default_text="")

    # What the client calls
    def returns(path: str, *left: str) -> dict[str, Any]:
        return {"call": "returnToEntry", "url": app + path, "left": [app + other for other in left]}

    def forgets(path: str) -> dict[str, Any]:
        return {"call": "forgetEntry", "url": app + path}

    def restores(path: str) -> dict[str, Any]:
        return {"call": "restoreTab", "url": app + path, "result": "ok"}

    # What somebody does
    def opens(path: str, hint: int = 1, **more: Any) -> dict[str, Any]:
        return {"user": "opens", "url": app + path, "presentation_hint": hint, **more}

    def the_app_opens(path: str, hint: int) -> dict[str, Any]:
        return {"app": "opens", "url": app + path, "presentation_hint": hint}

    def script(name: str, path: str | None = None, **more: Any) -> dict[str, Any]:
        return {"script": name, **({} if path is None else {"url": app + path}), **more}

    def types(text: str) -> dict[str, Any]:
        return {"user": "types", "text": text}

    def answers(is_accepted: bool) -> dict[str, Any]:
        return {"user": "answers", "accepted": is_accepted}

    inbox, settings, help_tab = ({"user": "chooses_a_tab", "tab": tab} for tab in ("inbox", "settings", "help"))
    back, back_by_two = ({"user": "goes_back", "by": by, "client_waits": False} for by in (1, 2))
    closes = {"user": "closes_the_window", "client_waits": True}
    waits = {"client_waits": True}

    def do(action: dict[str, Any], *follows: dict[str, Any], **changes: str) -> tuple[Any, ...]:
        """`changes` says what is different after the step: the history with the entry in front in brackets, the stack of a tab
        from the bottom to the top, the chosen tab, and the text in its field."""
        return action, follows, changes

    def visit(path: str, entry: int, **changes: str) -> tuple[Any, ...]:
        return do(opens(path), hears, server(path), shows(path, entry, hint=1), **changes)

    def routed(path: str, entry: int, **changes: str) -> tuple[Any, ...]:
        """The router of the page stops the `click` of the link, and makes the entry with `pushState`."""
        return do(opens(path, by_a_router=True), shows(path, entry, hint=1, kind=1), **changes)

    scenarios: list[dict[str, Any]] = []

    def add(name: str, description: str, *steps: tuple[Any, ...]) -> None:
        state = {"history": "[/]", "text": "", "tab": "inbox", "inbox": "", "settings": "", "help": ""}
        written = []
        for action, follows, changes in steps:
            assert changes.keys() <= state.keys()
            state |= changes
            state["tab"] = action.get("tab", state["tab"])
            urls = [app + path.strip("[]") for path in state["history"].split()]
            front = next(index for index, path in enumerate(state["history"].split()) if path.startswith("["))
            written.append({
                **action,
                "client_calls": [entry for entry in follows if "call" in entry],
                "expected": [entry for entry in follows if "call" not in entry],
                "history": {"urls": urls, "index": front},
                "stacks": {tab: [app + path for path in state[tab].split()] for tab in ("inbox", "settings", "help")},
                "tab": state["tab"],
                "text": state["text"],
            })
        scenarios.append({"id": name, "description": description, "steps": written})

    # The inbox shows a mail, and the settings show the profile, in which the user has changed the name.
    two_stacks = (
        visit("/mail", 1, history="/ [/mail]", inbox="/ /mail"),
        do(settings),
        visit("/profile", 2, history="/ /mail [/profile]", settings="/mail /profile"),
        do(types("Ada"), text="Ada"),
    )
    to_the_inbox = do(inbox, returns("/mail"), hears, again("/mail", 1), history="/ [/mail] /profile", text="")
    add("a_new_page_in_the_inbox",
        "Meanwhile, the user opens another mail in the inbox. As in a browser, the history loses everything after the list. But the settings still show the profile, so it comes back as it was.",
        *two_stacks, to_the_inbox,
        do(back, returns("/"), hears, again("/", 0), history="[/] /mail /profile", inbox=""),
        visit("/other", 1, history="/ [/other]", inbox="/ /other"),
        do(settings, returns("/profile"), hears, again("/profile", 2), history="/ /other [/profile]", text="Ada"),
        do(back, returns("/mail", "/profile"), hears, again("/mail", 2), history="/ /other [/mail]", settings="", text=""))  # fmt: skip
    add("the_same_in_one_document",
        "A router has made all entries with `pushState`. Each one is a push, because the user has tapped a link for that. The page stays in front, and hears `popstate` for an entry that comes back.",
        routed("/mail", 1, history="/ [/mail]", inbox="/ /mail"),
        do(settings),
        routed("/profile", 2, history="/ /mail [/profile]", settings="/mail /profile"),
        do(types("Ada"), text="Ada"),
        do(inbox, returns("/mail"), shows("/mail", 1, kind=3), popstate, history="/ [/mail] /profile", text=""),
        do(back, returns("/"), shows("/", 0, kind=3), popstate, history="[/] /mail /profile", inbox=""),
        routed("/other", 1, history="/ [/other]", inbox="/ /other"),
        do(settings, returns("/profile"), shows("/profile", 2, kind=1), popstate, history="/ /other [/profile]", text="Ada"))  # fmt: skip

    # From here on, the history has lost two entries of the settings.
    two_outside = (
        *two_stacks,
        visit("/password", 3, history="/ /mail /profile [/password]", settings="/mail /profile /password", text=""),
        do(inbox, returns("/mail"), hears, again("/mail", 1), history="/ [/mail] /profile /password"),
        visit("/reply", 2, history="/ /mail [/reply]", inbox="/ /mail /reply"),
    )
    to_the_password = do(settings, returns("/password"), hears, again("/password", 3), history="/ /mail /reply [/password]")
    add("two_entries_of_another_stack",
        "Only the page on top comes back at first. When the user goes back from there, the one below takes its place in the history, so `history.length` does not grow.",
        *two_outside, to_the_password,
        do(back, returns("/profile", "/password"), hears, again("/profile", 3), history="/ /mail /reply [/profile]", settings="/mail /profile", text="Ada"),
        do(back, returns("/mail", "/profile"), hears, again("/mail", 1), history="/ [/mail] /reply /profile", settings="", text=""),
        visit("/about", 2, history="/ /mail [/about]", settings="/mail /about"),
        do(inbox, returns("/reply"), hears, again("/reply", 3), history="/ /mail /about [/reply]"))  # fmt: skip
    add("back_over_a_page_of_another_stack",
        "The user goes back by two pages. The step goes over the reply, but the inbox still shows it. So the user does not leave it, and it comes back later.",
        *two_outside, to_the_password,
        do(back_by_two, returns("/mail", "/password", "/profile"), hears, again("/mail", 1), history="/ [/mail] /reply /password", settings=""),
        visit("/about", 2, history="/ /mail [/about]", settings="/mail /about"),
        do(inbox, returns("/reply"), hears, again("/reply", 3), history="/ /mail /about [/reply]"),
        do(back, returns("/mail", "/reply"), hears, again("/mail", 1), history="/ [/mail] /about /reply", inbox="/ /mail"))  # fmt: skip
    add("three_stacks", "Each stack keeps its pages, whatever happens in the others.",
        *two_stacks,
        do(help_tab, text=""),
        visit("/question", 3, history="/ /mail /profile [/question]", help="/profile /question"),
        do(inbox, returns("/mail"), hears, again("/mail", 1), history="/ [/mail] /profile /question"),
        visit("/reply", 2, history="/ /mail [/reply]", inbox="/ /mail /reply"),
        do(settings, returns("/profile"), hears, again("/profile", 3), history="/ /mail /reply [/profile]", text="Ada"),
        visit("/password", 4, history="/ /mail /reply /profile [/password]", settings="/mail /profile /password", text=""),
        do(help_tab, returns("/question"), hears, again("/question", 5), history="/ /mail /reply /profile /password [/question]"),
        do(back, returns("/profile", "/question"), hears, again("/profile", 3), history="/ /mail /reply [/profile] /password /question", help=""),
        do(settings, returns("/password"), hears, again("/password", 4), history="/ /mail /reply /profile [/password] /question"))  # fmt: skip
    add("an_entry_that_comes_back_twice", "Nothing is different the second time.",
        *two_stacks, to_the_inbox,
        visit("/reply", 2, history="/ /mail [/reply]", inbox="/ /mail /reply"),
        do(settings, returns("/profile"), hears, again("/profile", 3), history="/ /mail /reply [/profile]", text="Ada"),
        do(inbox, returns("/reply"), hears, again("/reply", 2), history="/ /mail [/reply] /profile", text=""),
        visit("/answer", 3, history="/ /mail /reply [/answer]", inbox="/ /mail /reply /answer"),
        do(settings, returns("/profile"), hears, again("/profile", 4), history="/ /mail /reply /answer [/profile]", text="Ada"))  # fmt: skip
    add("a_script_goes_back",
        "The user goes back over the mail, so it goes off all stacks. The profile comes later in the history, and the user has not left it. So it stays in the settings, also when the next page drops its entry.",
        *two_stacks, to_the_inbox,
        do(script("history.back"), hears, again("/", 0), history="[/] /mail /profile", inbox="", settings="/ /profile"),
        visit("/other", 1, history="/ [/other]", inbox="/ /other"),
        do(settings, returns("/profile"), hears, again("/profile", 2), history="/ /other [/profile]", text="Ada"))  # fmt: skip
    add("a_script_goes_back_by_two", "It goes over two pages of the settings. The help comes later in the history, and stays.",
        *two_stacks,
        do(help_tab, text=""),
        visit("/question", 3, history="/ /mail /profile [/question]", help="/profile /question"),
        do(settings, returns("/profile"), hears, again("/profile", 2), history="/ /mail [/profile] /question", text="Ada"),
        visit("/password", 3, history="/ /mail /profile [/password]", settings="/mail /profile /password", text=""),
        do(help_tab, returns("/question"), hears, again("/question", 4), history="/ /mail /profile /password [/question]"),
        do(settings, returns("/password"), hears, again("/password", 3), history="/ /mail /profile [/password] /question"),
        do(script("history.go", by=-2), hears, again("/mail", 1), history="/ [/mail] /profile /password /question", settings="", help="/mail /question"),
        do(help_tab, returns("/question"), hears, again("/question", 4), history="/ /mail /profile /password [/question]"))  # fmt: skip
    add("a_script_goes_forward",
        "The profile has the password in front of it in its stack. The user has to see the page that the engine has, so the password goes off, and the settings come. It is still in the history, so a step forward brings it back.",
        *two_stacks,
        visit("/password", 3, history="/ /mail /profile [/password]", settings="/mail /profile /password", text=""),
        do(inbox, returns("/mail"), hears, again("/mail", 1), history="/ [/mail] /profile /password"),
        do(script("history.go", by=1), hears, again("/profile", 2), history="/ /mail [/profile] /password", settings="/mail /profile", tab="settings", text="Ada"),
        do(script("history.go", by=1), hears, again("/password", 3), history="/ /mail /profile [/password]", settings="/mail /profile /password", text=""),
        do(back, returns("/profile", "/password"), hears, again("/profile", 2), history="/ /mail [/profile] /password", settings="/mail /profile", text="Ada"))  # fmt: skip
    add("a_script_goes_back_from_an_entry_that_has_come_back",
        "It leads to the page in the inbox, which comes before in the history, and the inbox comes with it. The settings show the page below the one that is gone.",
        *two_outside, to_the_password,
        do(script("history.back"), hears, again("/reply", 2), history="/ /mail [/reply] /password", settings="/mail /profile", tab="inbox"))  # fmt: skip

    # The profile wants to ask before the user leaves it.
    listens = script("addEventListener")
    draft = (
        *two_stacks[:3],
        do(listens),
        do(types("Ada"), can_ask(2), text="Ada"),
        to_the_inbox,
        do(opens("/reply"), hears, server("/reply"), shows("/reply", 2, hint=1), can_ask(OUTSIDE), history="/ /mail [/reply]", inbox="/ /mail /reply"),
    )
    add("nobody_asks_about_a_page_that_stays",
        "The history loses the entry of a page that wants to ask, but the user can still see the page in the settings. It counts when the window closes, and when the user goes back from it.",
        *draft,
        do(closes, hears, asks()), do(answers(False)),
        do(settings, returns("/profile"), hears, again("/profile", 3), can_ask(3), history="/ /mail /reply [/profile]", text="Ada"),
        do(back | waits, returns("/mail", "/profile"), hears, asks()),
        do(answers(False), shows("/profile", 3, kind=3)),
        do(back | waits, returns("/mail", "/profile"), hears, asks()),
        do(answers(True), again("/mail", 1), can_ask(-1), history="/ [/mail] /reply /profile", settings="", text=""))  # fmt: skip
    add("one_question_for_two_pages",
        "The user goes back by two pages, and both have a draft. The lower one is outside of the history. If the user stays, nothing has moved.",
        *two_stacks[:3],
        do(listens),
        do(types("Ada"), can_ask(2), text="Ada"),
        visit("/password", 3, history="/ /mail /profile [/password]", settings="/mail /profile /password", text=""),
        do(listens),
        do(types("1234"), can_ask(3), text="1234"),
        do(inbox, returns("/mail"), hears, again("/mail", 1), can_ask(2), history="/ [/mail] /profile /password", text=""),
        do(opens("/reply"), hears, server("/reply"), shows("/reply", 2, hint=1), can_ask(OUTSIDE), history="/ /mail [/reply]", inbox="/ /mail /reply"),
        do(settings, returns("/password"), hears, again("/password", 3), can_ask(3), history="/ /mail /reply [/password]", text="1234"),
        do(back_by_two | waits, returns("/mail", "/password", "/profile"), hears, asks()),
        do(answers(False), shows("/password", 3, kind=3)),
        do(back_by_two | waits, returns("/mail", "/password", "/profile"), hears, asks()),
        do(answers(True), again("/mail", 1), can_ask(-1), history="/ [/mail] /reply /password", settings="", text=""))  # fmt: skip
    add("only_the_lower_page_has_a_draft",
        "It is outside of the history, so the client does not learn which entry can ask. A step by one page does not touch it. One that also leaves an entry outside of the history has to wait.",
        *two_stacks[:3],
        do(listens),
        do(types("Ada"), can_ask(2), text="Ada"),
        visit("/password", 3, history="/ /mail /profile [/password]", settings="/mail /profile /password", text=""),
        visit("/about", 4, history="/ /mail /profile /password [/about]", settings="/mail /profile /password /about"),
        do(inbox, returns("/mail"), hears, again("/mail", 1), history="/ [/mail] /profile /password /about"),
        do(opens("/reply"), hears, server("/reply"), shows("/reply", 2, hint=1), can_ask(OUTSIDE), history="/ /mail [/reply]", inbox="/ /mail /reply"),
        do(settings, returns("/about"), hears, again("/about", 3), history="/ /mail /reply [/about]"),
        do(back, returns("/password", "/about"), hears, again("/password", 3), history="/ /mail /reply [/password]", settings="/mail /profile /password"),
        do(back_by_two | waits, returns("/mail", "/password", "/profile"), hears, asks()),
        do(answers(True), again("/mail", 1), can_ask(-1), history="/ [/mail] /reply /password", settings=""))  # fmt: skip
    add("the_client_forgets_a_page_with_a_draft",
        "A page without tabs takes the place of the first one, so all its stacks are gone, but the user has not left what they have shown. As soon as the history loses these entries, too, the client says so. Nobody was asked about the draft, and the console says that.",
        *draft[:-1],
        do(back, returns("/"), hears, again("/", 0), history="[/] /mail /profile", inbox=""),
        do(script("location.replace", "/login"), hears, server("/login"), shows("/login", 0, hint=2), history="[/login] /mail /profile", settings=""),
        do(opens("/start"), hears, server("/start"), shows("/start", 1, hint=1), can_ask(OUTSIDE), forgets("/mail"), forgets("/profile"), client(4, level=3), can_ask(-1),
           history="/login [/start]"))  # fmt: skip
    add("the_hint_pop_to_root", "The new page takes the place of all others, also of those outside of the history.",
        *draft,
        do(the_app_opens("/start", hint=5), hears, asks()),
        do(answers(True), server("/start"), shows("/start", 0, hint=5), can_ask(-1), history="[/start]", inbox="", settings=""),
        do(settings))  # fmt: skip

    add("ten_minutes_later",
        "A page outside of the history waits as long as every other covered page. After that, the engine builds it again from its source, without the server. What the user has typed is still there, as after \"back\".",
        *two_outside,
        do({"time_passes_ms": 600_001}),
        do(settings, returns("/password"), hears, shows("/password", 3), history="/ /mail /reply [/password]"),
        do(back, returns("/profile", "/password"), hears, shows("/profile", 3), history="/ /mail /reply [/profile]", settings="/mail /profile", text="Ada"))  # fmt: skip
    add("memory_is_critical", "The engine keeps no covered page, but it still has the entries, with what the user has typed.",
        *two_outside,
        do({"app": "says_that_memory_is_critical"}),
        do(settings, returns("/password"), hears, shows("/password", 3), history="/ /mail /reply [/password]"))  # fmt: skip
    add("after_a_restart",
        "The system has ended the app and started it again. All stacks are there, also with the pages outside of the history. Each of them loads when the user goes there.",
        *two_outside,
        do({"system": "restarts_the_app", "max_bytes": 65_536}, restores("/reply"), server("/reply"), shows("/reply", 2)),
        do(settings, returns("/password"), hears, server("/password"), shows("/password", 3), history="/ /mail /reply [/password]"),
        do(back, returns("/profile", "/password"), hears, server("/profile"), shows("/profile", 3), history="/ /mail /reply [/profile]",
           settings="/mail /profile", text="Ada"),
        do(inbox, returns("/reply"), hears, again("/reply", 2), history="/ /mail [/reply] /profile", text=""),
        do(back, returns("/mail", "/reply"), hears, server("/mail"), shows("/mail", 1), history="/ [/mail] /reply /profile", inbox="/ /mail"))  # fmt: skip
    add("the_answer_to_a_form",
        "It is in the place of the page with the form, so the native page of that one stands for both. It comes back like every other page. If the engine does not have it any more, it asks before it sends the form again. When the user goes back, the client names both entries.",
        *two_stacks[:3],
        do({"user": "sends_the_form", "url": f"{app}/order"}, hears, server("/order", "POST"), shows("/order", 3),
           history="/ /mail /profile [/order]", settings="/mail /order"),
        do(inbox, returns("/mail"), hears, again("/mail", 1), history="/ [/mail] /profile /order"),
        visit("/reply", 2, history="/ /mail [/reply]", inbox="/ /mail /reply"),
        do(settings, returns("/order"), hears, again("/order", 3), history="/ /mail /reply [/order]"),
        do(inbox, returns("/reply"), hears, again("/reply", 2), history="/ /mail [/reply] /order"),
        do({"app": "says_that_memory_is_critical"}),
        do(settings, returns("/order"), hears, asks(kind=4)),
        do(answers(True), server("/order", "POST"), shows("/order", 3), history="/ /mail /reply [/order]"),
        do(back, returns("/mail", "/order", "/profile"), hears, shows("/mail", 1), history="/ [/mail] /reply /order", settings=""))  # fmt: skip
    top = do(opens("/mail#top", hint=0), shows("/mail#top", 2, kind=1), popstate, history="/ /mail [/mail#top]", inbox="/ /mail#top")
    leaves_both = (back | waits, returns("/", "/mail#top", "/mail"), hears, asks())
    add("a_place_on_a_page",
        "It is an entry of its own, but the native page stays. When the user goes back, the client names all entries for which this native page stands, the last one first. Otherwise, the page would still have one, and nobody would ask about the draft.",
        visit("/mail", 1, history="/ [/mail]", inbox="/ /mail"),
        do(listens),
        do(types("Ada"), can_ask(1), text="Ada"),
        top, do(*leaves_both), do(answers(False), shows("/mail#top", 2, kind=3)),
        do(*leaves_both), do(answers(True), again("/", 0), can_ask(-1), history="[/] /mail /mail#top", inbox="", text=""),
        visit("/other", 1, history="/ [/other]", inbox="/ /other"))  # fmt: skip
    add("a_page_in_place",
        "The user has left the mail for the reply, and the native page stands for both. So \"back\" leaves both, and nobody asks a second time about the mail.",
        visit("/mail", 1, history="/ [/mail]", inbox="/ /mail"),
        do(listens),
        do(types("Ada"), can_ask(1), text="Ada"),
        do(opens("/reply", hint=0), hears, asks()),
        do(answers(True), server("/reply"), shows("/reply", 2), can_ask(-1), history="/ /mail [/reply]", inbox="/ /reply", text=""),
        do(back, returns("/", "/reply", "/mail"), hears, again("/", 0), history="[/] /mail /reply", inbox=""),
        visit("/other", 1, history="/ [/other]", inbox="/ /other"))  # fmt: skip

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What happens when a client shows the one history in several back stacks, and a new page in one of them drops entries that another one still shows (SPEC.md Sections 9.1 and 9.5).",
        "pages_description": "Every page has the same three tabs, `inbox`, `settings` and `help`, and each tab has a stack with a text field in it. Around it is a form with `post`. Only `/login` has no tabs. The tab starts with a page at `/`, where the inbox is chosen. No script listens at the start. Every entry has another address, so the scenarios name an entry by its address, and a client uses its key.",
        "scenarios_description": "The user `opens` a link in the chosen tab, with `presentation_hint` 1 for a push or 0 for a page in place, `chooses_a_tab`, `goes_back` in its stack by one page or by several, `types` into its text field, `sends_the_form` around it, `answers` a question, or `closes_the_window`. `by_a_router`: the router of the page stops the `click` of the link and calls `pushState`. A script calls a method, or listens for `beforeunload` and cancels it. `app`: the app `opens` an address by itself, or `says_that_memory_is_critical`. `by` is the number for `history.go`. `client_waits`: the client moves nothing by itself, but asks the engine first, because a page can ask. The last CRANE_EVENT_BEFOREUNLOAD has its entry, or 2147483647 for a page outside of the history. Then the client waits if the user leaves any entry that is not in the history. `client_calls` lists what the client then calls. `left` has the entries that no stack shows any more after that, the upper one first. A native page can stand for several entries, and then all of them are in `left`, the last one first. Every other call is the same as with one stack, so it is not there. A client can also call `forgetEntry` for an entry that the user has left. The engine ignores that. `system`: `restarts_the_app` and `restoreTab` are as in `restart.json`. `expected` lists what happens in this order: the server gets a request, the page hears an event, or the client gets a message. Commits are left out, and `tab_id`, and the text in the console. After the step, `history` is what a script sees, and `history.length` is the number of its `urls`. `stacks` has what each stack shows, from the bottom to the top. A native page that stands for several entries shows the last one. An empty one shows what the page in front has there. While the engine asks, everything stays as it was. `tab` is the tab that the user sees, also if a script has led to another one. `text` is what the text field in it shows.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "navigation" / "stacks.json", doc)
    return doc


def generate_files_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example"
    report, done = f"{app}/report", f"{app}/done"
    vml, pdf, html = "text/swiftui+vml", "application/pdf", "text/html"
    page, paper, site = "<Text>Hello</Text>", "%PDF-1.7", "<!doctype html><title>Sign in</title>"
    picture = b"\x89PNG\r\n\x1a\n\x00"

    def answer(
        case_id: str,
        status: int,
        kind: str | None,
        body: str | bytes,
        result: str,
        browser: str | None = None,
        file_type: str | None = None,
        size: int | None = None,
        saves: bool = False,
        differs_in: dict[str, str] | None = None,
        **headers: str,
    ) -> dict[str, Any]:
        """`browser` is what the standard says a browser does, or None if there is nothing to compare."""
        named = {"Content-Type": kind} if kind is not None else {}
        named |= {name.replace("_", "-"): value for name, value in headers.items()}
        failure = {"event_kind": 5, "status_code": status, "is_offline": False} if result == "fails" else None
        file = {"name": "report", "type": file_type or kind, "size": size, "is_attachment": saves}
        return {
            "id": case_id,
            "url": report,
            "status": status,
            "headers": named,
            **({"body": body} if isinstance(body, str) else {"body_hex": body.hex()}),
            "expected": {"result": result, "failure": failure, "file": file if result == "is_a_file" else None},
            "in_a_browser": browser,
            "differs_in": differs_in or {},
        }

    shows, saves, stays = "shows_it", "saves_it", "changes_nothing"
    to_save = {"Content_Disposition": "attachment", "saves": True}
    answer_cases = [
        answer("no_content", 204, None, "", "changes_nothing", stays),
        answer("reset_content", 205, None, "", "changes_nothing", stays),
        answer("no_content_to_save", 204, None, "", "changes_nothing", saves, Content_Disposition="attachment",
            differs_in={"Firefox": "Nothing happens, as in an app"}),
        # With `attachment`, the type does not matter.
        answer("a_page_to_save", 200, vml, page, "is_a_file", saves, **to_save),
        answer("html_to_save", 200, html, site, "is_a_file", saves, **to_save),
        answer("a_pdf_to_save", 200, pdf, paper, "is_a_file", saves, size=8, Content_Length="8", **to_save),
        answer("a_new_file_to_save", 201, "text/csv", "a,b", "is_a_file", saves, **to_save),
        answer("attachment_in_capitals", 200, "text/csv", "a,b", "is_a_file", saves, saves=True, Content_Disposition="ATTACHMENT"),
        answer("an_unknown_word", 200, "text/csv", "a,b", "is_a_file", saves, saves=True, Content_Disposition="keep",
            differs_in={"WebKit": "It only knows `attachment`, and shows the file"}),
        answer("a_name_without_a_word", 200, "text/plain", "a,b", "is_a_file", shows, Content_Disposition='filename="report"'),
        answer("inline_with_a_name", 200, "text/plain", "a,b", "is_a_file", shows, Content_Disposition='inline; filename="report"'),
        # The page decides, and not the status.
        answer("a_page", 200, vml, page, "shows_the_page"),
        answer("a_page_with_a_charset", 200, "Text/SwiftUI+VML; charset=utf-8", page, "shows_the_page"),
        answer("a_page_with_the_old_type", 200, "application/swiftui+vml", page, "shows_the_page"),
        answer("a_page_with_a_name", 200, vml, page, "shows_the_page", Content_Disposition="inline; filename=a.vml"),
        answer("a_page_that_says_not_found", 404, vml, page, "shows_the_page"),
        answer("a_page_that_says_what_is_wrong", 422, vml, page, "shows_the_page"),
        answer("a_page_of_a_broken_server", 500, vml, page, "shows_the_page"),
        # An error status without a page
        answer("not_found_without_a_page", 404, None, "", "fails"),
        answer("not_found_with_an_empty_page", 404, vml, "", "fails"),
        answer("not_found_as_plain_text", 404, "text/plain", "Not found", "fails", shows),
        answer("a_broken_server_without_a_page", 500, None, "", "fails"),
        answer("the_error_page_of_a_proxy", 502, html, site, "fails", shows),
        answer("an_error_as_a_pdf", 403, pdf, paper, "fails"),
        answer("an_error_to_save", 404, "text/csv", "a,b", "fails", saves, Content_Disposition="attachment",
            differs_in={"Chrome": "It shows an error page of its own", "Firefox": "It saves nothing, and the page stays"}),
        # What no app shows
        answer("the_page_of_a_proxy", 200, html, site, "fails", shows),
        answer("xhtml", 200, "application/xhtml+xml", '<html xmlns="http://www.w3.org/1999/xhtml"/>', "fails", shows),
        answer("a_page_for_another_dialect", 200, "text/jetpack+vml", page, "fails"),
        answer("html_without_a_type", 200, None, site, "fails", shows),
        answer("nothing_at_all", 200, None, "", "fails", shows),
        # Everything else
        answer("a_pdf", 200, "application/pdf; version=1.7", paper, "is_a_file", file_type=pdf),
        answer("data_instead_of_a_page", 200, "application/json", "{}", "is_a_file", shows, size=2, Content_Length="2"),
        answer("a_text", 200, "text/plain; charset=utf-8", "Hello", "is_a_file", shows, file_type="text/plain"),
        answer("a_picture", 200, "image/png", picture, "is_a_file", shows),
        answer("an_archive", 200, "application/zip", b"PK\x03\x04\x00", "is_a_file", saves),
        answer("an_unknown_type", 200, "application/x-report", "a,b", "is_a_file", saves),
        answer("any_bytes", 200, "application/octet-stream", "a,b", "is_a_file", saves),
        answer("an_empty_file", 200, "text/csv", "", "is_a_file", size=0, Content_Length="0"),
        answer("a_compressed_file", 200, "text/csv", "a,b", "is_a_file", Content_Encoding="gzip", Content_Length="23"),
        # The server sends no type, or one that says nothing or something wrong.
        answer("a_pdf_without_a_type", 200, None, paper, "is_a_file", file_type=pdf),
        answer("a_picture_without_a_type", 200, None, picture, "is_a_file", shows, file_type="image/png"),
        answer("a_text_without_a_type", 200, None, "a,b", "is_a_file", shows, file_type="text/plain"),
        answer("bytes_without_a_type", 200, None, b"a\x00b", "is_a_file", saves, file_type="application/octet-stream"),
        answer("only_the_start_of_a_video", 200, None, b"\x1aE\xdf\xa3B\x82\x00", "is_a_file", saves, file_type="application/octet-stream",
            differs_in={"Chrome": "It takes the first four bytes for a video, and shows it"}),
        answer("a_type_without_a_slash", 200, "csv", "a,b", "is_a_file", shows, file_type="text/plain"),
        answer("bytes_as_a_text", 200, "text/plain", b"a\x00b", "is_a_file", saves, file_type="application/octet-stream"),
        answer("a_picture_with_the_wrong_type", 200, "image/gif", picture, "is_a_file", shows, file_type="image/png"),
        answer("html_that_nobody_should_guess", 200, None, site, "is_a_file", shows, file_type="text/plain", X_Content_Type_Options="nosniff",
            differs_in={"WebKit": "It takes the content for unknown bytes, and saves it"}),
        answer("a_page_with_a_wrong_type", 200, "text/plain", "<vml><body/></vml>", "is_a_file", shows),
    ]  # fmt: skip

    def name(
        case_id: str,
        header: str | None,
        expected: str,
        path: str = "/report",
        kind: str = "application/octet-stream",  # No browser shows it.
        is_compared: bool = True,
        **differs_in: str,
    ) -> dict[str, Any]:
        disposition = None if header is None else f"attachment; {header}"
        return {
            "id": case_id,
            "content_disposition": disposition,
            "url": app + path,
            "type": kind,
            "name": expected,
            "in_a_browser": expected if is_compared else None,
            "differs_in": differs_in,
        }

    def everywhere(name: str) -> dict[str, str]:
        return dict.fromkeys(("Chrome", "Firefox", "WebKit"), name)

    name_cases = [
        name("a_name", "filename=a.csv", "a.csv"),
        name("a_name_in_quotes", 'filename="a b;c.csv"', "a b;c.csv"),
        name("a_name_in_single_quotes", "filename='a.csv'", "'a.csv'"),
        name("a_quote_in_the_name", r'filename="a\"b.csv"', "a_b.csv", WebKit='a"b.csv'),
        name("signs_that_no_file_can_have", 'filename="a*b<c>d?e|f.csv"', "a_b_c_d_e_f.csv", WebKit="a*b<c>d?e|f.csv"),
        name("a_colon", 'filename="10:30.csv"', "10_30.csv"),
        name("capitals_and_spaces", "FileName = a.csv ; size=3", "a.csv"),
        name("two_names", "filename=a.csv; filename=b.csv", "a.csv"),
        name("a_name_with_other_letters", "filename*=UTF-8''%C3%9Cbersicht%20%E2%82%AC.csv", "Übersicht €.csv"),
        name("both_kinds_of_names", "filename=\"EUR.csv\"; filename*=UTF-8''%e2%82%ac.csv", "€.csv"),
        name("both_kinds_the_other_way_round", "filename*=utf-8'de'%E2%82%AC.csv; filename=EUR.csv", "€.csv"),
        name("a_name_in_latin_1", "filename*=iso-8859-1''%A3.csv", "£.csv"),
        name("a_broken_name_with_other_letters", "filename*=UTF-8''%A3.csv; filename=a.csv", "a.csv"),
        name("percent_signs_in_a_name", 'filename="a%20b.csv"', "a b.csv", WebKit="a%20b.csv"),
        name("other_letters_with_percent_signs", 'filename="%C3%9Cbersicht.csv"', "Übersicht.csv", WebKit="%C3%9Cbersicht.csv"),
        name("a_percent_sign_that_stands_for_itself", 'filename="100%.csv"', "100%.csv", Firefox="100_.csv"),
        name("other_letters_as_they_are", 'filename="Übersicht.csv"', "Übersicht.csv"),
        # As in an old mail (RFC 2047)
        *(
            name(case_id, f'filename="{written}"', expected, **{"WebKit": written, **differs_in})
            for case_id, written, expected, differs_in in (
                ("an_encoded_word", "=?UTF-8?B?w5xiZXJzaWNodC5jc3Y=?=", "Übersicht.csv", {}),
                ("an_encoded_word_with_letters", "=?utf-8?q?=C3=9Cbersicht_1.csv?=", "Übersicht 1.csv", {}),
                ("an_encoded_word_in_latin_1", "=?ISO-8859-1?Q?=DCbersicht.csv?=", "Übersicht.csv", {}),
                ("several_encoded_words", "Bericht =?UTF-8?B?w5xiZXI=?= =?UTF-8?B?c2ljaHQuY3N2?=", "Bericht Übersicht.csv", {}),
                ("a_text_after_an_encoded_word", "=?UTF-8?Q?=C3=9Cb?= 1.csv", "Üb 1.csv", {"Chrome": "Üb1.csv"}),
                ("a_broken_encoded_word", "=?UTF-8?Q?=C3=9Cb.csv", "=_UTF-8_Q_=C3=9Cb.csv", {"Chrome": "report"}),
            )
        ),
        name("only_the_address", None, "a.csv", path="/files/a.csv?as=/b.csv#c.csv"),
        name("a_header_without_a_name", "size=3", "a.csv", path="/files/a.csv"),
        name("other_letters_in_the_address", None, "Größe #1.csv", path="/Gr%C3%B6%C3%9Fe%20%231.csv"),
        # Every browser has a word of its own for this.
        name("no_name_anywhere", None, "", path="/", is_compared=False),
        # Names that could deceive the user or a system
        name("a_path", 'filename="../../etc/a.csv"', "a.csv", **everywhere("_.._etc_a.csv")),
        name("a_path_of_windows", r'filename="C:\\Windows\\a.csv"', "a.csv",
            Chrome="C__Windows_a.csv", Firefox="C__Windows_a.csv", WebKit="C_Windowsa.csv"),
        name("a_path_in_the_address", None, "a.csv", path="/files/..%2F..%2Fa.csv",
            Chrome="_.._a.csv", Firefox="_.._a.csv", WebKit="-..-a.csv"),
        name("only_a_folder", 'filename="files/"', "a.csv", path="/a.csv", **everywhere("files_")),
        name("only_dots", 'filename=".."', "a.csv", path="/a.csv", Chrome="download"),
        name("an_empty_name", 'filename=""', "a.csv", path="/a.csv"),
        name("a_hidden_file", 'filename=".a.csv"', "a.csv"),
        name("dots_and_spaces_at_the_end", 'filename="a.csv. . "', "a.csv", Chrome="a.csv. ._", WebKit="a.csv. . "),
        name("letters_from_the_right", "filename*=UTF-8''invoice%E2%80%AEfdp.exe", "invoice_fdp.exe", WebKit="invoice\u202efdp.exe"),
        name("marks_that_nobody_sees", "filename*=UTF-8''%E2%81%A6a%D8%9Cb%E2%80%8F.csv", "_a_b_.csv", WebKit="\u2066a\u061cb\u200f.csv"),
        name("spaces_without_a_width", "filename*=UTF-8''a%E2%80%8Bb%C2%ADc.csv", "a_b_c.csv", WebKit="a\u200bb\u00adc.csv"),
        # Each browser has a limit of its own.
        name("a_name_that_is_too_long", f'filename="{"a" * 300}.csv"', "a" * 196 + ".csv", is_compared=False),
        name("a_letter_is_never_cut_in_two", f"filename*=UTF-8''{'%E2%82%AC' * 100}.csv", "€" * 65 + ".csv", is_compared=False),
        name("control_characters", "filename*=UTF-8''a%01b%09%1Bc%C2%85.csv", "a_b__c_.csv", WebKit="a\x01b\t\x1bc\x85.csv"),
    ]  # fmt: skip

    # What a step of a scenario leads to, one after the other
    def server(url: str = report, method: str = "GET", **more: Any) -> dict[str, Any]:
        return {"server_gets": {"method": method, "url": url, **more}}

    def client(event_kind: int, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": event_kind, **fields}}

    def offer(url: str = report, size: int | None = 10, has_user_activation: bool = True) -> dict[str, Any]:
        file = {"name": url.split("/")[-1], "type": pdf, "size": size, "is_attachment": False}
        return client(17, url=url, **file, has_user_activation=has_user_activation)

    def progress(received: int, state: int = 0) -> dict[str, Any]:
        return client(18, received=received, state=state)

    # The page hears this before each request that could bring another page.
    leaves = {"page_hears": "beforeunload"}
    complete, broken_off, cannot_be_written = 1, 2, 3
    send_again = client(3, kind=4, origin=app, message="", default_text="")
    rest = server(range="bytes=4-", if_range='"v1"')

    # What somebody does
    def sends(body: str, ending: str = "complete", status: int = 200, needs_ms: int = 0, **headers: str) -> dict[str, Any]:
        named = {"Content-Type": pdf, **{name.replace("_", "-"): value for name, value in headers.items()}}
        return {"status": status, "headers": named, "body": body, "ending": ending, "needs_ms": needs_ms}

    def part(body: str, content_range: str, ending: str = "complete", **headers: str) -> dict[str, Any]:
        return sends(body, ending, status=206, Content_Range=content_range, **headers)

    def step(action: dict[str, Any], *expected: dict[str, Any]) -> dict[str, Any]:
        return {**action, "expected": list(expected)}

    def opens(*answers: dict[str, Any], url: str = report) -> dict[str, Any]:
        return {"user": "follows_a_link", "url": url, "presentation_hint": 0, "answers": list(answers)}

    def then_sends(body: str, ending: str = "complete", result: str = "sent") -> dict[str, Any]:
        return {"server": "sends", "body": body, "ending": ending, "result": result}

    tagged = {"ETag": '"v1"', "Content_Length": "10"}
    whole, begins = sends("1234567890", **tagged), sends("1234", "more_follows", **tagged)
    breaks = sends("1234", "broken", **tagged)
    page_answer = {"status": 200, "headers": {"Content-Type": vml}, "body": page, "ending": "complete", "needs_ms": 0}
    names, refuses = {"client": "names_a_place"}, {"client": "refuses_the_file"}
    closes = {"user": "closes_the_window"}
    the_rest = part("567890", "bytes 4-9/10", ETag='"v1"')
    busy = {"status": 503, "headers": {}, "body": "", "ending": "complete", "needs_ms": 0}

    def retries(*answers: dict[str, Any]) -> dict[str, Any]:
        return {"user": "retries_the_file", "answers": list(answers)}

    def after(milliseconds: int, *expected: dict[str, Any]) -> dict[str, Any]:
        return step({"time_passes_ms": milliseconds}, *expected)

    def scenario(
        name: str, description: str, *steps: dict[str, Any], on_the_disk: str | None = None, something_is_there: bool = False
    ) -> dict[str, Any]:
        return {
            "id": name,
            "description": description,
            "something_is_there": something_is_there,
            "steps": list(steps),
            "on_the_disk": on_the_disk,
        }

    offered = step(opens(begins), leaves, server(), offer())
    started = step(names, progress(4))
    # The engine has tried to go on by itself, but the server is away for a while.
    broken = [step(opens(breaks, busy), leaves, server(), offer()), step(names, progress(4), rest, progress(4, broken_off))]
    date = "Thu, 24 Dec 2026 10:00:00 GMT"
    posts = {"user": "sends_the_form", "url": done, "answers": [sends("1234", "broken", **tagged)]}
    scenarios = [
        scenario("in_one_piece", "The client says where the file goes, and the engine writes it there.",
            step(opens(whole), leaves, server(), offer()), step(names, progress(10, complete)), on_the_disk="1234567890"),
        scenario("in_pieces", "The client hears at most ten times a second how much is there, and once at the end.",
            offered, started, step(then_sends("56", "more_follows")), after(99), after(1, progress(6)),
            step(then_sends("7", "more_follows")), step(then_sends("890"), progress(10, complete)), on_the_disk="1234567890"),
        scenario("nothing_goes_on_without_an_answer", "The engine loads no more until the client has answered.",
            offered, step(then_sends("56", "more_follows", "later")), after(5000), started,
            step(then_sends("567890"), progress(10, complete)), on_the_disk="1234567890"),
        scenario("without_a_size", "The server does not say how long the file is.",
            step(opens(sends("1234", "more_follows")), leaves, server(), offer(size=None)), started,
            step(then_sends("56"), progress(6, complete)), on_the_disk="123456"),
        scenario("the_client_does_not_want_it", "The engine ends the connection, and nothing is on the disk.",
            offered, step(refuses), step(then_sends("567890", result="closed"))),
        scenario("the_user_cancels", "After that, no event comes for this file. What is on the disk is deleted.",
            offered, started, step(then_sends("56", "more_follows")), step(refuses), after(1000),
            step(then_sends("7890", result="closed"))),
        scenario("the_user_goes_on", "A file belongs to the tab and not to the page.",
            offered, started,
            step(opens(page_answer, url=done), leaves, server(done),
                 client(2, kind=0, url=done, entry_index=1, presentation_hint=0, is_restored=False)),
            after(100), step(then_sends("567890"), progress(10, complete)), on_the_disk="1234567890"),
        scenario("the_tab_closes", "Its files end with it.",
            offered, started, step(closes, leaves, client(16)),
            step(then_sends("567890", result="closed"))),
        scenario("the_connection_breaks", "The engine asks only for the rest. `If-Range` says that it must be the same file.",
            step(opens(breaks, the_rest), leaves, server(), offer()),
            step(names, progress(4), rest, progress(10, complete)), on_the_disk="1234567890"),
        scenario("it_breaks_twice", "A part does not have to repeat what the server has said about the file, so the first date still counts.",
            step(opens(sends("1234", "broken", Last_Modified=date, Content_Length="10"),
                       part("56", "bytes 4-9/10", "broken"), part("7890", "bytes 6-9/10")), leaves, server(), offer()),
            step(names, progress(4), server(range="bytes=4-", if_range=date), server(range="bytes=6-", if_range=date),
                 progress(10, complete)), on_the_disk="1234567890"),
        scenario("it_ends_too_early", "The connection looks complete, but bytes are missing.",
            step(opens(sends("1234", **tagged), the_rest), leaves, server(), offer()),
            step(names, progress(4), rest, progress(10, complete)), on_the_disk="1234567890"),
        scenario("the_server_has_another_version", "So it sends all of it, and the engine starts again. `received` gets smaller.",
            step(opens(breaks, sends("ABC", ETag='"v2"', Content_Length="3")), leaves, server(), offer()),
            step(names, progress(4), rest, progress(3, complete)), on_the_disk="ABC"),
        scenario("the_server_sends_the_wrong_part", "A file with a hole is worse than none.",
            step(opens(breaks, part("67890", "bytes 5-9/10", ETag='"v1"')), leaves, server(), offer()),
            step(names, progress(4), rest, progress(4, broken_off)), on_the_disk="1234"),
        scenario("a_part_of_another_version", "The server should have sent all of it. Half of each version would be worse than none.",
            step(opens(breaks, part("567890", "bytes 4-9/10", ETag='"v2"')), leaves, server(), offer()),
            step(names, progress(4), rest, progress(4, broken_off)), on_the_disk="1234"),
        scenario("the_server_names_a_wrong_size", "More is there already than the whole file would have.",
            step(opens(sends("1234", "broken", ETag='"v1"'), part("567890", "bytes 4-9/3", ETag='"v1"')), leaves, server(), offer(size=None)),
            step(names, progress(4), rest, progress(4, broken_off)), on_the_disk="1234"),
        scenario("the_server_sends_a_page_instead", "For example because the user is no longer signed in.",
            step(opens(breaks, page_answer), leaves, server(), offer()), step(names, progress(4), rest, progress(4, broken_off)),
            on_the_disk="1234"),
        scenario("nobody_knows_whether_it_is_the_same", "Without an `ETag` or a `Last-Modified`, the engine does not go on by itself.",
            step(opens(sends("1234", "broken", Content_Length="10")), leaves, server(), offer()),
            step(names, progress(4), progress(4, broken_off)), on_the_disk="1234"),
        scenario("a_retry_goes_on_where_it_has_stopped", "What has come stays on the disk. No second CRANE_EVENT_FILE comes.",
            *broken, step(retries(the_rest), rest, progress(10, complete)), on_the_disk="1234567890"),
        scenario("a_retry_starts_again_without_a_mark", "Nobody knows whether the server still has the same file.",
            step(opens(sends("1234", "broken")), leaves, server(), offer(size=None)), step(names, progress(4), progress(4, broken_off)),
            step(retries(sends("ABC")), server(), progress(3, complete)), on_the_disk="ABC"),
        scenario("a_retry_that_does_not_help", "The server sends a page now. The client can try it once more later.",
            *broken, step(retries(page_answer), rest, progress(4, broken_off)),
            step(retries(the_rest), rest, progress(10, complete)), on_the_disk="1234567890"),
        scenario("the_client_gives_it_up", "Then the engine deletes what has come, and nothing is left to try.",
            *broken, step(refuses), step({"user": "retries_the_file"})),
        scenario("the_tab_closes_after_it_has_broken_off", "The engine deletes what has come.",
            *broken, step(closes, leaves, client(16))),
        scenario("an_answer_to_a_form", "The data only goes out again if the user says so. After a no, nothing comes.",
            step(posts, leaves, server(done, "POST"), offer(done)), step(names, progress(4), progress(4, broken_off)),
            step(retries(), send_again), step({"user": "answers", "accepted": False}),
            step(retries(whole), send_again), step({"user": "answers", "accepted": True}, server(done, "POST"), progress(10, complete)),
            on_the_disk="1234567890"),
        scenario("a_full_disk", "The engine deletes what it has written, and nothing is left to try.",
            step({"disk_has_room_for": 5}), offered, started, step(then_sends("567890"), progress(4, cannot_be_written)),
            step({"user": "retries_the_file"})),
        scenario("something_is_there_already", "The engine never writes over a file, whoever has put it there.",
            step(opens(whole), leaves, server(), offer()), step(names, progress(0, cannot_be_written)),
            on_the_disk="mine", something_is_there=True),
        scenario("one_tap_for_one_file", "The event uses up the tap. The client refuses the second file.",
            step({"user": "types"}),
            step({"script": "location.assign", "url": report, "answers": [whole]}, leaves, server(), offer()), step(refuses),
            step({"script": "location.assign", "url": report, "answers": [whole]}, leaves, server(), offer(has_user_activation=False)),
            step(refuses)),
        scenario("a_slow_server", "The tap counts if the user has just tapped when the navigation began, however long the server needs.",
            step({"user": "types"}),
            step({"script": "location.assign", "url": report, "answers": [sends("", needs_ms=20_000, **tagged) | {"body": whole["body"]}]},
                 leaves, server(), offer()),
            step(refuses)),
        scenario("after_a_redirect", "The last address counts, also for the name.",
            step(opens({"status": 302, "headers": {"Location": f"{app}/files/42"}, "body": "", "ending": "complete", "needs_ms": 0}, whole),
                 leaves, server(), server(f"{app}/files/42"), offer(f"{app}/files/42")),
            step(names, progress(10, complete)), on_the_disk="1234567890"),
        scenario("another_website_answers_to_a_form", "This is the only file that can come from another website.",
            step({"user": "sends_the_form", "url": "https://pay.example/receipt", "answers": [whole]},
                 leaves, server("https://pay.example/receipt", "POST"), offer("https://pay.example/receipt")),
            step(names, progress(10, complete)), on_the_disk="1234567890"),
        scenario("the_first_address_is_a_file", "The tab has shown no page yet. A retry asks for the address again.",
            step({"app": "opens_a_tab", "url": report, "answers": [whole]}, server(), offer()), step(refuses),
            step({"user": "retries", "answers": [page_answer]}, server(),
                 client(2, kind=0, url=report, entry_index=0, presentation_hint=0, is_restored=False))),
    ]  # fmt: skip

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Which answers of a server are files, what a file is called, and how it gets to the disk (SPEC.md Sections 9.1 and 9.6).",
        "results": {
            "shows_the_page": "The tab shows it, also with an error status",
            "changes_nothing": "The page before it stays",
            "fails": "`failure` is the CRANE_EVENT_NAVIGATION_FAILURE, without its address and its message",
            "is_a_file": "`file` is the CRANE_EVENT_FILE, without the fields that the answer does not decide",
        },
        "answer_cases_description": "What the engine does with the answer to a link. The first row that fits in the table of Section 9.6 counts. `body_hex` stands for bytes that are no text. A header that is not there is not sent, also `Content-Length`. With `Content-Encoding`, `body` is the content before the server compresses it. `in_a_browser` is what a browser does, or null if there is nothing to compare: it shows many files itself, and an app cannot do that. `differs_in` names the browsers that do something else than the standard.",
        "answer_cases": answer_cases,
        "name_cases_description": "`name` in CRANE_EVENT_FILE. The same rules count for the name that a script gives to fyre.files `save`. `in_a_browser` is the name that the standard leads to, or null if there is nothing to compare. It says that a browser ignores paths and adjusts the name to the system, but each one does that in its own way. `differs_in` has the name that it takes instead.",
        "name_cases": name_cases,
        "shown_names_description": "The name that a client shows and saves (Section 9.6, Safety). It adds the usual ending of the type if there is none, or if the system would run a file with this ending as a program and the type says that it is something else.",
        "shown_names": [
            {"name": "report", "type": pdf, "shown_name": "report.pdf"},
            {"name": "report.pdf", "type": pdf, "shown_name": "report.pdf"},
            {"name": "photo.jpeg", "type": "image/jpeg", "shown_name": "photo.jpeg"},
            {"name": "invoice.pdf.exe", "type": pdf, "shown_name": "invoice.pdf.exe.pdf"},
            {"name": "setup.exe", "type": "application/octet-stream", "shown_name": "setup.exe"},
            {"name": "report", "type": "application/octet-stream", "shown_name": "report"},
        ],
        "scenarios_description": "How a file is loaded in one tab. The user has opened a page at `/`, unless the first step opens the tab. No page listens for `beforeunload`. `answers` are those of the server to the next requests. With the `ending` `more_follows`, the server sends the rest later, with the step `sends`. `result` says what happens to these bytes: they are `sent`, the engine takes them only `later`, or it has `closed` the connection. With `broken`, the connection ends in the middle. `needs_ms`: so long the server needs until the headers come. Otherwise, time only passes with `time_passes_ms`. `names_a_place` and `refuses_the_file` are the answers of the client to the last CRANE_EVENT_FILE, with and without a `path`, and `retries_the_file` is `retryFile` for the same file. If `something_is_there`, a file with the text `mine` has the same `path`. `app` opens the tab without the user. `expected` lists what happens in this order, as in leaving.json. `on_the_disk` is what is in the file at the end, or null if there is none.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "navigation" / "files.json", doc)
    return doc


def generate_saved_screens_suite(out_dir: Path) -> dict[str, Any]:
    app, shop = "https://app.example", "https://shop.example:8443"

    def receives(
        day: int,
        templates: dict[str, str],
        expected: dict[str, dict[str, str]],
        url: str = f"{app}/orders",
        is_from_cache: bool = False,
        clears: bool = False,
    ) -> dict[str, Any]:
        document = {
            "url": url,
            "is_from_cache": is_from_cache,
            "clears_saved_templates": clears,
            "templates": templates,
        }
        return {"day": day, "receives_document": document, "expected": expected}

    def wait(day: int, expected: dict[str, dict[str, str]]) -> dict[str, Any]:
        return {"day": day, "expected": expected}

    offline = {"disconnected": "Offline"}
    both = {**offline, "error": "Sorry"}
    scenarios = [
        {
            "id": "a_screen_counts_for_30_days",
            "description": "The site sends the screen once and never again.",
            "steps": [receives(0, offline, {app: offline}), wait(29, {app: offline}), wait(31, {})],
        },
        {
            "id": "a_page_from_the_server_renews_its_screens",
            "description": "The 30 days start again.",
            "steps": [
                receives(0, offline, {app: offline}),
                receives(20, offline, {app: offline}),
                wait(49, {app: offline}),
                wait(51, {}),
            ],
        },
        {
            "id": "a_page_from_a_cache_renews_nothing",
            "description": "The site has not sent anything. Otherwise a screen that somebody has smuggled into a page once would stay forever.",
            "steps": [
                receives(0, offline, {app: offline}),
                receives(20, offline, {app: offline}, is_from_cache=True),
                wait(29, {app: offline}),
                wait(31, {}),
            ],
        },
        {
            "id": "a_page_from_a_cache_brings_no_screen_back",
            "description": "After 30 days, only the site itself can send the screen again.",
            "steps": [
                receives(0, offline, {app: offline}),
                receives(31, offline, {}, is_from_cache=True),
                receives(32, offline, {app: offline}),
            ],
        },
        {
            "id": "a_page_from_a_cache_changes_nothing",
            "description": "It neither replaces a screen nor adds one. Its screens may be older than the saved ones.",
            "steps": [
                receives(0, offline, {app: offline}),
                receives(1, {"disconnected": "Old", "error": "Old"}, {app: offline}, is_from_cache=True),
                receives(2, {}, {app: offline}, is_from_cache=True),
            ],
        },
        {
            "id": "a_page_from_a_cache_removes_nothing",
            "description": "`clears_saved_templates` only counts on a page from the server, with and without screens on the page.",
            "steps": [
                receives(0, both, {app: both}),
                receives(1, {}, {app: both}, is_from_cache=True, clears=True),
                receives(2, {"launch": "Hello"}, {app: both}, is_from_cache=True, clears=True),
                receives(3, {}, {}, clears=True),
            ],
        },
        {
            "id": "each_screen_has_a_date_of_its_own",
            "description": "A site that sends only one of its screens does not renew the others.",
            "steps": [
                receives(0, both, {app: both}),
                receives(20, {"error": "Try again"}, {app: {**offline, "error": "Try again"}}),
                wait(31, {app: {"error": "Try again"}}),
            ],
        },
        {
            "id": "a_page_without_screens_changes_nothing",
            "description": "It neither removes nor renews what the site has sent before.",
            "steps": [
                receives(0, offline, {app: offline}),
                receives(20, {}, {app: offline}),
                wait(31, {}),
            ],
        },
        {
            "id": "a_site_removes_its_screens",
            "description": "`clears_saved_templates` removes them all. Those of the same page are saved after that.",
            "steps": [
                receives(0, both, {app: both}),
                receives(1, {"launch": "Hello"}, {app: {"launch": "Hello"}}, clears=True),
                receives(2, {}, {}, clears=True),
            ],
        },
        {
            "id": "each_site_has_its_own_screens",
            "description": "A site is a scheme, a host and a port.",
            "steps": [
                receives(0, offline, {app: offline}),
                receives(1, {"error": "Closed"}, {app: offline, shop: {"error": "Closed"}}, url=f"{shop}/cart"),
                receives(2, {}, {shop: {"error": "Closed"}}, clears=True),
            ],
        },
    ]
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Which lifecycle screens of its own sites a client keeps, and for how long (SPEC.md Section 9.3, Tiers 1 and 2).",
        "scenarios_description": "Each one starts without saved screens. `day` counts from the start. In `receives_document`, `templates` maps the kind of each screen to its text; the other fields are those of reset_document. A page from a cache changes nothing in the saved screens. `expected` lists the screens that count on this day for each site. A site that is not there has none, so the client goes on with Tier 3.",
        "sites": [app, shop],
        "scenarios": scenarios,
    }
    write_json(out_dir / "navigation" / "saved_screens.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 8: Calls From a Page to the App (fixtures/calls/)
# ---------------------------------------------------------------------------


def font_event(node_id: int, family: str, src_url: str | None) -> dict[str, Any]:
    font = {"family": family, "weight": 400, "style": 0, "display": 2, "src_url": src_url, "font_bytes_hex": None}
    return {"event_kind": 7, "node_id": node_id, **font}


def generate_back_and_forward_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example"

    def reset(url: str, root: dict[str, Any], is_from_cache: bool = False) -> dict[str, Any]:
        return {
            "op": "reset_document",
            "url": app + url,
            "title": None,
            "is_from_cache": is_from_cache,
            "clears_saved_templates": False,
            "templates": [],
            "root": root,
        }

    def answer(node_id: int, text: str, revision: int) -> dict[str, Any]:
        state = {"kind": "text", "value": text, "selection_start": None, "selection_end": None}
        return {"op": "set_control_state", "node_id": node_id, "state": state, "acknowledged_edit_revision": revision}

    def shows(
        entry: int,
        ops: list[dict[str, Any]],
        texts: dict[int, str],
        keep: list[int],
        is_restored: bool = False,
        carries_out: list[dict[str, Any]] | None = None,
        font_of: int | None = None,
        loads_font: bool = False,
        hint: int = 0,
    ) -> dict[str, Any]:
        fonts = [] if font_of is None else [font_event(font_of, "Brand", f"{app}/fonts/brand.ttf")]
        navigation = {
            "event_kind": 2,
            "kind": 0,
            "url": ops[0]["url"],
            "title": None,
            "entry_index": entry,
            "entry_key": f"entry-{entry}",
            "presentation_hint": hint,
            "is_restored": is_restored,
        }
        return {
            "receives": [{"event_kind": 1, "ops": ops}, *fonts, navigation],
            "expected": {
                "texts": {str(node_id): text for node_id, text in texts.items()},
                "must_keep_their_view": keep,
                "carries_out": carries_out or [],
                "sends": [{"node_id": font_of, "event_name": "load"}] if loads_font else [],
            },
        }

    def types(node_id: int, text: str, revision: int) -> dict[str, Any]:
        return {"user_types": {"node_id": node_id, "text": text}, "expected": {"sent_edit_revision": revision}}

    def form(first_id: int, text: str = "") -> dict[str, Any]:
        """A page with a text field. Its elements have the IDs from `first_id` on, as after a new parse of the source."""
        state = {"kind": "text", "value": text, "selection_start": None, "selection_end": None}
        field = element(first_id + 2, "TextField", control_state=state)
        return body(first_id, [element(first_id + 1, "VStack", [field, element(first_id + 3, "Button")])])

    def orders(first_id: int, rows: int) -> dict[str, Any]:
        """A page with a scroll view (`first_id` + 1) and a list (`first_id` + 2), whose rows come right after it."""
        items = [element(first_id + 3 + row, "HStack") for row in range(rows)]
        return body(first_id, [element(first_id + 1, "ScrollView"), element(first_id + 2, "List", items)])

    def scroll_to(node_id: int, y: float) -> dict[str, Any]:
        return {"op": "scroll_to", "node_id": node_id, "x": 0.0, "y": y, "animated": False}

    def row_to_top(node_id: int) -> dict[str, Any]:
        return {"op": "scroll_into_view", "node_id": node_id, "anchor": 0, "animated": False}

    def user_scrolls(node_id: int, y: float, row: int | None = None) -> dict[str, Any]:
        """`row` is the first one on the screen when a list has come to rest."""
        reports: list[dict[str, Any]] = [{"update_scroll": {"node_id": node_id, "offset_y": y, "is_from_user": True}}]
        if row is not None:
            reports.append({"update_first_row": {"scroll_view": node_id, "row": row}})
        return {
            "user_scrolls": {"node_id": node_id, "offset_y": y, "comes_to_rest_at_row": row},
            "expected": {"reports": [*reports, "notify_layout_updated"]},
        }

    def changes(ops: list[dict[str, Any]], carries_out: list[dict[str, Any]]) -> dict[str, Any]:
        return {"receives": [{"event_kind": 1, "ops": ops}], "expected": {"carries_out": carries_out}}

    def add_row(node_id: int, parent_id: int) -> dict[str, Any]:
        return {
            "op": "insert_subtree",
            "parent_id": parent_id,
            "previous_sibling_id": node_id - 1,
            "node": element(node_id, "HStack"),
        }

    def moves(entry: int, url: str, keep: list[int] | None = None, commands: list[dict[str, Any]] | None = None, hint: int = 0) -> dict[str, Any]:
        """Another entry of the same page. A script has made it, or the user comes back to it. Then the engine scrolls."""
        step = shows(entry, [reset(url, orders(1, 4))], {}, keep or [], carries_out=commands, hint=hint)
        navigation = {**step["receives"][-1], "kind": 1 if commands is None else 3}
        if keep is None:
            del step["expected"]["must_keep_their_view"]
        return {**step, "receives": [navigation, *([{"event_kind": 1, "ops": commands}] if commands else [])]}

    form_page = shows(0, [reset("/form", form(1))], {3: ""}, [])
    help_page = shows(1, [reset("/help", body(11, [element(12, "Text")]))], {}, [], hint=1)
    typed = [form_page, types(3, "te", 1), types(3, "tea", 2)]
    # The engine has kept the page, or it has built it again from its source.
    restored = [reset("/form", form(1, "tea"), is_from_cache=True), answer(3, "tea", 2)]
    rebuilt = [reset("/form", form(21, "tea"), is_from_cache=True)]

    # The third of four rows is at the top when the user leaves the page.
    scrolled = [shows(0, [reset("/orders", orders(1, 4))], {}, []), user_scrolls(2, 300.0), user_scrolls(3, 900.0, 6), help_page]
    same_place = [row_to_top(6), scroll_to(2, 300.0)]
    new_place = [row_to_top(26), scroll_to(22, 300.0)]
    orders_again = [reset("/orders", orders(1, 4), is_from_cache=True), *same_place]
    orders_rebuilt = [reset("/orders", orders(21, 4), is_from_cache=True), *new_place]
    orders_reloaded = [reset("/orders", orders(21, 4)), *new_place]
    # A script has made another entry with `pushState`, and the user has scrolled there, too.
    def within_the_page(keep: list[int], hint: int = 0) -> list[dict[str, Any]]:
        return [
            *scrolled[:-1],
            moves(1, "/orders?page=2", hint=hint),
            user_scrolls(2, 800.0),
            user_scrolls(3, 450.0, 5),
            moves(0, "/orders", keep, same_place),
            moves(1, "/orders?page=2", keep, [row_to_top(5), scroll_to(2, 800.0)]),
        ]

    def from_another_page(keep: list[int]) -> list[dict[str, Any]]:
        """The user comes back over both entries. The page was at the second one, so its positions are not in the commit with it."""
        first_again = shows(0, orders_again[:1], {}, keep, is_restored=True, carries_out=same_place)
        first_again["receives"].append({"event_kind": 1, "ops": same_place})
        about = shows(2, [reset("/help", body(11, [element(12, "Text")]))], {}, [], hint=1)
        return [*within_the_page([])[:-2], about, first_again]

    def goes_to(row: int) -> dict[str, Any]:
        """What a link to a place leads to. The focus only moves the cursor of a screen reader, because a row cannot have the keyboard."""
        return {"event_kind": 1, "ops": [row_to_top(row), {"op": "set_focus", "node_id": row}]}

    jump = moves(1, "/orders#row-3")
    jump["receives"].append(goes_to(6))
    jump["expected"]["carries_out"] = [row_to_top(6)]
    opens_at_place = shows(1, [reset("/orders?page=2#row-3", orders(21, 4))], {}, [], carries_out=[row_to_top(26)], hint=1)
    opens_at_place["receives"].append(goes_to(26))

    # The <FontFace> is in the <head>, so it is not in the tree of the client.
    def styled(first_id: int, is_from_cache: bool = True) -> list[dict[str, Any]]:
        return [reset("/styled", body(first_id, [element(first_id + 1, "Text")]), is_from_cache=is_from_cache)]

    with_font = [shows(0, styled(1, is_from_cache=False), {}, [], font_of=3, loads_font=True), help_page]
    # The other rows come later, for example from a script.
    orders_shorter = [reset("/orders", orders(21, 2), is_from_cache=True), scroll_to(22, 300.0)]
    third_row = [add_row(26, 23), row_to_top(26)]

    scenarios = [
        {
            "id": "back_to_a_page_that_has_waited",
            "description": "The page comes back with the same node IDs and the text that the user has typed. The client still has its views, and changes nothing. The numbers of the edits go on.",
            "client_drops_covered_views": False,
            "steps": [
                *typed,
                help_page,
                shows(0, restored, {3: "tea"}, [2, 3, 4], is_restored=True),
                types(3, "teapot", 3),
            ],
        },
        {
            "id": "back_to_a_page_that_has_waited_without_its_views",
            "description": "The client has dropped the views, for example because memory was short. It builds them again with what the engine sends. The next edit has the number after the one that the engine knows.",
            "client_drops_covered_views": True,
            "steps": [
                *typed,
                help_page,
                shows(0, restored, {3: "tea"}, [], is_restored=True),
                types(3, "teapot", 3),
            ],
        },
        {
            "id": "back_to_a_page_that_was_built_again",
            "description": "The engine does not have the page any more. Its elements have new node IDs. The same elements at the same place keep their views (SPEC.md Section 9.1), and the engine puts the text back into the new page. The numbers of the edits start again.",
            "client_drops_covered_views": False,
            "steps": [*typed, help_page, shows(0, rebuilt, {23: "tea"}, [22, 23, 24]), types(23, "teapot", 1)],
        },
        {
            "id": "back_to_a_page_that_was_built_again_without_its_views",
            "description": "Neither the engine nor the client has the page any more. The text is still there.",
            "client_drops_covered_views": True,
            "steps": [*typed, help_page, shows(0, rebuilt, {23: "tea"}, []), types(23, "teapot", 1)],
        },
        {
            "id": "forward_to_a_page_that_has_waited",
            "description": "\"Forward\" brings a page back in the same way.",
            "client_drops_covered_views": False,
            "steps": [
                help_page,
                shows(2, [reset("/form", form(1))], {3: ""}, [], hint=1),
                types(3, "tea", 1),
                shows(1, [reset("/help", body(11, [element(12, "Text")]), is_from_cache=True)], {}, [12], is_restored=True),
                shows(
                    2, [reset("/form", form(1, "tea"), is_from_cache=True), answer(3, "tea", 1)], {3: "tea"}, [2, 3, 4], is_restored=True
                ),
                types(3, "teapot", 2),
            ],
        },
        {
            "id": "a_new_page_with_the_same_address",
            "description": "The user opens the form again, not with \"back\". It is another entry of the history, so nothing is taken over.",
            "client_drops_covered_views": False,
            "steps": [*typed, shows(1, [reset("/form", form(21))], {23: ""}, [], hint=1), types(23, "t", 1)],
        },
        {
            "id": "positions_of_a_page_that_has_waited",
            "description": "The views are where the user has left them. The client leaves out the commands in the commit with `reset_document`.",
            "client_drops_covered_views": False,
            "steps": [*scrolled, shows(0, orders_again, {}, [2, 3, 4, 5, 6, 7], is_restored=True)],
        },
        {
            "id": "positions_of_a_page_that_has_waited_without_its_views",
            "description": "New views start at the top. The commands bring them back.",
            "client_drops_covered_views": True,
            "steps": [*scrolled, shows(0, orders_again, {}, [], is_restored=True, carries_out=same_place)],
        },
        {
            "id": "positions_of_a_page_that_was_built_again",
            "description": "The elements have new node IDs, but they keep their views, and with them their positions.",
            "client_drops_covered_views": False,
            "steps": [*scrolled, shows(0, orders_rebuilt, {}, [22, 23, 24, 25, 26, 27])],
        },
        {
            "id": "positions_of_a_page_that_was_built_again_without_its_views",
            "description": "The commands name the new elements.",
            "client_drops_covered_views": True,
            "steps": [*scrolled, shows(0, orders_rebuilt, {}, [], carries_out=new_place)],
        },
        {
            "id": "positions_after_a_reload",
            "description": "A reload builds the page again from what the server sends now, with new node IDs. The entry of the history stays the same, so this is like \"back\" to a page that was built again: the same elements keep their views, and with them their positions.",
            "client_drops_covered_views": False,
            "steps": [*scrolled[:-1], shows(0, orders_reloaded, {}, [22, 23, 24, 25, 26, 27])],
        },
        {
            "id": "positions_after_a_reload_without_the_views",
            "description": "A client that builds every view again carries out the commands.",
            "client_drops_covered_views": True,
            "steps": [*scrolled[:-1], shows(0, orders_reloaded, {}, [], carries_out=new_place)],
        },
        {
            "id": "positions_within_one_page",
            "description": "A script has made the second entry. The native page stands for both, so its views stay. The user has scrolled at both of them, so the client carries out the commands.",
            "client_drops_covered_views": False,
            "steps": within_the_page([2, 3, 4, 5, 6, 7]),
        },
        {
            "id": "positions_within_one_page_without_its_views",
            "description": "The second entry is a push of a router, so it has a native page of its own, with new views.",
            "client_drops_covered_views": True,
            "steps": within_the_page([], hint=1),
        },
        {
            "id": "positions_of_another_entry_of_a_page_that_has_waited",
            "description": "The page was at another entry when the user has left it, so its views are not where they belong. The commands come in a commit of their own, and the client carries them out.",
            "client_drops_covered_views": False,
            "steps": from_another_page([2, 3, 4, 5, 6, 7]),
        },
        {
            "id": "positions_of_another_entry_of_a_page_that_has_waited_without_its_views",
            "description": "New views start at the top. The commands bring them there.",
            "client_drops_covered_views": True,
            "steps": from_another_page([]),
        },
        {
            "id": "a_link_to_a_place_on_the_page",
            "description": "The third row has the ID that the link names. The client goes there, also if it still has the views.",
            "client_drops_covered_views": False,
            "steps": [*scrolled[:2], jump],
        },
        {
            "id": "a_new_page_at_a_place",
            "description": "The commands for the place come after the navigation event, in a commit of their own.",
            "client_drops_covered_views": False,
            "steps": [*scrolled[:-1], opens_at_place],
        },
        {
            "id": "a_list_that_grows_later",
            "description": "The new page only has two rows. The row that was at the top comes later, and the command for it comes in the same commit.",
            "client_drops_covered_views": True,
            "steps": [
                *scrolled,
                shows(0, orders_shorter, {}, [], carries_out=[scroll_to(22, 300.0)]),
                changes(third_row, [row_to_top(26)]),
            ],
        },
        {
            "id": "a_list_that_grows_later_in_a_view_of_before",
            "description": "The list keeps its view, but the rows below the second one are gone. So it cannot stay where it was. A command that comes later always counts.",
            "client_drops_covered_views": False,
            "steps": [*scrolled, shows(0, orders_shorter, {}, [22, 23, 24, 25]), changes(third_row, [row_to_top(26)])],
        },
        {
            "id": "a_scroll_view_that_grows_later",
            "description": "The content was too short for the first command. The client has reported that it is longer now, and the engine repeats the command.",
            "client_drops_covered_views": True,
            "steps": [
                *scrolled,
                shows(0, orders_rebuilt, {}, [], carries_out=new_place),
                changes([scroll_to(22, 300.0)], [scroll_to(22, 300.0)]),
            ],
        },
        {
            "id": "fonts_of_a_page_that_has_waited",
            "description": "The engine does not know what the client has kept, so it sends every font of the page again. The client still has the same font for the element, and says nothing.",
            "client_drops_covered_views": False,
            "steps": [*with_font, shows(0, styled(1), {}, [2], is_restored=True, font_of=3)],
        },
        {
            "id": "fonts_of_a_page_that_has_waited_without_its_views",
            "description": "The client has dropped the fonts together with the page, and loads them again. The element hears `load` once more.",
            "client_drops_covered_views": True,
            "steps": [*with_font, shows(0, styled(1), {}, [], is_restored=True, font_of=3, loads_font=True)],
        },
        {
            "id": "fonts_of_a_page_that_was_built_again",
            "description": "The views stay, but the element of the font is new. The scripts of the new page wait for `load`, even if the client has the file already.",
            "client_drops_covered_views": False,
            "steps": [*with_font, shows(0, styled(21), {}, [22], font_of=23, loads_font=True)],
        },
    ]
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What a client shows when the user goes back or forward in the history, or reloads a page (SPEC.md Sections 4.4, 9.1 and 10.4).",
        "scenarios_description": "Each one is about one tab. `receives` lists the events of the engine that belong together: a commit, the fonts of the page and the navigation event. For another entry of the same page, and for a place on a page, the commands come after the navigation event, in a commit of their own. `texts` is what the text fields of the page show after them. `must_keep_their_view` lists the elements in the <body> that have a view already and keep it, by their node ID in the new page. It is not there for a new entry of the same page, because a client can show that with new views. `client_drops_covered_views` says that the client drops the views of a page as soon as another one covers or replaces it. A client that never does that skips these scenarios, and one that always does it skips the others. `sent_edit_revision` is the number of the `edit_control` that the client sends. `carries_out` lists the commands for scrolling that the client carries out, and none of them is animated. `user_scrolls` moves a view with a finger, a wheel or a key until it comes to rest, a list with the row `comes_to_rest_at_row` at the top. `reports` are the calls that the client then makes, `update_scroll` also for the steps before: `crane_geometry_update_scroll`, `crane_geometry_update_first_row` and `crane_mock_host_notify_layout_updated`. `sends` lists the `custom_event`s for fonts. The file of a font is there at once.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "navigation" / "back_and_forward.json", doc)
    return doc


def native_stacks(url: str, steps: list[dict[str, Any]]) -> Iterator[list[str]]:
    """What a client with a native stack shows after each step: the address of each native page, from the bottom to the top. Only a
    push has a native page of its own. All other entries have the one of the entry before them, and the client remembers that."""
    # Which native page stands for each entry of the history, and which address each native page shows
    page_of, shows, front = [0], {0: url}, 0
    for step in steps:
        for event in (entry["client_gets"] for entry in step["expected"] if entry.get("client_gets", {}).get("event_kind") == 2):
            before, front = front, event["entry_index"]
            is_new = event["kind"] in (0, 1) and "by" not in step and step.get("user") != "reloads"
            if is_new:
                page_of[front:] = [len(shows) if event["presentation_hint"] == 1 else page_of[before]]
            shows[page_of[front]] = event["url"]
        yield [shows[page] for page in dict.fromkeys(page_of[: front + 1])]


def generate_within_a_page_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example"
    article, other = f"{app}/article", f"{app}/other"
    scenarios: list[dict[str, Any]] = []

    def page(*names: str) -> dict[str, dict[str, str]]:
        """What the server has at each address. The other page has the same places, but shows something else."""
        return {article: page_with("A heading", *names), other: page_with("Another heading", *names)}

    def page_with(heading: str, *names: str) -> dict[str, str]:
        """A heading for each name, which is its ID, or a box with a text field after `field:`, which can also have attributes, as in
        `field autofocus:`. Each one is 2,000 points high, so that everybody knows where the next one is."""
        views, html = "", ""
        for name in names:
            kind, _, name = name.rpartition(":")
            switches, style = dict.fromkeys(kind.split()[1:], "true"), "frame(height: 2000, alignment: .top)"
            if kind:
                views += tag("VStack", {"style": style}, tag("TextField", {"id": name, **switches}))
                html += tag("div", {"style": "height: 2000px"}, tag("input", {"id": name, **switches, "style": "display: block; margin: 0"}))
            else:
                views += tag("Text", {"id": name, "style": style}, heading)
                html += tag("h2", {"id": name, "style": "height: 2000px; margin: 0"}, heading)
        head = "<head><style>:target { bold(); }</style></head>"
        views = tag("ScrollView", {"id": "main"}, tag("VStack", {"spacing": "0"}, views))
        return {"vml": f"<vml>{head}<body>{views}</body></vml>", "html": html}

    # What a step leads to, one after the other
    def client(event_kind: int, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": event_kind, **fields}}

    def hears(event: str) -> dict[str, Any]:
        return {"page_hears": event}

    def server(url: str) -> dict[str, Any]:
        return {"server_gets": {"method": "GET", "url": url}}

    def shows(url: str, entry: int, kind: int = 0, hint: int = 0, is_restored: bool = False) -> dict[str, Any]:
        return client(2, kind=kind, url=url, entry_index=entry, presentation_hint=hint, is_restored=is_restored)

    def scroll_to(y: int) -> dict[str, Any]:
        return client(1, commands=[{"op": "scroll_to", "id": "main", "y": y}])

    popstate, hashchange, leaves = hears("popstate"), hears("hashchange"), hears("beforeunload")

    # What somebody does, what it leads to, and what is on the screen then: how far the page has scrolled, which field has the
    # focus, and what `:target` finds
    def step(action: dict[str, Any], y: int | None, *expected: dict[str, Any], focus: str | None = None, target: str | None = None) -> dict[str, Any]:
        return {**action, "expected": list(expected), "scrolled_to": y, "focus": focus, "target": target}

    def scrolls(y: int, **state: str) -> dict[str, Any]:
        return step({"user": "scrolls", "to": y}, y, **state)

    def push(url: str, entry: int, y: int) -> dict[str, Any]:
        return step({"script": "history.pushState", "url": url}, y, shows(url, entry, kind=1))

    def link(url: str, entry: int, *place: dict[str, Any], y: int | None = 0, hint: int = 1, **state: str) -> dict[str, Any]:
        """`hint` says whether the link is one for a push."""
        follows = {"user": "follows_a_link", "url": url, "presentation_hint": hint}
        return step(follows, y, leaves, server(url.split("#")[0]), shows(url, entry, hint=hint), *place, **state)

    def back(by: int, y: int, *expected: dict[str, Any], **state: str) -> dict[str, Any]:
        """With the back button of the native stack. It goes over all entries of a native page."""
        return step({"user": "goes_back", "by": by}, y, *expected, **state)

    def goes(by: int, y: int, *expected: dict[str, Any], **state: str) -> dict[str, Any]:
        return step({"app": "goes_through_the_history", "by": by}, y, *expected, **state)

    def jump(place: str, entry: int, y: int, *commands: dict[str, Any], is_new: bool = True, **state: str) -> dict[str, Any]:
        """A link to a place on the page. `is_new` says whether it is another one than the place in the address."""
        url = f"{article}#{place}"
        events = [shows(url, entry, kind=1 if is_new else 2), popstate, *commands, *([hashchange] if is_new else [])]
        return step({"user": "follows_a_link", "url": url, "presentation_hint": 0}, y, *events, **state)

    def goes_to(name: str) -> dict[str, Any]:
        return client(1, commands=[{"op": "scroll_into_view", "id": name, "anchor": 0}, {"op": "set_focus", "id": name}])

    top = client(1, commands=[{"op": "scroll_to", "id": "body", "y": 0}])

    def add(name: str, description: str, content: dict[str, dict[str, str]], *steps: dict[str, Any], url: str = article, **differs_in: str) -> None:
        written = [{**step, "stack": stack} for step, stack in zip(steps, native_stacks(url, list(steps)), strict=True)]
        goes_to_other = any(step.get("url", "").startswith(other) for step in steps)
        pages = {**content[article], "other": content[other] if goes_to_other else None}
        scenarios.append({"id": name, "description": description, "url": url, **pages, "differs_in": differs_in, "steps": written})

    # A page with several entries, over which another page has been
    starts_again = "It builds a new page for the entry"
    in_a_browser = {"Chrome": starts_again, "Firefox": "It shows the page at the entry at which it was", "WebKit": starts_again}
    long_page, tab_2, tab_3 = page("start", "end"), f"{article}?tab=2", f"{article}?tab=3"
    two_entries = [scrolls(300), push(tab_2, 1, 300), scrolls(800)]
    first_again = [leaves, shows(article, 0, is_restored=True), popstate, scroll_to(300)]
    add("back_to_the_first_of_two_entries",
        "The page comes back with everything that the user has typed, but at another entry than the one at which it was. Its script hears that and can show what belongs there. Then the page scrolls to where it was at that entry.",
        long_page, *two_entries, link(other, 2), goes(-2, 300, *first_again),
        goes(1, 800, shows(tab_2, 1, kind=3), popstate, scroll_to(800)),
        goes(1, 0, leaves, scroll_to(0), shows(other, 2, is_restored=True)), **in_a_browser)  # fmt: skip
    add("back_to_the_second_of_three_entries", "The same with one more entry.", long_page,
        *two_entries, push(tab_3, 2, 800), scrolls(1300), link(other, 3),
        goes(-2, 800, leaves, shows(tab_2, 1, is_restored=True), popstate, scroll_to(800)),
        goes(-1, 300, shows(article, 0, kind=3), popstate, scroll_to(300)), **in_a_browser)  # fmt: skip
    add("back_to_the_entry_at_which_the_page_was", "Nothing is new for the page, so it hears nothing. Its position comes together with it.",
        long_page, *two_entries, link(other, 2), back(1, 800, leaves, scroll_to(800), shows(tab_2, 1, is_restored=True)))  # fmt: skip
    add("back_to_an_entry_with_another_fragment", "The page hears two events, and the second one comes after it has scrolled.", long_page,
        scrolls(300), push(f"{article}#notes", 1, 300), scrolls(800), link(other, 2), goes(-2, 300, *first_again, hashchange),
        goes(1, 800, shows(f"{article}#notes", 1, kind=3), popstate, scroll_to(800), hashchange), **in_a_browser)  # fmt: skip
    add("another_page_has_taken_the_place_of_the_second_entry", "The entry at which the page was is gone, but the page still has the first one. One native page stands for both.",
        long_page, *two_entries,
        step({"script": "location.replace", "url": other}, 0, leaves, server(other), shows(other, 1, hint=2)),
        goes(-1, 300, *first_again), **in_a_browser)  # fmt: skip
    add("back_to_another_entry_of_a_page_that_is_gone",
        "The engine builds the page again. Its script starts anew and reads the entry by itself, so it hears nothing.", long_page,
        *two_entries, link(other, 2), step({"client": "says_that_memory_is_critical"}, 0),
        goes(-2, 300, leaves, scroll_to(300), shows(article, 0)))  # fmt: skip
    first_shown_again = [leaves, scroll_to(300), shows(article, 0, is_restored=True)]
    add("the_back_button_goes_over_all_entries_of_a_native_page",
        "The user opens a page with a push, and that one has two entries. Its native page stands for both, so the back button of the native stack leaves both at once.",
        long_page, scrolls(300), link(other, 1), push(f"{other}?tab=2", 2, 0), back(2, 300, *first_shown_again),
        goes(2, 0, leaves, scroll_to(0), shows(f"{other}?tab=2", 2, is_restored=True)))  # fmt: skip
    add("a_page_in_place", "Without a push, the native page of the article also stands for the next page. So the native stack has no way back, but the history has.",
        long_page, scrolls(300), link(other, 1, hint=0), goes(-1, 300, *first_shown_again),
        goes(1, 0, leaves, scroll_to(0), shows(other, 1, is_restored=True)))  # fmt: skip

    # Places on a page (HTML 7.4.2.3.3 and 7.4.6.4)
    places = page("start", "prices", "field:email", "contact")
    at_prices, at_contact = {"target": "prices"}, {"target": "contact"}
    add("a_link_to_a_place", "The heading is at the top of the screen then. \"Back\" leads to where the user was.", places,
        scrolls(500), jump("prices", 1, 2000, goes_to("prices"), **at_prices), jump("contact", 2, 6000, goes_to("contact"), **at_contact),
        goes(-1, 2000, shows(f"{article}#prices", 1, kind=3), popstate, scroll_to(2000), hashchange, **at_prices),
        goes(-1, 500, shows(article, 0, kind=3), popstate, scroll_to(500), hashchange),
        goes(2, 6000, shows(f"{article}#contact", 2, kind=3), popstate, scroll_to(6000), hashchange, **at_contact))  # fmt: skip
    add("back_to_a_place_where_the_user_has_scrolled_on", "The page goes back to where the user was, and not to the place in the address.", places,
        jump("prices", 1, 2000, goes_to("prices"), **at_prices), scrolls(2300, **at_prices),
        jump("contact", 2, 6000, goes_to("contact"), **at_contact),
        goes(-1, 2300, shows(f"{article}#prices", 1, kind=3), popstate, scroll_to(2300), hashchange, **at_prices),
        Chrome="It goes to the place in the address")  # fmt: skip
    add("the_same_link_again", "It scrolls there again, but it is no new entry, and `hashchange` does not come.", places,
        scrolls(500), jump("prices", 1, 2000, goes_to("prices"), **at_prices), scrolls(2700, **at_prices),
        jump("prices", 1, 2000, goes_to("prices"), is_new=False, **at_prices),
        goes(-1, 500, shows(article, 0, kind=3), popstate, scroll_to(500), hashchange))  # fmt: skip
    add("the_top_of_the_page", "`top` in any letters, and an empty fragment.", places,
        scrolls(2500), jump("top", 1, 0, top), scrolls(2500), jump("", 2, 0, top), scrolls(2500), jump("TOP", 3, 0, top),
        scrolls(2500), jump("%74op", 4, 0, top))  # fmt: skip
    add("an_element_with_the_id_top", "It counts more than the top of the page, but only if the letters are the same.", page("start", "top"),
        jump("top", 1, 2000, goes_to("top"), target="top"), jump("TOP", 2, 0, top))  # fmt: skip
    add("an_id_that_nothing_has", "Only the address changes. Capital letters count.", places,
        scrolls(500), jump("nothing", 1, 500), jump("Prices", 2, 500))  # fmt: skip
    add("escaped_letters", "The ID counts as it stands in the address, and only then with its letters decoded.",
        page("start", "caf\u00e9 one", "a%20b", "a b", "100%"),
        jump("caf%C3%A9%20one", 1, 2000, goes_to("caf\u00e9 one"), target="caf\u00e9 one"),
        jump("a%20b", 2, 4000, goes_to("a%20b"), target="a%20b"), jump("100%25", 3, 8000, goes_to("100%"), target="100%"))  # fmt: skip
    add("two_elements_with_one_id", "The first one counts.", page("start", "twice", "twice"), jump("twice", 1, 2000, goes_to("twice"), target="twice"))
    in_the_field = {"focus": "email", "target": "email"}
    add("the_focus_goes_along", "A field gets the focus. A heading cannot have it, but the field loses it, and the client moves the cursor of a screen reader to the heading. Without a heading, the field keeps the focus.",
        places, jump("email", 1, 4000, goes_to("email"), **in_the_field), jump("prices", 2, 2000, goes_to("prices"), **at_prices),
        jump("email", 3, 4000, goes_to("email"), **in_the_field), jump("top", 4, 0, top, focus="email"), jump("nothing", 5, 0, focus="email"))  # fmt: skip

    def sets(name: str, value: str, y: int, *expected: dict[str, Any], **state: str) -> dict[str, Any]:
        return step({"script": name, "value": value}, y, *expected, **state)

    add("location_hash", "It leads to a place, too, but not a second time to the same one. An empty one also does nothing if the address has no fragment. There, the standard wants a new entry, but no browser makes one.",
        places, scrolls(500), sets("location.hash", "", 500),
        sets("location.hash", "prices", 2000, shows(f"{article}#prices", 1, kind=1), popstate, goes_to("prices"), hashchange, **at_prices),
        scrolls(500, **at_prices), sets("location.hash", "prices", 500, **at_prices), sets("location.hash", "#prices", 500, **at_prices),
        sets("location.hash", "", 0, shows(f"{article}#", 2, kind=1), popstate, top, hashchange),
        scrolls(500), sets("location.hash", "", 500))  # fmt: skip
    replaces = {"script": "location.replace", "url": f"{article}#prices"}
    add("location_replace_with_a_place", "The page scrolls there, but the history does not get longer.", places,
        step(replaces, 2000, shows(f"{article}#prices", 0, kind=2), popstate, goes_to("prices"), hashchange, **at_prices))  # fmt: skip
    add("push_state_with_a_place", "A script only changes the address, so nothing scrolls, and `:target` finds nothing.", places,
        scrolls(500), push(f"{article}#prices", 1, 500), scrolls(700), jump("prices", 1, 2000, goes_to("prices"), is_new=False, **at_prices))  # fmt: skip
    add("a_new_page_with_a_place", "It opens there, and a field gets the focus. The scripts hear nothing of it.", places,
        link(f"{other}#prices", 1, goes_to("prices"), y=2000, **at_prices), link(f"{article}?page=2#email", 2, goes_to("email"), y=4000, **in_the_field))  # fmt: skip
    reload, at_the_place = {"user": "reloads"}, f"{article}#prices"
    add("a_reload_at_a_place", "The page stays where it was, and does not go to the place again.", places, scrolls(2500, **at_prices),
        step(reload, 2500, leaves, server(article), scroll_to(2500), shows(at_the_place, 0), **at_prices), url=at_the_place)  # fmt: skip
    add("back_to_a_place_on_a_page_that_is_gone", "The same after \"back\", if the engine builds the page again.", places,
        scrolls(2500, **at_prices), link(other, 1), step({"client": "says_that_memory_is_critical"}, 0),
        back(1, 2500, leaves, scroll_to(2500), shows(at_the_place, 0), **at_prices), url=at_the_place)  # fmt: skip
    add("the_address_without_its_place", "That is no place on the page, so the page is loaded.", places, link(article, 1), url=at_the_place)
    add("a_script_that_scrolls_by_itself", "With `history.scrollRestoration = \"manual\"`, a link still leads to its place, but \"back\" and a reload scroll nowhere.", places,
        sets("history.scrollRestoration", "manual", 2000, **at_prices), jump("contact", 1, 6000, goes_to("contact"), **at_contact),
        goes(-1, 6000, shows(at_the_place, 0, kind=3), popstate, hashchange, **at_prices),
        step(reload, 0, leaves, server(article), shows(at_the_place, 0), **at_prices), url=at_the_place,
        WebKit="`:target` still finds the element from before after \"back\", and a reload leads to the place in the address")  # fmt: skip

    # `autofocus` (HTML 6.6.7)
    search = page("field autofocus:search", "prices", "field autofocus:email")
    focused = client(1, commands=[{"op": "scroll_into_view", "id": "search", "anchor": 5}, {"op": "set_focus", "id": "search"}])
    in_search = {"focus": "search"}
    add("autofocus", "As soon as a page is there, the first field with `autofocus` has the focus. A page that has waited is as the user has left it.", search,
        jump("prices", 1, 2000, goes_to("prices"), **at_prices), link(other, 2, focused, **in_search),
        goes(-1, 2000, leaves, scroll_to(2000), shows(at_the_place, 1, is_restored=True), **at_prices))  # fmt: skip
    add("autofocus_and_a_place", "If the address names a place that is on the page, nothing gets the focus by itself. The top of the page is no such place.", search,
        link(f"{other}#prices", 1, goes_to("prices"), y=2000, **at_prices), link(f"{article}?page=2#nothing", 2, focused, **in_search),
        link(f"{other}?page=3#top", 3, top, focused, **in_search))  # fmt: skip
    add("autofocus_further_down", "The page scrolls until the field is in sight.", page("start", "field autofocus:search"),
        link(other, 1, focused, y=None, **in_search))  # fmt: skip
    add("autofocus_after_a_reload", "The page starts anew, so it counts again, and more than the place where the user was.", search,
        scrolls(2500, **in_search), step(reload, 0, leaves, server(article), scroll_to(2500), shows(article, 0), focused, **in_search))  # fmt: skip
    add("autofocus_on_a_page_that_is_built_again", "That is a new page, too, as in Chrome and Firefox.", search,
        scrolls(2500, **in_search), link(other, 1, focused, **in_search), step({"client": "says_that_memory_is_critical"}, 0, **in_search),
        back(1, 0, leaves, scroll_to(2500), shows(article, 0), focused, **in_search))  # fmt: skip

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What happens when a page has several entries in the history, and when a link leads to a place on a page (SPEC.md Sections 9.1 and 10.4): what the scripts hear, where the page scrolls to, what gets the focus, also with `autofocus`, and which native pages a client shows.",
        "scenarios_description": "Each one is about one tab, which opens `url`. The server answers every request with `vml`, except at `/other`. There it has the `vml` of `other`, which is null if the scenario never goes there. That page has the same elements with other words, because one that comes in place and shows the same as the one before stays where it is. The scroll view `main` fills the window, and each heading and each text field in it is 2,000 points high. The client reports where the scroll view is as soon as a page is there, and after each step. When the user `follows_a_link`, `presentation_hint` says whether it is one for a push (1) or one in place (0). The user `goes_back` with the back button of the native stack, and the app `goes_through_the_history` by a number of entries. `expected` lists what happens in this order: the server gets a request, the page hears an event, or the client gets a message. Of the commits, only those are here that have `commands` for scrolling or for the focus. None of them is animated, and `id` names the element, or is `body` for the root. A command that comes before the navigation event is in the commit with `reset_document`. After the step, the page on the screen has `scrolled_to` this many points, or it is null if that depends on the height of the window, which is less than 2,000 points. Then the field with the focus is in sight. This field has the `focus`, and `:target` finds the element `target`, which is bold then. Null: none. `stack` has the address that each native page shows, from the bottom to the top. Each `html` is the same page for a browser, which cannot run the scenarios with a step of the `client`. `differs_in` names the browsers that do something else than the standard.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "navigation" / "within_a_page.json", doc)
    return doc


def generate_links_suite(out_dir: Path) -> dict[str, Any]:
    app, news = "https://app.example", "https://news.example/today"
    scenarios: list[dict[str, Any]] = []

    # What is on the page
    def link(name: str, address: str | None = None, **more: str) -> str:
        where = {} if address is None else {"destination": address}
        return tag("NavigationLink", {"id": name, **where, **more}, "A link")

    def browser_link(name: str, address: str, **more: str) -> str:
        return tag("Link", {"id": name, "destination": address, **more}, "A link")

    # What a step leads to, one after the other
    def client(event_kind: int, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": event_kind, **fields}}

    def shows(path: str, entry: int, hint: int = 0, source: str | None = None, kind: int = 0, is_restored: bool = False) -> dict[str, Any]:
        fields = {"kind": kind, "url": app + path, "entry_index": entry, "presentation_hint": hint}
        return client(2, **fields, is_restored=is_restored, source=source)

    def outside(url: str, has_tapped: bool = True) -> dict[str, Any]:
        return client(8, url=url, target=0, has_user_activation=has_tapped, window_name=None, window_features="")

    leaves, popstate, hashchange = ({"page_hears": event} for event in ("beforeunload", "popstate", "hashchange"))

    def opens(path: str, entry: int, hint: int = 0, source: str | None = None, method: str = "GET") -> list[dict[str, Any]]:
        return [leaves, {"server_gets": {"method": method, "url": app + path}}, shows(path, entry, hint, source)]

    # What somebody does
    def is_clicked(name: str, *expected: dict[str, Any], stopped: bool = False) -> dict[str, Any]:
        return {"id": name, "stopped": stopped, "expected": [{"page_hears": "click", "id": name}, *expected]}

    def taps(name: str, *expected: dict[str, Any], stopped: bool = False) -> dict[str, Any]:
        return {"user": "taps", **is_clicked(name, *expected, stopped=stopped)}

    def click(name: str, *expected: dict[str, Any]) -> dict[str, Any]:
        return {"script": "click", **is_clicked(name, *expected)}

    def push(path: str, entry: int, hint: int = 0, source: str | None = None) -> dict[str, Any]:
        return {"script": "history.pushState", "url": app + path, "expected": [shows(path, entry, hint, source, kind=1)]}

    def back(*expected: dict[str, Any]) -> dict[str, Any]:
        return {"user": "goes_back", "by": 1, "expected": list(expected)}

    def the_app_opens(path: str, entry: int, hint: int) -> dict[str, Any]:
        return {"app": "opens", "url": app + path, "presentation_hint": hint, "expected": opens(path, entry, hint)}

    def add(name: str, description: str, views: list[str], *steps: dict[str, Any]) -> None:
        vml = f"<vml><body>{tag('ScrollView', {}, ''.join(views))}</body></vml>"
        scenarios.append({"id": name, "description": description, "url": f"{app}/mail", "vml": vml, "steps": list(steps)})

    orders, profile = link("orders", "/orders"), link("profile", "/profile")
    first_again = [leaves, shows("/mail", 0, is_restored=True)]

    # Where a link leads
    add("a_navigation_link", "First the page hears the tap, as a `click`. Then the next page comes as a push, and the event names the link. A step back has no hint and names nothing.",
        [orders], taps("orders", *opens("/orders", 1, 1, "orders")), back(*first_again))  # fmt: skip
    add("a_link_in_place", "Some toolkits have only one element for links. The next page comes in the place of this one, without a transition.",
        [tag("HyperlinkButton", {"id": "orders", "NavigateUri": "/orders"}, "A link")],
        taps("orders", *opens("/orders", 1, 0, "orders")), back(*first_again))  # fmt: skip
    add("a_link_for_the_browser", "The browser of the system also opens the pages of the app's own sites.",
        [browser_link("help", "/help"), browser_link("news", news)], taps("help", outside(f"{app}/help")), taps("news", outside(news)))  # fmt: skip
    mail, phone = "mailto:help@app.example", "tel:+15551234567"
    add("a_navigation_link_to_another_website", "The system opens it, and also a mail and a phone number.",
        [link("news", news), link("write", mail), link("call", phone)],
        *(taps(name, outside(url)) for name, url in (("news", news), ("write", mail), ("call", phone))))  # fmt: skip
    add("the_address_of_the_page_itself", "As in a browser, the new page takes the place of the old one.",
        [link("again", "/mail")], taps("again", *opens("/mail", 0, 2, "again")))  # fmt: skip
    add("a_place_on_the_page", "The page is already there, so this is never a push.", [link("jump", "#prices"), tag("Text", {"id": "prices"}, "A heading")],
        taps("jump", shows("/mail#prices", 1, 0, "jump", kind=1), popstate, hashchange), taps("jump", shows("/mail#prices", 1, 0, "jump", kind=2), popstate),
        back(shows("/mail", 0, kind=3), popstate, hashchange))  # fmt: skip
    add("a_page_in_the_fragment", "Some routers write the address of a page like this. No element has this ID, so it is no place on the page.",
        [link("order", "#/orders/5")], taps("order", shows("/mail#/orders/5", 1, 1, "order", kind=1), popstate, hashchange))  # fmt: skip
    add("links_in_a_text", "The client finds out which of them the user has tapped.",
        [tag("Text", {"id": "terms"}, f"Please read {browser_link('rules', '/rules')} and {browser_link('privacy', '/privacy')}.")],
        taps("privacy", outside(f"{app}/privacy")), taps("rules", outside(f"{app}/rules")))  # fmt: skip
    add("the_first_attribute_that_is_not_blank", "It has the address. A link without an address leads nowhere.",
        [tag("Anchor", {"id": "help", "to": " ", "href": "/help"}, "A link"), browser_link("nothing", "")], taps("help", outside(f"{app}/help")), taps("nothing"))  # fmt: skip
    add("addresses_that_nobody_opens", "The console says why nothing happens. The page has heard the tap, so a script of it can still open something.",
        [link("empty", "javascript:void(0)"), browser_link("other app", "exampleapp://orders"),
         browser_link("disguised", "https://bank.example@evil.example/"), link("broken", "https://app example/")],
        *(taps(name, client(4)) for name in ("other app", "disguised", "broken", "empty")), push("/orders", 1, 1, "empty"))  # fmt: skip
    disabled = {"disabled": ""}
    add("a_disabled_link", "The page does not hear the tap either, and a script cannot click it.",
        [link("orders", "/orders", **disabled), browser_link("help", "/help", **disabled)],
        *({**action(name), "expected": []} for name in ("orders", "help") for action in (taps, click)))  # fmt: skip
    add("a_script_clicks_a_link", "That leads there, too. But it is no tap of the user, so the client opens no browser. After the user has typed something, it does.",
        [browser_link("help", "/help"), orders, tag("TextField", {"id": "search"})],
        click("help", outside(f"{app}/help", has_tapped=False)), {"user": "types", "id": "search", "text": "A", "expected": []},
        click("help", outside(f"{app}/help")), click("orders", *opens("/orders", 1, 1, "orders")))  # fmt: skip

    add("one_tap_for_one_website", "Opening the browser uses up the tap, as `window.open()` does in a browser. So a script cannot open it again and again.",
        [browser_link("help", "/help"), link("news", news), tag("TextField", {"id": "search"})],
        taps("help", outside(f"{app}/help")), click("news", outside(news, has_tapped=False)), {"user": "types", "id": "search", "text": "A", "expected": []},
        click("news", outside(news)), click("help", outside(f"{app}/help", has_tapped=False)))  # fmt: skip

    # A script stops the `click` and does it all by itself
    add("a_stopped_click", "The page hears the tap, and nothing else happens.", [orders, browser_link("help", "/help")], taps("orders", stopped=True), taps("help", stopped=True))
    where_it_was = {"script": "history.replaceState", "url": f"{app}/mail?at=300", "expected": [shows("/mail?at=300", 0, kind=2)]}
    add("a_router", "The routers of all frameworks work like this. First, this one notes in the old entry where the page was. Then it makes the entry to which the link leads, and that one is a push. Every other entry of a script is in place.",
        [orders], taps("orders", stopped=True), where_it_was, push("/orders", 1, 1, "orders"), push("/orders?page=2", 2),
        back(shows("/orders", 1, kind=3), popstate))  # fmt: skip
    add("a_router_that_loads_first", "What the next page needs can take long.",
        [orders], taps("orders", stopped=True), {"time_passes_ms": 20_000, "expected": []}, push("/orders", 1, 1, "orders"))  # fmt: skip
    add("a_router_that_leads_elsewhere", "The user has to log in first. The next new entry is the push, whatever its address is. What comes after that is in place.",
        [orders], taps("orders", stopped=True), push("/login", 1, 1, "orders"), push("/orders", 2))  # fmt: skip
    add("the_user_does_something_else", "The router still loads, and the user sorts the list. From then on, only the address of the link still counts.",
        [orders, tag("Button", {"id": "sort"}, "Sort")],
        taps("orders", stopped=True), taps("sort"), push("/mail?sorted", 1), push("/orders", 2, 1, "orders"))  # fmt: skip
    add("two_links_one_after_the_other", "Only the last one counts.", [orders, profile],
        taps("orders", stopped=True), taps("profile", stopped=True), push("/profile", 1, 1, "profile"), push("/orders", 2))  # fmt: skip
    add("back_before_the_router_is_ready", "The link was on the page that the user has left.", [orders, profile],
        taps("orders", *opens("/orders", 1, 1, "orders")), taps("profile", stopped=True), back(*first_again), push("/profile", 1))  # fmt: skip
    add("a_router_and_a_place_on_the_page", "This is never a push, whoever makes the entry.", [link("jump", "#prices"), tag("Text", {"id": "prices"}, "A heading")],
        taps("jump", stopped=True), push("/mail#prices", 1, 0, "jump"))  # fmt: skip
    add("a_script_opens_the_address", "Here, the next page comes from the server.", [orders],
        taps("orders", stopped=True), {"script": "location.assign", "url": f"{app}/orders", "expected": opens("/orders", 1, 1, "orders")})  # fmt: skip
    add("a_link_without_an_address", "Only a script of the page knows where it leads, and opens it when it hears the tap.",
        [tag("NavigationLink", {"id": "order", "value": "5"}, "A link")], taps("order"), push("/orders/5", 1, 1, "order"), push("/orders/6", 2), taps("order"))  # fmt: skip

    # What else leads to a new page
    form = tag("WebForm", {"id": "form", "action": "/search", "method": "post"}, tag("Button", {"id": "send", "type": "submit"}, "Send"))
    add("the_button_of_a_form", "The event names it, as it names a link.", [form], taps("send", *opens("/search", 1, 0, "send", method="POST")))
    add("the_app_asks_for_a_push", "For example after a tap on a notification. Without the hint, the page is in place.", [orders],
        the_app_opens("/orders", 1, 1), the_app_opens("/profile", 2, 0))  # fmt: skip

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What a tap on a link does, also if a script of the page stops the `click` and opens the next page itself (SPEC.md Section 9.1).",
        "elements_description": "What the client has told the engine about its elements. `HyperlinkButton` stands for a toolkit with only one element for links, `Anchor` for one with two names for an address, and the others are of SwiftUI.",
        "elements": [
            {"tag_name": "NavigationLink", "link_attributes": ["destination"], "link_opens": 1},
            {"tag_name": "Link", "link_attributes": ["destination"], "link_opens": 2},
            {"tag_name": "Anchor", "link_attributes": ["to", "href"], "link_opens": 2},
            {"tag_name": "HyperlinkButton", "link_attributes": ["NavigateUri"], "link_opens": 0},
            {"tag_name": "WebForm", "form_role": 1},
            {"tag_name": "Button", "form_role": 3},
            {"tag_name": "TextField", "form_role": 2, "control_state_schema": 1},
        ],
        "scenarios_description": "Each one is about one tab, which opens `url`. The server answers every request with `vml`. The user `taps` the element `id`: the client sends `activate` for it. `stopped` says that a script of the page calls `preventDefault()` during the `click`. A script can also `click` an element. `expected` lists what happens after each step, one after the other. `page_hears` names the element that is clicked. `source` in CRANE_EVENT_NAVIGATION is the `id` of the element that `source_node_id` names, or null.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "navigation" / "links.json", doc)
    return doc


class Way(NamedTuple):
    """How a page begins to load: from which page of the app, with what, and as which entry of the history"""

    id: str
    text: str
    action: dict[str, Any]
    begun_by: str  # "user", "script" or "client"
    path: str
    hint: int = 0
    source: str | None = None
    method: str = "GET"
    entry: int | None = None  # Only for a step and a reload
    comes_at: int = 3


def generate_loading_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example"
    scenarios: list[dict[str, Any]] = []

    def link(name: str, address: str) -> str:
        return tag("HyperlinkButton", {"id": name, "NavigateUri": address}, "A link")

    def form(action: str, button: str, **more: str) -> str:
        field = tag("TextField", {"id": f"{button} what", "name": "what", "value": "tea"})
        return tag("WebForm", {"id": f"{button} form", "action": action, **more}, field + tag("Button", {"id": button, "type": "submit"}, "Go"))

    views = [
        tag("NavigationLink", {"id": "report", "destination": "/report"}, "A link"),
        link("prices", "/prices"), link("this page", "/news"), link("place", "#there"),
        link("news site", "https://news.example/today"), link("mail", "mailto:help@app.example"),
        form("/search", "search"), form("/orders", "order", method="post"), form("/print", "print", target="_blank"),
        tag("Button", {"id": "button"}, "A button"), tag("Text", {"id": "there"}, "A heading"),
    ]  # fmt: skip
    vml = f"<vml><body>{tag('VStack', {}, ''.join(views))}</body></vml>"

    # What happens, one after the other
    def client(event_kind: int, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": event_kind, **fields}}

    def loads(path: str, hint: int = 0, source: str | None = None, entry: int | None = None) -> dict[str, Any]:
        return client(19, url=app + path, entry_index=entry, presentation_hint=hint, source=source)

    def ends(reason: int) -> dict[str, Any]:
        return client(20, reason=reason)

    def shows(path: str, entry: int, hint: int = 0, source: str | None = None, kind: int = 0, is_restored: bool = False) -> dict[str, Any]:
        place = {"kind": kind, "url": app + path, "entry_index": entry}
        return client(2, **place, presentation_hint=hint, is_restored=is_restored, source=source)

    def server_gets(path: str, method: str = "GET") -> dict[str, Any]:
        return {"server_gets": {"method": method, "url": app + path}}

    def outside(url: str, target: int = 0, has_tapped: bool = True) -> dict[str, Any]:
        return client(8, url=url, target=target, has_user_activation=has_tapped, window_name=None, window_features="")

    leaves = {"page_hears": "beforeunload"}
    stays = shows("/news", 2, kind=3)

    # What somebody does
    def step(action: dict[str, Any], *expected: dict[str, Any]) -> dict[str, Any]:
        return {**action, "expected": list(expected)}

    def answers(path: str, *expected: dict[str, Any], status: int | None = None, body: str = "", **headers: str) -> dict[str, Any]:
        """Without a status, the server sends the page."""
        names = {name.replace("_", "-"): value for name, value in headers.items()}
        answer = {} if status is None else {"answer": {"status": status, "headers": names, "body": body}}
        return step({"server": "answers", "url": app + path, **answer}, *expected)

    def add(name: str, description: str, *steps: dict[str, Any], starts_empty: bool = False) -> None:
        scenarios.append({"id": name, "description": description, "starts_empty": starts_empty, "steps": list(steps)})

    taps, script = (lambda name: {"user": "taps", "id": name}), (lambda name, **more: {"script": name, **more})

    # Every scenario begins like this. "Back" leads to an entry that a script has made. The engine does not have its page any more, so
    # it has to ask the server.
    tab = "/start?tab=2"
    first_steps = [
        step({"app": "opens", "url": f"{app}/start", "presentation_hint": 0}, loads("/start"), server_gets("/start")),
        answers("/start", shows("/start", 0)),
        step(script("history.pushState", url=app + tab), shows(tab, 1, kind=1)),
        step({"app": "opens", "url": f"{app}/news", "presentation_hint": 0}, leaves, loads("/news"), server_gets("/news")),
        answers("/news", shows("/news", 2)),
        step({"client": "says_that_memory_is_critical"}),
    ]

    a_link = Way("a_link", "The user taps a link.", taps("prices"), "user", "/prices", source="prices")
    ways = [
        a_link,
        Way("a_link_for_a_push", "The user taps a link for a push.", taps("report"), "user", "/report", 1, "report"),
        Way("a_link_to_this_page", "The user taps a link to the page itself.", taps("this page"), "user", "/news", 2, "this page", comes_at=2),
        Way("a_form", "The user sends a form.", taps("search"), "user", "/search?what=tea", source="search"),
        Way("a_form_with_post", "The user sends a form with `post`.", taps("order"), "user", "/orders", source="order", method="POST"),
        Way("a_script_opens_an_address", "A script opens an address.", script("location.assign", url=f"{app}/login"), "script", "/login"),
        Way("a_script_replaces_the_page", "A script opens an address in place of the page.",
            script("location.replace", url=f"{app}/login"), "script", "/login", 2, comes_at=2),
        Way("a_script_reloads", "A script loads the page again.", script("location.reload"), "script", "/news", entry=2, comes_at=2),
        Way("a_script_goes_back", "A script goes back.", script("history.go", by=-1), "script", tab, entry=1, comes_at=1),
        Way("a_script_clicks_a_link", "A script clicks a link for a push.", script("click", id="report"), "script", "/report", 1, "report"),
        Way("a_script_sends_a_form", "A script sends a form.", script("submit", id="order form"), "script", "/orders", method="POST"),
        Way("the_app_opens_an_address", "The app opens an address.", {"app": "opens", "url": f"{app}/help", "presentation_hint": 0}, "client", "/help"),
        Way("the_app_opens_a_push", "The app opens an address as a push, for example after a tap on a notification.",
            {"app": "opens", "url": f"{app}/help", "presentation_hint": 1}, "client", "/help", 1),
        Way("the_app_opens_a_sheet", "The app opens an address in a sheet.", {"app": "opens", "url": f"{app}/help", "presentation_hint": 3}, "client", "/help", 3),
        Way("the_user_reloads", "The user loads the page again.", {"user": "reloads"}, "client", "/news", entry=2, comes_at=2),
        Way("the_user_goes_back", "The user goes back.", {"user": "goes_back", "by": 1}, "client", tab, entry=1, comes_at=1),
    ]  # fmt: skip
    by_id = {way.id: way for way in ways}

    def is_step(way: Way) -> bool:
        return way.entry == 1

    def begins(way: Way) -> list[dict[str, Any]]:
        return [loads(way.path, way.hint, way.source, way.entry), server_gets(way.path, way.method)]

    def comes(way: Way) -> dict[str, Any]:
        return shows(way.path, way.comes_at, way.hint, way.source)

    def ends_by(way: Way, reason: int, newer: Way | None = None) -> list[dict[str, Any]]:
        """The client can have gone back already. So it hears which page stays, unless another step or a failure tells it."""
        stays_too = is_step(way) and reason != 4 and not (newer and is_step(newer))
        return [*([stays] if stays_too else []), ends(reason)]

    # The page comes, or it does not
    for way in ways:
        add(way.id, f"{way.text} The client hears of it before the server does.", step(way.action, leaves, *begins(way)), answers(way.path, comes(way)))
        add(f"{way.id}_for_nothing", f"{way.text} The server answers with `204`, so the page stays.",
            step(way.action, leaves, *begins(way)), answers(way.path, *ends_by(way, 2), status=204))  # fmt: skip
        failure = client(5, url=app + way.path, status_code=500, is_offline=False)
        add(f"{way.id}_with_a_failure", f"{way.text} The server has an error. The client first hears which one.",
            step(way.action, leaves, *begins(way)), answers(way.path, failure, *ends_by(way, 4), status=500, Content_Type="text/html"))  # fmt: skip
        add(f"{way.id}_and_the_user_stops_it", f"{way.text} That takes too long, and the client calls `stop`. The answer of the server changes nothing any more.",
            step(way.action, leaves, *begins(way)), step({"client": "stops"}, *ends_by(way, 1)), answers(way.path))  # fmt: skip
        can_stop = way.begun_by != "client"
        why = "That ends it, too." if can_stop else "But that is the wish of the user, and a script does not end it by itself."
        add(f"{way.id}_and_a_script_stops_it", f"{way.text} Then a script calls `window.stop()`. {why}",
            step(way.action, leaves, *begins(way)), step(script("window.stop"), *(ends_by(way, 1) if can_stop else [])),
            answers(way.path, *([] if can_stop else [comes(way)])))  # fmt: skip
    for way in (a_link, by_id["the_user_goes_back"]):
        file = {"url": app + way.path, "name": "report.pdf", "type": "application/pdf", "size": None, "is_attachment": False}
        add(f"{way.id}_to_a_file", f"{way.text} The server sends a file. The client first hears of the file.", step(way.action, leaves, *begins(way)),
            answers(way.path, client(17, **file, has_user_activation=True), *ends_by(way, 3), status=200, body="%PDF-1.7",
                    Content_Type="application/pdf", Content_Disposition="inline; filename=report.pdf"))  # fmt: skip
        news = "https://news.example/today"
        add(f"{way.id}_out_of_the_app", f"{way.text} The server leads to another website, and that one opens in the browser.",
            step(way.action, leaves, *begins(way)), answers(way.path, outside(news, has_tapped=way is a_link), *ends_by(way, 5), status=302, Location=news))  # fmt: skip
        add(f"{way.id}_to_the_login", f"{way.text} The server leads to another page. That is still the same loading, but the page comes with another address.",
            step(way.action, leaves, *begins(way)), answers(way.path, server_gets("/login"), status=302, Location=f"{app}/login"),
            answers("/login", shows("/login", way.comes_at, way.hint, way.source)))  # fmt: skip
    login = by_id["a_script_opens_an_address"]
    failure = client(5, url=app + login.path, status_code=500, is_offline=False)
    for name, who, text, has_tapped in (
        ("a_retry_of_the_user", "user", "The user presses \"Retry\" (`retry(tabID, true)`). That counts like a tap on the page, so the website opens.", True),
        ("a_retry_without_the_user", "app", "The client tries it again by itself (`retry(tabID, false)`), for example because the network is back. Nobody has tapped, so the website does not open.", False),
    ):
        add(f"{name}_out_of_the_app", f"A script opens an address, and the server has an error. Later, it leads to another website. {text}",
            step(login.action, leaves, *begins(login)), answers(login.path, failure, *ends_by(login, 4), status=500, Content_Type="text/html"),
            step({who: "retries"}, leaves, *begins(login)), answers(login.path, outside(news, has_tapped=has_tapped), *ends_by(login, 5), status=302, Location=news))  # fmt: skip

    # Something newer takes its place
    typical = [by_id[name] for name in ("a_link_for_a_push", "a_script_opens_an_address", "the_app_opens_an_address", "the_user_goes_back")]
    pairs = [(a_link, newer) for newer in ways if newer is not a_link] + [(older, newer) for older in ways if older is not a_link for newer in typical if newer is not older]
    for older, newer in pairs:
        if older.path == newer.path or (is_step(older) and is_step(newer)):
            continue
        name = f"{older.id}__{newer.id}"
        if older.begun_by == "client" and newer.begun_by == "script":
            add(name, f"{older.text} Then a timer of the page fires. {newer.text} But a script does not end by itself what the client has begun.",
                step(older.action, leaves, *begins(older)), step(newer.action, client(4)), answers(older.path, comes(older)))  # fmt: skip
        else:
            add(name, f"{older.text} Before the page is there, something newer takes its place. {newer.text}",
                step(older.action, leaves, *begins(older)), step(newer.action, leaves, *ends_by(older, 0, newer), *begins(newer)),
                answers(newer.path, comes(newer)), answers(older.path))  # fmt: skip

    link_begins = step(a_link.action, leaves, *begins(a_link))

    def link_comes(entry: int) -> dict[str, Any]:
        return answers("/prices", shows("/prices", entry, 0, "prices"))

    # What does not lead to another page
    for name, text, action, event, entry in (
        ("a_script_changes_the_history", "A script calls `pushState`", script("history.pushState", url=f"{app}/news?page=2"), shows("/news?page=2", 3, kind=1), 4),
        ("a_script_changes_the_address", "A script calls `replaceState`", script("history.replaceState", url=f"{app}/news?page=2"), shows("/news?page=2", 2, kind=2), 3),
        ("a_place_on_the_page", "The user taps a link to a place on the page", taps("place"), shows("/news#there", 3, 0, "place", kind=1), 4),
        ("a_script_goes_to_a_place", "A script sets `location.hash`", script("location.hash", value="there"), shows("/news#there", 3, kind=1), 4),
        ("a_new_window", "The user sends a form that opens another window", taps("print"), outside(f"{app}/print?what=tea", target=1), 3),
    ):
        add(f"a_link__{name}", f"The user taps a link. {text}. Nothing of that ends what the tab loads.", link_begins, step(action, event), link_comes(entry))
    push = step(script("history.pushState", url=f"{app}/news?page=2"), shows("/news?page=2", 3, kind=1))
    again = shows("/news", 2, kind=3)
    add("a_script_steps_within_the_page", "A step of a script between two entries of the page does not end it.",
        push, link_begins, step(script("history.go", by=-1), again), link_comes(3))  # fmt: skip
    add("the_user_steps_within_the_page", "But a step of the user does.",
        push, link_begins, step({"user": "goes_back", "by": 1}, ends(0), again), answers("/prices"))  # fmt: skip
    for name, address in (("news site", "https://news.example/today"), ("mail", "mailto:help@app.example")):
        add(f"a_link__the_{name.replace(' ', '_')}", "A link that leads out of the app takes its place, too, as in most browsers.",
            link_begins, step(taps(name), ends(0), outside(address)), answers("/prices"))  # fmt: skip
    add("back_to_a_page_that_is_still_there", "The engine has kept the page, so nothing has to load, and there is only the end of what has loaded before.",
        link_begins, link_comes(3), step(taps("report"), leaves, *begins(by_id["a_link_for_a_push"])),
        step({"user": "goes_back", "by": 1}, leaves, ends(0), shows("/news", 2, is_restored=True)), answers("/report"))  # fmt: skip

    # Scripts, and what the user does in between
    add("a_script_stops_a_reload_after_a_tap", "The user loads the page again, and then types something. From now on, a script can end that.",
        step({"user": "reloads"}, leaves, *begins(by_id["the_user_reloads"])), step({"user": "types"}), step(script("window.stop"), ends(1)), answers("/news"))  # fmt: skip
    planned = [script("location.assign", url=f"{app}/login"), script("submit", id="order form"), script("window.stop")]
    add("a_script_plans_something_and_stops_it", "A script opens an address, sends a form and then calls `window.stop()`. So nothing of that happens.",
        step({**taps("button"), "calls": planned}))  # fmt: skip
    add("a_script_plans_a_step_and_stops_it", "A step through the history has begun already.",
        step({**taps("button"), "calls": [script("history.go", by=-1), script("window.stop")]}, leaves, *begins(by_id["a_script_goes_back"])),
        answers(tab, shows(tab, 1)))  # fmt: skip
    add("a_reload_and_a_new_entry", "While the page loads again, a script gives it another entry. The page comes there.",
        step({"user": "reloads"}, leaves, *begins(by_id["the_user_reloads"])), push, answers("/news", shows("/news", 3)))  # fmt: skip
    add("stop_without_a_reason", "The tab loads nothing, so there is nothing to stop.", step({"client": "stops"}), step(script("window.stop")))

    # The user is asked first whether to leave the page
    can_ask = [step({"user": "types"}), step(script("addEventListener", listener="cancels"), client(15, entry_index=2))]
    asks = [leaves, client(3, kind=3, origin=app, message="", default_text="")]
    nobody_asks = client(15, entry_index=-1)

    def says(is_yes: bool, *expected: dict[str, Any]) -> dict[str, Any]:
        return step({"user": "answers", "accepted": is_yes}, *expected)

    add("a_question", "The page first has to agree. So nothing loads until the user has said yes.",
        *can_ask, step(a_link.action, *asks), says(True, *begins(a_link)), answers("/prices", shows("/prices", 3, 0, "prices"), nobody_asks))  # fmt: skip
    add("a_question_and_a_no", "Nothing has begun to load, so nothing ends either.", *can_ask, step(a_link.action, *asks), says(False))
    for older in (a_link, by_id["a_form_with_post"], by_id["the_user_goes_back"]):
        text = f"{older.text} While the page loads, the user types something and taps another link. Now the user is asked."
        first = [step(older.action, leaves, *begins(older)), *can_ask, step(taps("this page"), *asks)]
        newer = by_id["a_link_to_this_page"]
        add(f"{older.id}__a_question_and_a_yes", f"{text} Only after the yes, the newer page takes the place of the older one.",
            *first, says(True, *ends_by(older, 0, newer), *begins(newer)), answers("/news", comes(newer), nobody_asks), answers(older.path))  # fmt: skip
        add(f"{older.id}__a_question_and_a_no", f"{text} After the no, the older page comes, because this one had agreed to be left for it.",
            *first, says(False), answers(older.path, comes(older), nobody_asks))  # fmt: skip
        add(f"{older.id}__a_question_that_takes_long", f"{text} The server answers before the user does. The page waits, and comes after the no.",
            *first, answers(older.path), says(False, comes(older), nobody_asks))  # fmt: skip
        add(f"{older.id}__a_yes_that_takes_long", f"{text} The server answers before the user does. The page waits, and is dropped after the yes.",
            *first, answers(older.path), says(True, *ends_by(older, 0, newer), *begins(newer)), answers("/news", comes(newer), nobody_asks))  # fmt: skip

    # A tab without a page
    opens = {"app": "opens", "url": f"{app}/start", "presentation_hint": 0}
    first = [loads("/start"), server_gets("/start")]
    broken = client(5, url=f"{app}/start", status_code=500, is_offline=False)
    add("the_first_page_and_stop", "The user stops the first page of the tab. A retry asks for it again.",
        step(opens, *first), step({"client": "stops"}, ends(1)), answers("/start"), step({"user": "retries"}, *first), answers("/start", shows("/start", 0)),
        starts_empty=True)  # fmt: skip
    add("the_first_page_and_a_failure", "The same after a failure.",
        step(opens, *first), answers("/start", broken, ends(4), status=500, Content_Type="text/html"), step({"user": "retries"}, *first),
        answers("/start", shows("/start", 0)), starts_empty=True)  # fmt: skip

    # What a browser shows in the end. `first` begins to load, and `then` comes before the server has answered.
    browser_cases: list[dict[str, Any]] = []

    def in_a_browser(name: str, first: dict[str, Any], then: dict[str, Any], shows: str, before: dict[str, Any] | None = None, **differs_in: str) -> None:
        browser_cases.append({"id": name, "before": before, "first": first, "then": then, "shows": shows, "differs_in": differs_in})

    slow, fast = "/slow", "/fast"
    clicks, runs, does = (lambda name: {"user": "taps", "id": name}), (lambda code: {"script": code}), (lambda what: {"browser": what})
    a_tap = clicks("slow")
    it_ends = "This one ends what loads."
    push_state = runs("history.pushState(null, '', '/pushed')")
    for name, then, end, differs_in in (
        ("another_link", clicks("fast"), fast, {}),
        ("a_link_without_an_answer", clicks("nothing"), "/start", {}),
        ("a_link_to_a_file", clicks("file"), "/start", {}),
        ("a_script", runs("location.assign('/fast')"), fast, {}),
        ("a_script_that_reloads", runs("location.reload()"), "/start", {}),
        ("window_stop", runs("window.stop()"), "/start", {}),
        ("a_place", clicks("place"), slow, {"WebKit": it_ends}),
        ("location_hash", runs("location.hash = 'there'"), slow, {"WebKit": it_ends}),
        ("push_state", push_state, slow, {}),
        ("replace_state", runs("history.replaceState(null, '', '/replaced')"), slow, {}),
        ("a_new_window", clicks("window"), slow, {}),
        ("another_app", clicks("other app"), "/start", {"Firefox": "This one goes on."}),
    ):
        in_a_browser(f"a_link__{name}", a_tap, then, end, **differs_in)
    in_a_browser("a_link__a_step_of_a_script_within_the_page", a_tap, runs("history.back()"), slow, before=push_state, Chrome=it_ends)
    in_a_browser("a_link__a_step_of_the_user_within_the_page", a_tap, does("goes_back"), "/start", before=push_state, WebKit="This one goes on.")
    in_a_browser("a_form__another_link", clicks("send"), clicks("fast"), fast)
    in_a_browser("two_addresses_of_scripts", runs("location.assign('/slow')"), runs("location.assign('/fast')"), fast)
    loads_it = "This one loads the page all the same."
    in_a_browser("a_script_stops_what_it_has_planned", runs("location.assign('/slow'); window.stop()"), runs("0"), "/start", WebKit=loads_it)
    in_a_browser("a_script_stops_a_form_that_it_has_sent", runs("document.getElementById('form').submit(); window.stop()"), runs("0"), "/start", WebKit=loads_it)
    script_wins = "The script wins."
    for name, then in (("a_script", runs("location.assign('/fast')")), ("window_stop", runs("window.stop()")), ("a_script_that_reloads", runs("location.reload()"))):
        in_a_browser(f"an_address_of_the_user__{name}", does("opens"), then, slow, Firefox=script_wins, WebKit=script_wins)
    in_a_browser("an_address_of_the_user__a_link", does("opens"), clicks("fast"), fast)
    in_a_browser("an_address_of_the_user__push_state", does("opens"), push_state, slow)

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What a client hears while a tab loads a page: `CRANE_EVENT_NAVIGATION_STARTED`, and then a page or `CRANE_EVENT_NAVIGATION_ABORTED` (SPEC.md Sections 3.1 and 4.2).",
        "elements_description": "What the client has told the engine about its elements. `HyperlinkButton` is a link in place, and `NavigationLink` one for a push.",
        "elements": [
            {"tag_name": "NavigationLink", "link_attributes": ["destination"], "link_opens": 1},
            {"tag_name": "HyperlinkButton", "link_attributes": ["NavigateUri"], "link_opens": 0},
            {"tag_name": "WebForm", "form_role": 1},
            {"tag_name": "Button", "form_role": 3},
            {"tag_name": "TextField", "form_role": 2, "control_state_schema": 1},
        ],
        "vml_description": "The page that the server sends for every address",
        "vml": vml,
        "first_steps_description": "What happens before the steps of each scenario, unless `starts_empty` is true. After that, the user is on the last of three entries. The one before it is of another page. The engine does not have that page any more, so it has to ask the server.",
        "first_steps": first_steps,
        "scenarios_description": "The server only answers when a step says so, with `answer` or with the page. Until then, everybody can do something else. `expected` lists what happens after each step, one after the other. `stops` is `crane_mock_host_stop`. `calls` is what a script of the page does during the `click`. In CRANE_EVENT_NAVIGATION_STARTED, `entry_index` stands for the entry with this `entry_key`, or is null for a new page, and `source` is the `id` of the element that `source_node_id` names, or null.",
        "scenarios": scenarios,
        "browser_cases_description": "What a browser shows in the end. `before` comes first, if it is there. Then `first` begins to load a page, and `then` comes before the server has answered. `browser` is something that the user does in the window of the browser: `opens` the address `/slow`, or `goes_back`. `differs_in` names the browsers that do something else. crane-mock does the same as most of them. Only what the client has begun is safe from a script, as in Chrome and in the real Crane.",
        "browser_cases": browser_cases,
    }
    write_json(out_dir / "navigation" / "loading.json", doc)
    return doc


def generate_taps_suite(out_dir: Path) -> dict[str, Any]:
    app, news = "https://app.example", "https://news.example/today"
    scenarios: list[dict[str, Any]] = []

    views = [
        tag("NavigationLink", {"id": "orders", "destination": "/orders"}, "A link"),
        tag("HyperlinkButton", {"id": "help", "NavigateUri": "/help"}, "A link in place"),
        tag("HyperlinkButton", {"id": "jump", "NavigateUri": "#there"}, "A link in place"),
        tag("Link", {"id": "news", "destination": news}, "A link"),
        tag("NavigationLink", {"id": "order", "value": "5"}, "A link"),
        tag("Link", {"id": "other app", "destination": "exampleapp://orders"}, "A link"),
        tag("NavigationLink", {"id": "old orders", "destination": "/orders", "disabled": ""}, "A link"),
        tag("WebForm", {"id": "form", "action": "/search", "method": "post"}, tag("Button", {"id": "search", "type": "submit"}, "Go")),
        tag("Button", {"id": "menu"}, "A button"), tag("Text", {"id": "there"}, "A heading"),
    ]  # fmt: skip
    vml = f"<vml><body>{tag('VStack', {}, ''.join(views))}</body></vml>"

    # What happens, one after the other
    def client(event_kind: int, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": event_kind, **fields}}

    def shows(path: str, entry: int, hint: int = 0, source: str | None = None, kind: int = 0) -> dict[str, Any]:
        place = {"kind": kind, "url": app + path, "entry_index": entry}
        return client(2, **place, presentation_hint=hint, is_restored=False, source=source)

    def asks_server(path: str, hint: int = 0, source: str | None = None, method: str = "GET") -> list[dict[str, Any]]:
        begins = client(19, url=app + path, entry_index=None, presentation_hint=hint, source=source)
        return [begins, {"server_gets": {"method": method, "url": app + path}}]

    def is_over(name: str) -> dict[str, Any]:
        return client(22, id=name)

    def dialog(kind: int, message: str = "") -> dict[str, Any]:
        return client(3, kind=kind, origin=app, message=message, default_text="")

    leaves, popstate, hashchange = ({"page_hears": event} for event in ("beforeunload", "popstate", "hashchange"))
    changes, asks_user, asks_to_leave = client(1, changes="there"), dialog(1, "Really?"), dialog(3)

    # What somebody does
    def step(action: dict[str, Any], *expected: dict[str, Any]) -> dict[str, Any]:
        return {**action, "expected": list(expected)}

    def taps(name: str, *expected: dict[str, Any], stopped: bool = False, calls: tuple[dict[str, Any], ...] = ()) -> dict[str, Any]:
        action = {"user": "taps", "id": name, "stopped": stopped, **({"calls": list(calls)} if calls else {})}
        return step(action, {"page_hears": "click", "id": name}, *expected)

    def server(path: str, *expected: dict[str, Any], status: int | None = None) -> dict[str, Any]:
        """Without a status, the server sends the page."""
        answer = {} if status is None else {"answer": {"status": status, "headers": {}, "body": ""}}
        return step({"server": "answers", "url": app + path, **answer}, *expected)

    def script(name: str, /, **more: str) -> dict[str, Any]:
        return {"script": name, **more}

    def add(name: str, description: str, *steps: dict[str, Any]) -> None:
        scenarios.append({"id": name, "description": description, "steps": list(steps)})

    change, confirm = script("setAttribute", id="there", name="title", value="New"), script("confirm")
    assign, push = script("location.assign", url=f"{app}/orders"), script("history.pushState", url=f"{app}/orders")

    # What a tap leads to
    add("another_page", "The server needs its time, and the click is over long before the page comes. But the client has heard which link leads there.",
        taps("orders", leaves, *asks_server("/orders", 1, "orders"), is_over("orders")), server("/orders", shows("/orders", 1, 1, "orders")))  # fmt: skip
    add("no_page", "The server answers with `204`.",
        taps("orders", leaves, *asks_server("/orders", 1, "orders"), is_over("orders")), server("/orders", client(20, reason=2), status=204))  # fmt: skip
    add("a_form", "The same with the button of a form.",
        taps("search", leaves, *asks_server("/search", 0, "search", "POST"), is_over("search")), server("/search", shows("/search", 1, 0, "search")))  # fmt: skip
    add("a_place_on_the_page", "The page is already there, so this is all over at once.", taps("jump", shows("/mail#there", 1, 0, "jump", kind=1), popstate, hashchange, is_over("jump")))
    outside = client(8, url=news, target=0, has_user_activation=True, window_name=None, window_features="")
    add("another_website", "The browser opens, and the page stays.", taps("news", outside, is_over("news")))

    # What leads nowhere
    add("a_link_without_an_address", "Only a script could know where it leads.", taps("order", is_over("order")))
    add("an_address_that_nobody_opens", "The console says why.", taps("other app", client(4), is_over("other app")))
    add("a_disabled_link", "The page does not even hear the tap.", step({"user": "taps", "id": "old orders", "stopped": False}, is_over("old orders")))
    add("an_element_that_is_gone", "The user taps it before the client has heard that a script has taken it away.",
        step(script("remove", id="orders")), step({"user": "taps", "id": "orders", "stopped": False}, is_over("orders")))  # fmt: skip
    add("a_button", "Nobody listens to it.", taps("menu", is_over("menu")))
    add("a_stopped_click", "A script does something else instead. That comes first.", taps("orders", changes, is_over("orders"), stopped=True, calls=(change,)))

    # What a script does during the click
    add("a_router", "A script makes the entry by itself.", taps("orders", shows("/orders", 1, 1, "orders", kind=1), is_over("orders"), stopped=True, calls=(push,)))
    add("a_router_that_loads_first", "It only makes the entry when it has everything for the next page. The click is over, so a client needs another sign that this takes a while, such as one of the page itself.",
        taps("orders", is_over("orders"), stopped=True), step(push, shows("/orders", 1, 1, "orders", kind=1)))  # fmt: skip
    add("a_script_opens_a_page", "The next page belongs to no link.",
        taps("menu", changes, leaves, *asks_server("/orders"), is_over("menu"), calls=(assign, change)), server("/orders", shows("/orders", 1)))  # fmt: skip
    add("a_script_clicks_a_link", "That belongs to the tap of the user. If a script does it alone, nobody waits for the end of the click.",
        taps("menu", {"page_hears": "click", "id": "news"}, outside, is_over("menu"), calls=(script("click", id="news"),)),
        step({**script("click", id="news"), "stopped": False}, {"page_hears": "click", "id": "news"}, client(8, url=news, target=0, has_user_activation=False, window_name=None, window_features="")))  # fmt: skip
    add("a_window_that_closes", "Nothing comes after the end of the tab.", taps("menu", leaves, client(16), calls=(script("window.close"),)))

    # A dialog
    accepts, refuses = ({"user": "answers", "accepted": is_accepted} for is_accepted in (True, False))
    add("a_dialog", "The script waits for the answer, and then it goes on. That is still the same click.",
        taps("menu", asks_user, calls=(confirm,)),
        step({**accepts, "calls": [assign, change]}, changes, leaves, *asks_server("/orders"), is_over("menu")), server("/orders", shows("/orders", 1)))  # fmt: skip
    add("two_dialogs", "The script asks once more.", taps("menu", asks_user, calls=(confirm,)), step({**accepts, "calls": [confirm]}, asks_user), step(refuses, is_over("menu")))
    add("another_page_during_the_dialog", "For example, the user has opened a deep link. Nobody waits for the answer any more, so the click is over, too.",
        taps("menu", asks_user, calls=(confirm,)), step({"app": "opens", "url": f"{app}/orders", "presentation_hint": 0}, leaves, *asks_server("/orders")),
        server("/orders", client(11, kind=0), shows("/orders", 1), is_over("menu")))  # fmt: skip
    add("a_page_that_can_ask", "This question comes from the engine and not from a script. The click is over, whatever the user says.",
        step({**script("addEventListener"), "listener": "cancels", "answers_after_ms": 0}), step({"user": "types"}, client(15, entry_index=0)),
        taps("help", leaves, asks_to_leave, is_over("help")), step(refuses), taps("help", leaves, asks_to_leave, is_over("help")),
        step(accepts, *asks_server("/help", 0, "help")), server("/help", shows("/help", 1, 0, "help"), client(15, entry_index=-1)))  # fmt: skip

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "When a click is over: `CRANE_EVENT_ACTIVATED` after each `activate` of the client, whatever has come of it (SPEC.md Section 4.2).",
        "elements_description": "What the client has told the engine about its elements. `HyperlinkButton` is a link in place, `NavigationLink` one for a push, and `Link` one for the browser.",
        "elements": [
            {"tag_name": "NavigationLink", "link_attributes": ["destination"], "link_opens": 1},
            {"tag_name": "Link", "link_attributes": ["destination"], "link_opens": 2},
            {"tag_name": "HyperlinkButton", "link_attributes": ["NavigateUri"], "link_opens": 0},
            {"tag_name": "WebForm", "form_role": 1},
            {"tag_name": "Button", "form_role": 3},
        ],
        "url": f"{app}/mail",
        "vml_description": "The page that the server sends for every address",
        "vml": vml,
        "scenarios_description": "Each one is about one tab, which shows `url`. A script can close it. `expected` lists what happens after each step, one after the other, as in `links.json` and `loading.json`. In CRANE_EVENT_ACTIVATED (`event_kind` 22), `id` is that of the element that `node_id` names. The server only answers when a step says so, with `answer` or with the page. `stopped` says that a script of the page calls `preventDefault()` during the `click`, and `calls` is what it does then. With `confirm`, it opens a dialog and waits. When the user `answers`, `calls` is what the script does after that. An address that it opens only loads when the script is done. With `remove`, it takes an element out of the page, and with `setAttribute`, it changes something that the user can see. The client gets that as a commit, and `changes` names the element.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "navigation" / "taps.json", doc)
    return doc


def generate_view_transitions_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example"
    scenarios: list[dict[str, Any]] = []

    views = [
        tag("NavigationLink", {"id": "order", "destination": "/orders/5"}, "A link"),
        tag("HyperlinkButton", {"id": "next", "NavigateUri": "/orders/43"}, "A link in place"),
        tag("HyperlinkButton", {"id": "page of a router", "NavigateUri": "#/orders/7"}, "A link in place"),
        tag("WebForm", {"id": "form", "action": "/search", "method": "post"}),
        tag("Button", {"id": "button"}, "A button"), tag("TextField", {"id": "note"}), tag("Text", {"id": "status"}, "A heading"),
    ]  # fmt: skip
    vml = f"<vml><body>{tag('VStack', {}, ''.join(views))}</body></vml>"
    a_push, a_sheet, a_cover, to_root = 1, 3, 4, 5

    # What a step leads to, one after the other
    def shows(path: str, entry: int, hint: int = 0, source: str | None = None, kind: int = 1, is_restored: bool = False) -> dict[str, Any]:
        place = {"kind": kind, "url": app + path, "entry_index": entry}
        return {"client_gets": {"event_kind": 2, **place, "presentation_hint": hint, "is_restored": is_restored, "source": source}}

    def loads(path: str, entry: int, hint: int = 0, source: str | None = None, method: str = "GET") -> list[dict[str, Any]]:
        asks = [{"page_hears": "beforeunload"}, {"server_gets": {"method": method, "url": app + path}}]
        return [*asks, shows(path, entry, hint, source, kind=0)]

    # What somebody does
    def begins(name: str, *types: str) -> dict[str, Any]:
        """`document.startViewTransition()` has called `update`."""
        return {"script": "document.startViewTransition", "transition": name, "types": list(types), "expected": []}

    def sets_types(name: str, *types: str) -> dict[str, Any]:
        return {"script": "transition.types", "transition": name, "types": list(types), "expected": []}

    def ends(name: str, *expected: dict[str, Any]) -> dict[str, Any]:
        """The promise of `update` has settled."""
        return {"script": "transition.updateCallbackDone", "transition": name, "expected": list(expected)}

    def push(path: str, entry: int, hint: int = 0, source: str | None = None) -> dict[str, Any]:
        return {"script": "history.pushState", "url": app + path, "expected": [shows(path, entry, hint, source)]}

    def replace(path: str, entry: int) -> dict[str, Any]:
        return {"script": "history.replaceState", "url": app + path, "expected": [shows(path, entry, kind=2)]}

    def assign(path: str, entry: int, hint: int = 0) -> dict[str, Any]:
        return {"script": "location.assign", "url": app + path, "expected": loads(path, entry, hint)}

    def changes(*expected: dict[str, Any]) -> dict[str, Any]:
        """The script changes something that the user can see."""
        changed = {"client_gets": {"event_kind": 1, "changes": "status"}}
        return {"script": "setAttribute", "id": "status", "name": "title", "value": "New", "expected": [*expected, changed]}

    def taps(name: str, *expected: dict[str, Any], stopped: bool = False) -> dict[str, Any]:
        return {"user": "taps", "id": name, "stopped": stopped, "expected": [{"page_hears": "click", "id": name}, *expected]}

    types_in_the_field = {"user": "types", "id": "note", "text": "A", "expected": []}

    def step(by: int, *expected: dict[str, Any]) -> dict[str, Any]:
        return {"app": "goes_through_the_history", "by": by, "expected": [*expected, {"page_hears": "popstate"}]}

    def add(name: str, description: str, *steps: dict[str, Any]) -> None:
        scenarios.append({"id": name, "description": description, "steps": list(steps)})

    tap = taps("button")

    # The entry comes while `update` runs
    add("a_push", "\"New order\" opens another screen, and \"Next\" shows another order on this one. Only the first one says so.",
        tap, begins("new", "push"), push("/orders/new", 1, a_push), ends("new"), tap, push("/orders/43", 2))  # fmt: skip
    add("a_sheet", "A later step to this entry has the hint again, because the client has to open the sheet again.",
        begins("filter", "sheet"), push("/filter", 1, a_sheet), ends("filter"), step(-1, shows("/orders", 0, kind=3)), step(1, shows("/filter", 1, a_sheet, kind=3)))  # fmt: skip
    add("a_cover", "The same with a cover. What a script opens in it is in place, and stays in the cover.",
        begins("photo", "fullScreenCover"), push("/photo", 1, a_cover), ends("photo"), push("/photo/2", 2),
        step(-2, shows("/orders", 0, kind=3)), step(2, shows("/photo/2", 2, a_cover, kind=3)))  # fmt: skip
    add("a_sheet_on_a_sheet",
        "\"Choose a customer\" comes from \"New order\", which stays open below. A step back closes only the one in front, with all that has come in it.",
        begins("order", "sheet"), push("/orders/new", 1, a_sheet), ends("order"),
        begins("customer", "sheet"), push("/customers", 2, a_sheet), ends("customer"), push("/customers?page=2", 3),
        step(-2, shows("/orders/new", 1, a_sheet, kind=3)), step(2, shows("/customers?page=2", 3, a_sheet, kind=3)), step(-3, shows("/orders", 0, kind=3)))  # fmt: skip
    add("sheets_and_covers", "A cover can open from a sheet, and a sheet from a cover. A push that finds no stack there closes all of them.",
        begins("photo", "sheet"), push("/photo", 1, a_sheet), ends("photo"), begins("camera", "fullScreenCover"), push("/camera", 2, a_cover), ends("camera"),
        begins("filter", "sheet"), push("/filter", 3, a_sheet), ends("filter"), step(-1, shows("/camera", 2, a_cover, kind=3)),
        begins("new", "push"), push("/orders/new", 3, a_push), ends("new"))  # fmt: skip
    add("back_to_the_start", "All other entries go. The new one is the first, also for the client.",
        push("/orders/new", 1), assign("/thanks", 2), push("/thanks?again", 3), begins("done", "popToRoot"), push("/", 0, to_root), ends("done"), push("/orders", 1))  # fmt: skip
    add("types_of_the_page", "Only four names mean something to a client, and the first one of them counts. A page can use all others in its stylesheet.",
        begins("a", "forwards", "sheet", "push"), push("/a", 1, a_sheet), ends("a"), begins("b", "Push", "replace", "pop_to_root"), push("/b", 2), ends("b"),
        begins("c"), push("/c", 3), ends("c"))  # fmt: skip
    add("types_that_change", "They count as they are when the entry is made.",
        begins("a"), sets_types("a", "forwards", "push"), push("/a", 1, a_push), ends("a"), begins("b", "push"), sets_types("b"), push("/b", 2), ends("b"))  # fmt: skip
    add("a_router_that_loads_first", "`update` waits until the server has sent what the next page needs.",
        tap, begins("new", "push"), {"time_passes_ms": 20_000, "expected": []}, push("/orders/new", 1, a_push), changes(), ends("new"))  # fmt: skip
    add("an_address", "Here, the page itself comes from the server. It is a push, however long that takes.", begins("new", "push"), assign("/orders/new", 1, a_push))
    calls = [begins("new", "push"), {"script": "location.assign", "url": f"{app}/orders/new"}, ends("new")]
    add("an_address_that_loads_after_the_end", "The promise of `update` settles before the server gets the request.",
        {**taps("button", *loads("/orders/new", 1, a_push)), "calls": [{key: value for key, value in call.items() if key != "expected"} for call in calls]})  # fmt: skip
    add("a_form", "Its answer comes on a sheet.", begins("search", "sheet"), {"script": "submit", "id": "form", "expected": loads("/search", 1, a_sheet, method="POST")})
    add("a_link", "The user taps a link in place while `update` still runs. That is a new entry of this page like any other.",
        begins("next", "push"), taps("next", *loads("/orders/43", 1, a_push, "next")))  # fmt: skip
    add("after_the_end", "`update` is over, so the entry comes in place.", begins("new", "push"), ends("new"), push("/orders/new", 1))
    add("what_is_no_new_entry", "The hint waits for the next one. After `pushState`, `replaceState` only changes the address, and the entry stays a push.",
        push("/a", 1), begins("new", "push"), replace("/a?at=300", 1), step(-1, shows("/orders", 0, kind=3)), push("/orders/new", 1, a_push), replace("/orders/44", 1), ends("new"))  # fmt: skip
    add("a_place_on_the_page", "This is never a push, whatever a script says, because the page is already there.",
        begins("jump", "push"), push("/orders#status", 1), push("/orders/new", 2), ends("jump"))  # fmt: skip
    add("a_second_transition", "It skips the first one. But the first `update` still runs, so its entry is a push.",
        begins("new", "push"), begins("menu"), ends("menu"), push("/orders/new", 1, a_push), ends("new"))  # fmt: skip
    add("two_transitions_with_a_hint", "Both still run, so nobody knows which one makes the entry. The last one counts first.",
        begins("new", "push"), begins("filter", "sheet"), push("/filter", 1, a_sheet), ends("filter"), push("/orders/new", 2, a_push), ends("new"))  # fmt: skip

    # Together with a link for a push, whose `click` a router stops
    add("more_than_the_link", "The script has said it for this one entry. The hint of the link is used up, too. The event still names the link.",
        taps("order", stopped=True), begins("order", "sheet"), push("/orders/5", 1, a_sheet, "order"), ends("order"), push("/orders/6", 2))  # fmt: skip
    add("a_link_and_no_hint", "Many routers start a transition for each page. If it says nothing, the link still counts.",
        taps("order", stopped=True), begins("order"), push("/orders/5", 1, a_push, "order"), ends("order"))  # fmt: skip

    # Some routers make the entry first, and start the transition when they have loaded the page
    first = push("/orders/new", 1)
    now_a_push = shows("/orders/new", 1, a_push, kind=2)
    waits = {"time_passes_ms": 3_000, "expected": []}
    add("the_entry_comes_first", "The client shows the entry in place. Before anything else changes, it hears that this is a push.",
        tap, first, waits, begins("new", "push"), changes(now_a_push), changes(), ends("new"))  # fmt: skip
    add("the_entry_comes_first_and_nothing_changes", "Then the client hears it when `update` is over.", tap, first, begins("new", "push"), ends("new", now_a_push), changes())
    add("the_entry_comes_first_and_the_page_shows_that_it_loads", "What changes before `update` runs does not count.",
        tap, first, changes(), begins("new", "push"), changes(now_a_push), ends("new"))  # fmt: skip
    add("the_entry_comes_first_and_gets_another_address", "It is still the same entry.",
        tap, first, replace("/orders/44", 1), begins("new", "push"), ends("new", shows("/orders/44", 1, a_push, kind=2)))  # fmt: skip
    add("the_entry_comes_first_on_a_sheet", "A later step to it has the hint, too.", first, begins("new", "sheet"), ends("new", shows("/orders/new", 1, a_sheet, kind=2)),
        step(-1, shows("/orders", 0, kind=3)), step(1, shows("/orders/new", 1, a_sheet, kind=3)))  # fmt: skip
    add("the_entry_comes_first_at_the_start", "All other entries go.",
        push("/a", 1), assign("/b", 2), push("/", 3), begins("done", "popToRoot"), changes(shows("/", 0, to_root, kind=2)), ends("done"), push("/orders", 1))  # fmt: skip
    add("the_user_does_something_first", "The entry stays in place, because the transition can be for something else.",
        tap, first, types_in_the_field, begins("new", "push"), changes(), ends("new"))  # fmt: skip
    add("the_user_does_something_in_between", "The same while `update` waits.", tap, first, begins("new", "push"), types_in_the_field, changes(), ends("new"))
    add("another_transition_comes_first", "That one was for this entry, and it has said nothing.",
        tap, first, begins("new"), ends("new"), begins("menu", "push"), changes(), ends("menu"))  # fmt: skip
    add("another_entry_comes_first", "Only the new one is a push. The first one stays in place.",
        tap, first, begins("other", "push"), push("/orders/45", 2, a_push), changes(), ends("other"))  # fmt: skip
    add("back_comes_first", "The entry in front is an old one.", tap, first, step(-1, shows("/orders", 0, kind=3)), begins("new", "push"), changes(), ends("new"))
    add("a_link_has_made_the_entry", "No script has made it. It comes in place, as the link says.",
        taps("page of a router", shows("/orders#/orders/7", 1, 0, "page of a router"), {"page_hears": "popstate"}, {"page_hears": "hashchange"}),
        begins("new", "push"), changes(), ends("new"))  # fmt: skip
    add("the_link_has_said_it_already", "The client has already opened a native page for the entry. So this one stays.",
        taps("order", stopped=True), push("/orders/5", 1, a_push, "order"), begins("order", "sheet"), changes(), ends("order"))  # fmt: skip
    add("a_place_comes_first", "The page is already there.", push("/orders#status", 1), begins("jump", "push"), changes(), ends("jump"))
    add("a_page_from_the_server_comes_first", "The whole page is new, so nothing can show how it was before.", assign("/orders/new", 1), begins("new", "push"), changes(), ends("new"))

    # When `update` runs, and when the promises of a transition settle
    browser_script = """const heard = JSON.parse(sessionStorage.heard ?? "[]");
const note = text => { heard.push(text); sessionStorage.heard = JSON.stringify(heard); };
const sleep = time => new Promise(done => setTimeout(done, time));
for (const name of ["popstate", "hashchange"]) addEventListener(name, () => note(name));
const watch = transition => {
  for (const [name, word] of [["updateCallbackDone", "done"], ["ready", "ready"], ["finished", "finished"]])
    transition[name].then(() => note(word), error => note(`not ${word}: ${error.name}`));
  return transition;
};
const begin = (types, update) => watch(document.startViewTransition({ types, update }));
const push = path => { history.pushState(null, "", path); note("pushed"); };"""
    browser_cases: list[dict[str, Any]] = []

    def in_a_browser(name: str, description: str, script: str, *heard: str, shows: str = "/start") -> None:
        browser_cases.append({"id": name, "description": description, "script": script, "heard": list(heard), "shows": shows})

    in_a_browser("the_order", "`update` comes a moment after the call, when the script and its promises are done.",
        """begin(["push"], () => { note("update"); push("/new"); }); note("called"); Promise.resolve().then(() => note("promise"));""",
        "called", "promise", "update", "pushed", "done", "ready", "finished", shows="/new")  # fmt: skip
    in_a_browser("an_update_that_waits", "The transition is over when the promise of `update` says so.", """begin(["push"], async () => { note("update"); await sleep(100); push("/new"); await sleep(100); note("last"); });""",
        "update", "pushed", "last", "done", "ready", "finished", shows="/new")  # fmt: skip
    in_a_browser("no_update", "The promises settle all the same.", """watch(document.startViewTransition()); note("called");""", "called", "done", "ready", "finished")
    in_a_browser("a_step_back", "The step comes after `update`, unless that one waits for it.",
        """push("/new"); begin([], () => { note("update"); history.back(); note("asked"); });""", "pushed", "update", "asked", "done", "popstate")  # fmt: skip
    in_a_browser("a_step_back_that_update_waits_for", "The event comes while `update` waits.",
        """push("/new"); begin([], () => { note("update"); history.back(); return new Promise(done => addEventListener("popstate", done)); });""",
        "pushed", "update", "popstate", "done")  # fmt: skip
    in_a_browser("a_place_on_the_page", "`popstate` comes at once, and `hashchange` later.",
        """begin(["push"], () => { note("update"); location.hash = "there"; note("set"); });""", "update", "popstate", "set", "done", "hashchange", shows="/start#there")  # fmt: skip
    in_a_browser("an_address", "The page loads at once, although the promise of `update` never settles.",
        """begin(["push"], () => { note("update"); location.href = "/new"; note("set"); return new Promise(() => {}); });""", "update", "set", shows="/new")  # fmt: skip
    in_a_browser("skipped_before_update", "`update` comes all the same.",
        """begin(["push"], () => { note("update"); push("/new"); }).skipTransition(); note("skipped");""", "skipped", "update", "pushed", "done", "finished", shows="/new")  # fmt: skip
    in_a_browser("skipped_while_update_waits", "`update` goes on.",
        """const transition = begin(["push"], async () => { note("update"); await sleep(300); push("/new"); }); setTimeout(() => { transition.skipTransition(); note("skipped"); }, 150);""",
        "update", "skipped", "pushed", "done", "finished", shows="/new")  # fmt: skip
    in_a_browser("a_second_transition", "It skips the first one, but both `update` run at the same time.",
        """begin(["push"], async () => { note("first"); await sleep(400); push("/new"); }); setTimeout(() => document.startViewTransition(async () => { note("second"); await sleep(50); note("second is over"); }), 150);""",
        "first", "second", "second is over", "pushed", "done", shows="/new")  # fmt: skip
    in_a_browser("types", "A script can change them while `update` runs.",
        """const transition = begin(["push", "forwards", "push"], async () => { note([...transition.types].join()); await sleep(50); transition.types.delete("push"); transition.types.add("sheet"); note([...transition.types].join()); });""",
        "push,forwards", "forwards,sheet", "done")  # fmt: skip
    in_a_browser("a_mistake_in_update", "What it has done until then stays.",
        """begin(["push"], () => { note("update"); push("/new"); throw new RangeError(); });""", "update", "pushed", "not done: RangeError", "not finished: RangeError", shows="/new")  # fmt: skip
    in_a_browser("what_a_router_looks_for", "Without the second one, it leaves the types out.",
        """note(typeof document.startViewTransition); note(String(CSS.supports("selector(:active-view-transition-type(a))")));""", "function", "true")  # fmt: skip

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "How a script says that its next page is a push, a sheet, a cover or the new start: with `document.startViewTransition({ types, update })` (SPEC.md Sections 9.1 and 9.2).",
        "url": f"{app}/orders",
        "elements_description": "What the client has told the engine about its elements. `HyperlinkButton` is a link in place, and `NavigationLink` one for a push.",
        "elements": [
            {"tag_name": "NavigationLink", "link_attributes": ["destination"], "link_opens": 1},
            {"tag_name": "HyperlinkButton", "link_attributes": ["NavigateUri"], "link_opens": 0},
            {"tag_name": "WebForm", "form_role": 1},
            {"tag_name": "Button", "form_role": 3},
            {"tag_name": "TextField", "form_role": 2, "control_state_schema": 1},
        ],
        "vml_description": "The page that the server sends for every address",
        "vml": vml,
        "scenarios_description": "Each one is about one tab, which opens `url`. `expected` lists what happens after each step, one after the other, as in `links.json`. A script calls `document.startViewTransition()` with `types`, and its `update` runs from this step on, until `transition.updateCallbackDone` settles. `transition` is the name of this transition here. `transition.types` are all types that it has from then on. With `setAttribute`, the script changes something that the user can see, and the client gets that as a commit: `changes` names the element. `calls` is what a script of the page does during the `click`. If CRANE_EVENT_NAVIGATION has `kind` 2 and a `presentation_hint`, a script says only now how the entry in front opens. The client has shown it in place until then.",
        "scenarios": scenarios,
        "browser_script_description": "What the page of each browser case has in a `<script>`. `heard` is the list of everything that `note` has written down.",
        "browser_script": browser_script,
        "browser_cases_description": "When a browser calls `update`, and when the promises of a transition settle. The page is at `/start` and runs `script`. After that, `heard` lists what it has noted, one after the other, and `shows` is the address. A case leaves out what differs between browsers: anything that `heard` does not name can come, too. If nobody can see the page, `ready` fails at once with `InvalidStateError`, and `finished` comes right after `done`. So these two do not count then.",
        "browser_cases": browser_cases,
    }
    write_json(out_dir / "navigation" / "view_transitions.json", doc)
    return doc


def words(*numbers: int) -> bytes:
    """Numbers of two bytes, as they stand in a font"""
    return b"".join((number & 0xFFFF).to_bytes(2, "big") for number in numbers)


def font_tables() -> dict[str, bytes]:
    """A font with four glyphs: nothing, a triangle for "A", two of them for "B", and a space"""
    triangle = words(1, 0, 0, 500, 700, 2, 0) + b"\1\1\1" + words(0, 500, -250, 0, 0, 700) + bytes(3)
    two_triangles = words(-1, 0, 0, 1000, 700, 0x23, 1, 0, 0, 0x03, 1, 500, 0) + bytes(2)
    space, a, b, last = ord(" "), ord("A"), ord("B"), 0xFFFF
    letters = words(4, 40, 0, 6, 4, 1, 2, space, b, last, 0, space, a, last, 3 - space, 1 - a, 1, 0, 0, 0)
    # The number of each name, and which part of the text it is
    names = b"".join(words(3, 1, 0x409, *name) for name in ((1, 10, 0), (2, 14, 10), (4, 10, 0), (5, 2, 24), (6, 10, 0)))
    return {
        "OS/2": words(4, 600, 400, 5, 0, 650, 600, 0, 75, 650, 600, 0, 350, 50, 300, *[0] * 7, 1, *[0] * 6, 0x4142, 0x4344, 0x40, space, b, 800, -200, 0, 800, 200, 1, 0, 500, 700, 0, space, 0, 0, 0),
        "cmap": words(0, 1, 3, 1, 0, 12) + letters,
        "glyf": triangle + two_triangles,
        "head": words(1, 0, 1, 0, 0, 0, 0x5F0F, 0x3CF5, 3, 1000, *[0] * 10, 1000, 700, 0, 8, 2, 0, 0),
        "hhea": words(1, 0, 800, -200, 0, 1100, 0, 0, 1000, 1, *[0] * 7, 3),
        "hmtx": words(300, 0, 600, 0, 1100, 0, 0),
        "loca": words(0, 0, 16, 30, 30),
        "maxp": words(1, 0, 4, 3, 1, 6, 2, 1, *[0] * 6, 2, 1),
        "name": words(0, 5, 66) + names + "SmallRegular1".encode("utf-16-be"),
        "post": words(3, 0, 0, 0, -100, 50, *[0] * 10),
    }  # fmt: skip


def long_words(*numbers: int) -> bytes:
    return b"".join(number.to_bytes(4, "big") for number in numbers)


def font_file(tables: dict[str, bytes], flavor: bytes = b"\0\1\0\0") -> bytes:
    def sum_of(data: bytes) -> int:
        return sum(int.from_bytes(data[i : i + 4], "big") for i in range(0, len(data), 4)) & 0xFFFFFFFF

    exponent = len(tables).bit_length() - 1
    directory = flavor + words(len(tables), 16 << exponent, exponent, 16 * len(tables) - (16 << exponent))
    content, first = b"", 12 + 16 * len(tables)
    for name in sorted(tables, key=str.encode):
        table = tables[name] + bytes(-len(tables[name]) % 4)
        directory += name.encode() + long_words(sum_of(table), first + len(content), len(tables[name]))
        content += table
    file = directory + content
    # With this number in `head`, the sum of the whole file is always the same.
    at = place_of(file, "head") + 8
    return file[:at] + long_words((0xB1B0AFBA - sum_of(file)) & 0xFFFFFFFF) + file[at + 4 :]


def place_of(font: bytes, table: str) -> int:
    return int.from_bytes(font[font.index(table.encode()) + 8 :][:4], "big")


def with_place(font: bytes, table: str, place: int) -> bytes:
    """The same font, but it says that the table is somewhere else"""
    at = font.index(table.encode()) + 8
    return font[:at] + long_words(place) + font[at + 4 :]


def packed_font_file(tables: dict[str, bytes]) -> bytes:
    """The font as WOFF 1.0. Only `post` is really packed, and always in the same way, whichever zlib this computer has."""
    packed_post = bytes.fromhex("78da636066 0083ff73188c18 b000002a8301d1")
    assert zlib.decompress(packed_post) == tables["post"]
    directory, content, first = b"", b"", 44 + 20 * len(tables)
    for name in sorted(tables, key=str.encode):
        table = packed_post if name == "post" else tables[name]
        directory += name.encode() + long_words(first + len(content), len(table), len(tables[name]), 0)
        content += table + bytes(-len(table) % 4)
    size = len(font_file(tables))
    return b"wOFF\0\1\0\0" + long_words(first + len(content)) + words(len(tables), 0) + long_words(size) + bytes(24) + directory + content


def cff_table(program: bytes) -> bytes:
    """Another kind of outlines. Each glyph is a small program, and `program` is the one for "A" and "B"."""

    def index(*pieces: bytes) -> bytes:
        ends = [1 + sum(map(len, pieces[:i])) for i in range(len(pieces) + 1)]
        return words(len(pieces)) + (b"\2" + words(*ends) + b"".join(pieces) if pieces else b"")

    def beginning(programs_at: int, private_at: int) -> bytes:
        # Each number has five bytes, so the length is always the same.
        numbers = [b"\x1d" + long_words(number) for number in (programs_at, 0, private_at)]
        return b"\1\0\4\2" + index(b"Small") + index(numbers[0] + b"\x11" + numbers[1] + numbers[2] + b"\x12") + index() + index()

    programs = index(b"\x0e", program, program, b"\x0e")
    start = len(beginning(0, 0))
    return beginning(start, start + len(programs)) + programs


def generate_restart_suite(out_dir: Path) -> dict[str, Any]:
    app, shop = "https://app.example", "https://shop.example/"
    fields = [
        tag("TextField", {"id": "name"}), tag("Toggle", {"id": "news"}, "News"), tag("SecureField", {"id": "password"}),
        tag("TextField", {"id": "code", "autocomplete": "one-time-code"}),
        tag("TextField", {"id": "card", "autocomplete": "section-a billing cc-number"}), tag("TextField", {"id": "note", "autocomplete": "off"}),
        tag("Button", {"id": "send", "type": "submit"}, "Send"),
    ]  # fmt: skip
    form = tag("WebForm", {"action": "/thanks", "method": "post"}, "".join(fields))
    vml = f"<vml><body>{tag('ScrollView', {'id': 'main'}, tag('VStack', {}, form))}</body></vml>"
    a_push, a_sheet = 1, 3

    def absolute(path: str) -> str:
        return path if "://" in path else app + path

    # What a step leads to, one after the other
    hears, popstate = {"page_hears": "beforeunload"}, {"page_hears": "popstate"}

    def client(event_kind: int, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": event_kind, **fields}}

    def shows(path: str, entry: int, kind: int = 0, hint: int = 0, is_restored: bool = False, source: str | None = None) -> dict[str, Any]:
        return client(2, kind=kind, url=absolute(path), entry_index=entry, presentation_hint=hint, is_restored=is_restored, source=source)

    def begins(path: str, entry: int | None, hint: int = 0, source: str | None = None, method: str = "GET") -> list[dict[str, Any]]:
        started = client(19, url=absolute(path), entry_index=entry, presentation_hint=hint, source=source)
        return [started, {"server_gets": {"method": method, "url": absolute(path)}}]

    # After a step through the history, the scroll view goes where it was, also if that was its start.
    def place(y: int) -> dict[str, Any]:
        return client(1, commands=[{"op": "scroll_to", "id": "main", "y": y}])

    def loads(path: str, entry: int, hint: int = 0, y: int = 0) -> list[dict[str, Any]]:
        """A page of the history comes from the server."""
        return [*begins(path, entry, hint), place(y), shows(path, entry, hint=hint)]

    def comes_again(path: str, entry: int, y: int = 0, hint: int = 0) -> list[dict[str, Any]]:
        """The engine still has the page."""
        return [hears, place(y), shows(path, entry, hint=hint, is_restored=True)]

    def stays(path: str, entry: int, y: int = 0) -> list[dict[str, Any]]:
        """Another entry of the same document"""
        return [shows(path, entry, kind=3), popstate, place(y)]

    def fails(path: str, entry: int) -> list[dict[str, Any]]:
        return [*begins(path, entry), client(5, url=absolute(path), status_code=503, is_offline=False), client(20, reason=4)]

    # What the client calls
    def restores(path: str, result: str = "ok") -> dict[str, Any]:
        return {"call": "restoreTab", "url": absolute(path), "result": result}

    def returns(path: str) -> dict[str, Any]:
        return {"call": "returnToEntry", "url": absolute(path), "left": []}

    def navigates(path: str) -> dict[str, Any]:
        return {"call": "navigate", "url": absolute(path)}

    # What somebody does. `changes` says what is different after the step. In `history`, the entry in front is in brackets. `stack` has
    # the native pages from the bottom to the top, and `sheets` those in front of them.
    def do(action: dict[str, Any], *follows: dict[str, Any], **changes: Any) -> tuple[Any, ...]:
        return action, follows, changes

    fresh = {"state": None, "typed": {}, "scrolled_to": 0}

    def visit(path: str, entry: int, hint: int = a_push, **changes: Any) -> tuple[Any, ...]:
        opens = {"user": "opens", "url": absolute(path), "presentation_hint": hint}
        return do(opens, hears, *begins(path, None, hint), shows(path, entry, hint=hint), **fresh | changes)

    def types(name: str, text: str) -> tuple[Any, ...]:
        return do({"user": "types", "id": name, "text": text}, types={name: text})

    def scrolls(y: int) -> tuple[Any, ...]:
        return do({"user": "scrolls", "to": y}, scrolled_to=y)

    def stores(name: str, value: str) -> tuple[Any, ...]:
        return do({"script": "sessionStorage.setItem", "key": name, "value": value}, session_storage={name: value})

    def back(*follows: dict[str, Any], by: int = 1, **changes: Any) -> tuple[Any, ...]:
        return do({"user": "goes_back", "by": by}, *follows, **changes)

    def forward(*follows: dict[str, Any], **changes: Any) -> tuple[Any, ...]:
        return do({"app": "goes_through_the_history", "by": 1}, *follows, **changes)

    def restart(*follows: dict[str, Any], given: dict[str, Any] | None = None, max_bytes: int = 65_536, **changes: Any) -> tuple[Any, ...]:
        return do({"system": "restarts_the_app", "max_bytes": max_bytes, **(given or {})}, *follows, **changes)

    switches = do({"user": "switches_on", "id": "news"}, types={"news": True})
    scenarios: list[dict[str, Any]] = []

    def add(name: str, description: str, *steps: tuple[Any, ...]) -> None:
        now: dict[str, Any] = {"history": "[/]", "stack": "/", "sheets": "", **fresh, "session_storage": {}}
        written = []
        for action, follows, changes in steps:
            if "types" in changes:
                changes = {"typed": now["typed"] | changes["types"]}
            assert changes.keys() <= now.keys()
            now |= changes
            history = now["history"].split()
            front = next(index for index, path in enumerate(history) if path.startswith("["))
            shown = {name: [absolute(path) for path in now[name].split()] for name in ("stack", "sheets")}
            written.append({
                **action,
                "client_calls": [entry for entry in follows if "call" in entry],
                "expected": [entry for entry in follows if "call" not in entry],
                **now | shown | {"history": {"urls": [absolute(path.strip("[]")) for path in history], "index": front}},
            })  # fmt: skip
        scenarios.append({"id": name, "description": description, "steps": written})

    add("the_whole_history",
        "Only the page in front loads at once, and every other one when the user goes there. After that, everything goes on as always.",
        visit("/orders", 1, history="/ [/orders]", stack="/ /orders"),
        visit("/orders/42", 2, history="/ /orders [/orders/42]", stack="/ /orders /orders/42"),
        restart(restores("/orders/42"), *loads("/orders/42", 2)),
        back(hears, *loads("/orders", 1), history="/ [/orders] /orders/42", stack="/ /orders"),
        forward(*comes_again("/orders/42", 2), history="/ /orders [/orders/42]", stack="/ /orders /orders/42"),
        back(hears, *loads("/", 0), by=2, history="[/] /orders /orders/42", stack="/"),
        visit("/help", 1, history="/ [/help]", stack="/ /help"))  # fmt: skip
    add("a_page_on_a_sheet", "The user also sees the page below, so this one comes first. Otherwise, there would be nothing behind the sheet.",
        visit("/orders", 1, history="/ [/orders]", stack="/ /orders"),
        scrolls(300),
        visit("/item", 2, hint=a_sheet, history="/ /orders [/item]", sheets="/item"),
        types("name", "Ada"),
        restart(restores("/orders"), returns("/item"), *loads("/orders", 1, y=300), hears, *loads("/item", 2, hint=a_sheet)),
        back(*comes_again("/orders", 1, y=300), history="/ [/orders] /item", sheets="", typed={}, scrolled_to=300))  # fmt: skip
    add("a_sheet_on_a_sheet", "Both open again, one after the other. So the first one is not empty when the user closes the one in front.",
        visit("/item", 1, hint=a_sheet, history="/ [/item]", sheets="/item"),
        types("name", "Ada"),
        visit("/help", 2, hint=a_sheet, history="/ /item [/help]", sheets="/item /help"),
        types("name", "Ben"),
        restart(restores("/"), returns("/item"), returns("/help"), *loads("/", 0), hears, *loads("/item", 1, hint=a_sheet), hears, *loads("/help", 2, hint=a_sheet)),
        back(*comes_again("/item", 1, hint=a_sheet), history="/ [/item] /help", sheets="/item", typed={"name": "Ada"}),
        back(*comes_again("/", 0), history="[/] /item /help", sheets="", typed={}))  # fmt: skip
    filled = (types("name", "Ada"), switches, types("password", "Secret"), types("code", "123456"), types("card", "4242424242424242"), types("note", "Not this"))
    add("what_the_user_has_typed",
        "It is there again on every page. A password, a code, the number of a card and everything with `autocomplete=\"off\"` never get into the file.",
        *filled,
        visit("/orders", 1, history="/ [/orders]", stack="/ /orders"),
        *filled,
        restart(restores("/orders"), *loads("/orders", 1), typed={"name": "Ada", "news": True}),
        back(hears, *loads("/", 0), history="[/] /orders", stack="/"))  # fmt: skip
    add("where_the_pages_were", "Each scroll view is where it was, also on a page that the user only sees later.",
        scrolls(300),
        visit("/orders", 1, history="/ [/orders]", stack="/ /orders"),
        scrolls(700),
        restart(restores("/orders"), *loads("/orders", 1, y=700)),
        back(hears, *loads("/", 0, y=300), history="[/] /orders", stack="/", scrolled_to=300))  # fmt: skip
    add("what_the_scripts_keep",
        "`history.state` and `sessionStorage` are as before. Two entries of one document still are one document: a step from one to the other loads nothing.",
        stores("cart", "3"),
        visit("/orders", 1, history="/ [/orders]", stack="/ /orders"),
        do({"script": "history.pushState", "url": f"{app}/orders?page=2", "value": '{"page":2}'}, shows("/orders?page=2", 2, kind=1),
           history="/ /orders [/orders?page=2]", stack="/ /orders?page=2", state='{"page":2}'),
        restart(restores("/orders?page=2"), *loads("/orders?page=2", 2)),
        types("name", "Ada"),
        back(*stays("/orders", 1), history="/ [/orders] /orders?page=2", stack="/ /orders", state=None),
        forward(*stays("/orders?page=2", 2), history="/ /orders [/orders?page=2]", stack="/ /orders?page=2", state='{"page":2}'))  # fmt: skip
    add("the_answer_to_a_form",
        "It loads by its address, without the data, so nobody orders twice. That can be another page, so what the user has typed there is gone.",
        types("name", "Ada"),
        do({"user": "taps", "id": "send"}, hears, *begins("/thanks", None, source="send", method="POST"), shows("/thanks", 1, source="send"),
           history="/ [/thanks]", stack="/thanks", **fresh),
        types("name", "Grace"),
        restart(restores("/thanks"), *loads("/thanks", 1), typed={}),
        back(hears, *loads("/", 0), history="[/] /thanks", stack="/", typed={"name": "Ada"}))  # fmt: skip
    broken = {"given": {"answers": [{"status": 503}]}}
    add("the_page_does_not_come",
        "The history is there, and the user can try it again. If the system ends the app once more before that, nothing is lost.",
        visit("/orders", 1, history="/ [/orders]", stack="/ /orders"),
        types("name", "Ada"),
        restart(restores("/orders"), *fails("/orders", 1), **broken, typed={}),
        restart(restores("/orders"), *fails("/orders", 1), **broken),
        do({"user": "retries"}, *loads("/orders", 1), typed={"name": "Ada"}),
        back(hears, *loads("/", 0), history="[/] /orders", stack="/", typed={}))  # fmt: skip
    text, little = "a" * 5_000, 4_096
    add("too_much_in_session_storage", "The file has no room for it. Then nothing of it is there, but everything else is.",
        types("name", "Ada"), scrolls(300), stores("draft", text),
        visit("/orders", 1, history="/ [/orders]", stack="/ /orders"),
        restart(restores("/orders"), *loads("/orders", 1), max_bytes=little, session_storage={}),
        back(hears, *loads("/", 0, y=300), history="[/] /orders", stack="/", typed={"name": "Ada"}, scrolled_to=300))  # fmt: skip
    add("too_much_on_the_page_in_front", "Only that is gone. Every address is there, and what is on the other pages.",
        types("name", "Ada"), stores("cart", "3"),
        visit("/orders", 1, history="/ [/orders]", stack="/ /orders"),
        types("name", text), scrolls(300),
        restart(restores("/orders"), *loads("/orders", 1, y=300), max_bytes=little, typed={}),
        back(hears, *loads("/", 0), history="[/] /orders", stack="/", typed={"name": "Ada"}, scrolled_to=0))  # fmt: skip
    add("a_site_that_does_not_belong_to_the_app_any_more", "The new version of the app has one site less. Nothing from there loads.",
        visit(shop, 1, history=f"/ [{shop}]", stack=f"/ {shop}"),
        restart(restores(shop, "invalid_argument"), given={"sites": [app]}, history="[/]", stack="/"))  # fmt: skip
    add("a_damaged_file", "Half of it is missing, and the engine says so. The client still knows the address of the page in front.",
        visit("/orders", 1, history="/ [/orders]", stack="/ /orders"),
        types("name", "Ada"),
        restart(restores("/orders", "parse_failed"), navigates("/orders"), hears, *begins("/orders", None), shows("/orders", 1),
                given={"is_damaged": True}, stack="/orders", typed={}))  # fmt: skip

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What is there again after the system has ended the app: the whole history of the tab, as in a browser (SPEC.md Sections 4.4 and 9.1).",
        "sites": [app, "https://shop.example"],
        "elements": [
            {"tag_name": "WebForm", "form_role": 1},
            {"tag_name": "TextField", "form_role": 2, "control_state_schema": 1},
            {"tag_name": "SecureField", "form_role": 2, "control_state_schema": 1, "value_is_secret": True},
            {"tag_name": "Toggle", "form_role": 2, "control_state_schema": 2, "value_alias": "isOn"},
            {"tag_name": "Button", "form_role": 3},
        ],
        "vml_description": "The page that the server sends for every address",
        "vml": vml,
        "scenarios_description": "Each one begins with one page at `/`. The user, the app and the scripts do the same as in `stacks.json`, `within_a_page.json` and `links.json`. In `history.pushState`, `value` is the state. With `restarts_the_app`, the client calls `saveTab` with `max_bytes` and keeps the result. Then the system ends the app, and the next start has a new engine, whose tab opens `/` before the client calls `restoreTab`. If `is_damaged`, only the first half of the bytes is there. `sites` are the own sites of the app from then on, if they are others. `answers` are the next answers of the server. `client_calls` lists what the client calls then. `url` stands for the key of this entry, and `result` is what the engine says. If the page in front was on a sheet, the client also calls `returnToEntry`, as soon as the page below is there. If the engine cannot read the bytes, it opens the address of the page in front with `navigate`, in place of the first page. `expected` lists what happens in this order, as in the other files, from `restoreTab` on. In the event that a page begins to load (`event_kind` 19), `entry_index` stands for the entry with this `entry_key`, which is the same as before. After the step, `history` is what a script sees, `state` is `history.state` as JSON, and `session_storage` is what a script finds there. `typed` has the controls in which the user has typed something, `scrolled_to` is how far the page has scrolled, `stack` has the native pages from the bottom to the top, and `sheet` is the page on a sheet. A native page that stands for several entries shows the last one.",
        "scenarios": scenarios,
    }  # fmt: skip
    write_json(out_dir / "navigation" / "restart.json", doc)
    return doc


def generate_resources_suite(out_dir: Path) -> dict[str, Any]:
    app, cdn, other = "https://app.example", "https://cdn.example", "https://other.example"
    names = {"image": "a.png", "font": "a.ttf", "model": "a.usdz", "video": "a.mp4"}
    media_types = {"image": "image/png", "font": "font/ttf", "model": "model/vnd.usdz+zip", "video": "video/mp4", "part": "video/mp2t"}
    anybody = {"Access-Control-Allow-Origin": "*"}
    scenarios: list[dict[str, Any]] = []

    # A program draws its lines with pairs of steps, and ends.
    def steps(*numbers: int) -> bytes:
        return b"".join(b"\x1c" + words(number) for number in numbers)

    good = font_tables()
    triangle = steps(0, 0) + b"\x15" + steps(500, 0, -250, 700) + b"\x05"
    small_maxp = {name: table for name, table in good.items() if name not in ("glyf", "loca")} | {"maxp": b"\0\0\x50\0" + words(4)}
    fonts = {
        "good": font_file(good),
        "woff": packed_font_file(good),
        "cff": font_file(small_maxp | {"CFF ": cff_table(triangle + b"\x0e")}, b"OTTO"),
        "with_hints": font_file(good | {"cvt ": words(50), "fpgm": b"\xb0\0\x2c\x2d", "prep": b"\xb0\0\x18", "gasp": words(1, 1, 0xFFFF, 15)}),
        "with_a_broken_layout": font_file(good | {"GPOS": words(1, 0, 999, 999, 999)}),
        "with_an_unknown_table": font_file(good | {"Abcd": b"What is this?"}),
        "table_behind_the_end": with_place(font_file(good), "glyf", 0x7FFFFFFC),
        "two_tables_in_one_place": with_place(font_file(good), "glyf", place_of(font_file(good), "cmap")),
        "glyph_in_itself": font_file(good | {"glyf": good["glyf"][:44] + words(2) + good["glyf"][46:]}),
        "letter_without_a_glyph": font_file(good | {"cmap": good["cmap"][:42] + words(9 - ord("A")) + good["cmap"][44:]}),
        "without_letters": font_file({name: table for name, table in good.items() if name != "cmap"}),
        "half_of_it": font_file(good)[:350],
        "endless_program": font_file(small_maxp | {"CFF ": cff_table(triangle)}, b"OTTO"),
        "page": b"<!doctype html><title>Not found</title>",
    }

    # What happens, one after the other
    def server_gets(url: str, **headers: str) -> dict[str, Any]:
        return {"server_gets": {"url": url, **headers}}

    def client(part: int, id: int = 1, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": 21, "id": id, "part": part, **fields}}

    def answer(url: str, type: str, status: int = 200, id: int = 1, size: int | None = None, offset: int = 0, has_version: bool = False, can_be_kept: bool = True) -> dict[str, Any]:
        sizes = {} if size is None else {"size": size}
        return client(0, id, url=url, status=status, type=type, **sizes, offset=offset, has_version=has_version, can_be_kept=can_be_kept)

    def content(text: str, id: int = 1) -> dict[str, Any]:
        return client(1, id, bytes=text)

    def whole(kind: str, id: int = 1, font: str = "good") -> dict[str, Any]:
        """All bytes of a file. The engine writes a font anew, so only its tables are the same everywhere."""
        if kind != "font":
            return content(kind, id)
        tables = {"cff": small_maxp | {"CFF ": b""}, "with_hints": [*good, "cvt ", "fpgm", "gasp", "prep"], "with_a_broken_layout": [*good, "GPOS"]}
        return client(1, id, tables=sorted(tables.get(font, good), key=str.encode))

    end = client(2)
    console = {"client_gets": {"event_kind": 4}}
    refused = [console, client(3, reason=1)]
    silence = client(3, reason=0)

    # What somebody does
    def file(kind: str, body: str | None = None, status: int = 200, **more: Any) -> dict[str, Any]:
        headers = {"Content-Type": media_types[kind], **more.pop("headers", {})}
        if kind == "font":
            return {"status": status, "headers": headers, "font": "good", **more}
        return {"status": status, "headers": headers, "body": kind if body is None else body, **more}

    def redirect(location: str, status: int = 302, headers: dict[str, str] | None = None) -> dict[str, Any]:
        return {"status": status, "headers": {"Location": location, **(headers or {})}, "body": ""}

    def wants(kind: str, url: str, *expected: dict[str, Any], answers: list[dict[str, Any]] | None = None, element: str | None = "image", id: int = 1, **more: Any) -> dict[str, Any]:
        given = [file(kind, headers=anybody)] if answers is None else answers
        # A server that is not asked does not answer.
        asked = sum("server_gets" in line for line in expected)
        return {"client": "wants", "id": id, "element": element, "kind": kind, "url": url, **more, "answers": given[:asked], "expected": list(expected)}

    def comes(kind: str, url: str, id: int = 1, **headers: str) -> list[dict[str, Any]]:
        """Everything that happens if the file loads"""
        return [server_gets(url, **headers), answer(url, media_types[kind], id=id), whole(kind, id), client(2, id)]

    def step(action: dict[str, Any], *expected: dict[str, Any]) -> dict[str, Any]:
        return {**action, "answers": [], "expected": list(expected)}

    def add(name: str, description: str, *steps: dict[str, Any], policy: str | list[str] = "", in_a_browser: bool = False, headers: list[list[str]] | None = None, **differs: str) -> None:
        policies = [policy] if isinstance(policy, str) else policy
        of_page = [["Content-Security-Policy", text] for text in policies if text] if headers is None else headers
        asked = [line["server_gets"] for line in steps[0]["expected"] if "server_gets" in line]
        if in_a_browser and steps[0].get("kind") == "font" and asked:
            if any("origin" in request for request in asked):
                loads_it = "font" in steps[0]["answers"][-1] and steps[0]["expected"][-1] != end
                differs["WebKit"] = f"This one asks no website for a permission{', and loads the font' if loads_it else ''}."
            else:
                differs["Chrome"] = "This one also says for which page it asks the own website."
        differs_in = {"differs_in": differs} if in_a_browser else {}
        scenarios.append({"id": name, "description": description, "in_a_browser": in_a_browser, **differs_in, "headers": of_page, "steps": list(steps)})

    # ---- What the server of the page allows

    def policy(name: str, text: str | list[str], kind: str, url: str, is_allowed: bool, description: str, in_a_browser: bool = True) -> None:
        full = f"{app}{url}" if url.startswith("/") else url
        asks = {"origin": app} if kind in ("font", "model") and not full.startswith(app) else {}
        expected = comes(kind, full, **asks) if is_allowed else refused
        add(name, description, wants(kind, url, *expected), policy=text, in_a_browser=in_a_browser and kind != "model")

    directives = {"image": "img-src", "font": "font-src", "video": "media-src", "model": "connect-src"}
    for kind, directive in directives.items():
        own, foreign = f"/{names[kind]}", f"{cdn}/{names[kind]}"
        article = "An image" if kind == "image" else "A 3D model" if kind == "model" else f"A {kind}"
        policy(f"{kind}__no_policy", "", kind, foreign, True, "Without a policy, everything loads from everywhere.")
        policy(f"{kind}__own_site", f"{directive} 'self'", kind, own, True, f"{article} from the website of the page")
        policy(f"{kind}__another_site", f"{directive} 'self'", kind, foreign, False, f"{article} from another website. The server does not even get a request.")
        policy(f"{kind}__default_src", "default-src 'self'", kind, foreign, False, f"Without `{directive}`, `default-src` counts.")
        policy(f"{kind}__named_site", f"default-src 'self'; {directive} {cdn}", kind, foreign, True, f"With `{directive}`, `default-src` does not count.")
        policy(f"{kind}__nothing", f"default-src *; {directive} 'none'", kind, own, False, "`'none'` forbids everything.")
        others = "; ".join(f"{one} 'none'" for one in ("script-src", "style-src", "object-src", "form-action", *directives.values()) if one != directive)
        policy(f"{kind}__other_directives", others, kind, own, True, "What counts for other things does not count here.")
    policy("part__own_site", "media-src 'self'", "part", "/1.ts", True, "What a playlist names follows the rules of a video.", in_a_browser=False)
    policy("part__another_site", "media-src 'self'", "part", f"{cdn}/1.ts", False, "The server allows the playlist, but not this part.", in_a_browser=False)
    image = f"{cdn}/images/a.png"
    for name, text, url, is_allowed, description in (
        ("folder", f"img-src {cdn}/images/", image, True, "An address in a folder that is allowed"),
        ("another_folder", f"img-src {cdn}/images/", f"{cdn}/a.png", False, "An address outside of the folder"),
        ("one_file", f"img-src {cdn}/a.png", f"{cdn}/a.png?size=2", True, "The query does not count."),
        ("another_port", f"img-src {cdn}:8443", f"{cdn}/a.png", False, "The port counts."),
        ("any_port", f"img-src {cdn}:*", f"{cdn}/a.png", True, "`*` stands for any port."),
        ("everything", "img-src *", f"{cdn}/a.png", True, "`*` stands for every website."),
        ("two_policies_in_one_header", "img-src *, img-src 'self'", f"{cdn}/a.png", False, "Every policy counts."),
        ("two_headers", ["img-src *", "img-src 'self'"], f"{cdn}/a.png", False, "Every header counts."),
        ("twice", f"img-src {cdn}; img-src 'none'", f"{cdn}/a.png", True, "If a policy has the same directive twice, the first one counts."),
        ("capital_letters", "IMG-SRC 'SELF'", "/a.png", True, "Upper and lower case do not matter."),
        ("empty", "img-src", "/a.png", False, "A directive without anything allows nothing."),
    ):  # fmt: skip
        policy(f"image__{name}", text, "image", url, is_allowed, description)
    for name, text, url, is_allowed, description in (
        ("subdomain", "img-src https://*.example", f"{cdn}/a.png", True, "`*.` stands for every name below."),
        ("not_a_subdomain", "img-src https://*.cdn.example", f"{cdn}/a.png", False, "The name itself is not below itself."),
        ("scheme", "img-src https:", f"{cdn}/a.png", True, "A scheme stands for every website with it."),
        ("scheme_that_is_less_safe", "img-src http:", f"{cdn}/a.png", True, "`http:` also stands for `https:`."),
        ("host_without_a_scheme", "img-src cdn.example", f"{cdn}/a.png", True, "Without a scheme, it is the one of the page."),
    ):  # fmt: skip
        policy(f"image__{name}", text, "image", url, is_allowed, description, in_a_browser=False)
    add(
        "report_only", "A policy that only reports forbids nothing.", wants("image", f"{cdn}/a.png", *comes("image", f"{cdn}/a.png")),
        headers=[["Content-Security-Policy-Report-Only", "img-src 'none'"]], in_a_browser=True,
    )  # fmt: skip

    # ---- An address that holds the file itself

    def data(name: str, kind: str, url: str, description: str, *expected: dict[str, Any], policy: str = "", in_a_browser: bool = False, **differs: str) -> None:
        add(f"data__{name}", description, wants(kind, url, *expected, answers=[]), policy=policy, in_a_browser=in_a_browser, **differs)

    pixel = "data:image/png;base64,YmxhY2s="
    pixel_comes = [answer("", "image/png", size=5), content("black"), end]
    data("image", "image", pixel, "An image in its address. `url` is empty then.", *pixel_comes, in_a_browser=True)
    data("image_as_text", "image", "DATA:Image/GIF;a=b,GIF89a%3F?", "It does not have to be Base64.", answer("", "image/gif", size=8), content("GIF89a??"), end)
    font_url = f"data:font/ttf;base64,{base64.b64encode(fonts['good']).decode()}"
    data("font", "font", font_url, "A font in its address", answer("", "font/ttf"), whole("font"), end, in_a_browser=True)
    data("allowed", "image", pixel, "`data:` has to be in the policy.", *pixel_comes, policy="img-src 'self' data:", in_a_browser=True)
    data("forbidden", "image", pixel, "`'self'` does not stand for it.", *refused, policy="img-src 'self'", in_a_browser=True)
    data("not_everything", "image", pixel, "Neither does `*`.", *refused, policy="img-src *", in_a_browser=True, WebKit="Here, `*` also stands for `data:`, so this one loads the image.")
    data("svg", "image", "data:image/svg+xml,<svg/>", "An image that is not made of pixels", *refused)
    data("not_an_image", "image", "data:text/html,<b>Hi</b>", "This is no image.", *refused)
    data("image_as_a_font", "font", pixel, "This is no font.", *refused)
    data("broken", "image", "data:image/png;base64,a", "One character of Base64 is not even a byte.", *refused)
    data("video", "video", "data:video/mp4,mp4", "The address of a video itself always leads to a server.", *refused)
    data("model", "model", "data:model/vnd.usdz+zip,usdz", "The same goes for a 3D model.", *refused)
    data("part", "part", "data:video/mp2t;base64,R0c=", "A playlist can hold a part itself. Nothing goes over the network for it, so the policy does not count.",
        answer("", "video/mp2t", size=2), content("GG"), end, policy="media-src 'none'")  # fmt: skip
    data("key", "part", "data:;base64,MDEyMzQ1Njc4OWFiY2RlZg==", "Any type is fine. A key often has none.", answer("", "text/plain", size=16), content("0123456789abcdef"), end)
    data("broken_part", "part", "data:video/mp2t;base64,a", "Nobody can read this.", *refused)

    # ---- Redirects

    first = server_gets(f"{app}/a.png")
    def leads(name: str, location: str, is_followed: bool, description: str, policy: str = "", in_a_browser: bool = False) -> None:
        target = f"{app}{location}" if location.startswith("/") else location
        rest = comes("image", target) if is_followed else refused
        add(f"redirect__{name}", description, wants("image", "/a.png", first, *rest, answers=[redirect(location), file("image")]), policy=policy, in_a_browser=in_a_browser)

    leads("own_site", "/b.png", True, "An address without a host is on the same website.", policy="img-src 'self'", in_a_browser=True)
    leads("another_site", f"{cdn}/b.png", True, "Another website, and nobody forbids it.", in_a_browser=True)
    leads("forbidden_site", f"{cdn}/b.png", False, "The policy counts for each address.", policy="img-src 'self'", in_a_browser=True)
    leads("path", f"{cdn}/b.png", True, "After a redirect, the path in a policy does not count. Otherwise a page could find out where a redirect leads.",
          policy=f"img-src 'self' {cdn}/images/", in_a_browser=True)  # fmt: skip
    leads("http", "http://cdn.example/b.png", False, "Everybody on the way could change this one.")
    leads("data", pixel, False, "No redirect leads to an address that holds the file itself.")
    leads("password", "https://ada:secret@cdn.example/b.png", False, "No address can have a user name.")
    leads("network_of_the_user", "https://192.168.0.1/b.png", False, "A server must not lead a page into the network of the user.")
    leads("not_valid", "https://[", False, "Nobody can read this address.")
    follows = [server_gets(f"{app}/b.png")]
    loop = redirect("/b.png", 307)
    add("redirect__twenty", "There can be 20 redirects.", wants("image", "/a.png", first, *follows * 19, *comes("image", f"{app}/b.png"), answers=[loop] * 20 + [file("image")]))
    add("redirect__one_too_many", "There can be 20 redirects.", wants("image", "/a.png", first, *follows * 20, *refused, answers=[loop] * 21))
    add("redirect__without_an_address", "Without `Location`, it is an answer like any other one.",
        wants("image", "/a.png", first, answer(f"{app}/a.png", "text/plain", 302), end, answers=[{"status": 302, "headers": {}, "body": ""}]))  # fmt: skip

    # ---- What another website allows (CORS)

    def permission(name: str, kind: str, allows: str | None, is_allowed: bool, description: str) -> None:
        url = f"{cdn}/{names[kind]}"
        needs_it = kind in ("font", "model")
        headers = {} if allows is None else {"Access-Control-Allow-Origin": allows}
        asks = server_gets(url, **({"origin": app} if needs_it else {}))
        rest = [answer(url, media_types[kind]), whole(kind), end] if is_allowed else refused
        add(f"permission__{name}", description, wants(kind, url, asks, *rest, answers=[file(kind, headers=headers)]), in_a_browser=kind != "model")

    permission("font", "font", None, False, "A font needs the permission of its website.")
    permission("font_for_everybody", "font", "*", True, "The permission for everybody")
    permission("font_for_this_page", "font", app, True, "The permission for the website of the page")
    permission("font_for_another_page", "font", other, False, "The permission is for another website.")
    permission("font_with_a_slash", "font", f"{app}/", False, "This is not how a website is written.")
    permission("model", "model", None, False, "A 3D model needs it, too, as in WebKit.")
    permission("model_for_everybody", "model", "*", True, "The permission for everybody")
    permission("image", "image", None, True, "An image needs none, because the page cannot read it.")
    permission("video", "video", None, True, "Neither does a video.")
    add("permission__own_font", "The website of the page needs no permission.", wants("font", "/a.ttf", *comes("font", f"{app}/a.ttf"), answers=[file("font")]), in_a_browser=True)
    font_first, for_page, for_nobody = server_gets(f"{cdn}/a.ttf", origin=app), {"Access-Control-Allow-Origin": app}, {"Access-Control-Allow-Origin": "null"}
    for name, by_redirect, target, by_target, origin, is_allowed, description in (
        ("missing", None, f"{cdn}/b.ttf", anybody, app, False, "The redirect needs the permission, too."),
        ("same_site", anybody, f"{cdn}/b.ttf", for_page, app, True, "This is still the same website."),
        ("third_site", anybody, f"{other}/a.ttf", for_page, "null", False, "A third website does not hear for which page it is."),
        ("third_site_for_nobody", anybody, f"{other}/a.ttf", for_nobody, "null", True, "So only `null` and `*` allow it."),
        ("back_home", anybody, f"{app}/a.ttf", {}, "null", False, "This also goes for the website of the page."),
        ("back_home_for_everybody", anybody, f"{app}/a.ttf", anybody, "null", True, "The permission for everybody"),
    ):  # fmt: skip
        asks = [] if by_redirect is None else [server_gets(target, origin=origin)]
        rest = [answer(target, "font/ttf"), whole("font"), end] if is_allowed else refused
        answers = [redirect(target, headers=by_redirect), file("font", headers=by_target)]
        add(f"permission__redirect_{name}", description, wants("font", f"{cdn}/a.ttf", font_first, *asks, *rest, answers=answers), in_a_browser=True)

    # ---- Which page wants it

    def opens(path: str, *headers: list[str], hint: int = 1) -> dict[str, Any]:
        return step({"client": "opens", "url": app + path, "presentation_hint": hint, "headers": list(headers)})

    foreign = f"{cdn}/a.png"
    own_only = ["Content-Security-Policy", "img-src 'self'"]
    add("page__covered", "An element belongs to its own page, also while another page covers that one.", opens("/other", own_only),
        wants("image", foreign, *refused, element="image", answers=[]), wants("image", foreign, *comes("image", foreign), element="image of the page before"))  # fmt: skip
    add("page__strict_and_covered", "The page in front does not make the one below less strict.", opens("/other"),
        wants("image", foreign, *refused, element="image of the page before", answers=[]), wants("image", foreign, *comes("image", foreign)), policy="img-src 'self'")  # fmt: skip
    add("page__screen_of_the_app", "Without an element, the page in front counts.", wants("image", foreign, *refused, element=None, answers=[]), policy="img-src 'self'")
    add("page__element_that_is_gone", "Nobody shows this file any more.", wants("image", "/a.png", client(3, reason=1), element="nobody", answers=[]))
    add("page__font_in_the_head", "A `<FontFace>` in the `<head>` belongs to its page, too.", wants("font", foreign, *refused, element="font in the head", answers=[]), policy="font-src 'self'")
    add("page__goes_away", "What a page has begun to load goes on by its rules when the page goes away.",
        wants("image", "/a.png", first, answers=[]), opens("/other", hint=2),
        step({"server": "answers", "answer": redirect(foreign), "result": "sent"}, *refused), policy="img-src 'self'")  # fmt: skip

    # ---- The player loads the parts of a stream itself

    def asks(urls: dict[str, bool], messages: int = 0, base: str = f"{cdn}/films/list.m3u8", element: str | None = "image", kind: str = "part") -> dict[str, Any]:
        """The client only wants to know whether the page may load them."""
        action = {"client": "asks", "element": element, "kind": kind, "base": base, "urls": list(urls), "allowed": list(urls.values())}
        return step(action, *[console] * messages)

    def stream(name: str, policy: str, description: str, urls: dict[str, bool], messages: int = 0, **more: str) -> None:
        """A browser that plays streams does the same."""
        add(f"ask__{name}", description, asks(urls, messages, **more), policy=policy, in_a_browser=True, Firefox="This one plays no streams.")

    films_only, gone = f"media-src 'self' {cdn}/films/", "image of the page before"
    foreign_part, http_part = {f"{other}/1.ts": False}, {"http://cdn.example/1.ts": False}
    parts = {"1.ts": True, "high/1.ts?a=b": True, "../2.ts": False, "/films/3.ts": True, "/4.ts": False, "//app.example/5.ts": True, f"{app}/6.ts": True, f"{other}/7.ts": False, f"{other}/8.ts": False}
    stream("parts_of_a_stream", films_only, "The addresses are relative to the playlist. A path in the policy counts. The console names each website once.", parts, 2)
    stream("no_policy", "", "Everything can come from everywhere.", {"1.ts": True, f"{other}/1.ts": True})
    own_film, of_two = f"{app}/films/list.m3u8", {"1.ts": True, f"{cdn}/1.ts": False}
    stream("own_site_only", "media-src 'self'", "This server allows no other website.", of_two, 1, base=own_film)
    stream("default_src", "default-src 'self'", "Without `media-src`, `default-src` counts.", of_two, 1, base=own_film)
    stream("other_directives", f"media-src {cdn}; connect-src 'none'; img-src 'none'", "What counts for other things does not count here.", {"1.ts": True})
    held = ("data:video/mp2t;base64,R0c=", "data:text/plain,GG", "data:application/octet-stream;base64,MDEyMzQ1Njc4OWFiY2RlZg==", "data:application/vnd.apple.mpegurl,%23EXTM3U")
    stream("data", "media-src 'self'", "The playlist holds two parts, a key and another playlist itself. Nothing goes over the network for them, so the policy does not count.",
        dict.fromkeys(held, True), base=own_film)  # fmt: skip
    add("ask__playlist_in_its_address", "Nothing can be relative to such an address.", asks({"1.ts": False, "/1.ts": False, f"{app}/1.ts": True}, 1, base=held[-1]))
    add("ask__video_in_its_address", "The address of a video itself always leads to a server.", asks({"data:video/mp4,mp4": False}, 1, base="", kind="video"))
    add("ask__http", "The page comes from `https:`, so nobody on the way can see or change what it loads.", asks({**http_part, "http://app.example/1.ts": False, "https://app.example/1.ts": True}, 2))
    for name, url, description in (
        ("broken_data", "data:video/mp2t;base64,a", "Nobody can read this."),
        ("blob", "blob:https://app.example/1", "This one only means something in the page that has made it."),
        ("password", "https://ada:secret@cdn.example/1.ts", "No address can have a user name."),
        ("network_of_the_user", "https://192.168.0.1/1.ts", "A page must not load anything from there."),
        ("not_valid", "https://[", "Nobody can read this address."),
    ):  # fmt: skip
        add(f"ask__{name}", description, asks({url: False}, 1))
    news = f"media-src {app}/news/"
    add("ask__without_a_playlist", "Without `base`, an address is relative to the page.", asks({"1.ts": True, "/1.ts": False}, 1, base=""), policy=news)
    add("ask__relative_playlist", "`base` can be relative to the page, too.", asks({"1.ts": True, "../2.ts": True, "../../3.ts": False}, 1, base="films/list.m3u8"), policy=news)
    add("ask__images", "It works for all kinds of files.", asks({"/a.png": True, pixel: True, f"{cdn}/a.png": False}, 1, base="", kind="image"), policy="img-src 'self' data:")
    add("ask__font_of_another_site", "Only that website can say whether it allows this (CORS). So the client hears it when it loads the font.", asks({f"{cdn}/a.ttf": True}, kind="font"),
        wants("font", f"{cdn}/a.ttf", server_gets(f"{cdn}/a.ttf", origin=app), *refused, answers=[file("font")]))  # fmt: skip
    add("ask__live_stream", "Its playlist comes again every few seconds. The console says something only if there is something new.",
        asks({f"{other}/1.ts": False, f"{other}/2.ts": False}, 1), asks({f"{other}/2.ts": False, f"{other}/3.ts": False}), asks({f"{other}/3.ts": False, **http_part}, 1), policy=films_only)  # fmt: skip
    add("ask__covered_page", "An element belongs to its own page, also while another page covers that one.", opens("/other"),
        asks(foreign_part, 1, element=gone), asks({f"{other}/1.ts": True}), policy=films_only)  # fmt: skip
    add("ask__next_page", "The next page has a console of its own.", asks(foreign_part, 1), opens("/other", ["Content-Security-Policy", films_only], hint=2), asks(foreign_part, 1), policy=films_only)
    add("ask__screen_of_the_app", "Without an element, the page in front counts.", asks(foreign_part, 1, element=None), policy=films_only)
    add("ask__element_that_is_gone", "Nobody shows this video any more.", asks({"1.ts": False}, element="nobody"))
    add("ask__page_that_is_gone", "The same goes for its page.", opens("/other", hint=2), asks({"1.ts": False}, element=gone))
    add("ask__nothing", "A playlist can be empty.", asks({}))
    add("ask__many_parts", "A film has thousands of parts.", asks({f"{other}/{i}.ts": False for i in range(120)}, 1), policy=films_only)
    add("ask__many_websites", "Somebody wants to fill the console. It takes 100 lines for one page.", asks({f"https://{i}.example/1.ts": False for i in range(120)}, 100), policy=films_only)
    add("ask__and_load", "Nobody has heard of the question, so the server gets one request.", asks({"/a.mp4": True}, base=""), wants("video", "/a.mp4", *comes("video", f"{app}/a.mp4")))

    # ---- A website inside of the page

    parcels = f"{cdn}/track/42?a=1#map"
    def shows(url: str, policy: str | None = "", referrer_policy: str = "", element: str | None = "image", full: str | None = None, messages: int | None = None) -> dict[str, Any]:
        """The client wants to show a website. Without a `policy`, it cannot."""
        found = None if policy is None else {"url": full or (app + url if url.startswith("/") else url), "policy": policy, "referrer_policy": referrer_policy}
        return step({"client": "shows", "element": element, "url": url, "web_frame": found}, *[console] * (found is None if messages is None else messages))

    def website(name: str, policy: str | list[str], url: str, told: str | None, description: str, in_a_browser: bool = True, **more: Any) -> None:
        add(f"website__{name}", description, shows(url, told, **more), policy=policy, in_a_browser=in_a_browser)

    website("no_policy", "", parcels, "", "Without a policy, a page can show every website.")
    website("own_site", "frame-src 'self'", "/help", "frame-src 'self'", "A website from the server of the page. The web view checks where it leads next, so it gets the policy, too.")
    website("another_site", "frame-src 'self'", parcels, None, "Another website. Its server does not even get a request.")
    website("named_site", f"default-src 'none'; frame-src {cdn}", parcels, f"frame-src {cdn}", "With `frame-src`, nothing else counts.")
    website("child_src", f"default-src 'none'; child-src {cdn}", parcels, f"frame-src {cdn}", "Without `frame-src`, `child-src` counts. The web view gets it under one name.")
    website("child_src_and_frame_src", "child-src *; frame-src 'none'", parcels, None, "`frame-src` counts first.")
    website("default_src", "default-src 'self'", parcels, None, "Without both, `default-src` counts.")
    website("default_src_with_a_nonce", "default-src 'self' 'nonce-1a2b' 'unsafe-inline'", "/help", "frame-src 'self'", "The nonce is a secret of the page, so the web view does not get it.")
    website("path", f"frame-src {cdn}/track/", parcels, f"frame-src {cdn}/track/", "A path counts, too.")
    website("another_path", f"frame-src {cdn}/films/", parcels, None, "This server only allows its films.")
    website("two_policies", ["frame-src *", f"default-src 'self' {cdn}; img-src 'none'"], parcels, f"frame-src *, frame-src 'self' {cdn}", "Both count, now and later.")
    website("two_policies_and_one_no", f"frame-src {cdn}, frame-src 'self'", parcels, None, "Both have to allow it. One header can hold two policies.")
    others = "script-src 'nonce-1a2b'; style-src 'none'; img-src 'none'; connect-src 'none'; form-action 'none'; frame-ancestors 'none'"
    website("other_directives", others, parcels, "", "What counts for other things does not count here, and the web view does not hear of it.")
    website("sandbox", "sandbox allow-scripts allow-same-origin", parcels, "sandbox allow-scripts allow-same-origin", "What the page itself may not do, a website inside of it may not do either.")
    for name, url, description in (
        ("http", "http://cdn.example/", "The page comes from `https:`, so nobody on the way can see or change what is in it."),
        ("data", "data:text/html,Hello", "Browsers show this one. In an app, a page is a page of a server."),
        ("script", "javascript:alert(1)", "This would run in the page around it."),
        ("empty_page", "about:blank", "There is nothing to see."),
        ("file", "file:///etc/hosts", "No page can see the files of the user."),
        ("another_app", "tel:123", "Only a link leads there."),
        ("password", "https://ada:secret@cdn.example/", "No address can have a user name."),
        ("network_of_the_user", "https://192.168.0.1/", "A page must not load anything from there."),
        ("not_valid", "https://[", "Nobody can read this address."),
    ):  # fmt: skip
        website(name, "", url, None, description, in_a_browser=False)
    upgrade = "upgrade-insecure-requests"
    website("upgrade", upgrade, "http://cdn.example/", upgrade, "With this, `http:` stands for `https:`. The web view does the same with links.", in_a_browser=False, full=f"{cdn}/")
    website("upgrade_and_no", f"{upgrade}; frame-src http://app.example", "http://cdn.example/", None, "The policy counts for the new address.", in_a_browser=False)
    for name, values, told in (
        ("referrer", ["no-referrer"], "no-referrer"),
        ("referrer_in_a_list", ["no-referrer, SAME-ORIGIN, something-new"], "same-origin"),
        ("referrer_twice", ["origin", "unsafe-url"], "unsafe-url"),
        ("unknown_referrer", ["never"], ""),
    ):  # fmt: skip
        text = {"referrer": "The website does not hear which page shows it.", "unknown_referrer": "Then the usual one counts."}.get(name, "The last word that a browser knows counts.")
        add(f"website__{name}", text, shows(parcels, referrer_policy=told), headers=[["Referrer-Policy", value] for value in values])
    add("website__covered_page", "An element belongs to its own page, also while another page covers that one.", opens("/other"),
        shows(parcels, None, element=gone), shows(parcels), policy="frame-src 'self'")  # fmt: skip
    add("website__in_front", "Without an element, the page in front counts.", shows(parcels, None, element=None), policy="frame-src 'self'")
    add("website__element_that_is_gone", "Nobody shows this website any more.", shows(parcels, None, element="nobody", messages=0))
    add("website__twice", "The console says it each time, because the page has wanted it twice.", shows(parcels, None), shows(parcels, None), policy="frame-src 'none'")

    # ---- What the server sends

    own = f"{app}/a.png"
    def one(name: str, description: str, *expected: dict[str, Any], answers: list[dict[str, Any]], **more: Any) -> None:
        add(f"answer__{name}", description, wants("image", "/a.png", *expected, answers=answers, **more))

    one("not_found", "The client decides what a status means. Browsers show an image that comes with 404.", first, answer(own, "image/png", 404), content("image"), end, answers=[file("image", status=404)])
    one("no_content", "This server has no file.", first, answer(own, "text/plain", 204), end, answers=[{"status": 204, "headers": {}, "body": ""}])
    one("without_a_type", "The first bytes say what it is.", first, answer(own, "image/gif"), content("GIF89a"), end, answers=[{"status": 200, "headers": {}, "body": "GIF89a"}])
    one("wrong_type", "Servers often name the wrong kind of image.", first, answer(own, "image/gif"), content("GIF89a"), end, answers=[file("image", "GIF89a")])
    one("nothing", "An empty file is complete, too.", first, answer(own, "image/png", size=0), end, answers=[file("image", "", headers={"Content-Length": "0"})])
    one("large", "A large file comes in several events. How large they are is up to the engine, but no one has more than 256 KB.",
        first, answer(own, "image/png"), client(1, count=600_000), end, answers=[file("image", "", body_size=600_000)])  # fmt: skip
    one("size", "The size of the whole file", first, answer(own, "image/png", size=5), content("image"), end, answers=[file("image", headers={"Content-Length": "5"})])
    one("more_than_the_size", "What comes after the size counts for nothing.", first, answer(own, "image/png", size=3), content("ima"), end, answers=[file("image", headers={"Content-Length": "3"})])
    one("less_than_the_size", "The connection has broken.", first, answer(own, "image/png", size=9), content("image"), silence, answers=[file("image", headers={"Content-Length": "9"})])
    one("broken", "The connection breaks, and nobody has said how long the file is.", first, answer(own, "image/png"), content("image"), silence, answers=[file("image", ending="broken")])
    one("too_large", "The client has said how many bytes it takes.", first, answer(own, "image/png", size=5), client(3, reason=2), answers=[file("image", headers={"Content-Length": "5"})], max_bytes=4)
    one("too_large_without_a_size", "Nobody knows it before.", first, answer(own, "image/png"), client(3, reason=2), answers=[file("image")], max_bytes=4)
    one("just_right", "This is not too much.", first, answer(own, "image/png"), content("image"), end, answers=[file("image")], max_bytes=5)
    one("types", "The client says what it can use.", server_gets(own, accept="image/avif, image/png"), *comes("image", own)[1:], answers=[file("image")], accept="image/avif, image/png")
    add("answer__nobody", "The server does not answer.", wants("image", "/silent.png", server_gets(f"{app}/silent.png"), silence, answers=[{"ending": "nothing"}]))
    add("answer__no_server", "There is no server.", wants("image", "https://nowhere.example/a.png", console, silence, answers=[]))

    # ---- The check of a font

    damaged = [console, client(3, reason=3)]
    own_font = server_gets(f"{app}/a.ttf")
    def font(name: str, description: str, is_good: bool = True, type: str = "font/ttf", **more: Any) -> None:
        rest = [answer(f"{app}/a.ttf", type), whole("font", font=name), end] if is_good else damaged
        differs = {"WebKit": more.pop("WebKit")} if "WebKit" in more else {}
        add(f"font__{name}", description, wants("font", "/a.ttf", own_font, *rest, answers=[file("font", font=name)]), in_a_browser=True, **differs)

    looks_at_less = "This one looks at less, and loads the font."
    font("woff", "Whatever the server sends, the client gets SFNT.")
    font("cff", "The outlines of this font are small programs.", type="font/otf")
    font("with_hints", "Hints for small screens stay in the font.")
    font("with_a_broken_layout", "The engine does not look into the tables for layout. A client whose own code reads them has to check them.")
    font("with_an_unknown_table", "Nobody needs this table, so the client does not get it.")
    font("table_behind_the_end", "The outlines begin far behind the end of the file.", False)
    font("two_tables_in_one_place", "Two tables cannot be at the same place.", False, WebKit=looks_at_less)
    font("glyph_in_itself", "A program would never be done with this glyph.", False, WebKit=looks_at_less)
    font("letter_without_a_glyph", "A letter leads to a glyph that does not exist.", False, WebKit=looks_at_less)
    font("without_letters", "Without this table, nobody knows which glyph a letter has.", False, WebKit=looks_at_less)
    font("half_of_it", "The rest of the file is missing.", False)
    font("endless_program", "The program of a glyph has no end.", False, WebKit=looks_at_less)
    font("page", "This is no font at all.", False)
    add("font__not_found", "No browser uses a font that comes with an error. So its bytes do not come.",
        wants("font", "/a.ttf", own_font, answer(f"{app}/a.ttf", "font/ttf", 404), end, answers=[file("font", status=404)]), in_a_browser=True)  # fmt: skip
    add("font__bit_by_bit", "The client hears nothing until the whole font is there.",
        wants("font", "/a.ttf", own_font, answers=[file("font", ending="more_follows", font="half_of_it")]),
        step({"server": "sends", "font": "good", "from": 350, "ending": "complete", "result": "sent"}, answer(f"{app}/a.ttf", "font/ttf"), whole("font"), end))  # fmt: skip

    # ---- The parts of a video

    film, part = f"{app}/a.mp4", {"Content-Range": "bytes 5-7/90", "Content-Length": "3"}
    def ranges(name: str, description: str, asks: str, offset: int, length: int | None, *expected: dict[str, Any], answers: list[dict[str, Any]]) -> None:
        wanted = {"range": {"offset": offset, "length": length}}
        add(f"range__{name}", description, wants("video", "/a.mp4", server_gets(film, range=asks), *expected, answers=answers, **wanted))

    ranges("part", "A part in the middle", "bytes=5-7", 5, 3, answer(film, "video/mp4", 206, size=90, offset=5), content("567"), end, answers=[file("video", "567", 206, headers=part)])
    ranges("rest", "Everything from there on", "bytes=5-", 5, None, answer(film, "video/mp4", 206, size=90, offset=5), content("567"), end, answers=[file("video", "567", 206, headers=part)])
    ranges("whole", "This server sends no parts, so the whole file comes.", "bytes=5-7", 5, 3, answer(film, "video/mp4"), content("0123456789"), end, answers=[file("video", "0123456789")])
    ranges("behind_the_end", "The client hears how large the file is.", "bytes=99-", 99, None, answer(film, "text/plain", 416, size=90), end,
           answers=[{"status": 416, "headers": {"Content-Range": "bytes */90"}, "body": ""}])  # fmt: skip
    ranges("another_part", "Nobody can use a part from another place.", "bytes=6-", 6, None, console, silence, answers=[file("video", "567", 206, headers=part)])
    ranges("unknown_part", "The server does not say which part it is.", "bytes=5-", 5, None, console, silence, answers=[file("video", "567", 206)])

    # ---- The client still has the file

    def again(name: str, description: str, sent: dict[str, str], asks: dict[str, str], has_version: bool = True, can_be_kept: bool = True, then: str = "/a.png") -> None:
        comes_first = [answer(own, "image/png", has_version=has_version, can_be_kept=can_be_kept), content("image"), end]
        unchanged = {"status": 304, "headers": {}, "body": ""}
        same = [answer(own, "", 304, has_version=has_version), end]
        steps = [wants("image", "/a.png", first, *comes_first, answers=[file("image", headers=sent)])]
        if then == "/a.png":
            steps.append(wants("image", then, server_gets(own, **asks), *same, answers=[unchanged], knows_it=True))
        else:
            detour = [server_gets(app + then), server_gets(own, **asks), *same]
            steps.append(wants("image", then, *detour, answers=[redirect("/a.png"), unchanged], knows_it=True))
        add(f"version__{name}", description, *steps)

    date, etag = "Thu, 24 Dec 2026 18:30:00 GMT", '"1 a"'
    again("tag", "The server knows the file by its `ETag`.", {"ETag": etag}, {"if_none_match": etag})
    again("date", "It has only a date.", {"Last-Modified": date}, {"if_modified_since": date})
    again("tag_and_date", "The tag says more than the date.", {"Last-Modified": date, "ETag": etag}, {"if_none_match": etag})
    again("behind_a_redirect", "Only the address from which the file has come hears of it.", {"ETag": etag}, {"if_none_match": etag}, then="/b.png")
    again("not_kept", "Nobody may keep this file.", {"ETag": etag, "Cache-Control": "no-store"}, {}, has_version=False, can_be_kept=False)
    again("many_files_with_one_date", "With `Vary: *`, the date can belong to another file.", {"Last-Modified": date, "Vary": "*"}, {}, has_version=False)
    add("version__new_file", "The server has another file now.",
        wants("image", "/a.png", first, answer(own, "image/png", has_version=True), content("image"), end, answers=[file("image", headers={"ETag": etag})]),
        wants("image", "/a.png", server_gets(own, if_none_match=etag), answer(own, "image/png"), content("new"), end, answers=[file("image", "new")], knows_it=True))  # fmt: skip

    # ---- Later, never, and from a cache

    def sends(body: str, ending: str, *expected: dict[str, Any], result: str = "sent") -> dict[str, Any]:
        return step({"server": "sends", "body": body, "ending": ending, "result": result}, *expected)

    def answers_now(given: dict[str, Any], *expected: dict[str, Any], result: str = "sent") -> dict[str, Any]:
        return step({"server": "answers", "answer": given, "result": result}, *expected)

    cancels = step({"client": "cancels", "id": 1})
    piece = [first, answer(own, "image/png"), content("ima")]
    add("later__bit_by_bit", "A server can take its time.", wants("image", "/a.png", *piece, answers=[file("image", "ima", ending="more_follows")]),
        sends("", "more_follows"), sends("g", "more_follows", content("g")), sends("e", "complete", content("e"), end), sends("!", "complete", result="closed"))  # fmt: skip
    add("later__everything", "Not even the status is there at once.", wants("image", "/a.png", first, answers=[]), sends("ima", "complete", result="later"),
        answers_now(redirect("/b.png"), server_gets(f"{app}/b.png")), answers_now(file("image", "ima", ending="more_follows"), answer(f"{app}/b.png", "image/png"), content("ima")),
        answers_now(file("image"), result="closed"), sends("ge", "complete", content("ge"), end))  # fmt: skip
    add("later__two_files", "The other file does not wait.", wants("image", "/a.png", first, answers=[]), wants("image", "/b.png", *comes("image", f"{app}/b.png", id=2), id=2, answers=[file("image")]), step({"client": "cancels", "id": 1}))
    add("cancel__before_the_answer", "From then on, nothing comes about the file. The number is free again.", wants("image", "/a.png", first, answers=[]), cancels,
        answers_now(file("image"), result="closed"), wants("image", "/b.png", *comes("image", f"{app}/b.png"), answers=[file("image")]))  # fmt: skip
    add("cancel__in_the_middle", "The user has moved on in a video.", wants("image", "/a.png", *piece, answers=[file("image", "ima", ending="more_follows")]), cancels, sends("ge", "complete", result="closed"))
    add("cancel__with_the_answer", "The status says enough. Nothing comes any more, although the bytes are there already.",
        wants("image", "/a.png", first, answer(own, "image/png"), answers=[file("image")], cancels_after_part=0))  # fmt: skip
    add("cancel__with_the_last_bytes", "Not even the end comes any more.",
        wants("image", "/a.png", first, answer(own, "image/png"), content("image"), answers=[file("image")], cancels_after_part=1))  # fmt: skip
    add("cancel__twice", "The second time, there is nothing to cancel.", cancels, wants("image", "/a.png", *comes("image", own), answers=[file("image")]), cancels)
    add("the_tab_closes", "Then nobody shows the file.", wants("image", "/a.png", first, answers=[]), step({"client": "closes_the_tab"}), answers_now(file("image"), result="closed"))
    cached = f"{app}/cached.png"
    add("cache__network", "The server comes first.", wants("image", "/cached.png", *comes("image", cached), answers=[file("image")]))
    add("cache__no_network", "Without a network, a file from the cache of the page still comes.", step({"client": "loses_the_network"}),
        wants("image", "/cached.png", answer(cached, "image/png"), content("cached"), end, answers=[]), wants("image", "/a.png", silence, answers=[]))  # fmt: skip

    views = "".join(tag(name, {"id": id, **more}) for name, id, more in (
        ("AsyncImage", "image", {"url": "/first.png"}), ("NavigationLink", "link", {"destination": "/other"}),
    ))  # fmt: skip
    vml = f"<vml><head>{tag('FontFace', {'family': 'In the head', 'src': '/first.ttf'})}</head><body>{tag('VStack', {}, views)}</body></vml>"
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What becomes of an image, a font, a 3D model or a video that a client loads for a page: `crane_mock_host_load_resource` and `CRANE_EVENT_RESOURCE`. And from where a page may load, if a player loads the parts of a stream itself: `crane_mock_host_check_resources`. And which websites a page may show: `crane_mock_host_web_frame` (SPEC.md Section 8.2).",
        "url": f"{app}/news/today",
        "vml_description": "The page that every scenario begins with. Its server has sent it with `headers`.",
        "vml": vml,
        "cached_description": "What the cache of the page has. It answers if there is no network.",
        "cached": {"url": cached, "answer": file("image", "cached")},
        "fonts_description": "The fonts that the servers send, in Base64. The good one has a triangle for \"A\", two of them for \"B\", and nothing for a space.",
        "fonts": {name: base64.b64encode(data).decode() for name, data in fonts.items()},
        "scenarios_description": "`wants` is a call of `load_resource`. `element` is the `id` of the element that shows the file, `font in the head` for the `<FontFace>` there, `nobody` for an ID that no element has, and null for a screen of the app. With `knows_it`, the client gives back the `version` of the file that it has. `asks` is a call of `check_resources` with `base` and `urls`, and `allowed` is its answer. `shows` is a call of `web_frame`, and its answer is `web_frame`, or null if the page may not show the website. With `cancels_after_part`, it cancels the file as soon as it gets this `part`, and before it returns from the event. `answers` are what the server sends, one after the other. If there are not enough, the server answers with a later step. `body_size` stands for so many letters `a`, and the ending `nothing` for a server that does not answer. `expected` lists what happens after each step, one after the other. The engine can divide the bytes as it likes. So `bytes` has all that come one after the other, and `count` says how many there are if they are more than 100. It writes each font anew, so `tables` only says which tables the client finds in it, and `size` is the size of the new file. With `font`, a server sends one of `fonts`, and with `from`, only what begins there. `has_version` says whether the client gets a `version`. With `in_a_browser`, Chrome, Firefox and WebKit do the same: they ask the same servers, and they show the file or the website or not. `differs_in` names the browsers that do something else: with `asks` in its text, one sends other requests, with `loads`, it shows a file that the client does not get, and with `plays`, it knows no streams.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "resources" / "resources.json", doc)
    return doc


def generate_page_calls_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example"

    def value(result: Any) -> dict[str, Any]:
        return {"native_code_runs": True, "response": {"tag": 0, "value": result}, "diagnostic": None}

    def error(name: str, diagnostic: str | None = None, runs: bool = False) -> dict[str, Any]:
        return {"native_code_runs": runs, "response": {"tag": 1, "name": name}, "diagnostic": diagnostic}

    def case(
        case_id: str,
        target: str,
        method: str,
        argument: Any,
        native_code: dict[str, Any] | None,
        expected: dict[str, Any],
        tap: bool = True,
        origin: str = app,
        node_id: int = 0,
    ) -> dict[str, Any]:
        return {
            "id": case_id,
            "call": {
                "node_id": node_id,
                "origin": origin,
                "url": f"{app}/orders/5" if origin == "null" else f"{origin}/orders/5",
                "has_user_activation": tap,
                "target": target,
                "method": method,
                "argument_json": json.dumps(argument, ensure_ascii=False),
            },
            "native_code": native_code,
            "expected": expected,
        }

    refused = error("NotAllowedError", "FYRE-CALL-001")

    picked_file = {"id": "k3v9x1", "name": "a.png", "type": "image/png", "size": 5}
    file_bytes = {
        "native_code_runs": True,
        "response": {"tag": 2, "data_hex": "00fffe80c0"},
        "diagnostic": None,
    }

    # target, method, needs a tap, a valid argument or None if the page passes nothing, a valid result
    capability_calls: list[tuple[str, str, bool, dict[str, Any] | None, dict[str, Any]]] = [
        ("fyre.clipboard", "read", True, None, {"text": "Order 5"}),
        ("fyre.clipboard", "write", True, {"text": "Order 5"}, {"ok": True}),
        (
            "fyre.filePicker",
            "pick",
            True,
            {"accept": ["image/png"], "multiple": False},
            {"files": [picked_file], "cancelled": False},
        ),
        ("fyre.files", "save", True, {"name": "report.csv", "type": "text/csv", "text": "a,b"}, {"saved": True}),
        ("fyre.share", "share", True, {"url": f"{app}/orders/5"}, {"shared": True}),
        ("fyre.notifications", "requestPermission", True, None, {"status": "granted"}),
        ("fyre.haptics", "trigger", False, {"style": "light"}, {"ok": True}),
        (
            "fyre.geolocation",
            "getCurrentPosition",
            False,
            {"enableHighAccuracy": True},
            {"latitude": 52.52, "longitude": 13.405, "accuracy": 12.5, "timestamp": 1734192000000},
        ),
        (
            "fyre.motion",
            "requestCurrentMotion",
            False,
            None,
            {
                "acceleration": {"x": 0.1, "y": -0.2, "z": 9.8},
                "rotationRate": {"alpha": 0.0, "beta": 1.5, "gamma": -1.5},
                "timestamp": 1734192000000,
            },
        ),
        ("fyre.notifications", "post", False, {"title": "Order 5"}, {"delivered": True}),
    ]

    cases = []
    for target, method, needs_tap, argument, result in capability_calls:
        name = f"{target.removeprefix('fyre.')}_{method}"
        returns = {"returns": result}
        cases.append(case(f"{name}_with_a_tap", target, method, argument, returns, value(result)))
        without_tap = refused if needs_tap else value(result)
        cases.append(case(f"{name}_without_a_tap", target, method, argument, returns, without_tap, tap=False))

    # The answer to fyre.files read is bytes and no JSON value, so it is not in the list above
    whole_file = {"id": "k3v9x1", "offset": 0, "length": 5}
    for name, tap in (("with", True), ("without", False)):
        bytes_of_file = {"returns_bytes": "00fffe80c0"}
        cases.append(
            case(f"files_read_{name}_a_tap", "fyre.files", "read", whole_file, bytes_of_file, file_bytes, tap=tap)
        )
    photos = {"files": [picked_file], "cancelled": False}
    not_saved = {"saved": False}
    cases += [
        case(
            "file_unknown_or_of_another_page",
            "fyre.files",
            "read",
            {**whole_file, "id": "nobody"},
            {"does_not_know_the_file": True},
            error("NotFoundError", runs=True),
        ),
        case(
            "file_is_gone",
            "fyre.files",
            "read",
            whole_file,
            {"has_no_value": True},
            error("NotReadableError", runs=True),
        ),
        case("read_without_an_id", "fyre.files", "read", {"offset": 0, "length": 5}, None, error("DataError")),
        case(
            "save_with_text_and_base64",
            "fyre.files",
            "save",
            {"name": "a.csv", "text": "a,b", "base64": "YSxi"},
            None,
            error("DataError"),
        ),
        case("save_without_content", "fyre.files", "save", {"name": "a.csv"}, None, error("DataError")),
        case("save_without_a_name", "fyre.files", "save", {"text": "a,b"}, None, error("DataError")),
        case(
            "save_cancelled",
            "fyre.files",
            "save",
            {"name": "a.bin", "base64": "AP/+gMA="},
            {"returns": not_saved},
            value(not_saved),
        ),
        case("pick_photos", "fyre.filePicker", "pick", {"source": "photos"}, {"returns": photos}, value(photos)),
        case("unknown_source", "fyre.filePicker", "pick", {"source": "camera"}, None, error("DataError")),
    ]

    deleted = {"returns": {"deleted": True}}
    cases += [
        case("native_function", "deleteDraft", "", {"id": 5}, deleted, value({"deleted": True}), tap=False),
        case(
            "native_function_from_the_second_own_site",
            "deleteDraft",
            "",
            {"id": 5},
            deleted,
            value({"deleted": True}),
            origin="https://shop.example:8443",
        ),
        case("method_of_an_element", "pause", "", None, {"returns": None}, value(None), node_id=12),
        case(
            "native_function_with_bytes",
            "thumbnail",
            "",
            {"id": 5},
            {"returns_bytes": "00fffe80c0"},
            {"native_code_runs": True, "response": {"tag": 2, "data_hex": "00fffe80c0"}, "diagnostic": None},
        ),
        case("unknown_native_function", "dropTables", "", {}, None, error("NotFoundError")),
        case("unknown_capability", "com.example.printer", "print", {}, None, error("NotFoundError")),
        case("unknown_method", "fyre.filePicker", "list", {"path": "/"}, None, error("NotFoundError")),
        case("another_site", "deleteDraft", "", {"id": 5}, deleted, refused, origin="https://evil.example"),
        case("own_site_over_http", "deleteDraft", "", {"id": 5}, deleted, refused, origin="http://app.example"),
        case("sandboxed_page", "deleteDraft", "", {"id": 5}, deleted, refused, origin="null"),
        # Another site does not learn what the app has registered
        case("another_site_calls_something_unknown", "dropTables", "", {}, None, refused, origin="https://evil.example"),
        case(
            "empty_object_instead_of_nothing",
            "fyre.clipboard",
            "read",
            {},
            {"returns": {"text": None}},
            value({"text": None}),
        ),
        case("missing_field", "fyre.clipboard", "write", {}, None, error("DataError")),
        case("missing_argument", "fyre.clipboard", "write", None, None, error("DataError")),
        case("field_of_the_wrong_type", "fyre.clipboard", "write", {"text": 5}, None, error("DataError")),
        case("unknown_haptic_style", "fyre.haptics", "trigger", {"style": "loud"}, None, error("DataError")),
        case(
            "share_of_a_local_file",
            "fyre.share",
            "share",
            {"url": "file:///etc/passwd"},
            None,
            error("DataError", "FYRE-ATTR-001"),
        ),
        *[
            case(f"{name}_{outcome}", target, method, None, {outcome: True}, error(error_name, runs=True))
            for name, target, method in (
                ("location", "fyre.geolocation", "getCurrentPosition"),
                ("motion", "fyre.motion", "requestCurrentMotion"),
            )
            for outcome, error_name in (("refuses", "NotAllowedError"), ("has_no_value", "NotReadableError"))
        ],
        case("native_function_refuses", "deleteDraft", "", {"id": 5}, {"refuses": True}, error("NotAllowedError", runs=True)),
        case("native_function_fails", "deleteDraft", "", {"id": 5}, {"fails": True}, error("OperationError", runs=True)),
    ]

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Calls from a page to the app: who may call, which calls need a tap, and the error that the page gets (SPEC.md Sections 7.4 and 8.2). The client answers every call exactly once. A call that `uses_up_the_tap` leaves none for another call, for the browser or for a file. The engine sees to that, so the client gets `has_user_activation` false for them.",
        "app": {
            "sites": [app, "https://shop.example:8443"],
            "native_functions": ["deleteDraft", "pause", "thumbnail"],
            "capability_ids": sorted({target for target, *_ in capability_calls}),
        },
        "capability_calls": [
            {"target": target, "method": method, "needs_tap": needs_tap, "uses_up_the_tap": method in ("pick", "save", "share")}
            for target, method, needs_tap in [*(call[:3] for call in capability_calls), ("fyre.files", "read", False)]
        ],
        "error_names": {
            "NotFoundError": "Nothing is registered under this name, the capability has no such method, or there is no such file",
            "NotAllowedError": "The page may not make this call, or the user or the system has refused",
            "DataError": "The argument is not what the call expects",
            "NotReadableError": "The device has no such hardware, or it gives no value right now",
            "OperationError": "The native code failed",
        },
        "native_code_description": "What the test double of the native code does, if it runs: `returns` a JSON value, `returns_bytes` (hex), `refuses` (as the user or the system does), `has_no_value` (as a missing sensor or a deleted file does), `does_not_know_the_file`, or `fails`.",
        "expected_description": "response: the CallResponse, with `value` as JSON instead of text. The message of an error is free.",
        "cases": cases,
        "saved_names_description": "The name that the dialog of fyre.files `save` offers. A page cannot choose the folder.",
        "saved_names": [
            {"name": "report.csv", "used_name": "report.csv"},
            {"name": "notes..txt", "used_name": "notes..txt"},
            {"name": "/tmp/report.csv", "used_name": "report.csv"},
            {"name": "../../Library/report.csv", "used_name": "report.csv"},
            {"name": "C:\\Users\\ada\\report.csv", "used_name": "report.csv"},
        ],
        "file_reads_description": "How many bytes fyre.files `read` returns for a file of `size` bytes.",
        "file_reads": [
            {"size": 5, "offset": 0, "length": 5, "returned_bytes": 5},
            {"size": 5, "offset": 1, "length": 2, "returned_bytes": 2},
            {"size": 5, "offset": 3, "length": 10, "returned_bytes": 2},
            {"size": 5, "offset": 5, "length": 10, "returned_bytes": 0},
            {"size": 3 * MIB, "offset": 0, "length": MIB, "returned_bytes": MIB},
            {"size": 3 * MIB, "offset": 0, "length": 3 * MIB, "returned_bytes": MIB},
            {"size": 3 * MIB, "offset": 3 * MIB - 1, "length": MIB, "returned_bytes": 1},
        ],
    }
    write_json(out_dir / "calls" / "page_calls.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 9: Events From Styles (fixtures/events/)
# ---------------------------------------------------------------------------


def generate_cancelled_requests_suite(out_dir: Path) -> dict[str, Any]:
    def after(dialog: int | None, calls: list[int], sends: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"dialog_shown": dialog, "open_calls": calls, "sends": sends}

    def gets_dialog(request_id: int, expected: dict[str, Any]) -> dict[str, Any]:
        return {"receives": {"event_kind": 3, "id": request_id, "kind": "confirm"}, "expected": expected}

    def gets_call(
        call_id: int, expected: dict[str, Any], target: str = "fyre.filePicker", method: str = "pick"
    ) -> dict[str, Any]:
        call = {"event_kind": 9, "id": call_id, "target": target, "method": method}
        return {"receives": call, "expected": expected}

    def cancels(kind: str, request_id: int, expected: dict[str, Any]) -> dict[str, Any]:
        return {"receives": {"event_kind": 11, "kind": kind, "id": request_id}, "expected": expected}

    def gets_page(is_copy: bool, expected: dict[str, Any]) -> dict[str, Any]:
        return {"receives": {"event_kind": 1, "is_copy_of_the_same_page": is_copy}, "expected": expected}

    def user_answers(expected: dict[str, Any]) -> dict[str, Any]:
        return {"user_answers_the_dialog": True, "expected": expected}

    def finishes(call_id: int, expected: dict[str, Any]) -> dict[str, Any]:
        return {"work_finishes_for_call": call_id, "expected": expected}

    dialog_answer = {"kind": "dialog", "id": 1}
    scenarios = [
        {
            "id": "cancelled_call",
            "description": "The client closes the file picker. What the work for the call still brings goes nowhere.",
            "steps": [
                gets_call(12, after(None, [12])),
                cancels("call", 12, after(None, [])),
                finishes(12, after(None, [])),
            ],
        },
        {
            "id": "cancelled_dialog",
            "description": "The client closes the dialog without an answer, and shows the next one.",
            "steps": [
                gets_dialog(1, after(1, [])),
                gets_dialog(2, after(1, [])),
                cancels("dialog", 1, after(2, [])),
                user_answers(after(None, [], {"kind": "dialog", "id": 2})),
            ],
        },
        {
            "id": "cancelled_dialog_that_waits",
            "description": "The dialog on the screen stays, and the other one never appears.",
            "steps": [
                gets_dialog(1, after(1, [])),
                gets_dialog(2, after(1, [])),
                cancels("dialog", 2, after(1, [])),
                user_answers(after(None, [], dialog_answer)),
            ],
        },
        {
            "id": "the_kind_counts_and_not_only_the_id",
            "description": "A dialog and a call can have the same ID.",
            "steps": [
                gets_dialog(1, after(1, [])),
                gets_call(1, after(1, [1])),
                cancels("call", 1, after(1, [])),
                user_answers(after(None, [], dialog_answer)),
            ],
        },
        {
            "id": "answered_before_it_was_cancelled",
            "description": "The answer and the event can meet on their way. That does no harm.",
            "steps": [
                gets_call(12, after(None, [12])),
                finishes(12, after(None, [], {"kind": "call", "id": 12})),
                cancels("call", 12, after(None, [])),
                cancels("dialog", 99, after(None, [])),
            ],
        },
        {
            "id": "a_new_page",
            "description": "It takes the place of the old one. The engine cancels what the old page has left open, and sends the new page after that.",
            "steps": [
                gets_call(12, after(None, [12])),
                gets_dialog(1, after(1, [12])),
                cancels("call", 12, after(1, [])),
                cancels("dialog", 1, after(None, [])),
                gets_page(False, after(None, [])),
            ],
        },
        {
            "id": "a_copy_of_the_same_page",
            "description": "After a lost commit, the client gets the same page again. It still waits for its answers, so nothing is closed.",
            "steps": [
                gets_call(12, after(None, [12])),
                gets_dialog(1, after(1, [12])),
                gets_page(True, after(1, [12])),
                finishes(12, after(1, [], {"kind": "call", "id": 12})),
                user_answers(after(None, [], dialog_answer)),
            ],
        },
        {
            "id": "a_page_that_covers_the_old_one",
            "description": "The calls of the old page go on, and it gets the answers when it comes back. Only what the user would have to answer closes: the engine cancels the dialog, and the client answers the call for the file picker as if the user had cancelled it.",
            "steps": [
                gets_call(12, after(None, [12])),
                gets_call(13, after(None, [12, 13]), "fyre.geolocation", "getCurrentPosition"),
                gets_dialog(1, after(1, [12, 13])),
                cancels("dialog", 1, after(None, [12, 13])),
                gets_page(False, after(None, [13], {"kind": "call", "id": 12})),
                finishes(13, after(None, [], {"kind": "call", "id": 13})),
            ],
        },
    ]
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What a client does with CRANE_EVENT_REQUEST_CANCELLED for the dialogs and calls of a tab (SPEC.md Sections 7.4 and 9.2).",
        "scenarios_description": "Each one starts without a dialog and a call. `receives` is an event of the engine for one tab. `open_calls` are the calls that the client works on or shows something for. `sends` is the answer that the client sends in this step, or null.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "calls" / "cancelled_requests.json", doc)
    return doc


def generate_style_event_names_suite(out_dir: Path) -> dict[str, Any]:
    of_elements = [
        "click", "dblclick", "auxclick", "contextmenu", "input", "beforeinput", "textInput", "change", "submit", "reset",
        "invalid", "formdata", "focus", "blur", "focusin", "focusout", "DOMActivate", "DOMFocusIn", "DOMFocusOut", "select",
        "selectionchange", "copy", "cut", "paste", "drop", "scroll", "scrollend", "wheel", "gotpointercapture",
        "lostpointercapture", "load", "error", "abort", "toggle", "close", "cancel", "dismiss", "refresh", "success", "failure",
    ]
    of_the_page = [
        "DOMContentLoaded", "readystatechange", "pageshow", "pagehide", "pagereveal", "pageswap", "visibilitychange",
        "beforeunload", "unload", "popstate", "hashchange", "message", "messageerror", "storage", "online", "offline", "resize",
        "languagechange", "beforeprint", "afterprint", "unhandledrejection", "rejectionhandled",
    ]
    refused_names = of_elements + of_the_page
    refused_prefixes = ["key", "mouse", "pointer", "touch", "drag", "composition"]

    refused = refused_names + refused_prefixes
    refused += ["CLICK", "Submit", "dblClick", "focusIn", "domcontentloaded", "textinput", "BeforeUnload"]
    refused += ["keydown", "keyboardShown", "mouseenter", "pointerup", "touchstart", "dragover", "compositionend"]
    refused += [f"{prefix.upper()}Moved" for prefix in refused_prefixes]
    allowed = [
        "appeared",
        "orderDeleted",
        "clicked",
        "onclick",
        "double-click",
        "loaded",
        "dropped",
        "messageSent",
        "resized",
        "monkey",
        "swipe",
        "größeChanged",
        "clic\u212a",  # The Kelvin sign, which Unicode turns into a "k" in lower case
    ]
    modifiers = {
        "refreshable()": False,
        "onSubmit()": True,
        "onSubmit(action: submit)": True,
        "onSubmit(action: entered)": False,
        "onSubmit(of: .search, action: searched)": False,
        "onTapGesture(perform: formdata)": True,
        "onDisappear(perform: visibilitychange)": True,
        "onDisappear(perform: chapterClosed)": False,
    }
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Event names that a modifier must refuse with FYRE-MOD-002, and names that it accepts (SPEC.md Section 4.2, Events From Styles). First come the names of events on elements, and then those of the page: an event of an element also reaches the window, so a style could tell the page that the user has left it. The comparison ignores the case of ASCII letters only, so the last case is fine: it ends in a Kelvin sign (U+212A), not in a K.",
        "diagnostic": "FYRE-MOD-002",
        "refused_names": refused_names,
        "refused_prefixes": refused_prefixes,
        "cases": [{"name": name, "refused": True} for name in refused]
        + [{"name": name, "refused": False} for name in allowed],
        "modifier_cases_description": "Modifiers of SwiftUI, with and without a name for their event. `refreshable()` is the only one that sends an event of the list, because the client sends `refresh` anyway when the user does the same thing. `onSubmit()` has no name of its own, because a page could take its `submit` for that of a form.",
        "modifier_cases": [{"style": style, "refused": refused} for style, refused in modifiers.items()],
    }
    write_json(out_dir / "events" / "style_event_names.json", doc)
    return doc


def generate_hover_suite(out_dir: Path) -> dict[str, Any]:
    def page(is_copy: bool = False) -> dict[str, Any]:
        return {"receives": {"event_kind": 1, "is_copy_of_the_same_page": is_copy}, "expected_hover_events": []}

    def wanted(is_wanted: bool) -> dict[str, Any]:
        return {"receives": {"event_kind": 12, "is_wanted": is_wanted}, "expected_hover_events": []}

    def over(*node_ids: int, enters: tuple[int, ...] = (), leaves: tuple[int, ...] = ()) -> dict[str, Any]:
        events = {**dict.fromkeys(enters, True), **dict.fromkeys(leaves, False)}
        expected = [{"node_id": node_id, "is_hovering": events[node_id]} for node_id in sorted(events)]
        return {"pointer_is_over": list(node_ids), "expected_hover_events": expected}

    scenarios = [
        {
            "id": "not_wanted",
            "description": "Most pages do not need the pointer. The client reports nothing.",
            "always_reports": [],
            "steps": [page(), over(4), over()],
        },
        {
            "id": "wanted",
            "description": "The client reports each element that the pointer enters or leaves. It does not leave a row when it moves to the text in the row.",
            "always_reports": [],
            "steps": [
                page(),
                wanted(True),
                over(4, enters=(4,)),
                over(4, 5, enters=(5,)),
                over(4, leaves=(5,)),
                over(6, enters=(6,), leaves=(4,)),
                over(leaves=(6,)),
            ],
        },
        {
            "id": "not_wanted_any_more",
            "description": "The page has removed its last rule with `:hover`. The client says nothing more, also not when the pointer leaves the element.",
            "always_reports": [],
            "steps": [page(), wanted(True), over(4, enters=(4,)), wanted(False), over(), over(4)],
        },
        {
            "id": "a_new_page",
            "description": "Every page starts with \"not wanted\", also after one that needed the pointer.",
            "always_reports": [],
            "steps": [
                page(),
                wanted(True),
                over(4, enters=(4,)),
                over(leaves=(4,)),
                page(),
                over(14),
                over(),
                wanted(True),
                over(14, enters=(14,)),
            ],
        },
        {
            "id": "a_copy_of_the_same_page",
            "description": "After a full copy of the page, the engine sends the event again.",
            "always_reports": [],
            "steps": [
                page(),
                wanted(True),
                page(is_copy=True),
                wanted(True),
                over(4, enters=(4,)),
                over(leaves=(4,)),
            ],
        },
        {
            "id": "an_element_with_a_modifier_of_its_own",
            "description": "Element 7 has a modifier that reports the pointer on every page, such as `onHover`. It sends one event and not two when the page needs the pointer, too.",
            "always_reports": [7],
            "steps": [
                page(),
                over(4, 7, enters=(7,)),
                over(leaves=(7,)),
                wanted(True),
                over(4, 7, enters=(4, 7)),
                over(leaves=(4, 7)),
                wanted(False),
                over(4, 7, enters=(7,)),
            ],
        },
    ]
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "When a client reports the pointer to the engine, and what it does with CRANE_EVENT_HOVER (SPEC.md Section 4.2).",
        "scenarios_description": "Each one is about one tab, and starts with the pointer outside of it. `receives` is an event of the engine. `pointer_is_over` lists all elements that the pointer is over from now on, so a row and the text in it. `expected_hover_events` are the `hover` events that the client sends in this step, in any order. `always_reports` lists the elements with a modifier of their own for it.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "events" / "hover.json", doc)
    return doc


def generate_refresh_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example"
    scenarios: list[dict[str, Any]] = []

    def pulled_down(name: str, row: str) -> str:
        return tag("List", {"id": name, "style": "refreshable()"}, tag("Text", {"id": row}, "A row"))

    views = pulled_down("mails", "mail") + pulled_down("news", "headline") + tag("Text", {"id": "clock"}, "12:00") + tag("Button", {"id": "button"}, "A button")
    vml = f"<vml><body>{tag('VStack', {}, views)}</body></vml>"

    # What happens, one after the other
    def client(event_kind: int, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": event_kind, **fields}}

    def is_done(name: str = "mails", has_waited: bool = True) -> dict[str, Any]:
        return client(23, id=name, has_waited=has_waited)

    nobody_waits = is_done(has_waited=False)
    new_mail, new_time = client(1, changes="mail"), client(1, changes="clock")

    # What somebody does. After that, `spins` has a spinner.
    def step(action: dict[str, Any], *expected: dict[str, Any], spins: tuple[str, ...] = ()) -> dict[str, Any]:
        return {**action, "expected": list(expected), "spins": list(spins)}

    def waits(promise: str, name: str = "mails", throws: str | None = None) -> dict[str, Any]:
        return {"script": "event.waitUntil", "id": name, "promise": promise, "throws": throws}

    def settles(promise: str, has_worked: bool = True) -> dict[str, Any]:
        return {"script": "promise.settled", "promise": promise, "has_worked": has_worked}

    def pulls(name: str, *expected: dict[str, Any], calls: tuple[dict[str, Any], ...] = (), spins: tuple[str, ...] = ("mails",)) -> dict[str, Any]:
        action = {"user": "pulls", "id": name, **({"calls": list(calls)} if calls else {})}
        return step(action, {"page_hears": "refresh", "id": name}, *expected, spins=spins)

    def add(name: str, description: str, *steps: dict[str, Any]) -> None:
        scenarios.append({"id": name, "description": description, "steps": list(steps)})

    change_mail, change_time = ({"script": "setAttribute", "id": name, "name": "title", "value": "New"} for name in ("mail", "clock"))
    spinning, both, ended = ("mails",), ("mails", "news"), "InvalidStateError"

    # A script calls `waitUntil`
    add("one_promise", "The spinner stays until it has ended, whatever changes on the page, and however long that takes.",
        pulls("mails", calls=(waits("a"),)), step(change_mail, new_mail, spins=spinning), step(change_time, new_time, spins=spinning),
        step({"time_passes_ms": 60_000}, spins=spinning), step(settles("a"), is_done()))  # fmt: skip
    add("a_promise_that_fails", "It has ended, too.", pulls("mails", calls=(waits("a"),)), step(settles("a", has_worked=False), is_done()))
    add("a_promise_that_has_ended", "The page already had everything.", pulls("mails", is_done(), calls=(waits("a"), settles("a")), spins=()))
    add("several_promises", "The last one counts. As long as one of them runs, a script can call `waitUntil` again.",
        pulls("mails", calls=(waits("a"), waits("b"))), step(settles("a"), spins=spinning), step(waits("c"), spins=spinning),
        step(settles("b"), spins=spinning), step(settles("c"), is_done()))  # fmt: skip
    add("after_the_last_promise", "The event is over, so nobody can wait for it any more.",
        pulls("mails", calls=(waits("a"),)), step(settles("a"), is_done()), step(waits("b", throws=ended)))  # fmt: skip
    add("a_second_time", "Each event has its own promises.",
        pulls("mails", calls=(waits("a"),)), step(settles("a"), is_done()), pulls("mails", calls=(waits("b"),)), step(settles("b"), is_done()))  # fmt: skip
    add("two_lists", "Each of them has its own spinner.",
        pulls("mails", calls=(waits("a"),)), pulls("news", calls=(waits("b", "news"),), spins=both), step(settles("a"), is_done(), spins=("news",)),
        step(waits("c", throws=ended), spins=("news",)), step(settles("b"), is_done("news")))  # fmt: skip
    add("the_last_change", "The script shows the new mails when it has them. That comes first.",
        pulls("mails", calls=(waits("a"),)), step({"user": "taps", "id": "button", "calls": [settles("a"), change_mail]}, new_mail, is_done()))  # fmt: skip

    # No script calls it
    add("nobody_waits", "The client hears that at once. The spinner goes when something in the list changes, and not with another change of the page.",
        pulls("mails", nobody_waits), step(change_time, new_time, spins=spinning), step(change_mail, new_mail))  # fmt: skip
    add("nothing_changes", "The spinner goes 1.5 seconds after the user has let go.",
        pulls("mails", nobody_waits), step({"time_passes_ms": 1400}, spins=spinning), step({"time_passes_ms": 100}))  # fmt: skip
    add("a_change_during_the_event", "The list has changed already when the client hears that nobody waits.", pulls("mails", new_mail, nobody_waits, calls=(change_mail,), spins=()))
    add("too_late", "A script has to call `waitUntil` while it hears the event.", pulls("mails", nobody_waits), step(waits("a", throws=ended), spins=spinning), step(change_mail, new_mail))

    # What comes in between
    asks_user = client(3, kind=1, origin=app, message="Really?", default_text="")
    add("a_dialog", "The script goes on after the answer, and can still call `waitUntil`.",
        pulls("mails", asks_user, calls=({"script": "confirm"},)), step({"user": "answers", "accepted": True, "calls": [waits("a")]}, spins=spinning),
        step(settles("a"), is_done()))  # fmt: skip
    next_page = client(2, kind=0, url=f"{app}/next", entry_index=1, presentation_hint=0, is_restored=False, source=None)
    add("another_page", "Nobody waits any more. The user can come back later, and then nothing spins.",
        pulls("mails", calls=(waits("a"),)),
        step({"app": "opens", "url": f"{app}/next", "presentation_hint": 0}, {"server_gets": {"method": "GET", "url": f"{app}/next"}}, next_page, is_done()),
        step({"user": "goes_back", "by": 1}, client(2, kind=0, url=f"{app}/mail", entry_index=0, presentation_hint=0, is_restored=True, source=None)), step(settles("a")))  # fmt: skip
    add("the_window_closes", "Nothing comes after the end of the tab.", pulls("mails", calls=(waits("a"),)), step({"client": "closes_the_window"}, client(16)))

    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "How long a spinner stays after the user has pulled a view down: `event.waitUntil(promise)` of `refresh`, and `CRANE_EVENT_REFRESHED` (VML 6.2, SPEC.md Section 4.2).",
        "url": f"{app}/mail",
        "vml": vml,
        "scenarios_description": "Each one is about one tab, which shows `url`. The user `pulls` the view `id` down, and the client sends `refresh` as a `custom_event`. `calls` is what a script of the page does while it hears this event, the `click`, or the answer to its dialog. `event.waitUntil` is a call for the last `refresh` of the element `id`, with a `promise` that has a name here, and `throws` is the exception, or null. `promise.settled` says that this promise has ended: it has worked, or not. With `setAttribute`, a script changes something that the user can see. The client gets that as a commit, and `changes` names the element. `expected` lists what happens after each step, one after the other. In CRANE_EVENT_REFRESHED (`event_kind` 23), `id` is that of the element that `node_id` names. `spins` is for a client: these views have a spinner after the step. A tap on a button also has an end (CRANE_EVENT_ACTIVATED), which is not in here.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "events" / "refresh.json", doc)
    return doc


def generate_fonts_suite(out_dir: Path) -> dict[str, Any]:
    app = "https://app.example/"
    brand, light, wrong = app + "brand.ttf", app + "light.ttf", app + "brand.png"

    def page(*children: dict[str, Any]) -> dict[str, Any]:
        reset = {
            "op": "reset_document",
            "url": app,
            "title": None,
            "is_from_cache": False,
            "clears_saved_templates": False,
            "templates": [],
            "root": body(1, [*children, element(3, "Text")]),
        }
        return {"event_kind": 1, "ops": [reset]}

    def face(**attributes: str) -> dict[str, Any]:
        return element(2, "FontFace", attributes=[{"key": name, "value": value} for name, value in attributes.items()])

    def changes(*ops: dict[str, Any]) -> dict[str, Any]:
        return {"event_kind": 1, "ops": list(ops)}

    def sets(name: str, value: str) -> dict[str, Any]:
        return changes({"op": "set_attribute", "node_id": 2, "name": name, "value": value})

    def step(
        receives: list[dict[str, Any]],
        arrives: list[str],
        sends: list[tuple[int, str]],
        fonts: dict[str, str],
    ) -> dict[str, Any]:
        return {
            "receives": receives,
            "arrives": [{"url": url, "is_font": url != wrong} for url in arrives],
            "expected": {"sends": [{"node_id": node_id, "event_name": name} for node_id, name in sends], "fonts": fonts},
        }

    written = face(family="Brand", src="brand.ttf")
    loaded = step([page(written), font_event(2, "Brand", brand)], [brand], [(2, "load")], {"Brand": brand})
    remove = {"op": "remove_node", "node_id": 2}
    insert = {"op": "insert_subtree", "parent_id": 1, "previous_sibling_id": 3, "node": written}
    scenarios = [
        {
            "id": "a_font_loads",
            "description": "The element hears `load` when the font is there, whether or not it has the attribute `onload`.",
            "steps": [step([page(written), font_event(2, "Brand", brand)], [], [], {}), step([], [brand], [(2, "load")], {"Brand": brand})],
        },
        {
            "id": "a_font_in_the_head",
            "description": "The client does not have this element in its tree, but a script can wait for its font, too.",
            "steps": [step([page(), font_event(90, "Brand", brand)], [brand], [(90, "load")], {"Brand": brand})],
        },
        {
            "id": "a_font_of_a_stylesheet",
            "description": "It belongs to no element, so nobody hears of it.",
            "steps": [step([page(), font_event(0, "Brand", brand)], [brand], [], {"Brand": brand})],
        },
        {
            "id": "a_file_that_is_no_font",
            "description": "The element hears `error`.",
            "steps": [step([page(face(family="Brand", src="brand.png")), font_event(2, "Brand", wrong)], [wrong], [(2, "error")], {})],
        },
        {
            "id": "no_address",
            "description": "The page has written none, or one that is not valid. The element hears `error` at once.",
            "steps": [step([page(face(family="Brand")), font_event(2, "Brand", None)], [], [(2, "error")], {})],
        },
        {
            "id": "no_name",
            "description": "Nobody could use this font, so the client does not load it.",
            "steps": [step([page(face(src="brand.ttf")), font_event(2, "", brand)], [], [(2, "error")], {})],
        },
        {
            "id": "a_new_address",
            "description": "The new font replaces the one that the element had.",
            "steps": [loaded, step([sets("src", "light.ttf"), font_event(2, "Brand", light)], [light], [(2, "load")], {"Brand": light})],
        },
        {
            "id": "the_address_goes",
            "description": "The element has no font any more, and hears `error`.",
            "steps": [loaded, step([sets("src", ""), font_event(2, "Brand", None)], [], [(2, "error")], {})],
        },
        {
            "id": "a_new_name",
            "description": "The font has only the new name from now on. The client may already have the file.",
            "steps": [
                loaded,
                step([sets("family", "Headline"), font_event(2, "Headline", brand)], [brand], [(2, "load")], {"Headline": brand}),
            ],
        },
        {
            "id": "a_file_that_comes_too_late",
            "description": "The page has changed the address while the first file was on its way. That file does not count any more, and nobody hears of it.",
            "steps": [
                step([page(written), font_event(2, "Brand", brand)], [], [], {}),
                step([sets("src", "light.ttf"), font_event(2, "Brand", light)], [light], [(2, "load")], {"Brand": light}),
                step([], [brand], [], {"Brand": light}),
            ],
        },
        {
            "id": "an_element_that_is_moved",
            "description": "One commit takes the element out and puts it somewhere else. It keeps its font, and no event comes.",
            "steps": [loaded, step([changes(remove, insert)], [], [], {"Brand": brand})],
        },
        {
            "id": "an_element_that_goes",
            "description": "A commit takes the element out, and its font goes with it. No event says so. If a script puts the element back later, the font loads again.",
            "steps": [
                loaded,
                step([changes(remove)], [], [], {}),
                step([changes(insert), font_event(2, "Brand", brand)], [brand], [(2, "load")], {"Brand": brand}),
            ],
        },
        {
            "id": "a_full_copy",
            "description": "After a full copy of the same page, the client still has all fonts. The engine does not repeat them.",
            "steps": [loaded, step([page(written)], [], [], {"Brand": brand})],
        },
    ]
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What a client does with CRANE_EVENT_FONT_FACE (SPEC.md Sections 4.2 and 10.1).",
        "scenarios_description": "Each one is about one page. `receives` lists the events of the engine, and `arrives` the files that the client has asked for and that are there now, from the server or from a cache. `is_font` is false for a file that is something else. `sends` lists the `custom_event`s of the client in this step. `fonts` says which file the client uses for the name of a font after it. A name that is missing there is no font of this page.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "events" / "fonts.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 10: Markup (fixtures/vml/)
# ---------------------------------------------------------------------------


def generate_vml_suite(out_dir: Path) -> dict[str, Any]:
    warning = "FYRE-ATTR-001"

    def presence(attribute: str, value: str | None, expected: bool, diagnostic: str | None = None) -> dict[str, Any]:
        return {
            "attribute": attribute,
            "kind": "presence",
            "value": value,
            "expected": expected,
            "diagnostic": diagnostic,
        }

    def explicit(
        attribute: str, value: str | None, default: bool, expected: bool, diagnostic: str | None = None
    ) -> dict[str, Any]:
        return {**presence(attribute, value, expected, diagnostic), "kind": "explicit", "default": default}

    unknown_values = ["yes", "no", "on", "off", "2", "TRUE", "False", " true ", "null"]
    booleans = [
        presence("disabled", None, False),
        presence("disabled", "false", False),
        presence("disabled", "0", False),
        presence("disabled", "", True),
        presence("disabled", "true", True),
        presence("disabled", "1", True),
        presence("disabled", "disabled", True),
        presence("disabled", "hidden", False, warning),
    ]
    booleans += [presence("disabled", value, False, warning) for value in unknown_values]
    for name in ("hidden", "checked", "required", "readonly", "multiple", "autofocus", "decorative", "rich"):
        booleans += [presence(name, name, True), presence(name, "false", False)]
    for name, default in (("isOn", False), ("showsIndicators", True)):
        booleans += [
            explicit(name, None, default, default),
            explicit(name, "true", default, True),
            explicit(name, "1", default, True),
            explicit(name, "false", default, False),
            explicit(name, "0", default, False),
            explicit(name, "", default, True),
            explicit(name, name, default, default, warning),
        ]
        booleans += [explicit(name, value, default, default, warning) for value in unknown_values]
    for name in ("isPresented", "isExpanded", "aria-hidden", "aria-disabled", "aria-selected", "aria-expanded"):
        booleans += [
            explicit(name, "true", False, True),
            explicit(name, "false", False, False),
            # Only an `aria-` attribute has its default without a value, as WAI-ARIA says.
            explicit(name, "", False, not name.startswith("aria-")),
        ]
    booleans += [explicit("animate", "false", True, False), explicit("animate", "", True, True)]
    write_json(out_dir / "vml" / "boolean_attributes.json", {
        "schema_version": 1,
        "vml_spec_version": VML_SPEC_VERSION,
        "description": "Boolean attributes (VML SPEC.md Section 3.4). The client reports a wrong value, unless the attribute holds the value of a control: the engine reports that one (see control_values.json). `value` is null if the attribute is missing, and an empty text if it has no value. `default` is the value that the element has without an attribute of the kind `explicit`.",
        "cases": booleans,
    })

    def raw_text(case_id: str, description: str, head: str, *children: tuple[str, str]) -> dict[str, Any]:
        """Without `children`, the parser must refuse the document."""
        return {
            "id": case_id,
            "description": description,
            "vml": f"<vml><head>{head}</head><body><Text>After</Text></body></vml>",
            "expected": {"head": [{"tag_name": name, "text": content} for name, content in children]}
            if children
            else {"error": "not well-formed"},
        }

    raw_cases = [
        raw_text(
            "comparison_in_a_script",
            "`<` and `&&` need no escaping.",
            "<script>if (a < b && c > d) { run(); }</script>",
            ("script", "if (a < b && c > d) { run(); }"),
        ),
        raw_text(
            "nesting_in_a_style",
            "`&` and `>` belong to VSS.",
            "<style>\n  Button { &:hover { opacity(0.8); } }\n  VStack > Text { bold(); }\n</style>",
            ("style", "\n  Button { &:hover { opacity(0.8); } }\n  VStack > Text { bold(); }\n"),
        ),
        raw_text(
            "entities_stay_as_they_are",
            "No entity is replaced, not even an unknown one.",
            "<script>show('&lt;b&gt; &amp; &#65; &nope;')</script>",
            ("script", "show('&lt;b&gt; &amp; &#65; &nope;')"),
        ),
        raw_text(
            "entities_elsewhere_are_replaced",
            "Only <style> and <script> hold raw text.",
            "<title>a &lt; b &amp; c</title><style>Text { bold(); }</style>",
            ("title", "a < b & c"),
            ("style", "Text { bold(); }"),
        ),
        raw_text(
            "tags_inside_are_text",
            "A start tag, a comment and another end tag are text.",
            "<script>x = '<Text>Hi</Text></style><script>'; <!-- y --></script>",
            ("script", "x = '<Text>Hi</Text></style><script>'; <!-- y -->"),
        ),
        raw_text(
            "a_comment_does_not_hide_the_end",
            "The content ends inside the comment.",
            "<style>Text { bold(); } /* <!-- </style><script>go()</script>",
            ("style", "Text { bold(); } /* <!-- "),
            ("script", "go()"),
        ),
        raw_text(
            "end_tag_in_capitals_is_text",
            "Only the end tag in lowercase ends the content.",
            "<style>/* </STYLE> */</style><script>'</Script>'</script>",
            ("style", "/* </STYLE> */"),
            ("script", "'</Script>'"),
        ),
        raw_text(
            "end_tag_with_white_space",
            "White space may follow the name.",
            "<style>Text { bold(); }</style ><script>go()</script\n>",
            ("style", "Text { bold(); }"),
            ("script", "go()"),
        ),
        raw_text(
            "longer_name_is_no_end_tag",
            "After the name comes white space or `>`, and nothing else.",
            "<style>/* </styles> </style-x> </style/> */</style><script>'</scripted>'</script>",
            ("style", "/* </styles> </style-x> </style/> */"),
            ("script", "'</scripted>'"),
        ),
        raw_text(
            "cdata_around_everything",
            "The markers are left out.",
            "<style><![CDATA[VStack > Text { bold(); }]]></style><script><![CDATA[a < b && c]]></script>",
            ("style", "VStack > Text { bold(); }"),
            ("script", "a < b && c"),
        ),
        raw_text(
            "cdata_with_white_space_around_it",
            "The markers are left out, and the white space stays.",
            "<style>\n  <![CDATA[VStack > Text { bold(); }]]>\n</style>",
            ("style", "\n  VStack > Text { bold(); }\n"),
        ),
        raw_text(
            "cdata_around_a_part",
            "The markers are text like everything else.",
            "<script>a(); <![CDATA[ b(); ]]> c();</script>",
            ("script", "a(); <![CDATA[ b(); ]]> c();"),
        ),
        raw_text(
            "empty",
            "Without content, and with an empty-element tag. What follows is markup again.",
            '<style></style><script src="/app.js"/><title>Orders</title>',
            ("style", ""),
            ("script", ""),
            ("title", "Orders"),
        ),
        raw_text(
            "pascal_case_elements_are_ordinary",
            "<Style> and <Script> are elements of a dialect, not the reserved tags.",
            "<Style>a &lt; b</Style><Script>c &amp; d</Script>",
            ("Style", "a < b"),
            ("Script", "c & d"),
        ),
        raw_text("missing_end_tag", "The content never ends.", "<style>Text { bold(); }"),
    ]
    write_json(out_dir / "vml" / "raw_text.json", {
        "schema_version": 1,
        "vml_spec_version": VML_SPEC_VERSION,
        "description": "The content of <style> and <script> is raw text (VML SPEC.md Section 2.2). `head` lists the children of <head> with their text. The <body> always holds <Text>After</Text>, to show that the parser goes on correctly.",
        "cases": raw_cases,
    })

    def attributes(case_id: str, description: str, vml: str, *elements: tuple[str, dict[str, str]]) -> dict[str, Any]:
        """Without `elements`, the parser must refuse the document."""
        found = [{"tag_name": tag_name, "attributes": given} for tag_name, given in elements]
        return {
            "id": case_id,
            "description": description,
            "vml": vml,
            "expected": {"elements": found} if elements else {"error": "not well-formed"},
        }

    email = {"name": "email", "required": ""}
    attribute_cases = [
        attributes("at_the_end_of_a_tag", "Its value is an empty text.", '<TextField name="email" required/>', ("TextField", email)),
        attributes(
            "before_the_content",
            "The element has content as always.",
            '<Toggle name="news" isOn>Send me the news</Toggle>',
            ("Toggle", {"name": "news", "isOn": ""}),
        ),
        attributes(
            "between_others",
            "The next name comes after white space.",
            '<Toggle isOn name="news" disabled/>',
            ("Toggle", {"isOn": "", "name": "news", "disabled": ""}),
        ),
        attributes(
            "white_space_and_line_breaks",
            "They can stand before and after every name, and around `=`.",
            '<TextField\n  required\r\n  name = "email"\tautofocus\n></TextField>',
            ("TextField", {**email, "autofocus": ""}),
        ),
        attributes("empty_value", '`required=""` says the same.', '<TextField name="email" required=""/>', ("TextField", email)),
        attributes(
            "a_whole_page",
            "Also in the elements of the envelope and in the templates of <head>.",
            '<!doctype swiftui+vml>\n<vml><head><VStack template="launch" hidden><ProgressView/></VStack>'
            '<script defer src="/app.js"></script></head><body class><WebForm novalidate><TextField name="email" required/>'
            "</WebForm></body></vml>",
            ("vml", {}),
            ("head", {}),
            ("VStack", {"template": "launch", "hidden": ""}),
            ("ProgressView", {}),
            ("script", {"defer": "", "src": "/app.js"}),
            ("body", {"class": ""}),
            ("WebForm", {"novalidate": ""}),
            ("TextField", email),
        ),
        attributes("name_twice", "A name is there once.", "<Toggle isOn isOn/>"),
        attributes("name_twice_once_with_a_value", "Also if one of them has no value.", '<Toggle isOn="false" isOn/>'),
        attributes("value_without_quotes", "A value is in quotes.", "<TextField name=email/>"),
        attributes("sign_without_a_value", "After `=` comes a value.", "<TextField required=/>"),
        attributes("no_white_space", "White space stands before each name.", '<TextField name="email"required/>'),
        attributes(
            "line_breaks_in_a_value",
            "A value keeps its line breaks and tabs (Section 3.3). Every line break is a line feed, as in text.",
            '<TextEditor value="Milk\nBread\r\n\tEggs\rTea"/>',
            ("TextEditor", {"value": "Milk\nBread\n\tEggs\nTea"}),
        ),
        attributes(
            "line_breaks_written_as_entities",
            "An entity is the character that it names.",
            '<TextEditor value="&#13;&#10;&#9;"/>',
            ("TextEditor", {"value": "\r\n\t"}),
        ),
        attributes(
            "line_breaks_in_a_style",
            "In a `style` they are white space like any other, and do not separate modifiers (Section 11.1).",
            '<Text style="bold()\nitalic().padding\r\n(\t8)"/>',
            ("Text", {"style": "bold() italic().padding ( 8)"}),
        ),
        attributes(
            "names_with_signs",
            "A name can have every character except those that end it: white space, control characters, `\"`, `'`, `<`, "
            "`>`, `/` and `=` (Section 9).",
            '<VStack x-data="{ open: false }"><Button @click="open = !open" @keydown.enter.prevent #item :key="k" '
            '[title]="t" x-on:click.prevent="go" *if="1">Details</Button></VStack>',
            ("VStack", {"x-data": "{ open: false }"}),
            (
                "Button",
                {
                    "@click": "open = !open",
                    "@keydown.enter.prevent": "",
                    "#item": "",
                    ":key": "k",
                    "[title]": "t",
                    "x-on:click.prevent": "go",
                    "*if": "1",
                },
            ),
        ),
        attributes("name_with_signs_twice", "Such a name is also there once.", '<Button @click="a" @click="b"/>'),
        attributes("sign_that_ends_a_name", "A quote ends a name, and no value comes after it.", '<Button a"b/>'),
        attributes("element_name_with_a_sign", "The name of an element has no such signs.", "<@Button/>"),
    ]
    write_json(out_dir / "vml" / "attributes.json", {
        "schema_version": 1,
        "vml_spec_version": VML_SPEC_VERSION,
        "description": "An attribute can have no value, and then it is an empty text (VML SPEC.md Sections 3.4 and 9). A value keeps its line breaks and tabs (Section 3.3). `elements` lists every element in the order of the document with all of its attributes.",
        "cases": attribute_cases,
    })

    def page(
        case_id: str,
        description: str,
        root: dict[str, Any],
        shown: list[str],
        styles: list[str] | None = None,
        ops: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return {
            "id": case_id,
            "description": description,
            "root": root,
            "ops": ops or [],
            "expected": {"shown": shown, "styles_of_the_page": styles or [], "diagnostics": []},
        }

    def document(
        case_id: str, description: str, vml: str, shown: list[str], not_shown: tuple[str, str] | None = None
    ) -> dict[str, Any]:
        """`shown` names the elements in the body, and `not_shown` the element that holds text directly, with its text."""
        said = {"in": not_shown[0], "text": not_shown[1]} if not_shown else None
        return {"id": case_id, "description": description, "vml": vml, "expected": {"body": shown, "not_shown": said}}

    def part(case_id: str, description: str, source: str, *elements: str) -> dict[str, Any]:
        """Without `elements`, the parser must refuse the part."""
        expected = {"elements": list(elements)} if elements else {"error": "not well-formed"}
        return {"id": case_id, "description": description, "part": source, "expected": expected}

    documents = [
        document(
            "text_directly_in_vml",
            "It does not stop the page. It is not shown.",
            "<vml>Sales of the week<body><Text>After</Text></body></vml>",
            ["Text"],
            ("vml", "Sales of the week"),
        ),
        document(
            "text_after_the_body",
            "It can stand anywhere in <vml>.",
            "<vml><body><Text/></body>\n  Left over\n</vml>",
            ["Text"],
            ("vml", "Left over"),
        ),
        document(
            "text_directly_in_head",
            "The elements of <head> count as always.",
            "<vml><head>Draft<title>Orders</title></head><body><Text/></body></vml>",
            ["Text"],
            ("head", "Draft"),
        ),
        document(
            "a_cdata_section_is_text",
            "It is text like any other.",
            "<vml><head><![CDATA[x < y]]></head><body/></vml>",
            [],
            ("head", "x < y"),
        ),
        document(
            "text_without_a_body",
            "A page without a <body> shows its elements, and not this text.",
            "<vml>Hello<Text/></vml>",
            ["Text"],
            ("vml", "Hello"),
        ),
        document(
            "white_space_is_no_text",
            "The engine says nothing about it.",
            "<vml> <head>\n</head>\t<body><Text/></body> </vml>",
            ["Text"],
        ),
        document(
            "text_in_an_element_stays",
            "Only <vml> and <head> hold no text of their own.",
            "<vml><body>Shown<Text>Also shown</Text></body></vml>",
            ["Text"],
        ),
    ]
    parts = [
        part("several_elements", "A part of a page can have them.", "<Text>One</Text><Spacer/><Text>Two</Text>", "Text", "Spacer", "Text"),
        part(
            "comments_and_instructions_between_them",
            "They can stand before, between and after the elements.",
            "<?refresh?><!-- a -->\n<Text/> <!-- b --> <Text/>\n<?done ?>",
            "Text",
            "Text",
        ),
        part("text_after_the_elements", "No text stands beside the elements.", "<Text/>loose"),
        part("text_before_the_elements", "Also not before them.", "loose<Text/>"),
        part("no_element", "It has at least one.", "<!-- a -->"),
        part(
            "names_in_every_language",
            "The name of an element has letters of every language, with their marks.",
            "<Übersicht><Кнопка/><表示/><क्षेत्र/></Übersicht>",
            "Übersicht",
            "Кнопка",
            "表示",
            "क्षेत्र",
        ),
        part("an_emoji_is_no_name", "It is no letter.", "<😀/>"),
        part("an_arrow_is_no_name", "A sign of mathematics is no letter.", "<Go→/>"),
    ]
    write_json(out_dir / "vml" / "documents.json", {
        "schema_version": 1,
        "vml_spec_version": VML_SPEC_VERSION,
        "description": "What a whole document and a part of one can hold (VML SPEC.md Sections 3.2 and 9). `documents`: `body` names every element in the body in the order of the document. Text directly in <vml> or <head> does not stop the page and is not shown, and the console says so: `not_shown` names the element and the text, which is short here, because a longer one can be cut. `parts`: `elements` names every element in the order of the document.",
        "documents": documents,
        "parts": parts,
    })

    two = [element(2, "Text", [text(3, "One")]), element(4, "Image")]
    pages = [
        page("one_element", "The page is as large as its only element.", body(1, [element(2, "List")]), ["List"]),
        page("several_elements", "They are shown as if nothing were around them.", body(1, two), ["Text", "Image"]),
        page("empty", "An empty page shows nothing, and that is no mistake.", body(1, []), []),
        page(
            "comment",
            "A comment is never shown.",
            body(1, [element(5, "", kind=3, text_value=" Orders "), *two]),
            ["Text", "Image"],
        ),
        page(
            "styles",
            "The styles of <body> apply to the whole page. Its attributes are there for selectors and attr().",
            body(1, two, attributes=[{"key": "class", "value": "dark"}], resolved_style_statements=["bold()", "padding(8)"]),
            ["Text", "Image"],
            ["bold()", "padding(8)"],
        ),
        page(
            "changes",
            "Later commits can name <body> like every other element.",
            body(1, two),
            ["Divider", "Text", "Label"],
            ["italic()"],
            [
                {"op": "insert_subtree", "parent_id": 1, "previous_sibling_id": None, "node": element(6, "Divider")},
                {"op": "insert_subtree", "parent_id": 1, "previous_sibling_id": 2, "node": element(7, "Label")},
                {"op": "remove_node", "node_id": 4},
                {"op": "set_attribute", "node_id": 1, "name": "class", "value": "dark"},
                {"op": "set_resolved_styles", "node_id": 1, "statements": ["italic()"]},
            ],
        ),
    ]
    write_json(out_dir / "vml" / "page_body.json", {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "The root of every page is its <body> (client SPEC.md Section 4.2). A client shows only what is in it. `root` is the one in reset_document, and `ops` follow in the next commit. `shown` lists the elements at the top of the page.",
        "cases": pages,
    })
    return {"booleans": booleans, "raw_text": raw_cases, "attributes": attribute_cases, "documents": documents + parts, "pages": pages}


def generate_control_values(out_dir: Path) -> dict[str, Any]:
    def control(tag_name: str, schema: int, alias: str = "", **more: Any) -> dict[str, Any]:
        return {"tag_name": tag_name, "form_role": 2, "control_state_schema": schema, "value_alias": alias, **more}

    elements = [
        # The value of a form control is in the attribute of the dialect, and `value` is an alias of it (VML 6.2).
        control("Toggle", 2, "isOn"),
        control("CheckBox", 2, "IsChecked"),
        # These are no form controls, so the manifest names the attribute of their value.
        {"tag_name": "Section", "control_state_schema": 2, "value_attributes": ["isExpanded"], "default_value": "true"},
        {"tag_name": "Expander", "control_state_schema": 2, "value_attributes": ["open"], "presence_attributes": ["open"]},
        control("TextField", 1, "text"),
        control("List", 3, "selection"),
        # A list of another dialect, which has an attribute for `multiple`
        control("OrderList", 3, "selection", state_attributes=[state_attribute("multiple", "SelectionMode", "Multiple")]),
        control(
            "Slider",
            4,
            min_attributes=["min", "Minimum"],
            max_attributes=["max", "Maximum"],
            step_attributes=["step"],
            default_min="0",
            default_max="1",
        ),
        control("Stepper", 4, min_attributes=["min"], max_attributes=["max"]),
        control("Picker", 3, "selection"),
        control("RatingControl", 4, "Value", default_value="3"),
        control("PinField", 4, value_is_secret=True),
        control(
            "DatePicker",
            5,
            "selection",
            default_value="now",
            min_attributes=["min"],
            max_attributes=["max"],
            state_attributes=[
                {"state": 8, "state_name": "day_only", "name": "displayedComponents", "value": "date"},
                {"state": 9, "state_name": "time_only", "name": "displayedComponents", "value": "hourAndMinute"},
                {"state": 9, "state_name": "time_only", "name": "displayedComponents", "value": "hourMinuteAndSecond"},
                {"state": 11, "state_name": "seconds", "name": "displayedComponents", "value": "hourMinuteAndSecond"},
            ],
        ),
        control("MultiDatePicker", 6, "selection", min_attributes=["min"], max_attributes=["max"]),
        control(
            "ColorPicker",
            7,
            "selection",
            default_value="#000000",
            state_attributes=[{"state": 10, "state_name": "opaque", "name": "supportsOpacity", "value": "false"}],
        ),
        control("ColorWell", 7, "color"),
        # Controls of an app, with a value of their own. One has a default.
        control("PriceRange", 9),
        control("Drawing", 9, default_value="[]"),
    ]

    def warning(*contains: str, hides: str | None = None) -> dict[str, Any]:
        return {"contains": list(contains), "hides": [hides] if hides else []}

    def gives(state: dict[str, Any], *warnings: dict[str, Any]) -> dict[str, Any]:
        return {"control_state": state, "warnings": list(warnings)}

    def typed(value: str) -> dict[str, Any]:
        return {"kind": "text", "value": value, "selection_start": None, "selection_end": None}

    def number(value: float, low: float | None = None, high: float | None = None, step: float | None = None) -> dict[str, Any]:
        return {"kind": "numeric", "value": value, "min": low, "max": high, "step": step}

    def chosen(*values: str) -> dict[str, Any]:
        return {"kind": "selection", "values": list(values)}

    def dates(*values: str) -> dict[str, Any]:
        return {"kind": "multi_date", "values": list(values)}

    def date(value: str) -> dict[str, Any]:
        return {"kind": "date", "value": value}

    def color(value: str) -> dict[str, Any]:
        return {"kind": "color", "value": value}

    def own(value: str) -> dict[str, Any]:
        return {"kind": "json", "value": value}

    on, off = {"kind": "checked", "value": True}, {"kind": "checked", "value": False}

    values: list[tuple[str, dict[str, Any]]] = [
        # A boolean says `true` or `false`, unless the manifest says that it only has to be there.
        ("<Toggle/>", gives(off)),
        ('<Toggle isOn="true"/>', gives(on)),
        ('<Toggle isOn="1"/>', gives(on)),
        ('<Toggle isOn="True"/>', gives(on)),
        ('<Toggle isOn="false"/>', gives(off)),
        ('<Toggle isOn="0"/>', gives(off)),
        ('<Toggle isOn="False"/>', gives(off)),
        # Without a value, it is true, and nobody is warned.
        ("<Toggle isOn/>", gives(on)),
        ('<Toggle isOn=""/>', gives(on)),
        ('<Toggle isOn="isOn"/>', gives(off, warning("Toggle", "isOn", "isOn", "false"))),
        ('<Toggle isOn="TRUE"/>', gives(off, warning("Toggle", "isOn", "TRUE", "false"))),
        ('<Toggle id="wifi" isOn="yes"/>', gives(off, warning("Toggle", "wifi", "isOn", "yes", "false"))),
        ("<CheckBox IsChecked/>", gives(on)),
        ('<CheckBox IsChecked=""/>', gives(on)),
        # The alias `value` does all that the attribute does.
        ('<Toggle value="true"/>', gives(on)),
        ('<Toggle value="false"/>', gives(off)),
        ("<Toggle value/>", gives(on)),
        ('<Toggle value="yes"/>', gives(off, warning("Toggle", "value", "yes", "false"))),
        ("<CheckBox value/>", gives(on)),
        # The attribute counts before the alias, also if it cannot be read.
        ('<Toggle isOn="false" value="true"/>', gives(off)),
        ('<Toggle value="false" isOn="true"/>', gives(on)),
        ('<Toggle isOn="yes" value="true"/>', gives(off, warning("Toggle", "isOn", "yes", "false"))),
        # Only these two words say the value of a control.
        ("<Toggle checked/>", gives(off)),
        # What is no control can have an attribute that only has to be there, if the manifest says so.
        ('<Expander open=""/>', gives(on)),
        ('<Expander open="open"/>', gives(on)),
        ('<Expander open="false"/>', gives(off)),
        ('<Expander open="yes"/>', gives(off, warning("Expander", "open", "yes", "false"))),
        # The default counts without a value, and instead of one that cannot be read.
        ("<Section/>", gives(on)),
        ('<Section isExpanded="false"/>', gives(off)),
        ('<Section isExpanded="no"/>', gives(on, warning("Section", "isExpanded", "no", "true"))),
        ("<Section isExpanded/>", gives(on)),
        ('<Section isExpanded=""/>', gives(on)),
        # Everything can be a text.
        ("<TextField/>", gives(typed(""))),
        ("<TextField text/>", gives(typed(""))),
        ('<TextField text="Ada"/>', gives(typed("Ada"))),
        ('<TextField value="Ada"/>', gives(typed("Ada"))),
        ('<TextField text="" value="Ada"/>', gives(typed(""))),
        ('<TextField value="Ada" text="Grace"/>', gives(typed("Grace"))),
        ('<TextField text=" NaN "/>', gives(typed(" NaN "))),
        ("<TextField text='[\"a\"]'/>", gives(typed('["a"]'))),
        # A JSON list of texts is a list. Everything else is one text, or texts between commas if several can be chosen.
        ("<List/>", gives(chosen())),
        ('<List selection=""/>', gives(chosen())),
        ('<List selection="inbox"/>', gives(chosen("inbox"))),
        ('<List value="inbox"/>', gives(chosen("inbox"))),
        ('<List selection="inbox" value="archive"/>', gives(chosen("inbox"))),
        ('<List selection="inbox, archive"/>', gives(chosen("inbox, archive"))),
        # `multiple` says nothing about a selection, unless the manifest names an attribute for it.
        ('<List selection="inbox, archive" multiple=""/>', gives(chosen("inbox, archive"))),
        ('<OrderList selection="inbox, archive" SelectionMode="Multiple"/>', gives(chosen("inbox", "archive"))),
        ('<OrderList selection="inbox, archive" SelectionMode="Single"/>', gives(chosen("inbox, archive"))),
        ("<List selection='[\"inbox\", \"archive\"]'/>", gives(chosen("inbox", "archive"))),
        ("<List selection=' [\"a, b\", \"\"] '/>", gives(chosen("a, b", ""))),
        ('<List selection="[]"/>', gives(chosen())),
        ('<List selection="[1, 2]"/>', gives(chosen("[1, 2]"))),
        ('<List selection="[draft]"/>', gives(chosen("[draft]"))),
        ("<List selection='[\"inbox\"'/>", gives(chosen('["inbox"'))),
        # An empty selection selects nothing, unless something inside has an empty tag.
        ('<Picker selection=""><Text tag="s">Small</Text></Picker>', gives(chosen())),
        ('<Picker selection=""><Text tag="">Any</Text><Text tag="s">Small</Text></Picker>', gives(chosen(""))),
        ('<Picker><Section><Text tag="">Any</Text></Section><Text tag="s">Small</Text></Picker>', gives(chosen(""))),
        ('<Picker selection="s"><Text tag="">Any</Text><Text tag="s">Small</Text></Picker>', gives(chosen("s"))),
        # Without a value and a default, a number is the lowest one of its range, or 0.
        ("<Stepper/>", gives(number(0.0))),
        ('<Stepper value="7"/>', gives(number(7.0))),
        ('<Stepper min="2"/>', gives(number(2.0, 2.0))),
        ('<Slider min="-2" max="2" step="0.5"/>', gives(number(-2.0, -2.0, 2.0, 0.5))),
        ('<Slider value="" min="1" max="5"/>', gives(number(1.0, 1.0, 5.0))),
        ('<Slider value=" 42.5 " Minimum="1" Maximum="1e2"/>', gives(number(42.5, 1.0, 100.0))),
        ('<Slider value="loud" min="1" max="5"/>', gives(number(1.0, 1.0, 5.0), warning("Slider", "value", "loud", "1"))),
        ('<Stepper value="NaN"/>', gives(number(0.0), warning("Stepper", "value", "NaN", "0"))),
        ('<Stepper value="Infinity"/>', gives(number(0.0), warning("Stepper", "value", "Infinity", "0"))),
        ('<Stepper value="0x10"/>', gives(number(0.0), warning("Stepper", "value", "0x10", "0"))),
        ('<Stepper value="1e999"/>', gives(number(0.0), warning("Stepper", "value", "1e999", "0"))),
        ('<Stepper value="1,5"/>', gives(number(0.0), warning("Stepper", "value", "1,5", "0"))),
        # The manifest can say where a range ends without an attribute, or with one that cannot be read.
        ("<Slider/>", gives(number(0.0, 0.0, 1.0))),
        ('<Slider value="7"/>', gives(number(1.0, 0.0, 1.0))),
        ('<Slider value="7" max="10"/>', gives(number(7.0, 0.0, 10.0))),
        ('<Slider value="0.5" min="0.25" Minimum="NaN" max=""/>', gives(number(0.5, 0.25, 1.0))),
        ('<Slider value="2" min="3"/>', gives(number(2.0, 1.0, 3.0), warning("Slider", "min", "3"))),
        (
            '<Slider id="volume" value="0.5" min="NaN" max="loud" step="a"/>',
            gives(
                number(0.5, 0.0, 1.0),
                warning("Slider", "volume", "min", "NaN"),
                warning("Slider", "volume", "max", "loud"),
                warning("Slider", "volume", "step", "a"),
            ),
        ),
        ("<RatingControl/>", gives(number(3.0))),
        ('<RatingControl Value="0"/>', gives(number(0.0))),
        ('<RatingControl Value="good"/>', gives(number(3.0), warning("RatingControl", "Value", "good", "3"))),
        ('<RatingControl value="4"/>', gives(number(4.0))),
        ('<RatingControl Value="2" value="1"/>', gives(number(2.0))),
        # A date is a day, with or without a time.
        # A number is never outside of its range. No attribute holds both ends of it, because that would be code of a language.
        ('<Slider value="12" min="0" max="10"/>', gives(number(10.0, 0.0, 10.0))),
        ('<Slider value="-1" min="0" max="10"/>', gives(number(0.0, 0.0, 10.0))),
        ('<Slider value="10" min="0" max="10"/>', gives(number(10.0, 0.0, 10.0))),
        ('<Slider value="0.3" min="0" max="1" step="0.25"/>', gives(number(0.3, 0.0, 1.0, 0.25))),
        ('<Slider Minimum="2" Maximum="5"/>', gives(number(2.0, 2.0, 5.0))),
        ('<Slider value="7" Minimum=" -5.5 " Maximum="5"/>', gives(number(5.0, -5.5, 5.0))),
        ('<Slider value="7" min="1" Minimum="0" Maximum="5"/>', gives(number(5.0, 1.0, 5.0))),
        ('<Slider value="7" in="0...10"/>', gives(number(1.0, 0.0, 1.0))),
        ('<Slider value="7" max="0...10"/>', gives(number(1.0, 0.0, 1.0), warning("Slider", "max", "0...10"))),
        (
            '<Slider value="12" min="10" max="0"/>',
            gives(number(10.0, 0.0, 10.0), warning("Slider", "min", "10", "max", "0")),
        ),
        # A date is written as the control shows it, in the time zone of the user. Only a time without a day can have seconds.
        ('<DatePicker selection="2026-12-24T18:30"/>', gives(date("2026-12-24T18:30"))),
        ('<DatePicker value="2026-12-24T18:30"/>', gives(date("2026-12-24T18:30"))),
        ('<DatePicker selection=" 2026-12-24 18:30:59.5 "/>', gives(date("2026-12-24T18:30"))),
        ('<DatePicker selection="2026-12-24"/>', gives(date("2026-12-24T00:00"))),
        ('<DatePicker selection="2026-12-24" displayedComponents="date"/>', gives(date("2026-12-24"))),
        ('<DatePicker selection="2026-12-24T18:30" displayedComponents="date"/>', gives(date("2026-12-24"))),
        ('<DatePicker selection="18:30" displayedComponents="hourAndMinute"/>', gives(date("18:30"))),
        ('<DatePicker selection="2026-12-24T18:30:15" displayedComponents="hourAndMinute"/>', gives(date("18:30"))),
        ('<DatePicker selection="2026-12-24" displayedComponents="hourAndMinute"/>', gives(date("00:00"))),
        ('<DatePicker selection="2026-12-24T18:30" displayedComponents="date, hourAndMinute"/>', gives(date("2026-12-24T18:30"))),
        ('<DatePicker selection="18:30:15" displayedComponents="hourMinuteAndSecond"/>', gives(date("18:30:15"))),
        ('<DatePicker selection="18:30" displayedComponents="hourMinuteAndSecond"/>', gives(date("18:30:00"))),
        ('<DatePicker selection=" 00:04:31.75 " displayedComponents="hourMinuteAndSecond"/>', gives(date("00:04:31"))),
        ('<DatePicker selection="2026-12-24T18:30:15" displayedComponents="hourMinuteAndSecond"/>', gives(date("18:30:15"))),
        ('<DatePicker selection="2026-07-01T17:30:15Z" displayedComponents="hourMinuteAndSecond"/>', gives(date("19:30:15"))),
        ('<DatePicker selection="2026-12-24" displayedComponents="hourMinuteAndSecond"/>', gives(date("00:00:00"))),
        # Berlin is one hour ahead in winter, and two in summer. So it can be another day there.
        ('<DatePicker selection="2026-12-24T17:30:00Z"/>', gives(date("2026-12-24T18:30"))),
        ('<DatePicker selection="2026-07-01T17:30:00Z"/>', gives(date("2026-07-01T19:30"))),
        ('<DatePicker selection="2026-12-24T18:30:00.5+01:00"/>', gives(date("2026-12-24T18:30"))),
        ('<DatePicker selection="2026-12-31T18:30-05:00"/>', gives(date("2027-01-01T00:30"))),
        ('<DatePicker selection="2026-12-24T23:30:00Z" displayedComponents="date"/>', gives(date("2026-12-25"))),
        # It cannot be empty. Without a date, it has the moment when it came into the page.
        ("<DatePicker/>", gives(date("2026-12-24T18:30"))),
        ('<DatePicker selection=""/>', gives(date("2026-12-24T18:30"))),
        ('<DatePicker displayedComponents="date"/>', gives(date("2026-12-24"))),
        ('<DatePicker displayedComponents="hourAndMinute"/>', gives(date("18:30"))),
        ('<DatePicker displayedComponents="hourMinuteAndSecond"/>', gives(date("18:30:15"))),
        (
            '<DatePicker selection="18:30:60" displayedComponents="hourMinuteAndSecond"/>',
            gives(date("18:30:15"), warning("DatePicker", "selection", "18:30:60")),
        ),
        ('<DatePicker selection="tomorrow"/>', gives(date("2026-12-24T18:30"), warning("DatePicker", "selection", "tomorrow"))),
        ('<DatePicker selection="24.12.2026"/>', gives(date("2026-12-24T18:30"), warning("DatePicker", "selection", "24.12.2026"))),
        ('<DatePicker selection="18:30"/>', gives(date("2026-12-24T18:30"), warning("DatePicker", "selection", "18:30"))),
        (
            '<DatePicker selection="09:00" displayedComponents="date"/>',
            gives(date("2026-12-24"), warning("DatePicker", "selection", "09:00")),
        ),
        ('<DatePicker selection="2026-02-29"/>', gives(date("2026-12-24T18:30"), warning("DatePicker", "selection", "2026-02-29"))),
        (
            '<DatePicker selection="2026-12-24T24:30"/>',
            gives(date("2026-12-24T18:30"), warning("DatePicker", "selection", "2026-12-24T24:30")),
        ),
        # It is never outside of its range, also not without a value.
        ('<DatePicker selection="2026-12-24T18:30" min="2026-12-24T20:00"/>', gives(date("2026-12-24T20:00"))),
        ('<DatePicker selection="2026-12-24T18:30" max="2026-12-24T17:00:00Z"/>', gives(date("2026-12-24T18:00"))),
        ('<DatePicker selection="2026-12-24" min="2027-01-01" displayedComponents="date"/>', gives(date("2027-01-01"))),
        ('<DatePicker selection="2026-12-24" max="2026-12-24" displayedComponents="date"/>', gives(date("2026-12-24"))),
        ('<DatePicker selection="18:30" min="08:00" max="12:15" displayedComponents="hourAndMinute"/>', gives(date("12:15"))),
        ('<DatePicker selection="18:30:40" max="18:30:20" displayedComponents="hourMinuteAndSecond"/>', gives(date("18:30:20"))),
        ('<DatePicker selection="18:30:10" min="18:30:20" displayedComponents="hourMinuteAndSecond"/>', gives(date("18:30:20"))),
        ('<DatePicker selection="18:30:20" min="18:30:20" max="18:31" displayedComponents="hourMinuteAndSecond"/>', gives(date("18:30:20"))),
        # Without seconds, only the minutes count.
        ('<DatePicker selection="18:30:40" max="18:30:20" displayedComponents="hourAndMinute"/>', gives(date("18:30"))),
        ('<DatePicker min="2027-01-01T09:00"/>', gives(date("2027-01-01T09:00"))),
        (
            '<DatePicker selection="2026-12-24T18:30" min="soon"/>',
            gives(date("2026-12-24T18:30"), warning("DatePicker", "min", "soon")),
        ),
        # Several days are written with the earliest first. The wrong ones and those outside of the range are left out.
        ("<MultiDatePicker/>", gives(dates())),
        ('<MultiDatePicker selection="2026-12-24, 2026-12-31"/>', gives(dates("2026-12-24", "2026-12-31"))),
        ("<MultiDatePicker selection='[\"2026-12-31\", \"2026-12-24\"]'/>", gives(dates("2026-12-24", "2026-12-31"))),
        ('<MultiDatePicker selection="2026-12-24T23:30:00Z"/>', gives(dates("2026-12-25"))),
        (
            '<MultiDatePicker selection="2026-12-24, tomorrow"/>',
            gives(dates("2026-12-24"), warning("MultiDatePicker", "selection", "2026-12-24, tomorrow")),
        ),
        ('<MultiDatePicker selection="tomorrow"/>', gives(dates(), warning("MultiDatePicker", "selection", "tomorrow"))),
        ('<MultiDatePicker selection="2026-12-10, 2026-12-24" min="2026-12-20"/>', gives(dates("2026-12-24"))),
        ('<MultiDatePicker selection="2026-12-20, 2026-12-21" max="2026-12-20"/>', gives(dates("2026-12-20"))),
        # A color is one that CSS knows. It is written as in HTML, and with the opacity only if it is translucent.
        ('<ColorPicker selection="#FF9500"/>', gives(color("#ff9500"))),
        ('<ColorPicker selection="#F90"/>', gives(color("#ff9900"))),
        ('<ColorPicker selection=" RebeccaPurple "/>', gives(color("#663399"))),
        ('<ColorPicker selection="rgb(26 43 60)"/>', gives(color("#1a2b3c"))),
        ('<ColorPicker selection="rgb(26 43 60 / 100%)"/>', gives(color("#1a2b3c"))),
        ('<ColorPicker selection="rgb(255 128 0 / 40%)"/>', gives(color("color(srgb 1 0.501961 0 / 0.4)"))),
        ('<ColorPicker selection="#FF950080"/>', gives(color("color(srgb 1 0.584314 0 / 0.501961)"))),
        ('<ColorPicker selection="#0000"/>', gives(color("color(srgb 0 0 0 / 0)"))),
        ('<ColorPicker selection="rgb(255 128 0 / 40%)" supportsOpacity="false"/>', gives(color("#ff8000"))),
        ('<ColorPicker selection="rgb(255 128 0 / 40%)" supportsOpacity="true"/>', gives(color("color(srgb 1 0.501961 0 / 0.4)"))),
        # Without a color, the default of the manifest counts. A control that has none can be empty.
        ("<ColorPicker/>", gives(color("#000000"))),
        ('<ColorPicker selection=""/>', gives(color("#000000"))),
        ('<ColorPicker selection="FF9500"/>', gives(color("#000000"), warning("ColorPicker", "selection", "FF9500"))),
        ('<ColorPicker selection="reddish"/>', gives(color("#000000"), warning("ColorPicker", "selection", "reddish"))),
        ("<ColorWell/>", gives(color(""))),
        ('<ColorWell color="reddish"/>', gives(color(""), warning("ColorWell", "color", "reddish"))),
        # A value of a type of its own is JSON. It is written without spaces, its members stay in their order, and its
        # numbers stay as they are written. `null` and an empty text are no value.
        ("<PriceRange/>", gives(own(""))),
        ('<PriceRange value=""/>', gives(own(""))),
        ('<PriceRange value="null"/>', gives(own(""))),
        ('''<PriceRange value='{"low": 20, "high": 80}'/>''', gives(own('{"low":20,"high":80}'))),
        ('''<PriceRange value=' { "high" : 80.0, "low": 2e1 } '/>''', gives(own('{"high":80.0,"low":2e1}'))),
        ('''<PriceRange value='{"low": 1, "note": "Zoë, 2 \u20ac", "low": 2}'/>''', gives(own('{"low":2,"note":"Zoë, 2 €"}'))),
        ('''<PriceRange value='[3, [true, null], {}]'/>''', gives(own("[3,[true,null],{}]"))),
        ('<PriceRange value="20"/>', gives(own("20"))),
        ('''<PriceRange value='{low: 20}'/>''', gives(own(""), warning("PriceRange", "value", "{low: 20}"))),
        ('<PriceRange value="NaN"/>', gives(own(""), warning("PriceRange", "value", "NaN"))),
        ("<Drawing/>", gives(own("[]"))),
        ('<Drawing value="null"/>', gives(own("[]"))),
        ('''<Drawing value='[1'/>''', gives(own("[]"), warning("Drawing", "value", "[1"))),
        # A secret is in no message.
        ('<PinField id="pin" value="12a4"/>', gives(number(0.0), warning("PinField", "pin", "value", "0", hides="12a4"))),
        ('<Toggle isOn="t0ken" hidden=""/>', gives(off, warning("Toggle", "isOn", "false", hides="t0ken"))),
        ('<Toggle isOn="t0ken" hidden="false"/>', gives(off, warning("Toggle", "isOn", "t0ken", "false"))),
        # These are not the value of the control. The client reports them.
        ('<Toggle isOn="true" disabled="yes" animate="yes"/>', gives(on)),
    ]
    cases = [{"vml": vml, "expected": expected} for vml, expected in values]

    # Declarations of an element that the engine refuses, also when they are the only ones of a manifest
    refused = [
        {
            "id": "a_control_that_names_its_value_attributes",
            "description": "A form control names no attributes for its value. Its `value_alias` is the attribute that `value` is an alias of.",
            "element": {"tag_name": "Toggle", "form_role": 2, "control_state_schema": 2, "value_attributes": ["isOn"]},
        },
        {
            "id": "value_as_the_alias",
            "description": "`value` is no alias of itself.",
            "element": control("Field", 1, "value"),
        },
        {
            "id": "an_alias_of_what_is_no_control",
            "description": "It names the attribute of its value with `value_attributes`.",
            "element": {"tag_name": "Section", "control_state_schema": 2, "value_alias": "isExpanded"},
        },
        {
            "id": "members_of_a_text",
            "description": "Only a value of the type `json` has members that a form can send.",
            "element": control("Field", 1, sends_each_member=True),
        },
    ]

    def loads(vml: str, expected: dict[str, Any]) -> dict[str, Any]:
        return {"loads": vml, "expected": expected}

    def page_sets(name: str, value: str, expected: dict[str, Any]) -> dict[str, Any]:
        return {"page_sets": {"name": name, "value": value}, "expected": expected}

    def page_removes(name: str, expected: dict[str, Any]) -> dict[str, Any]:
        return {"page_removes": name, "expected": expected}

    def user_changes(state: dict[str, Any]) -> dict[str, Any]:
        return {"user_changes": state, "expected": {**gives(state), "events": ["input"]}}

    def client_keeps(state: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
        return {"client_keeps": state, "expected": {**gives(result), "events": []}}

    def script_changes(state: dict[str, Any]) -> dict[str, Any]:
        return {"script_changes": state, "expected": gives(state)}

    def comes_back_later(state: dict[str, Any]) -> dict[str, Any]:
        return {"comes_back_later": True, "expected": gives(state)}

    says_yes = warning("Toggle", "isOn", "yes", "false")
    low, high = '{"low":20,"high":80}', '{"low":30,"high":40}'
    scenarios = [
        {
            "id": "the_page_takes_the_value_away",
            "description": "The default counts again.",
            "steps": [loads('<Section isExpanded="false"/>', gives(off)), page_removes("isExpanded", gives(on))],
        },
        {
            "id": "the_user_has_changed_the_value",
            "description": "It stays, as an edit in a browser does when a script removes the attribute `value`.",
            "steps": [
                loads('<Section isExpanded="true"/>', gives(on)),
                user_changes(off),
                page_removes("isExpanded", gives(off)),
            ],
        },
        {
            "id": "a_script_has_changed_the_value",
            "description": "It has set the property of the element and no attribute. This value stays, too.",
            "steps": [
                loads('<TextField value="Ada"/>', gives(typed("Ada"))),
                script_changes(typed("Grace")),
                page_removes("value", gives(typed("Grace"))),
            ],
        },
        {
            "id": "the_page_sets_the_value_after_an_edit",
            "description": "What the page sets always counts. From then on, nobody has changed the value.",
            "steps": [
                loads("<Section/>", gives(on)),
                user_changes(off),
                page_sets("isExpanded", "true", gives(on)),
                user_changes(off),
                page_sets("isExpanded", "false", gives(off)),
                page_removes("isExpanded", gives(on)),
            ],
        },
        {
            "id": "other_attributes_after_an_edit",
            "description": "They do not take the value of the user away.",
            "steps": [
                loads('<Slider value="2" max="10"/>', gives(number(2.0, 0.0, 10.0))),
                user_changes(number(7.0, 0.0, 10.0)),
                page_sets("min", "3", gives(number(7.0, 3.0, 10.0))),
            ],
        },
        {
            "id": "a_range_that_changes_after_an_edit",
            "description": "The value moves to the nearest end of the new range, and stays there.",
            "steps": [
                loads('<Slider value="2" max="10"/>', gives(number(2.0, 0.0, 10.0))),
                user_changes(number(7.0, 0.0, 10.0)),
                page_sets("max", "5", gives(number(5.0, 0.0, 5.0))),
                page_sets("max", "10", gives(number(5.0, 0.0, 10.0))),
            ],
        },
        {
            "id": "a_date_that_the_page_takes_away",
            "description": "The default is the moment when the element came into the page, also later.",
            "steps": [
                loads('<DatePicker selection="2027-01-01T09:00"/>', gives(date("2027-01-01T09:00"))),
                page_removes("selection", gives(date("2026-12-24T18:30"))),
                page_sets("displayedComponents", "date", gives(date("2026-12-24"))),
            ],
        },
        {
            "id": "a_time_with_seconds",
            "description": "It always has all three parts, whoever has set it. If the control does not show the seconds any more, they are gone.",
            "steps": [
                loads('<DatePicker selection="00:04:31" displayedComponents="hourMinuteAndSecond"/>', gives(date("00:04:31"))),
                user_changes(date("00:04:29")),
                {"script_changes": date("00:05"), "expected": gives(date("00:05:00"))},
                user_changes(date("00:04:27")),
                page_sets("min", "00:04:28", gives(date("00:04:28"))),
                page_sets("displayedComponents", "hourAndMinute", gives(date("00:04"))),
            ],
        },
        {
            "id": "a_color_that_the_user_changes",
            "description": "A client can send any color of CSS. The engine writes it like every other.",
            "steps": [
                loads('<ColorPicker selection="red"/>', gives(color("#ff0000"))),
                {"user_changes": color("rgb(26 43 60)"), "expected": {**gives(color("#1a2b3c")), "events": ["input"]}},
                {"script_changes": color("RebeccaPurple"), "expected": gives(color("#663399"))},
            ],
        },
        {
            "id": "other_attributes_without_an_edit",
            "description": "Without a value, the number follows the lowest one, and an attribute of the manifest makes a list of the text.",
            "steps": [
                loads('<Slider max="10"/>', gives(number(0.0, 0.0, 10.0))),
                page_sets("min", "3", gives(number(3.0, 3.0, 10.0))),
                loads('<OrderList selection="inbox, archive"/>', gives(chosen("inbox, archive"))),
                page_sets("SelectionMode", "Multiple", gives(chosen("inbox", "archive"))),
            ],
        },
        {
            "id": "one_message_for_each_value",
            "description": "The engine does not repeat it, also not when the client asks for a full copy.",
            "steps": [
                loads("<Toggle/>", gives(off)),
                page_sets("isOn", "yes", gives(off, says_yes)),
                page_sets("isOn", "true", gives(on)),
                page_sets("isOn", "yes", gives(off)),
                page_sets("isOn", "no", gives(off, warning("Toggle", "isOn", "no", "false"))),
                {"asks_for_a_copy": True, "expected": gives(off)},
            ],
        },
        {
            "id": "a_new_page_says_it_again",
            "description": "After a reload, the page starts anew.",
            "steps": [
                loads('<Toggle isOn="yes"/>', gives(off, says_yes)),
                page_sets("isOn", "true", gives(on)),
                {"reloads": True, "expected": gives(off, says_yes)},
            ],
        },
        {
            "id": "back_to_chosen_rows",
            "description": "The engine builds the page again and puts back what the user has chosen, as browsers do with `<select>`. The selected tab comes back in the same way.",
            "steps": [
                loads('<List selection="inbox"/>', gives(chosen("inbox"))),
                user_changes(chosen("archive")),
                comes_back_later(chosen("archive")),
            ],
        },
        {
            "id": "the_user_stays_in_the_same_tab",
            "description": "The user has chosen this tab on the page before, and the next one selects its first tab. So the client tells the engine, and a script finds the right tab. The page hears nothing, because the user has done nothing on it. If it is built again later, it still has this tab.",
            "steps": [
                loads('<List selection="inbox"/>', gives(chosen("inbox"))),
                client_keeps(chosen("settings"), chosen("settings")),
                comes_back_later(chosen("settings")),
                client_keeps(chosen("help"), chosen("help")),
                user_changes(chosen("inbox")),
            ],
        },
        {
            "id": "the_page_has_selected_another_tab_meanwhile",
            "description": "What a page selects after it has come counts more than what the client has kept from the page before. But the user can always choose another one.",
            "steps": [
                loads('<List selection="inbox"/>', gives(chosen("inbox"))),
                script_changes(chosen("help")),
                client_keeps(chosen("settings"), chosen("help")),
                user_changes(chosen("settings")),
                loads('<List selection="inbox"/>', gives(chosen("inbox"))),
                page_sets("selection", "help", gives(chosen("help"))),
                client_keeps(chosen("settings"), chosen("help")),
            ],
        },
        {
            "id": "back_to_an_open_section",
            "description": "It is open or closed as the page says, like `<details>` in Chrome and Firefox.",
            "steps": [
                loads('<Section isExpanded="false"/>', gives(off)),
                user_changes(on),
                comes_back_later(off),
            ],
        },
        {
            "id": "back_to_a_text_that_the_page_has_repeated",
            "description": "A live page often writes into the attribute what the user has typed. It is still the text of the user. What the page itself has written is gone, because its scripts start anew.",
            "steps": [
                loads('<TextField value="old"/>', gives(typed("old"))),
                user_changes(typed("new")),
                page_sets("value", "new", gives(typed("new"))),
                comes_back_later(typed("new")),
                page_sets("value", "other", gives(typed("other"))),
                comes_back_later(typed("old")),
            ],
        },
        {
            "id": "the_next_attribute_holds_the_value",
            "description": "A wrong attribute only matters while it counts.",
            "steps": [
                loads('<Toggle isOn="true" value="yes"/>', gives(on)),
                page_removes("isOn", gives(off, warning("Toggle", "value", "yes", "false"))),
                page_sets("isOn", "true", gives(on)),
            ],
        },
        {
            "id": "the_attribute_counts_before_the_alias",
            "description": "While the attribute is there, a change of the alias `value` changes nothing.",
            "steps": [
                loads('<Toggle value="true"/>', gives(on)),
                page_sets("isOn", "false", gives(off)),
                page_sets("value", "true", gives(off)),
                page_removes("isOn", gives(on)),
            ],
        },
        {
            "id": "a_value_of_its_own",
            "description": "Whoever sets it, the engine writes it in one way. The page can take its value away and set another one, and the user can take the value away.",
            "steps": [
                loads(f"<PriceRange value='{low}'/>", gives(own(low))),
                {"user_changes": own(' { "low": 30, "high": 40 } '), "expected": {**gives(own(high)), "events": ["input"]}},
                page_removes("value", gives(own(high))),
                page_sets("value", low, gives(own(low))),
                user_changes(own("")),
                {"script_changes": own("null"), "expected": gives(own(""))},
                {"script_changes": own(" [1, 2] "), "expected": gives(own("[1,2]"))},
            ],
        },
    ]
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What the engine reads as the value of a control, how it writes it, and what it says about one that it cannot read (client SPEC.md Section 3.4). `elements` is what the manifest says about the elements. A field that is missing there is empty. `profile` is the one of the window, with the time zone of the user, and `now` is the moment when each page is opened. `vml` is all that the page has in its <body>. `control_state` is the state that the client gets. `warnings` lists the messages of CRANE_EVENT_CONSOLE with the level 3, in this order. Each one has every text of `contains` and none of `hides`.",
        "elements": elements,
        "profile": {"dir": "ltr", "tz": "Europe/Berlin"},
        "now": "2026-12-24T17:30:15Z",
        "cases": cases,
        "scenarios_description": "Each step changes the control or its page. `expected` has the state after it, and the messages that come with it. `loads` opens a page with this element. `page_sets` and `page_removes` change an attribute, `script_changes` sets the value without one, and `user_changes` is an edit that the client sends. `client_keeps` is one without `is_from_user`: the client says what the control has shown on the page before. For these two, `events` lists the events `input` and `change` that the page hears. `asks_for_a_copy` asks for a full copy of the page, and `reloads` opens the page again. With `comes_back_later`, the user goes to another page and comes back when the engine does not have this one any more.",
        "scenarios": scenarios,
        "refused_description": "Each `element` is one that the engine refuses in a manifest.",
        "refused": refused,
    }
    write_json(out_dir / "vml" / "control_values.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 11: Forms (fixtures/forms/)
# ---------------------------------------------------------------------------

APP = "https://app.example"
PRESENCE_BOOLEANS = {"disabled", "hidden", "required", "readonly", "multiple", "novalidate", "formnovalidate"}
URLENCODED = "application/x-www-form-urlencoded"
MULTIPART = "multipart/form-data; boundary=BOUNDARY"
SAME_PAGE = "the page that html_of() makes"


def tag(name: str, attributes: dict[str, str], content: str | None = None) -> str:
    """An element as text that the engine and a browser read in the same way."""
    entities = {'"': "&quot;", "\t": "&#9;", "\n": "&#10;", "\r": "&#13;"}
    written = "".join(f' {key}="{escape(value, entities)}"' for key, value in attributes.items())
    return f"<{name}{written}/>" if content is None else f"<{name}{written}>{content}</{name}>"


def html_of(element: ElementTree.Element) -> str:
    """What a browser has for an element of VML (client-spec 4.5)."""
    given: dict[str, str] = {}
    for name, value in element.attrib.items():
        if name not in PRESENCE_BOOLEANS:
            given[name] = value
        elif value not in ("false", "0"):  # In HTML, `disabled="false"` would disable it.
            given[name] = ""
    style = given.pop("style", "")
    given.pop("template", None)
    children = "".join(map(html_of, element))
    if sheet := re.search(r"sheet\(isPresented: attr\((\w+)\)", style):
        children = tag("dialog", {"open": ""} if given.pop(sheet[1]) == "true" else {}, children)
    value = given.pop("value", None)
    selection = given.pop("selection", None)
    if element.tag in ("Picker", "List", "Table") and value is not None:
        selection, value = value, None
    elif value is None and element.tag in ("DatePicker", "ColorPicker"):
        value = selection
    picked = [] if not selection else json.loads(selection) if selection.startswith("[") else [selection]
    if not picked and any(inside.get("tag") == "" for inside in element.iter()):
        picked = [""]

    def with_value(**more: str | None) -> dict[str, str]:
        more = {"value": value, **more}
        return given | {name: text for name, text in more.items() if text is not None}

    def options(rows: list[ElementTree.Element]) -> str:
        choices = []
        for row in rows:
            choice = row.get("tag", row.get("id"))
            text = " ".join((row.text or "").split())
            state = {"selected": ""} if (text if choice is None else choice) in picked else {}
            state |= {"disabled": ""} if row.get("disabled") == "true" else {}
            choices.append(tag("option", ({} if choice is None else {"value": choice}) | state, escape(row.text or "")))
        return "".join(choices)

    match element.tag:
        case "WebForm":
            return tag("form", given, children)
        case "PhotosPicker":
            return tag("input", {"type": "file"} | given)
        case "Button" if given.get("type") != "submit" and re.search(r"\b(fileImporter|photosPicker)\(", style):
            several = {"multiple": ""} if re.search(r"allowsMultipleSelection: true|maxSelectionCount: [2-9]", style) else {}
            return tag("input", {"type": "file"} | given | several)
        case "Button":
            if given.get("type", "").lower() not in ("submit", "reset"):
                given["type"] = "button"  # In HTML, it would submit.
            return tag("button", with_value(), escape(element.text or ""))
        case "TextEditor" | "TextField" if element.tag == "TextEditor" or given.pop("axis", None) == "vertical":
            text = escape(value or "", {"\r": "&#13;"})
            return tag("textarea", given, "\n" + text if text.startswith("\n") else text)
        case "TextField" if "hidden" in given:
            del given["hidden"]
            return tag("input", {"type": "hidden"} | with_value())
        case "TextField":
            return tag("input", with_value())
        case "SecureField":
            return tag("input", {"type": "password"} | with_value())
        case "Toggle":
            # The `value` of a toggle switches it (VML 6.2). What it sends while it is on is `true`.
            written = given.pop("isOn", "false")
            is_on = {"checked": ""} if (written if value is None else value) in ("", "true", "1", "True") else {}
            return tag("input", {"type": "checkbox", "value": "true"} | given | is_on)
        case "Slider":
            limits = {"min": given.get("min", "0"), "max": given.get("max", "1"), "step": given.get("step", "any")}
            return tag("input", {"type": "range"} | with_value(**limits))
        case "Stepper":
            return tag("input", {"type": "number"} | with_value(step=given.get("step", "any")))
        case "DatePicker":
            shown = given.pop("displayedComponents", "")
            kind = {"date": "date", "hourAndMinute": "time", "hourMinuteAndSecond": "time"}.get(shown, "datetime-local")
            return tag("input", {"type": kind} | with_value(step="1" if shown == "hourMinuteAndSecond" else None))
        case "ColorPicker":
            given.pop("supportsOpacity", None)
            return tag("input", {"type": "color"} | with_value())
        case "Picker":
            # With this size, a browser does not choose the first option by itself.
            size = {} if picked else {"size": "2"}
            return tag("select", given | size, options([row for row in element if row.get("template") != "label"]))
        case "List" | "Table":
            rows = [row for row in element if row.tag != "TableColumn"]
            return tag("select", given | {"multiple": ""}, options(rows))
        case "DisclosureGroup":
            is_open = {"open": ""} if given.pop("isExpanded", "false") == "true" else {}
            return tag("details", given | is_open, children)
    if "-" in element.tag:  # An element that a script defines
        return tag(element.tag, given, children)
    return tag("fieldset" if "disabled" in given else "div", given, children)


def form_case(
    name: str,
    standard: str,
    description: str,
    vml: str,
    steps: list[dict[str, Any]],
    events: str = "",
    request: dict[str, Any] | None = None,
    *,
    html: str | None = SAME_PAGE,
    url: str = f"{APP}/page",
    listeners: list[dict[str, Any]] | None = None,
    wrong: dict[str, str] | None = None,
    told: str | None = "",
    dismiss: dict[str, Any] | None = None,
    note: str | None = None,
    differs_in: dict[str, str] | None = None,
    profile: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    event_names: list[str] | None = None,
    opens: dict[str, Any] | None = None,
    needs: str | None = None,
) -> dict[str, Any]:
    """`events` is written like "click go, submit form go". `wrong` has the id of each wrong control and its mistake, and
    the user is told about the first one, unless `told` names another one or nobody. `headers` come with the page.
    `event_names` says which events count, if they are not the usual ones. `opens` is what the client opens outside of the tab.
    `needs` is what not every engine can do."""
    if html == SAME_PAGE:
        html = "".join(map(html_of, ElementTree.fromstring(f"<body>{vml}</body>")))
    controls = [{"id": control, "mistake": mistake} for control, mistake in (wrong or {}).items()]
    if told == "":
        told = controls[0]["id"] if controls else None
    heard = [event.split() for event in events.split(", ") if event]
    return {
        "name": name,
        "standard": standard,
        "description": description,
        "note": note,
        "url": url,
        "vml": vml,
        "html": html,
        "listeners": listeners or [],
        "steps": steps,
        "events": [{"event": kind, "id": target, "submitter": (*more, None)[0]} for kind, target, *more in heard],
        "request": request,
        "invalid_controls": controls,
        "told": next((control for control in controls if control["id"] == told), None),
        "dismiss": dismiss,
        "differs_in": differs_in or {},
        **({"profile": profile} if profile else {}),
        **({"headers": headers} if headers else {}),
        **({"event_names": event_names} if event_names else {}),
        **({"opens": opens} if opens else {}),
        **({"needs": [needs]} if needs else {}),
    }


# What the user does


def press(button: str) -> dict[str, Any]:
    return {"user": "presses", "id": button}


def press_return(field: str) -> dict[str, Any]:
    return {"user": "presses_return", "id": field}


def edit(control: str, kind: str, value: Any) -> dict[str, Any]:
    key = "values" if isinstance(value, list) else "value"
    return {"user": "edits", "id": control, "control_state": {"kind": kind, key: value}}


def typed(field: str, text: str, goes_on: bool = False) -> dict[str, Any]:
    """`goes_on`: the user is still in the field after that."""
    return {**edit(field, "text", text), **({"is_final": False} if goes_on else {})}


def choose_files(element: str, *files: tuple[str, str, str], some_fail: bool = False) -> dict[str, Any]:
    """Each file has a name, a type and a text in it. `some_fail`: there are more, but nobody can read them."""
    keys = ("name", "type", "content")
    records = [dict(zip(keys, file, strict=True)) for file in files]
    return {"user": "chooses_files", "id": element, "files": records, **({"success": False} if some_fail else {})}


COMES_BACK = {"user": "comes_back"}
COMES_BACK_LATER = {"user": "comes_back_later"}


def finds_wrong(control: str, message: str | None) -> dict[str, Any]:
    """The view of a control says that what the user has entered is wrong, or with None that nothing is (InputEvent 7)."""
    return {"view": "set_validity", "id": control, "message": message}


# What a script does, by itself or when it hears an event


def script_case(name: str, standard: str, description: str, vml: str, script: str, returns: Any, **more: Any) -> dict[str, Any]:
    """`script` is JavaScript, the content of an `async` function, and `returns` is its result. `html` is only given
    for a page that Python cannot read."""
    more = {"note": None, "url": f"{APP}/page", "differs_in": {}, "html": None, **more}
    html = more["html"] or "".join(map(html_of, ElementTree.fromstring(f"<body>{vml}</body>")))
    lines = [line.removeprefix(" " * 12) for line in script.strip("\n").splitlines()]
    return {
        "name": name,
        "standard": standard,
        "description": description,
        "note": more["note"],
        "url": more["url"],
        "vml": vml,
        "html": html,
        "needs": ["scripts"],
        "script": "\n".join(lines).strip(),
        "returns": returns,
        "differs_in": more["differs_in"],
    }


def script(name: str, element: str, /, **more: Any) -> dict[str, Any]:
    return {"script": name, "id": element, **more}


def open_address(name: str, address: str | None = None) -> dict[str, Any]:
    """A method of the window, such as `location.assign`"""
    return {"script": name, **({} if address is None else {"url": address})}


def on(event: str, element: str, name: str, target: str | None = None, /, **more: Any) -> dict[str, Any]:
    return {"on": element, "event": event, "script": name, **({"id": target} if target else {}), **more}


# What comes out


def get(address: str) -> dict[str, Any]:
    return {"method": "GET", "url": APP + address, "content_type": None, "body": None}


def post(address: str, body: str, content_type: str = URLENCODED) -> dict[str, Any]:
    return {"method": "POST", "url": APP + address, "content_type": content_type, "body": body}


GO = '<Button id="go" type="submit">Go</Button>'
SENT = "click go, submit form go, formdata form"
SWITCHED = "click mail, input mail, change mail"
WITH_INPUT = ["click", "input", "change", "submit", "formdata"]
IN_A_SANDBOX = "allow-scripts allow-same-origin"  # Without these two, a browser would not run the scripts of a case.


def sends(name: str, standard: str, description: str, controls: str, query: str, *before: Any, **more: Any) -> dict[str, Any]:
    """Somebody presses the submit button of a form with these controls. The data is then in the address."""
    vml = f'<WebForm id="form" action="/send">{controls}{GO}</WebForm>'
    return form_case(name, standard, description, vml, [*before, press("go")], SENT, get(f"/send?{query}"), **more)


def form_data_cases() -> list[dict[str, Any]]:
    """What is sent. Web platform tests about it: constructing-form-data-set.html, form_attribute.html, dirname-*.html,
    hidden-charset-case-sensitive.html, newline-normalization.html."""
    entry_list, owner, naming, disabling = "4.10.22.4", "4.10.18.3", "4.10.19.1", "4.10.19.5"
    sizes = '<Text tag="s">Small</Text><Text tag="m">Medium</Text><Text tag="l">Large</Text>'
    rows = '<Text tag="a">Inbox</Text><Text tag="b">Drafts</Text><Text tag="c">Archive</Text>'
    cats = '<TextField name="q" value="cats"/>'
    return [
        # The order, and names
        sends(
            "in_the_order_of_the_page",
            entry_list,
            "Every control sends its value, in the order of the page.",
            '<TextEditor name="bio" value="Hi"/><TextField name="q" value="cats"/><Toggle name="news" isOn="true"/>'
            f'<Picker name="size" selection="m">{sizes}</Picker><SecureField name="pin" value="1234"/>'
            '<Slider name="volume" value="0.5"/>',
            "bio=Hi&q=cats&news=true&size=m&pin=1234&volume=0.5",
        ),
        sends(
            "in_other_elements",
            entry_list,
            "It does not matter how deep a control is, and what is around it.",
            '<Form><Section><TextField name="a" value="1"/></Section><VStack><HStack><TextField name="b" value="2"/></HStack>'
            '</VStack></Form><TextField name="c" value="3"/>',
            "a=1&b=2&c=3",
        ),
        sends(
            "the_same_name_several_times",
            entry_list,
            "Each control sends an entry of its own.",
            '<TextField name="tag" value="red"/><TextField name="q" value="cats"/><TextField name="tag" value="blue"/>',
            "tag=red&q=cats&tag=blue",
        ),
        sends(
            "no_name",
            entry_list,
            "A control without a name sends nothing.",
            f'<TextField value="secret"/>{cats}',
            "q=cats",
        ),
        sends(
            "an_empty_name",
            entry_list,
            "It counts as no name.",
            f'<TextField name="" value="secret"/>{cats}',
            "q=cats",
        ),
        sends(
            "an_empty_value",
            entry_list,
            "The name is sent, too.",
            '<TextField name="q"/><TextEditor name="bio"/><SecureField name="pin" value=""/>',
            "q=&bio=&pin=",
        ),
        sends(
            "a_name_that_a_script_has_changed",
            entry_list,
            "What counts is the page at the moment when the form is sent.",
            '<TextField id="q" name="q" value="cats"/>',
            "term=cats",
            script("setAttribute", "q", name="name", value="term"),
        ),
        sends(
            "a_control_that_a_script_has_removed",
            entry_list,
            "It is no longer in the page.",
            f'<TextField id="old" name="old" value="1"/>{cats}',
            "q=cats",
            script("remove", "old"),
        ),
        # Switches
        sends("a_switch_that_is_on", entry_list, "It sends `true`.", '<Toggle name="news" value="true"/>', "news=true"),
        sends(
            "a_switch_that_is_on_by_its_other_word",
            entry_list,
            "It does not matter which word of the value says so.",
            '<Toggle name="news" isOn="true"/>',
            "news=true",
        ),
        sends(
            "a_switch_with_an_empty_value",
            entry_list,
            "Without a value, it is true.",
            '<Toggle name="news" value=""/>',
            "news=true",
        ),
        sends(
            "a_switch_that_is_off",
            entry_list,
            "It sends nothing, and not `false` or `off`.",
            f'<Toggle name="news" value="false"/><Toggle name="ads" isOn="false"/>{cats}',
            "q=cats",
        ),
        sends(
            "several_switches_with_one_name",
            entry_list,
            "Each one that is on sends `true`.",
            '<Toggle name="day" value="true"/><Toggle name="day"/><Toggle name="day" isOn="true"/>',
            "day=true&day=true",
        ),
        # Controls with a value of their own
        sends(
            "a_value_of_its_own",
            entry_list,
            "It sends its JSON, without spaces.",
            '<Drawing name="d" value="[[0, 1], [2, 3]]"/>',
            "d=%5B%5B0%2C1%5D%2C%5B2%2C3%5D%5D",
            html=None,
            note="HTML has no such control. It is like an element of a form that calls `setFormValue()` with a text.",
        ),
        sends(
            "no_value_of_its_own",
            entry_list,
            "Without a value, the name is sent, as for an empty text.",
            '<Drawing name="d"/>',
            "d=",
            html=None,
            note="HTML has no such control. It is like an element of a form that calls `setFormValue()` with an empty text.",
        ),
        sends(
            "a_field_for_each_member",
            entry_list,
            "A control can send its members one by one. Their names come in brackets after its own.",
            '''<PriceRange name="price" value='{"low": 20, "high": 80}'/>''',
            "price%5Blow%5D=20&price%5Bhigh%5D=80",
            html=None,
            note="HTML has no such control. It is like an element of a form that calls `setFormValue()` with a `FormData`.",
        ),
        sends(
            "members_of_members",
            entry_list,
            "A name that has brackets already keeps them, a list of simple values has `[]`, and `null` sends nothing.",
            '''<PriceRange name="filter[price]" value='{"range": {"low": 1}, "days": [1, 2], "note": null}'/>''',
            "filter%5Bprice%5D%5Brange%5D%5Blow%5D=1&filter%5Bprice%5D%5Bdays%5D%5B%5D=1&filter%5Bprice%5D%5Bdays%5D%5B%5D=2",
            html=None,
            note="HTML has no such control. It is like an element of a form that calls `setFormValue()` with a `FormData`.",
        ),
        # Controls that are disabled, read-only or hidden
        sends(
            "a_disabled_control",
            disabling,
            "It sends nothing.",
            '<TextField name="a" value="1" disabled="true"/><Toggle name="b" isOn="true" disabled="true"/>'
            f'<Picker name="c" selection="m" disabled="true">{sizes}</Picker>{cats}',
            "q=cats",
        ),
        sends(
            "a_disabled_container",
            disabling,
            "It disables every control in it.",
            f'<Section disabled="true"><TextField name="a" value="1"/><VStack><Toggle name="b" isOn="true"/></VStack></Section>{cats}',
            "q=cats",
        ),
        sends(
            "a_container_in_a_disabled_container",
            disabling,
            'Nothing in it can be enabled again, not even with `disabled="false"`.',
            '<Section disabled="true"><Section disabled="false"><TextField name="a" value="1" disabled="false"/></Section>'
            f"</Section>{cats}",
            "q=cats",
        ),
        sends(
            "not_disabled",
            disabling,
            '`disabled="false"` means no.',
            '<TextField name="a" value="1" disabled="false"/><Section disabled="false"><TextField name="b" value="2"/></Section>',
            "a=1&b=2",
            note='In HTML, `disabled="false"` disables the control. So the page for a browser has no such attribute.',
        ),
        form_case(
            "a_disabled_form",
            disabling,
            "It disables all its controls and buttons. A script can still send it, but no data is left.",
            '<WebForm id="form" action="/send" disabled="true"><TextField name="q" value="cats"/>'
            '<Button id="go" type="submit">Go</Button></WebForm>',
            [press("go"), script("requestSubmit", "form")],
            "submit form, formdata form",
            get("/send?"),
            html='<form id="form" action="/send"><fieldset disabled=""><input name="q" value="cats"/>'
            '<button id="go" type="submit">Go</button></fieldset></form>',
            note="In HTML, only a `<fieldset>` can disable what is in it. So the page for a browser has one around everything.",
        ),
        sends(
            "a_read_only_control",
            entry_list,
            "It is sent like any other.",
            '<TextField name="q" value="cats" readonly="true"/><TextEditor name="bio" value="Hi" readonly="true"/>',
            "q=cats&bio=Hi",
        ),
        sends(
            "a_hidden_control",
            entry_list,
            "It sends its value. This is how a page sends something that the user does not see.",
            f'<TextField name="step" value="2" hidden="true"/>{cats}',
            "step=2&q=cats",
        ),
        sends(
            "a_hidden_container",
            entry_list,
            "What is in it is sent.",
            '<Section hidden="true"><TextField name="a" value="1"/><Toggle name="b" isOn="true"/></Section>',
            "a=1&b=true",
        ),
        sends(
            "a_control_that_aria_disables",
            disabling,
            "In VML, `aria-disabled` disables a control exactly as `disabled` does.",
            f'<TextField name="a" value="1" aria-disabled="true"/>{cats}',
            "q=cats",
            html=None,
            note="In a browser, `aria-disabled` only tells assistive technology something.",
        ),
        sends(
            "a_closed_sheet",
            entry_list,
            "What is in it is sent, although nobody sees it.",
            f'{cats}<VStack asking="false" style="sheet(isPresented: attr(asking), content: :more)">'
            '<TextField template="more" name="a" value="1"/></VStack>',
            "q=cats&a=1",
        ),
        sends(
            "a_closed_group",
            entry_list,
            "What is in it is sent. Whether it is open is no value, even if it has a name.",
            f'<DisclosureGroup name="more" isExpanded="false"><TextField name="a" value="1"/></DisclosureGroup>{cats}',
            "a=1&q=cats",
        ),
        sends(
            "what_is_no_value",
            entry_list,
            "What only says how the page is arranged is not sent, and neither is a text to search for.",
            '<Section name="a" isExpanded="true"/><TabView name="b" selection="home"><Tab value="home" title="Home"/></TabView>'
            f'<VStack name="c" query="dogs" style="searchable(text: attr(query))"/>{cats}',
            "q=cats",
            html=None,
            note="HTML has no such elements. None of them is a control, so the standard says nothing about them.",
        ),
        # Buttons
        form_case(
            "the_button_that_was_pressed",
            entry_list,
            "Only this button sends its name and its value.",
            '<WebForm id="form" action="/send"><TextField name="q" value="cats"/>'
            '<Button id="save" type="submit" name="do" value="save">Save</Button>'
            '<Button id="delete" type="submit" name="do" value="delete">Delete</Button></WebForm>',
            [press("delete")],
            "click delete, submit form delete, formdata form",
            get("/send?q=cats&do=delete"),
        ),
        form_case(
            "a_button_between_two_controls",
            entry_list,
            "The entry of the button is where the button is in the page.",
            '<WebForm id="form" action="/send"><TextField name="a" value="1"/>'
            '<Button id="go" type="submit" name="do" value="go">Go</Button><TextField name="b" value="2"/></WebForm>',
            [press("go")],
            SENT,
            get("/send?a=1&do=go&b=2"),
        ),
        form_case(
            "a_button_without_a_value",
            entry_list,
            "Its value is empty, and not its text.",
            '<WebForm id="form" action="/send"><Button id="go" type="submit" name="do">Go</Button></WebForm>',
            [press("go")],
            SENT,
            get("/send?do="),
        ),
        form_case(
            "a_button_without_a_name",
            entry_list,
            "It sends the form, and nothing about itself.",
            '<WebForm id="form" action="/send"><TextField name="q" value="cats"/>'
            '<Button id="go" type="submit" value="go">Go</Button></WebForm>',
            [press("go")],
            SENT,
            get("/send?q=cats"),
        ),
        sends(
            "a_button_in_a_toolbar",
            entry_list,
            "It is a child of the form, so it belongs to it, wherever the user sees it.",
            f'{cats}<ToolbarItem template="actions"><Button id="save" type="submit" name="do" value="save">Save</Button></ToolbarItem>',
            "q=cats",
        ),
        sends(
            "buttons_that_nobody_has_pressed",
            entry_list,
            "They send nothing, whatever their `type` is.",
            f'{cats}<Button name="a" value="1">A</Button><Button name="b" value="2" type="reset">B</Button>'
            '<Button name="c" value="3" type="submit">C</Button>',
            "q=cats",
        ),
        form_case(
            "sent_by_a_script_without_a_button",
            entry_list,
            "No button sends its value.",
            '<WebForm id="form" action="/send"><TextField name="q" value="cats"/>'
            '<Button type="submit" name="do" value="save">Save</Button></WebForm>',
            [script("requestSubmit", "form")],
            "submit form, formdata form",
            get("/send?q=cats"),
        ),
        form_case(
            "sent_by_a_script_with_a_button",
            entry_list,
            "The button sends its value, as if somebody had pressed it.",
            '<WebForm id="form" action="/send"><TextField name="q" value="cats"/>'
            '<Button id="save" type="submit" name="do" value="save">Save</Button></WebForm>',
            [script("requestSubmit", "form", submitter="save")],
            "submit form save, formdata form",
            get("/send?q=cats&do=save"),
        ),
        # The form that a control belongs to
        form_case(
            "controls_outside_of_their_form",
            owner,
            "With `form`, a control belongs to the form with this id. The order is still that of the page.",
            '<TextField name="before" value="1" form="form"/><WebForm id="form" action="/send"><TextField name="in" value="2"/>'
            f'{GO}</WebForm><Toggle name="after" isOn="true" form="form"/>',
            [press("go")],
            SENT,
            get("/send?before=1&in=2&after=true"),
        ),
        form_case(
            "a_button_outside_of_its_form",
            owner,
            "It sends the form that its `form` names, for example from a toolbar.",
            '<WebForm id="form" action="/send"><TextField name="q" value="cats"/></WebForm>'
            '<Button id="go" type="submit" form="form" name="do" value="go">Go</Button>',
            [press("go")],
            SENT,
            get("/send?q=cats&do=go"),
        ),
        form_case(
            "a_control_in_one_form_that_belongs_to_another",
            owner,
            "`form` counts more than the form around the control.",
            f'<WebForm id="form" action="/send">{cats}<TextField name="other" value="1" form="other"/>{GO}</WebForm>'
            '<WebForm id="other" action="/other"/>',
            [press("go")],
            SENT,
            get("/send?q=cats"),
        ),
        sends(
            "a_form_that_does_not_exist",
            owner,
            "The control belongs to no form, not even to the one around it.",
            f'<TextField name="a" value="1" form="nothing"/><TextField name="b" value="2" form=""/>{cats}',
            "q=cats",
        ),
        form_case(
            "an_id_of_something_else",
            owner,
            "Only the first element with this id counts. It is no form, so the control belongs to none.",
            f'<VStack id="box"/><WebForm id="form" action="/send"><TextField name="a" value="1" form="box"/>{cats}{GO}</WebForm>'
            '<WebForm id="box" action="/other"/>',
            [press("go")],
            SENT,
            get("/send?q=cats"),
        ),
        form_case(
            "a_control_that_a_script_gives_to_the_form",
            owner,
            "`form` can change at any time.",
            f'<TextField id="a" name="a" value="1"/><WebForm id="form" action="/send">{cats}{GO}</WebForm>',
            [script("setAttribute", "a", name="form", value="form"), press("go")],
            SENT,
            get("/send?a=1&q=cats"),
        ),
        form_case(
            "a_disabled_container_outside_of_the_form",
            disabling,
            "It disables the controls in it, whichever form they belong to.",
            f'<Section disabled="true"><TextField name="a" value="1" form="form"/></Section>'
            f'<WebForm id="form" action="/send">{cats}{GO}</WebForm>',
            [press("go")],
            SENT,
            get("/send?q=cats"),
        ),
        form_case(
            "the_outer_one_of_two_forms",
            owner,
            "A control belongs to the nearest form around it. What comes after the inner form belongs to the outer one again.",
            '<WebForm id="form" action="/send"><TextField name="a" value="1"/><WebForm id="inner" action="/inner">'
            f'<TextField name="b" value="2"/></WebForm><TextField name="c" value="3"/>{GO}</WebForm>',
            [press("go")],
            SENT,
            get("/send?a=1&c=3"),
            note="A page must not have a form in a form, but nothing stops it. A browser only has this in XHTML, or if a script "
            "has built it, because the HTML parser leaves the inner form out.",
        ),
        form_case(
            "the_inner_one_of_two_forms",
            owner,
            "A button belongs to the nearest form around it, too.",
            '<WebForm id="form" action="/send"><TextField name="a" value="1"/><WebForm id="inner" action="/inner">'
            '<TextField name="b" value="2"/><Button id="go" type="submit">Go</Button></WebForm></WebForm>',
            [press("go")],
            "click go, submit inner go, formdata inner",
            get("/inner?b=2"),
            note="A page must not have a form in a form, but nothing stops it. A browser only has this in XHTML, or if a script "
            "has built it, because the HTML parser leaves the inner form out.",
        ),
        # Texts
        sends(
            "a_text_with_several_lines",
            "4.10.22.6",
            "Each line break is sent as CR and LF, however it is written in the page.",
            '<TextEditor name="bio" value="a&#10;b&#13;c&#13;&#10;d"/>',
            "bio=a%0D%0Ab%0D%0Ac%0D%0Ad",
        ),
        sends(
            "line_breaks_in_a_field_with_one_line",
            "4.10.5.1.2",
            "The field has only one line, so its value has no line breaks.",
            '<TextField name="q" value="a&#10;b&#13;&#10;c"/><SecureField name="pin" value="1&#10;2"/>',
            "q=abc&pin=12",
        ),
        sends(
            "line_breaks_in_a_hidden_field",
            "4.10.5.1.2",
            "`hidden` changes what the form does with a control, and never what the control holds. So it still has one line.",
            '<TextField name="q" value="a&#10;b" hidden="true"/>',
            "q=ab",
            html='<form id="form" action="/send"><input name="q" value="a&#10;b" hidden=""/>'
            '<button id="go" type="submit">Go</button></form>',
            note='An `<input type="hidden">` in HTML keeps the line breaks.',
        ),
        sends(
            "a_hidden_text_with_several_lines",
            "4.10.22.6",
            "A `<TextEditor>` holds it.",
            '<TextEditor name="bio" value="a&#10;b" hidden="true"/>',
            "bio=a%0D%0Ab",
        ),
        sends(
            "a_field_that_grows",
            "4.10.22.6",
            'A `<TextField>` with `axis="vertical"` has several lines.',
            '<TextField name="bio" value="a&#10;b" axis="vertical"/>',
            "bio=a%0D%0Ab",
        ),
        sends(
            "a_text_with_a_format",
            entry_list,
            "The format says how the field shows its value. The value itself is sent.",
            '<TextField name="tax" value="0.25" format="percent"/>',
            "tax=0.25",
        ),
        sends(
            "a_text_between_the_tags",
            "4.10.11",
            "Only the attribute `value` is the text of a `<TextEditor>`.",
            '<TextEditor name="bio">Hi</TextEditor>',
            "bio=",
            html=None,
            note="In a browser, the text of a `<textarea>` stands between its tags.",
        ),
        sends(
            "types_that_only_change_the_keyboard",
            "4.10.5.1.3",
            "With `search` and `tel`, the text stays as it is.",
            '<TextField name="a" type="search" value=" cats "/><TextField name="b" type="tel" value=" +49 30 "/>',
            "a=+cats+&b=+%2B49+30+",
        ),
        sends(
            "a_text_field_with_an_unknown_type",
            "4.10.5",
            "It is a text field with any other `type`, too.",
            '<TextField name="a" type="date" value="soon"/><TextField name="b" type="checkbox" value="x"/>'
            '<TextField name="c" type="nonsense" value="y"/>',
            "a=soon&b=x&c=y",
            html=None,
            note="In a browser, the first two would be other controls. VML has elements of their own for these.",
        ),
        sends(
            "spaces_around_a_text",
            "4.10.5.1.2",
            "They are part of the value.",
            '<TextField name="q" value=" cats "/><TextEditor name="bio" value=" Hi "/>',
            "q=+cats+&bio=+Hi+",
        ),
        # Direction and encoding
        sends(
            "the_direction_of_a_text",
            "4.10.19.2",
            "`dirname` sends the direction of the control under a name of its own, right after its value.",
            '<TextField name="q" value="cats" dirname="q.dir" dir="ltr"/>'
            '<TextEditor name="bio" value="Hi" dirname="bio.dir" dir="rtl"/>',
            "q=cats&q.dir=ltr&bio=Hi&bio.dir=rtl",
        ),
        sends(
            "the_direction_of_a_container",
            "4.10.19.2",
            "The direction of an element around the control counts, too.",
            '<VStack dir="rtl"><TextField name="q" value="cats" dirname="q.dir"/></VStack>',
            "q=cats&q.dir=rtl",
        ),
        sends(
            "the_direction_that_a_text_has_by_itself",
            "4.10.19.2",
            'With `dir="auto"`, the first letter with a direction decides.',
            '<TextField name="a" value="1 \u05d0 b" dirname="a.dir" dir="auto"/>'
            '<TextField name="b" value="1 b \u05d0" dirname="b.dir" dir="auto"/>',
            "a=1+%D7%90+b&a.dir=rtl&b=1+b+%D7%90&b.dir=ltr",
        ),
        sends(
            "no_direction",
            "4.10.22.4",
            "A control without a name and a switch send no direction. With an empty `dirname`, the direction has no name.",
            '<TextField name="q" value="cats" dirname="" dir="ltr"/><TextField value="1" dirname="a.dir" dir="ltr"/>'
            '<Toggle name="news" isOn="true" dirname="news.dir" dir="ltr"/>',
            "q=cats&=ltr&news=true",
            differs_in={"Firefox": "It sends nothing for the empty `dirname`, as the standard says."},
        ),
        sends(
            "the_name_of_the_encoding",
            entry_list,
            "A hidden control with the name `_charset_`, in upper or lower case, sends the encoding. Its value does not count.",
            '<TextField name="_charset_" hidden="true"/><TextField name="_Charset_" value="latin1" hidden="true"/>',
            "_charset_=UTF-8&_Charset_=UTF-8",
        ),
        sends(
            "a_visible_field_with_the_name_of_the_encoding",
            entry_list,
            "It sends its text, because it is not hidden itself.",
            '<TextField name="_charset_" value="a"/><VStack hidden="true"><TextField name="_charset_" value="b"/></VStack>',
            "_charset_=a&_charset_=b",
        ),
        # What changes while the page is open
        form_case(
            "a_form_that_gets_the_id_of_a_control",
            owner,
            "The control names a form that is not there at first. It belongs to the form as soon as this has the `id`.",
            f'<TextField name="q" value="cats" form="order"/><WebForm id="form" action="/send">{GO}</WebForm>',
            [script("setAttribute", "form", name="id", value="order"), press("go")],
            SENT.replace("form go", "order go").replace("formdata form", "formdata order"),
            get("/send?q=cats"),
        ),
        form_case(
            "a_control_that_moves_into_the_form",
            owner,
            "It belongs to the form then, after the controls that are there already.",
            f'<TextField id="late" name="late" value="1"/><WebForm id="form" action="/send">{cats}{GO}</WebForm>',
            [script("appendChild", "form", child="late"), press("go")],
            SENT,
            get("/send?q=cats&late=1"),
        ),
        form_case(
            "a_form_that_moves_out_of_a_disabled_element",
            disabling,
            "Nothing in it is disabled any more.",
            f'<VStack id="page"><VStack disabled="true"><WebForm id="form" action="/send">{cats}{GO}</WebForm></VStack></VStack>',
            [script("appendChild", "page", child="form"), press("go")],
            SENT,
            get("/send?q=cats"),
        ),
        # Choices and rows
        sends(
            "a_choice",
            entry_list,
            "A picker sends the `tag` of its choice.",
            f'<Picker name="size" selection="m">{sizes}</Picker>',
            "size=m",
        ),
        sends(
            "a_choice_without_a_tag",
            entry_list,
            "It sends its text.",
            '<Picker name="size" selection="Medium"><Text>Small</Text><Text>Medium</Text></Picker>',
            "size=Medium",
        ),
        sends(
            "no_choice",
            entry_list,
            "Without a choice, a picker sends nothing.",
            f'<Picker name="size">{sizes}</Picker>{cats}',
            "q=cats",
            note="A `<select>` chooses its first option by itself, unless its `size` is greater than 1. "
            "A `<Picker>` shows no choice then.",
        ),
        sends(
            "a_choice_with_an_empty_tag",
            entry_list,
            "It is a choice, and its value is empty.",
            '<Picker name="size" selection=\'[""]\'><Text tag="">Any</Text><Text tag="s">Small</Text></Picker>',
            "size=",
        ),
        sends(
            "an_empty_selection",
            entry_list,
            "It selects nothing, unless there is a choice with an empty `tag`. Then this is the choice, as the user sees it.",
            f'<Picker name="a" selection="">{sizes}</Picker>'
            '<Picker name="b" selection=""><Text tag="">Any</Text><Text tag="s">Small</Text></Picker>',
            "b=",
        ),
        sends(
            "a_picker_that_begins_with_please_choose",
            entry_list,
            "Without a `selection`, the choice with an empty `tag` counts, too.",
            '<Picker name="size"><Text tag="">Please choose</Text><Text tag="s">Small</Text></Picker>',
            "size=",
        ),
        sends(
            "several_rows",
            entry_list,
            "A list sends one entry for each selected row.",
            f'<List name="row" selection=\'["a", "c"]\'>{rows}</List>',
            "row=a&row=c",
        ),
        sends(
            "rows_in_the_order_of_the_page",
            entry_list,
            "The order of the rows counts, and not the one in `selection`.",
            f'<List name="row" selection=\'["c", "a"]\'>{rows}</List>',
            "row=a&row=c",
        ),
        sends(
            "a_row_that_is_not_in_the_page",
            entry_list,
            "The page says that it is selected, so it is sent, after all rows that are there.",
            f'<List name="row" selection=\'["x", "c", "a"]\'>{rows}</List>',
            "row=a&row=c&row=x",
            html=None,
            note="A `<select>` in a browser can only select options that it has.",
        ),
        sends(
            "a_disabled_row",
            entry_list,
            "It stays selected, but it is not sent.",
            '<List name="row" selection=\'["a", "b"]\'><Text tag="a">Inbox</Text><Text tag="b" disabled="true">Drafts</Text></List>',
            "row=a",
        ),
        sends(
            "a_disabled_choice_without_a_tag",
            entry_list,
            "Its value is its text, without the spaces around it and in between.",
            '<Picker name="size" selection="Extra large"><Text>Small</Text><Text disabled="true"> Extra\n  large </Text></Picker>'
            + cats,
            "q=cats",
        ),
        sends(
            "the_value_of_a_list",
            "4.10.7",
            "A script gets the first selected row in the order of the page, also if it is disabled.",
            '<List id="row" name="row" selection=\'["c", "b"]\'><Text tag="a">Inbox</Text><Text tag="b" disabled="true">Drafts</Text>'
            '<Text tag="c">Archive</Text></List>',
            "row=c",
            script("value", "row", returns="b"),
        ),
        sends(
            "rows_of_a_table",
            entry_list,
            "A row without a `tag` sends its `id`.",
            '<Table name="row" selection=\'["7", "9"]\'><TableColumn title="Name"/><TableRow id="7"><Text>Ada</Text></TableRow>'
            '<TableRow id="8"><Text>Grace</Text></TableRow><TableRow id="9"><Text>Alan</Text></TableRow></Table>',
            "row=7&row=9",
        ),
        sends(
            "no_row",
            entry_list,
            "Without a selected row, the list sends nothing.",
            f'<List name="row" selection="[]">{rows}</List>{cats}',
            "q=cats",
        ),
        sends(
            "several_days",
            entry_list,
            "Each selected day is an entry of its own, the earliest first.",
            '<MultiDatePicker name="day" selection=\'["2026-12-31", "2026-12-24"]\'/>',
            "day=2026-12-24&day=2026-12-31",
            html=None,
            note="HTML has no such control. It is like a `<select multiple>` with one option for each day of the calendar.",
        ),
        # Dates, numbers and colors
        sends(
            "a_day",
            "4.10.5.1.7",
            "A date picker that only shows a day sends only a day.",
            '<DatePicker name="day" selection="2026-12-24" displayedComponents="date"/>',
            "day=2026-12-24",
        ),
        sends(
            "a_time",
            "4.10.5.1.10",
            "A date picker that only shows a time sends only a time.",
            '<DatePicker name="at" selection="18:30" displayedComponents="hourAndMinute"/>',
            "at=18%3A30",
        ),
        sends(
            "a_time_with_seconds",
            "4.10.5.1.10",
            "A date picker that also shows seconds sends them, too.",
            '<DatePicker name="split" selection="00:04:31" displayedComponents="hourMinuteAndSecond"/>',
            "split=00%3A04%3A31",
        ),
        sends(
            "a_time_whose_seconds_the_page_has_not_written",
            "4.10.5.1.10",
            "The user sees three numbers, so all three are sent.",
            '<DatePicker name="split" selection="18:30" displayedComponents="hourMinuteAndSecond"/>',
            "split=18%3A30%3A00",
            html=None,
            note="A browser sends the text of the page until the user changes it. Chrome then always writes the seconds.",
        ),
        sends(
            "a_day_and_a_time",
            "4.10.5.1.11",
            "A date picker that shows both sends both, without a time zone.",
            '<DatePicker name="start" selection="2026-12-24T18:30"/>',
            "start=2026-12-24T18%3A30",
        ),
        sends(
            "a_day_without_a_time",
            "4.10.5.1.11",
            "If the picker also shows a time, it is midnight.",
            '<DatePicker name="start" selection="2026-12-24"/>',
            "start=2026-12-24T00%3A00",
            html=None,
            note="A control for a day and a time in a browser needs both, and would be empty.",
        ),
        sends(
            "a_date_with_more_than_the_picker_shows",
            entry_list,
            "What is sent is what the user sees.",
            '<DatePicker name="day" selection="2026-12-24T18:30:15" displayedComponents="date"/>'
            '<DatePicker name="at" selection="2026-12-24T18:30:15" displayedComponents="hourAndMinute"/>'
            '<DatePicker name="start" selection="2026-12-24T18:30:15"/>',
            "day=2026-12-24&at=18%3A30&start=2026-12-24T18%3A30",
            html=None,
            note="In a browser, a control for only a day or only a time would be empty with such a value, and one for both would "
            "send the seconds, too.",
        ),
        sends(
            "a_date_with_a_time_zone",
            entry_list,
            "It is converted to the time zone of the user, which is the one in `profile`. This can be another day.",
            '<DatePicker name="start" selection="2026-12-24T17:30:00Z"/>'
            '<DatePicker name="day" selection="2026-12-24T23:30:00Z" displayedComponents="date"/>'
            '<DatePicker name="at" selection="2026-07-01T06:00:00-04:00" displayedComponents="hourAndMinute"/>',
            "start=2026-12-24T18%3A30&day=2026-12-25&at=12%3A00",
            html=None,
            note="A date in a browser has no time zone, so such a value would leave the control empty.",
        ),
        sends(
            "a_date_outside_of_its_range",
            entry_list,
            "A date picker cannot be there. It sends the nearest end of its range.",
            '<DatePicker name="a" selection="2026-12-24" min="2027-01-01" displayedComponents="date"/>'
            '<DatePicker name="b" selection="2026-12-24T18:30" max="2026-12-24T12:00"/>',
            "a=2027-01-01&b=2026-12-24T12%3A00",
            html=None,
            note="In a browser, such a date is wrong, and the form is not sent.",
        ),
        sends(
            "days_outside_of_their_range",
            entry_list,
            "They are left out. `min` and `max` themselves can be selected.",
            '<MultiDatePicker name="day" selection=\'["2026-12-10", "2026-12-20", "2026-12-24", "2026-12-31"]\' '
            'min="2026-12-20" max="2026-12-24"/>',
            "day=2026-12-20&day=2026-12-24",
            html=None,
            note="HTML has no such control, and the user could not select these days.",
        ),
        sends(
            "a_number",
            "4.10.5.1.13",
            "A slider and a stepper send their number.",
            '<Slider name="a" value="0.25"/><Slider name="b" value="-3" min="-5" max="5"/><Stepper name="c" value="2"/>',
            "a=0.25&b=-3&c=2",
        ),
        sends(
            "how_a_number_is_written",
            "4.10.5.1.13",
            "Always in the same way, as JavaScript writes it: as short as possible, and without zeros at the end.",
            '<Slider name="a" value="7.0" max="10"/><Slider name="b" value="2.50" max="10"/><Slider name="c" value="1e3" max="5000"/>'
            '<Slider name="d" value="0.1"/><Slider name="e" value="0.0000001"/>',
            "a=7&b=2.5&c=1000&d=0.1&e=1e-7",
            html=None,
            note="A browser sends the text of the attribute as it is, and writes the number itself only after somebody has moved the "
            "slider. The value of a control in VML is a number and no text, so it is always written like that.",
        ),
        sends(
            "a_number_outside_of_its_range",
            "4.10.5.1.13",
            "A slider cannot be there. It sends the nearest end of its range.",
            '<Slider name="a" value="12" min="0" max="10"/><Slider name="b" value="-1" min="0" max="10"/>',
            "a=10&b=0",
        ),
        sends(
            "a_number_outside_of_the_default_range",
            "4.10.5.1.13",
            "A slider goes from 0 to 1 if the page says nothing else. The manifest says so in `default_min` and `default_max`.",
            '<Slider name="a" value="7"/><Slider name="b" value="-7"/>',
            "a=1&b=0",
            html=None,
            note="In a browser, a slider goes from 0 to 100.",
        ),
        sends(
            "a_range_the_wrong_way_round",
            "4.10.5.1.13",
            "If the lowest value is above the highest one, they are swapped.",
            '<Slider name="a" value="5" min="10" max="0"/><Slider name="b" value="12" min="10" max="0"/>',
            "a=5&b=10",
            html=None,
            note="In a browser, such a slider is always at `min`.",
        ),
        sends(
            "a_slider_between_two_steps",
            "4.10.5.1.13",
            "The number stays where it is, because the slider shows it there.",
            '<Slider name="a" value="0.3" min="0" max="1" step="0.25"/>',
            "a=0.3",
            html=None,
            note="A browser moves it to the nearest step, and sends `0.25`.",
        ),
        sends(
            "a_slider_without_a_value",
            "4.10.5.1.13",
            "It is at its lowest value, as SwiftUI shows it.",
            '<Slider name="a"/><Slider name="b" min="3" max="9"/><Stepper name="c"/>',
            "a=0&b=3&c=0",
            html=None,
            note="In a browser, a slider without a value is in the middle of its range, and a number field is empty.",
        ),
        sends(
            "a_color",
            "4.10.5.1.14",
            "A color is written as `#rrggbb` with small letters, however the page has written it.",
            '<ColorPicker name="a" selection="#1A2B3C"/><ColorPicker name="b" selection="red"/>'
            '<ColorPicker name="c" selection="rgb(26 43 60)"/>',
            "a=%231a2b3c&b=%23ff0000&c=%231a2b3c",
        ),
        sends(
            "no_color",
            "4.10.5.1.14",
            "A color picker always has a color. Without a value, it is black.",
            '<ColorPicker name="a"/>',
            "a=%23000000",
        ),
        sends(
            "a_translucent_color",
            "4.10.5.1.14",
            "`#rrggbb` has no place for the opacity, so it is written with `color()`.",
            '<ColorPicker name="a" selection="rgb(255 51 102 / 60%)"/>',
            "a=color%28srgb+1+0.2+0.4+%2F+0.6%29",
            html='<form id="form" action="/send"><input type="color" name="a" value="rgb(255 51 102 / 60%)" alpha=""/>'
            '<button id="go" type="submit">Go</button></form>',
            note="A control in HTML needs the attribute `alpha` for it.",
            differs_in={browser: "It does not know `alpha` and sends `#ff3366`." for browser in ("Chrome", "Firefox")},
        ),
        sends(
            "how_a_translucent_color_is_rounded",
            "4.10.5.1.14",
            "Each number is a multiple of 1/255, with at most six digits after the point.",
            '<ColorPicker name="a" selection="rgb(255 128 0 / 50%)"/>',
            "a=color%28srgb+1+0.501961+0+%2F+0.501961%29",
            html='<form id="form" action="/send"><input type="color" name="a" value="rgb(255 128 0 / 50%)" alpha=""/>'
            '<button id="go" type="submit">Go</button></form>',
            differs_in={browser: "It does not know `alpha` and sends `#ff8000`." for browser in ("Chrome", "Firefox")},
        ),
        sends(
            "a_color_that_cannot_be_translucent",
            "4.10.5.1.14",
            'With `supportsOpacity="false"`, the user sees an opaque color, and it is sent like that.',
            '<ColorPicker name="a" selection="rgb(255 128 0 / 40%)" supportsOpacity="false"/>',
            "a=%23ff8000",
        ),
        # What the user and scripts have changed
        sends(
            "what_the_user_has_typed",
            entry_list,
            "The text on the screen is sent, and not the one that the page has written.",
            '<TextField id="q" name="q" value="cats"/><SecureField id="pin" name="pin"/><TextEditor id="bio" name="bio" value="Hi"/>',
            "q=dogs&pin=1234&bio=One%0D%0ATwo",
            typed("q", "dogs"),
            typed("pin", "1234"),
            typed("bio", "One\nTwo"),
        ),
        sends(
            "what_the_user_has_switched",
            entry_list,
            "The state on the screen counts.",
            '<Toggle id="a" name="a" isOn="true"/><Toggle id="b" name="b"/>',
            "b=true",
            edit("a", "checked", False),
            edit("b", "checked", True),
        ),
        sends(
            "what_the_user_has_chosen",
            entry_list,
            "The choice, the rows, the number, the day and the color on the screen count.",
            f'<Picker id="size" name="size" selection="m">{sizes}</Picker><List id="row" name="row" selection=\'["a"]\'>{rows}</List>'
            '<Slider id="volume" name="volume" value="0.5"/><ColorPicker id="color" name="color" selection="red"/>'
            '<DatePicker id="day" name="day" selection="2026-12-24" displayedComponents="date"/>',
            "size=l&row=b&row=c&volume=0.75&color=%231a2b3c&day=2026-12-31",
            edit("size", "selection", ["l"]),
            edit("row", "selection", ["b", "c"]),
            edit("volume", "numeric", 0.75),
            edit("color", "color", "#1a2b3c"),
            edit("day", "date", "2026-12-31"),
        ),
        sends(
            "a_text_that_a_script_has_set",
            entry_list,
            "It counts like one that the user has typed.",
            '<TextField id="q" name="q" value="cats"/>',
            "q=dogs",
            script("setValue", "q", value="dogs"),
        ),
        sends(
            "a_value_that_the_page_writes_after_an_edit",
            entry_list,
            "The page can always change the text with the attribute `value`, also after the user has typed something.",
            '<TextField id="q" name="q" value="cats"/>',
            "q=birds",
            typed("q", "dogs"),
            script("setAttribute", "q", name="value", value="birds"),
            html=None,
            note="In a browser, the attribute no longer counts after an edit, and `dogs` is sent.",
        ),
        form_case(
            "back_to_a_page_that_has_waited",
            "4.10.19.7",
            "The user goes to another page and comes back. The page has waited, so everything is as before, also with `autocomplete=\"off\"`.",
            '<WebForm id="form" action="/send" autocomplete="off"><TextField id="a" name="a" value="old"/>'
            f'<TextField id="b" name="b" value="old" autocomplete="off"/><Toggle id="c" name="c"/>{GO}</WebForm>',
            [typed("a", "new"), typed("b", "new"), edit("c", "checked", True), COMES_BACK, press("go")],
            SENT,
            get("/send?a=new&b=new&c=true"),
            note="By the standard, a control with `autocomplete=\"off\"` starts anew. Chrome and Firefox do not do that.",
            differs_in={"WebKit": "The form has the values of the page again."},
        ),
        *remembered_values(),
        sends(
            "a_listener_changes_the_data",
            "4.10.22.4",
            "What a script does with the `formData` of the event `formdata` is sent. No control changes.",
            '<TextField name="a" value="1"/><TextField name="b" value="2"/><TextField name="c" value="3"/>',
            "b=new&c=3&d=4",
            listeners=[
                on("formdata", "form", "append", name="d", value="4"),
                on("formdata", "form", "delete", name="a"),
                on("formdata", "form", "set", name="b", value="new"),
            ],
        ),
    ]


def remembered_values() -> list[dict[str, Any]]:
    """The engine does not have the page any more when the user comes back. It builds the page again, and puts the values back."""

    def case(name: str, description: str, vml: str, steps: list[dict[str, Any]], query: str) -> dict[str, Any]:
        page = f'<WebForm id="form" action="/send"{vml}{GO}</WebForm>'
        note = "Chrome 159 and Firefox 161 do the same. The comparison with browsers cannot make them build a page again."
        steps = [*steps, COMES_BACK_LATER, press("go")]
        return form_case(name, "4.10.19.7", description, page, steps, SENT, get(f"/send?{query}"), html=None, note=note)

    def fields(name: str, description: str, form: str, written: list[str | None], forgotten: str) -> dict[str, Any]:
        """`written` has the `autocomplete` of each control. They have the names a, b, c and so on."""
        names = "abcdefghijklmnopqrstuvwxyz"[: len(written)]
        words = ["" if text is None else f' autocomplete="{text}"' for text in written]
        controls = [f'<TextField id="{one}" name="{one}" value="old"{text}/>' for one, text in zip(names, words, strict=True)]
        query = "&".join(f"{one}={'old' if one in forgotten else 'new'}" for one in names)
        return case(name, description, f"{form}>{''.join(controls)}", [typed(one, "new") for one in names], query)

    sizes = '<Text tag="s">Small</Text><Text tag="m">Medium</Text>'
    return [
        case(
            "back_to_a_page_that_is_built_again",
            "The user finds everything as before, apart from the password. A control that the user has not touched has the value of the page.",
            f'><TextField id="a" name="a" value="old"/><Toggle id="b" name="b"/><Picker id="c" name="c" selection="s">{sizes}</Picker>'
            '<Slider id="d" name="d" max="9"/><SecureField id="e" name="e"/><TextField name="f" value="old"/>',
            [
                typed("a", "new"),
                edit("b", "checked", True),
                edit("c", "selection", ["m"]),
                edit("d", "numeric", 7),
                typed("e", "1234"),
            ],
            "a=new&b=true&c=m&d=7&e=&f=old",
        ),
        fields(
            "autocomplete_off_on_a_control",
            "Only a control that says `off` has the value of the page again.",
            "",
            ["off", "OFF", None, "on", "name", "false"],
            "ab",
        ),
        fields(
            "autocomplete_off_on_the_form",
            "All controls of a form that says `off` have the values of the page again, whatever they say themselves.",
            ' autocomplete="Off"',
            [None, "", "on", "name"],
            "abcd",
        ),
    ]


def in_window(path: str, name: str | None = None) -> dict[str, Any]:
    """What the client gets for another window of the app (CRANE_EVENT_OPEN_URL)"""
    return {"url": APP + path, "target": 1, "window_name": name}


def in_mail(address: str) -> dict[str, Any]:
    """What the client gets for a mail, which the system writes"""
    return {"url": f"mailto:{address}", "target": 0, "window_name": None}


def form_request_cases() -> list[dict[str, Any]]:
    """How it is sent. Web platform tests about it: urlencoded2.window.js, multipart-formdata.window.js, text-plain.window.js,
    form-action-submission.html, submit-entity-body.html."""
    algorithm, attributes, charset = "4.10.22.3", "4.10.19.6", "4.10.22.5"
    cats = '<TextField name="q" value="cats"/>'
    cart = f"{APP}/shop/cart?step=1#top"

    def goes(
        name: str,
        standard: str,
        description: str,
        form: str,
        request: dict[str, Any] | None,
        controls: str = cats,
        button: str = GO,
        **more: Any,
    ) -> dict[str, Any]:
        """`form` has the attributes of the form. Somebody presses its submit button."""
        vml = f'<WebForm id="form" {form}>{controls}{button}</WebForm>'.replace('" >', '">')
        return form_case(name, standard, description, vml, [press("go")], SENT, request, **more)

    def button(attributes: str) -> str:
        return f'<Button id="go" type="submit" {attributes}>Go</Button>'

    def policy(text: str) -> dict[str, str]:
        """What a server allows with this page."""
        return {"Content-Security-Policy": text}

    def part(name: str, value: str) -> str:
        return f'--BOUNDARY\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'

    order = '<TextField name="subject" value="Order"/><TextField name="body" value="Two cups &amp; milk"/>'
    of_a_mail = "A browser gives such an address to the mail app, where no script can see it."
    all_encode = "Chrome, Firefox and WebKit also encode the `&`. By the standard, a mail app would lose everything after the first one."
    nothing = "the page hears no event of the form"
    end = "--BOUNDARY--\r\n"
    signs = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
    encoded_signs = "%21%22%23%24%25%26%27%28%29*%2B%2C-.%2F%3A%3B%3C%3D%3E%3F%40%5B%5C%5D%5E_%60%7B%7C%7D%7E"
    in_vml = {'"': "&quot;", "\n": "&#10;"}
    of_signs = f'<TextField name="{escape(signs, in_vml)}" value="{escape(signs, in_vml)}"/><TextField name="a b" value="1 2 "/>'
    of_letters = (
        '<TextField name="\u00e9" value="\u00fc"/><TextField name="\u0627\u0633\u0645" value="\u0645\u0631\u062d\u0628\u0627"/>'
        '<TextField name="\U0001f600" value="\U0001f44d\U0001f3fd"/>'
    )
    encoded_letters = "%C3%A9=%C3%BC&%D8%A7%D8%B3%D9%85=%D9%85%D8%B1%D8%AD%D8%A8%D8%A7&%F0%9F%98%80=%F0%9F%91%8D%F0%9F%8F%BD"
    of_lines = '<TextEditor name="a&#10;b" value="1&#10;2"/><TextEditor name="c" value="&#10;"/>'
    return [
        # GET
        goes(
            "get_without_a_method",
            attributes,
            "Without `method`, the data goes into the address.",
            'action="/search"',
            get("/search?q=cats"),
        ),
        goes(
            "get_with_a_query_in_the_address",
            algorithm,
            "The data takes the place of the query.",
            'action="/search?page=2&amp;q=dogs" method="get"',
            get("/search?q=cats"),
        ),
        goes(
            "get_with_a_fragment_in_the_address",
            algorithm,
            "The fragment stays.",
            'action="/search?page=2#results" method="get"',
            get("/search?q=cats#results"),
        ),
        goes(
            "get_without_data",
            algorithm,
            "The address has an empty query.",
            'action="/search?page=2"',
            get("/search?"),
            controls="",
        ),
        goes(
            "get_ignores_the_encoding_type",
            algorithm,
            "`enctype` only means something for `post`.",
            'action="/search" enctype="multipart/form-data"',
            get("/search?q=cats"),
        ),
        # What the server learns about the page
        goes(
            "post_with_the_origin",
            algorithm,
            "Many servers refuse data without the `Origin` of a page that they know.",
            'action="/send" method="post"',
            post("/send", "q=cats") | {"headers": {"Origin": APP, "Referer": f"{APP}/page"}},
            needs="headers",
        ),
        goes(
            "get_without_an_origin",
            algorithm,
            "With `get`, there is only the `Referer`.",
            'action="/send"',
            get("/send?q=cats") | {"headers": {"Origin": None, "Referer": f"{APP}/page"}},
            needs="headers",
        ),
        goes(
            "post_without_a_referrer",
            algorithm,
            "With `rel=\"noreferrer\"`, the server does not learn which page has sent the form, but only its site.",
            'action="/send" method="post" rel="noreferrer"',
            post("/send", "q=cats") | {"headers": {"Origin": APP, "Referer": None}},
            needs="headers",
            note="By the standard, `Origin` is `null` then. No browser does that.",
            differs_in={"Chrome": "It sends the `Referer` anyway."},
        ),
        # Mails
        goes(
            "a_mail",
            algorithm,
            "With `get`, the data takes the place of the headers in the address. A space is `%20`.",
            'action="mailto:shop@app.example?subject=Tea"',
            None,
            controls=order,
            html=None,
            note=f"{of_a_mail} It writes `+` for a space, and the mail app shows that. The standard says `%20` (VML 6.5).",
            opens=in_mail("shop@app.example?subject=Order&body=Two%20cups%20%26%20milk"),
        ),
        goes(
            "a_mail_with_the_data_in_its_text",
            algorithm,
            "With `post`, the headers stay, and the data is the text, written as in an address. All its signs are encoded, so that the mail has all of it.",
            'action="mailto:shop@app.example?subject=Tea" method="post"',
            None,
            controls=order,
            html=None,
            note=f"{of_a_mail} {all_encode}",
            opens=in_mail("shop@app.example?subject=Tea&body=subject%3DOrder%26body%3DTwo%2Bcups%2B%2526%2Bmilk"),
        ),
        goes(
            "a_mail_that_people_can_read",
            algorithm,
            "With `text/plain`, each entry is a line.",
            'action="mailto:shop@app.example" method="post" enctype="text/plain"',
            None,
            controls=order,
            html=None,
            note=f"{of_a_mail} {all_encode}",
            opens=in_mail("shop@app.example?body=subject%3DOrder%0D%0Abody%3DTwo%20cups%20%26%20milk%0D%0A"),
        ),
        # The method
        goes("post", algorithm, "The data is the body of the request.", 'action="/send" method="post"', post("/send", "q=cats")),
        goes(
            "post_in_capital_letters",
            attributes,
            "Upper and lower case mean the same.",
            'action="/send" method="POST" enctype="TEXT/PLAIN"',
            post("/send", "q=cats\r\n", "text/plain"),
        ),
        form_case(
            "a_button_that_is_removed_in_submit",
            algorithm,
            "Its `formaction` and `formmethod` still count, because the form is sent with this button. But it is no part of the form "
            "any more, so its own value is missing.",
            f'<WebForm id="form" action="/orders">{cats}<HStack id="buttons"><Button id="pay" type="submit" name="do" value="pay" '
            'formaction="/orders/pay" formmethod="post">Pay</Button></HStack></WebForm>',
            [press("pay")],
            "click pay, submit form pay, formdata form",
            post("/orders/pay", "q=cats"),
            listeners=[on("submit", "form", "remove", "buttons")],
        ),
        form_case(
            "a_button_that_changes_before_it_is_removed",
            algorithm,
            "What a script changes on it in `submit` counts, too.",
            f'<WebForm id="form" action="/orders">{cats}<HStack id="buttons"><Button id="pay" type="submit" formaction="/orders/pay" '
            'formmethod="post">Pay</Button></HStack></WebForm>',
            [press("pay")],
            "click pay, submit form pay, formdata form",
            post("/orders/later", "q=cats"),
            listeners=[
                on("submit", "form", "setAttribute", "pay", name="formaction", value="/orders/later"),
                on("submit", "form", "remove", "buttons"),
            ],
        ),
        # Another window
        goes(
            "a_window_with_a_name",
            "4.10.19.6",
            "Every answer with this name comes into the same window. So the client gets the name with the address.",
            'action="/orders/print" target="print"',
            None,
            opens=in_window("/orders/print?q=cats", "print"),
        ),
        goes(
            "a_new_window",
            "4.10.19.6",
            "`_blank` is a new window each time, so it has no name.",
            'action="/orders/print" target="_blank"',
            None,
            opens=in_window("/orders/print?q=cats"),
        ),
        goes(
            "a_window_that_is_this_one",
            "4.10.19.6",
            "`_self`, `_parent` and `_top` are the tab itself, in upper and lower case.",
            'action="/send" target="_blank"',
            get("/send?q=cats"),
            button=button('formtarget="_SELF"'),
        ),
        goes(
            "data_for_a_new_window",
            "4.10.19.6",
            "With `post`, the answer comes in this window.",
            'action="/send" method="post" target="_blank"',
            post("/send", "q=cats"),
            html=None,
            note="A browser opens a new window. In an app, a new window only gets an address, and no data (client-spec 4.5).",
        ),
        goes(
            "a_password_for_a_new_window",
            "4.10.19.6",
            "It comes in this window, too, so that nobody else sees the address with the password.",
            'action="/send" target="_blank"',
            get("/send?pin=1234"),
            controls='<SecureField name="pin" value="1234"/>',
            html=None,
            note="A browser opens a new window (VML 6.5).",
        ),
        goes(
            "a_button_that_names_another_window",
            "4.10.19.6",
            "`formtarget` of the button counts more than `target` of the form. Upper and lower case are different names.",
            'action="/orders/print" target="print"',
            None,
            button=button('formtarget="Print"'),
            opens=in_window("/orders/print?q=cats", "Print"),
        ),
        goes(
            "an_unknown_method",
            attributes,
            "It counts as `get`.",
            'action="/send" method="put"',
            get("/send?q=cats"),
        ),
        goes(
            "post_with_a_query_and_a_fragment_in_the_address",
            algorithm,
            "Both stay.",
            'action="/send?step=2#done" method="post"',
            post("/send?step=2#done", "q=cats"),
        ),
        goes(
            "post_without_data",
            algorithm,
            "The body is empty.",
            'action="/send" method="post"',
            post("/send", ""),
            controls="",
        ),
        # The address
        goes(
            "no_address_with_get",
            algorithm,
            "Without `action`, the form goes to the address of its page. Its query is replaced.",
            "",
            get("/shop/cart?q=cats#top"),
            url=cart,
        ),
        goes(
            "no_address_with_post",
            algorithm,
            "The query of the page stays.",
            'method="post"',
            post("/shop/cart?step=1#top", "q=cats"),
            url=cart,
        ),
        goes(
            "an_empty_address",
            algorithm,
            "It is the same as none.",
            'action="" method="post"',
            post("/shop/cart?step=1#top", "q=cats"),
            url=cart,
        ),
        goes(
            "an_address_next_to_the_page",
            algorithm,
            "The address is relative to the page.",
            'action="pay?now=1" method="post"',
            post("/shop/pay?now=1", "q=cats"),
            url=cart,
        ),
        goes(
            "an_address_above_the_page",
            algorithm,
            "`..` works as in every address.",
            'action="../search"',
            get("/search?q=cats"),
            url=cart,
        ),
        goes(
            "only_a_query_as_the_address",
            algorithm,
            "The path of the page stays, and its fragment does not.",
            'action="?step=2" method="post"',
            post("/shop/cart?step=2", "q=cats"),
            url=cart,
        ),
        goes(
            "spaces_around_the_address",
            attributes,
            "They do not count.",
            'action=" /send " method="post"',
            post("/send", "q=cats"),
        ),
        goes(
            "an_address_that_cannot_be_read",
            algorithm,
            "Nothing is sent. The page has heard the events before that.",
            'action="https://["',
            None,
            differs_in={"Chrome": "It opens `about:blank#blocked`."},
        ),
        # The three encodings
        goes(
            "signs_in_the_address",
            "4.10.22.7",
            "A space is `+`. Of all signs, only `*`, `-`, `.` and `_` stay as they are.",
            'action="/send"',
            get(f"/send?{encoded_signs}={encoded_signs}&a+b=1+2+"),
            controls=of_signs,
        ),
        goes(
            "letters_in_the_address",
            "4.10.22.7",
            "Every other letter is written as its bytes in UTF-8.",
            'action="/send"',
            get(f"/send?{encoded_letters}"),
            controls=of_letters,
        ),
        goes(
            "urlencoded",
            "4.10.22.7",
            "The body looks like a query, with `+` for a space, and with CR and LF for each line break.",
            'action="/send" method="post" enctype="application/x-www-form-urlencoded"',
            post("/send", f"{encoded_signs}={encoded_signs}&a+b=1+2+&{encoded_letters}&a%0D%0Ab=1%0D%0A2&c=%0D%0A"),
            controls=of_signs + of_letters + of_lines,
        ),
        goes(
            "an_unknown_encoding_type",
            attributes,
            "It counts as `application/x-www-form-urlencoded`.",
            'action="/send" method="post" enctype="application/json"',
            post("/send", "q=cats"),
        ),
        goes(
            "multipart",
            "4.10.22.8",
            "Each entry is a part of its own.",
            'action="/send" method="post" enctype="multipart/form-data"',
            post("/send", part("q", "cats") + part("tag", "red") + part("tag", "") + end, MULTIPART),
            controls=f'{cats}<TextField name="tag" value="red"/><TextField name="tag"/>',
        ),
        goes(
            "signs_in_multipart",
            "4.10.22.8",
            "In a name, only the double quote and line breaks are replaced. A value stays as it is.",
            'action="/send" method="post" enctype="multipart/form-data"',
            post("/send", part(signs.replace('"', "%22"), signs) + part("a b", "1 2 ") + end, MULTIPART),
            controls=of_signs,
        ),
        goes(
            "letters_in_multipart",
            "4.10.22.8",
            "Names and values are sent in UTF-8.",
            'action="/send" method="post" enctype="multipart/form-data"',
            post(
                "/send",
                part("\u00e9", "\u00fc") + part("\u0627\u0633\u0645", "\u0645\u0631\u062d\u0628\u0627")
                + part("\U0001f600", "\U0001f44d\U0001f3fd") + end,
                MULTIPART,
            ),
            controls=of_letters,
        ),
        goes(
            "line_breaks_in_multipart",
            "4.10.22.8",
            "A line break in a value is CR and LF. In a name it is `%0D%0A`.",
            'action="/send" method="post" enctype="multipart/form-data"',
            post("/send", part("a%0D%0Ab", "1\r\n2") + part("c", "\r\n") + end, MULTIPART),
            controls=of_lines,
        ),
        goes(
            "multipart_without_data",
            "4.10.22.8",
            "Only the last boundary is sent.",
            'action="/send" method="post" enctype="multipart/form-data"',
            post("/send", end, MULTIPART),
            controls="",
        ),
        goes(
            "plain_text",
            "4.10.22.9",
            "Each entry is a line. Nothing is replaced but line breaks.",
            'action="/send" method="post" enctype="text/plain"',
            post(
                "/send",
                f"{signs}={signs}\r\na b=1 2 \r\n"
                "\u00e9=\u00fc\r\n\u0627\u0633\u0645=\u0645\u0631\u062d\u0628\u0627\r\n\U0001f600=\U0001f44d\U0001f3fd\r\n"
                "a\r\nb=1\r\n2\r\nc=\r\n\r\n",
                "text/plain",
            ),
            controls=of_signs + of_letters + of_lines,
        ),
        goes(
            "plain_text_without_data",
            "4.10.22.9",
            "The body is empty.",
            'action="/send" method="post" enctype="text/plain"',
            post("/send", "", "text/plain"),
            controls="",
        ),
        # Other encodings of letters
        goes(
            "another_encoding_of_letters",
            charset,
            "`accept-charset` names it. A letter that it does not have is sent as a character reference.",
            'action="/send" accept-charset="iso-8859-1"',
            get("/send?_charset_=windows-1252&q=%E9%80%26%23128512%3B"),
            controls='<TextField name="_charset_" hidden="true"/><TextField name="q" value="\u00e9\u20ac\U0001f600"/>',
        ),
        *(
            goes(
                f"letters_in_{name.lower().replace('-', '_')}",
                charset,
                f"`{name}` is one of the encodings that every browser knows.",
                f'action="/send" accept-charset="{name.lower()}"',
                get(f"/send?_charset_={name}&q={encoded}"),
                controls=f'<TextField name="_charset_" hidden="true"/><TextField name="q" value="{letter}"/>',
                needs="encodings",
            )
            for name, letter, encoded in (
                ("Shift_JIS", "\u3042", "%82%A0"),
                ("EUC-KR", "\uac00", "%B0%A1"),
                ("gb18030", "\u4e2d", "%D6%D0"),
                ("KOI8-R", "\u044f", "%D1"),
            )
        ),
        goes(
            "the_first_encoding_of_letters_that_is_known",
            charset,
            "`accept-charset` can have several names.",
            'action="/send" accept-charset="nonsense iso-8859-1 utf-8"',
            get("/send?q=%E9"),
            controls='<TextField name="q" value="\u00e9"/>',
        ),
        goes(
            "no_encoding_of_letters_that_is_known",
            charset,
            "Then it is UTF-8.",
            'action="/send" accept-charset="nonsense"',
            get("/send?q=%C3%A9"),
            controls='<TextField name="q" value="\u00e9"/>',
        ),
        goes(
            "utf_16_is_never_sent",
            charset,
            "It is UTF-8 instead.",
            'action="/send" accept-charset="utf-16"',
            get("/send?_charset_=UTF-8&q=%C3%A9"),
            controls='<TextField name="_charset_" hidden="true"/><TextField name="q" value="\u00e9"/>',
        ),
        # What the button says
        goes(
            "the_address_of_the_button",
            attributes,
            "`formaction` counts more than the `action` of the form.",
            'action="/send"',
            get("/other?q=cats"),
            button=button('formaction="/other"'),
        ),
        goes(
            "an_empty_address_of_the_button",
            attributes,
            "It means the address of the page, and not that of the form.",
            'action="/send" method="post"',
            post("/shop/cart?step=1#top", "q=cats"),
            button=button('formaction=""'),
            url=cart,
        ),
        goes(
            "the_method_of_the_button",
            attributes,
            "`formmethod` counts more than `method`.",
            'action="/send" method="get"',
            post("/send", "q=cats"),
            button=button('formmethod="post"'),
        ),
        goes(
            "an_unknown_method_of_the_button",
            attributes,
            "It counts as `get`, and not as the method of the form.",
            'action="/send" method="post"',
            get("/send?q=cats"),
            button=button('formmethod="put"'),
        ),
        goes(
            "the_encoding_type_of_the_button",
            attributes,
            "`formenctype` counts more than `enctype`.",
            'action="/send" method="post"',
            post("/send", "q=cats\r\n", "text/plain"),
            button=button('formenctype="text/plain"'),
        ),
        goes(
            "an_unknown_encoding_type_of_the_button",
            attributes,
            "It counts as `application/x-www-form-urlencoded`, and not as the one of the form.",
            'action="/send" method="post" enctype="text/plain"',
            post("/send", "q=cats"),
            button=button('formenctype="application/json"'),
        ),
        goes(
            "attributes_of_a_button_that_nobody_has_pressed",
            attributes,
            "Only those of the pressed button count.",
            'action="/send"',
            get("/send?q=cats"),
            button='<Button type="submit" formaction="/other" formmethod="post">Other</Button>' + GO,
        ),
        form_case(
            "attributes_of_the_button_that_a_script_names",
            attributes,
            "`requestSubmit(button)` sends the form as the button would.",
            f'<WebForm id="form" action="/send">{cats}<Button id="go" type="submit" formaction="/other" formmethod="post">Go</Button>'
            "</WebForm>",
            [script("requestSubmit", "form", submitter="go")],
            "submit form go, formdata form",
            post("/other", "q=cats"),
        ),
        form_case(
            "submit_knows_no_button",
            attributes,
            "`submit()` only looks at the attributes of the form.",
            f'<WebForm id="form" action="/send">{cats}<Button id="go" type="submit" formaction="/other" formmethod="post">Go</Button>'
            "</WebForm>",
            [script("submit", "form")],
            "formdata form",
            get("/send?q=cats"),
        ),
        form_case(
            "attributes_of_a_button_outside_of_its_form",
            attributes,
            "They count there, too.",
            f'<WebForm id="form" action="/send">{cats}</WebForm>'
            '<Button id="go" type="submit" form="form" formaction="/other" formmethod="post">Go</Button>',
            [press("go")],
            SENT,
            post("/other", "q=cats"),
        ),
        # Addresses that no page can go to
        *(
            goes(
                f"the_scheme_{scheme}",
                algorithm,
                f"Nothing is sent to an address with `{scheme}:`.",
                f'action="{address}"',
                None,
                html=None,
                note="No page of a Fyre app can go to such an address (VML 2.3).",
            )
            for scheme, address in (("javascript", "javascript:alert(1)"), ("data", "data:text/html,Hello"))
        ),
        goes(
            "post_without_encryption",
            algorithm,
            "Nothing is sent to an address with `http:`, because everybody on the way could read it.",
            'action="http://app.example/send" method="post"',
            None,
            html=None,
            note="In a Fyre app, only a page that comes from `http:` on the same computer can do this (client-spec 4.5).",
        ),
        *(
            goes(
                f"{method}_to_an_address_with_a_user_name",
                algorithm,
                f"Nothing is sent, also not to an own site. `https://bank.example@evil.example/` looks like a bank, and leads to `evil.example`.",
                f'action="{address}" method="{method}"',
                None,
                html=None,
                note="A browser sends the form. In a Fyre app, no address can have a user name or a password (client-spec 5.3).",
            )
            for method, address in (("get", "https://me@app.example/send"), ("post", "https://bank.example:443@evil.example/send"))
        ),
        # What the server of the page allows
        goes(
            "a_server_that_only_allows_its_own_site",
            algorithm,
            "`form-action` says where the forms of a page can go. So a button from somebody else cannot send the data to another website.",
            'action="/send" method="post"',
            None,
            button=button('formaction="https://evil.example/"'),
            headers=policy("form-action 'self'"),
        ),
        goes(
            "a_form_to_the_own_site_that_the_server_allows",
            algorithm,
            "`'self'` is the site of the page.",
            'action="/send" method="post"',
            post("/send", "q=cats"),
            headers=policy("form-action 'self'"),
        ),
        form_case(
            "a_server_that_allows_no_address",
            algorithm,
            "Nothing is sent, also not by a script.",
            f'<WebForm id="form" action="/send">{cats}</WebForm>',
            [script("submit", "form")],
            "formdata form",
            headers=policy("form-action 'none'"),
            differs_in={"Firefox": "`submit()` throws an error."},
        ),
        goes(
            "a_server_that_allows_one_address",
            algorithm,
            "Without a slash at its end, a path is exactly this address.",
            'action="/send/now"',
            None,
            headers=policy("form-action https://app.example/send"),
        ),
        goes(
            "a_server_with_several_policies",
            algorithm,
            "Each of them has to allow the address.",
            'action="/send"',
            None,
            headers=policy("form-action *, form-action 'none'"),
        ),
        goes(
            "a_server_that_says_nothing_about_forms",
            algorithm,
            "`default-src` does not count for forms.",
            'action="/send"',
            get("/send?q=cats"),
            headers=policy("default-src 'none'; script-src 'unsafe-inline'"),
        ),
        form_case(
            "a_dialog_on_a_page_that_allows_no_address",
            algorithm,
            "It goes to no address, so the sheet closes.",
            '<VStack asking="true" style="sheet(isPresented: attr(asking), content: :question)"><WebForm id="form" template="question" '
            f'method="dialog">{GO}</WebForm></VStack>',
            [press("go")],
            SENT.removesuffix(", formdata form"),
            dismiss={"id": "form", "return_value": None},
            differs_in={"Firefox": "The page gets an empty text."},
            headers=policy("form-action 'none'"),
        ),
        *(
            form_case(
                f"a_server_that_allows_no_forms_{name}",
                algorithm,
                f"With `sandbox` and without `allow-forms`, {what}. Nothing is checked, and {hears}.",
                f'<WebForm id="form" action="/send" {attributes}><TextField id="q" name="q" required="true"/>{GO}</WebForm>'.replace('" >', '">'),
                steps,
                events,
                headers=policy(f"sandbox {IN_A_SANDBOX}"),
                differs_in={**differs_in, "WebKit": "It checks the values first, and only then refuses to send the form."},
            )
            for name, what, hears, attributes, steps, events, differs_in in (
                ("for_the_user", "nobody can send a form", nothing, "", [press("go"), press_return("q")], "click go, click go", {}),
                (
                    "for_a_script",
                    "a script cannot send a form either",
                    "the page only hears `formdata` after `submit()`",
                    "",
                    [script("requestSubmit", "form"), script("submit", "form")],
                    "formdata form",
                    {"Firefox": "The page hears nothing after `submit()` either, as the standard says."},
                ),
                ("in_a_dialog", "a form cannot even close a sheet", nothing, 'method="dialog"', [press("go")], "click go", {}),
            )
        ),
        goes(
            "a_server_that_allows_forms_in_a_sandbox",
            algorithm,
            "Upper and lower case mean the same.",
            'action="/send"',
            get("/send?q=cats"),
            headers=policy(f"Sandbox {IN_A_SANDBOX} Allow-Forms; form-action 'SELF'"),
        ),
    ]


def form_event_cases() -> list[dict[str, Any]]:
    """What happens. Web platform tests about it: form-submission-algorithm.html, form-double-submit*.html, reset-form.html,
    implicit-submission.optional.html, dialog-form-submission.html."""
    algorithm, implicit, resetting, buttons = "4.10.22.3", "4.10.22.2", "4.10.23", "4.10.6"
    dialogs, toggles, edits = algorithm, "4.10.5.1.15", "4.10.5.5"
    cats = '<TextField id="q" name="q" value="cats"/>'
    answers = '<Button id="yes" type="submit" value="yes">Yes</Button><Button id="no" type="submit">No</Button>'

    def page(controls: str, buttons: str = GO) -> str:
        return f'<WebForm id="form" action="/send">{controls}{buttons}</WebForm>'

    def sheet(content: str, attributes: str = 'method="dialog"') -> str:
        """A form in an open sheet. In a browser, this is a <dialog>."""
        form = f'<WebForm id="form" template="question" {attributes}>{content}</WebForm>'
        return f'<VStack asking="true" style="sheet(isPresented: attr(asking), content: :question)">{form}</VStack>'

    def named(name: str, more: str = "") -> str:
        return f'<Button id="{name}" type="submit" name="do" value="{name}"{more}>{name.capitalize()}</Button>'

    stops = {event: on(event, target, "preventDefault") for event, target in (("submit", "form"), ("reset", "form"))}
    no_type = "In HTML, a `<button>` without a `type`, or with an unknown one, submits. In VML, it is like one with `type=\"button\"`."
    return [
        # A press
        form_case(
            "a_press_on_the_button",
            algorithm,
            "The page hears `click` from the button, then `submit` and `formdata` from the form. `submit` names the button.",
            page(cats),
            [press("go")],
            SENT,
            get("/send?q=cats"),
        ),
        form_case(
            "a_click_by_a_script",
            buttons,
            "It does the same as a press.",
            page(cats),
            [script("click", "go")],
            SENT,
            get("/send?q=cats"),
        ),
        form_case(
            "a_stopped_click",
            buttons,
            "Nothing follows.",
            page(cats),
            [press("go")],
            "click go",
            listeners=[on("click", "go", "preventDefault")],
        ),
        form_case(
            "a_stopped_submit",
            algorithm,
            "Nothing is sent, and there is no `formdata`.",
            page(cats),
            [press("go")],
            "click go, submit form go",
            listeners=[stops["submit"]],
        ),
        form_case(
            "a_disabled_button",
            "4.10.19.5",
            "Neither the user nor a script can press it.",
            page(cats, '<Button id="go" type="submit" disabled="true">Go</Button>'),
            [press("go"), script("click", "go")],
        ),
        # Buttons that do not submit
        form_case(
            "a_button_without_a_type",
            buttons,
            "It only sends `click`, also in a form.",
            page(cats, '<Button id="plain">More</Button>'),
            [press("plain")],
            "click plain",
            note=no_type,
        ),
        form_case(
            "a_button_with_an_unknown_type",
            buttons,
            "It only sends `click`.",
            page(cats, '<Button id="plain" type="send">More</Button>'),
            [press("plain")],
            "click plain",
            note=no_type,
        ),
        form_case(
            "a_button_with_its_type_in_capital_letters",
            buttons,
            "Upper and lower case mean the same.",
            page(cats, '<Button id="go" type="SUBMIT">Go</Button>'),
            [press("go")],
            SENT,
            get("/send?q=cats"),
        ),
        form_case(
            "a_submit_button_without_a_form",
            buttons,
            "It only sends `click`.",
            page(cats, "") + '<Button id="alone" type="submit">Go</Button>',
            [press("alone")],
            "click alone",
        ),
        # Scripts
        form_case(
            "request_submit",
            "4.10.3",
            "The page hears `submit` without a button, and `formdata`.",
            page(cats),
            [script("requestSubmit", "form")],
            "submit form, formdata form",
            get("/send?q=cats"),
        ),
        form_case(
            "a_stopped_request_submit",
            algorithm,
            "`submit` can be stopped, as after a press.",
            page(cats),
            [script("requestSubmit", "form", submitter="go")],
            "submit form go",
            listeners=[stops["submit"]],
        ),
        form_case(
            "request_submit_with_a_button_that_does_not_submit",
            "4.10.3",
            "This is a mistake of the script.",
            page(cats, '<Button id="plain">More</Button><Button id="reset" type="reset">Reset</Button>'),
            [
                script("requestSubmit", "form", submitter="plain", throws="TypeError"),
                script("requestSubmit", "form", submitter="reset", throws="TypeError"),
            ],
        ),
        form_case(
            "request_submit_with_a_button_of_another_form",
            "4.10.3",
            "This is a mistake of the script.",
            page(cats, "") + f'<WebForm id="other" action="/other">{GO}</WebForm>',
            [script("requestSubmit", "form", submitter="go", throws="NotFoundError")],
        ),
        form_case(
            "request_submit_with_a_disabled_button",
            algorithm,
            "The form is sent and `submit` names the button. But a disabled button sends no value.",
            page(cats, named("save", ' disabled="true"')),
            [script("requestSubmit", "form", submitter="save")],
            "submit form save, formdata form",
            get("/send?q=cats"),
        ),
        form_case(
            "submit",
            "4.10.3",
            "The page hears no `submit`, only `formdata`.",
            page(cats),
            [script("submit", "form")],
            "formdata form",
            get("/send?q=cats"),
            listeners=[stops["submit"]],
        ),
        form_case(
            "an_event_that_a_script_makes_itself",
            algorithm,
            "It only looks like `submit`. Nothing is sent.",
            page(cats),
            [script("dispatchEvent", "form", value="submit")],
            "submit form",
            differs_in={"Firefox": "It sends the form."},
        ),
        # `input` and `change`
        form_case(
            "a_text_that_the_user_types",
            edits,
            "The page hears `input` for the new text, and `change` when the user leaves the field.",
            page('<TextField id="q" name="q"/>'),
            [typed("q", "c"), press("go")],
            f"input q, change q, {SENT}",
            get("/send?q=c"),
            event_names=WITH_INPUT,
        ),
        form_case(
            "letter_after_letter",
            edits,
            "There is one `input` for each new text, but only one `change` at the end.",
            page('<TextField id="q" name="q"/>'),
            [typed("q", "c", goes_on=True), typed("q", "ca", goes_on=True), typed("q", "cat"), press("go")],
            f"input q, input q, input q, change q, {SENT}",
            get("/send?q=cat"),
            event_names=WITH_INPUT,
        ),
        form_case(
            "return_after_typing",
            implicit,
            "The page hears `change` before Return sends the form.",
            page('<TextField id="q" name="q"/>'),
            [typed("q", "c"), press_return("q")],
            f"input q, change q, {SENT}",
            get("/send?q=c"),
            event_names=WITH_INPUT,
        ),
        form_case(
            "a_toggle_that_the_user_switches",
            toggles,
            "It is changed as soon as it is switched. In an app, there is no `click` from a toggle.",
            page('<Toggle id="mail" name="mail"/>'),
            [edit("mail", "checked", True), press("go")],
            f"input mail, change mail, {SENT}",
            get("/send?mail=true"),
            event_names=WITH_INPUT,
        ),
        form_case(
            "no_input_after_a_reset",
            resetting,
            "The value changes back, but the page only hears `reset`.",
            page('<TextField id="q" name="q" value="cats"/><Button id="undo" type="reset">Undo</Button>'),
            [typed("q", "d"), press("undo"), press("go")],
            f"input q, change q, click undo, reset form, {SENT}",
            get("/send?q=cats"),
            event_names=[*WITH_INPUT, "reset"],
        ),
        form_case(
            "no_input_after_a_script",
            edits,
            "Only what the user does leads to `input` and `change`, and not a new `value` from a script.",
            page('<TextField id="q" name="q"/>'),
            [script("setValue", "q", value="cats"), press("go")],
            SENT,
            get("/send?q=cats"),
            event_names=WITH_INPUT,
        ),
        # A click of a script on a toggle
        form_case(
            "a_script_clicks_a_toggle",
            toggles,
            "`click()` switches it, as the user does. The page hears `click` before that, and then `input` and `change`.",
            page('<Toggle id="mail" name="mail"/>'),
            [script("click", "mail"), press("go")],
            f"{SWITCHED}, {SENT}",
            get("/send?mail=true"),
            event_names=WITH_INPUT,
        ),
        form_case(
            "a_script_clicks_a_toggle_that_is_on",
            toggles,
            "It is off then.",
            page('<Toggle id="mail" name="mail" isOn="true"/>'),
            [script("click", "mail"), press("go")],
            f"{SWITCHED}, {SENT}",
            get("/send?"),
            event_names=WITH_INPUT,
        ),
        form_case(
            "a_toggle_in_its_click",
            toggles,
            "It has its new value already. So a form that a listener sends has it, too.",
            page('<Toggle id="mail" name="mail"/>'),
            [script("click", "mail")],
            "click mail, submit form, formdata form, input mail, change mail",
            get("/send?mail=true"),
            listeners=[on("click", "mail", "requestSubmit", "form")],
            event_names=WITH_INPUT,
        ),
        form_case(
            "a_stopped_click_on_a_toggle",
            toggles,
            "The toggle goes back, and nobody hears `input` or `change`.",
            page('<Toggle id="mail" name="mail"/>'),
            [script("click", "mail"), press("go")],
            f"click mail, {SENT}",
            get("/send?"),
            listeners=[on("click", "mail", "preventDefault")],
            event_names=WITH_INPUT,
        ),
        form_case(
            "a_script_clicks_a_disabled_toggle",
            toggles,
            "`click()` does nothing on a disabled element. The page does not even hear `click`.",
            page('<Toggle id="mail" name="mail" disabled="true"/>'),
            [script("click", "mail")],
            event_names=WITH_INPUT,
        ),
        form_case(
            "a_mouse_event_on_a_toggle",
            toggles,
            "A `click` that a script makes itself does the same as `click()`, if it is a `MouseEvent`.",
            page('<Toggle id="mail" name="mail"/>'),
            [script("dispatchEvent", "mail", value="click", interface="MouseEvent"), press("go")],
            f"{SWITCHED}, {SENT}",
            get("/send?mail=true"),
            event_names=WITH_INPUT,
        ),
        form_case(
            "a_plain_event_on_a_toggle",
            toggles,
            "An `Event` with the name `click` is only an event.",
            page('<Toggle id="mail" name="mail"/>'),
            [script("dispatchEvent", "mail", value="click", interface="Event"), press("go")],
            f"click mail, {SENT}",
            get("/send?"),
            event_names=WITH_INPUT,
        ),
        form_case(
            "a_mouse_event_on_a_button",
            "4.10.6",
            "It presses the button.",
            page(cats),
            [script("dispatchEvent", "go", value="click", interface="MouseEvent")],
            SENT,
            get("/send?q=cats"),
        ),
        form_case(
            "a_pointer_event_on_a_button",
            "4.10.6",
            "Every `PointerEvent` is also a `MouseEvent`.",
            page(cats),
            [script("dispatchEvent", "go", value="click", interface="PointerEvent")],
            SENT,
            get("/send?q=cats"),
        ),
        form_case(
            "a_plain_event_on_a_button",
            "4.10.6",
            "An `Event` with the name `click` is only an event.",
            page(cats),
            [script("dispatchEvent", "go", value="click", interface="Event")],
            "click go",
            differs_in={"WebKit": "It sends the form."},
        ),
        # Changes on the way
        form_case(
            "a_value_that_changes_in_click",
            algorithm,
            "The new value is sent.",
            page(cats),
            [press("go")],
            SENT,
            get("/send?q=dogs"),
            listeners=[on("click", "go", "setValue", "q", value="dogs")],
        ),
        form_case(
            "a_value_that_changes_in_submit",
            algorithm,
            "The data is collected after `submit`, so the new value is sent.",
            page(cats),
            [press("go")],
            SENT,
            get("/send?q=dogs"),
            listeners=[on("submit", "form", "setValue", "q", value="dogs")],
        ),
        form_case(
            "a_value_that_changes_in_formdata",
            "4.10.22.4",
            "It is too late. The old value is sent.",
            page(cats),
            [press("go")],
            SENT,
            get("/send?q=cats"),
            listeners=[on("formdata", "form", "setValue", "q", value="dogs")],
        ),
        form_case(
            "a_button_that_is_disabled_in_click",
            buttons,
            "It no longer does anything, so the form is not sent.",
            page(cats),
            [press("go")],
            "click go",
            listeners=[on("click", "go", "setAttribute", "go", name="disabled", value="true")],
        ),
        form_case(
            "a_button_that_is_disabled_in_submit",
            "4.10.22.4",
            "The form is sent, but without the value of the button.",
            page(cats, named("save")),
            [press("save")],
            "click save, submit form save, formdata form",
            get("/send?q=cats"),
            listeners=[on("submit", "form", "setAttribute", "save", name="disabled", value="true")],
        ),
        form_case(
            "an_address_that_changes_in_submit",
            algorithm,
            "The new address counts.",
            page(cats),
            [press("go")],
            SENT,
            get("/other?q=cats"),
            listeners=[on("submit", "form", "setAttribute", "form", name="action", value="/other")],
        ),
        form_case(
            "a_form_that_is_removed_in_submit",
            algorithm,
            "A form that is not in the page sends nothing.",
            page(cats),
            [press("go")],
            "click go, submit form go",
            listeners=[on("submit", "form", "remove", "form")],
        ),
        form_case(
            "a_form_that_is_removed_in_formdata",
            algorithm,
            "Nothing is sent.",
            page(cats),
            [press("go")],
            SENT,
            listeners=[on("formdata", "form", "remove", "form")],
        ),
        form_case(
            "formdata_comes_once",
            "4.10.22.4",
            "With `post`, too.",
            f'<WebForm id="form" action="/send" method="post">{cats}{GO}</WebForm>',
            [press("go")],
            SENT,
            post("/send", "q=cats"),
            differs_in={
                browser: "With `post`, it sends a second `formdata` when it leaves the page. What a script changes then is lost."
                for browser in ("Chrome", "WebKit")
            },
        ),
        # A second time during the first
        form_case(
            "request_submit_during_submit",
            algorithm,
            "It does nothing. The first one goes on.",
            page(cats, named("save")),
            [press("save")],
            "click save, submit form save, formdata form",
            get("/send?q=cats&do=save"),
            listeners=[on("submit", "form", "requestSubmit", "form")],
        ),
        form_case(
            "another_button_during_submit",
            algorithm,
            "The page hears its `click`, and nothing more. The first button counts.",
            page(cats, named("save") + named("delete")),
            [press("save")],
            "click save, submit form save, click delete, formdata form",
            get("/send?q=cats&do=save"),
            listeners=[on("submit", "form", "click", "delete")],
        ),
        form_case(
            "submit_during_submit",
            algorithm,
            "The data is collected twice, but only sent once. The last one counts, and that is the button.",
            page(cats, named("save")),
            [press("save")],
            "click save, submit form save, formdata form, formdata form",
            get("/send?q=cats&do=save"),
            listeners=[on("submit", "form", "submit", "form")],
        ),
        form_case(
            "submit_during_a_stopped_submit",
            algorithm,
            "Only the one by the script is sent, without the button. Many pages do this after a question to the user.",
            page(cats, named("save")),
            [press("save")],
            "click save, submit form save, formdata form",
            get("/send?q=cats"),
            listeners=[on("submit", "form", "submit", "form"), stops["submit"]],
        ),
        form_case(
            "submit_during_formdata",
            "4.10.22.4",
            "It does nothing, and neither does `requestSubmit()`. The first one goes on.",
            page(cats, named("save")),
            [press("save")],
            "click save, submit form save, formdata form",
            get("/send?q=cats&do=save"),
            listeners=[on("formdata", "form", "submit", "form")],
        ),
        form_case(
            "submit_during_click",
            algorithm,
            "The button sends the form after that, and the last one counts.",
            page(cats, named("save")),
            [press("save")],
            "click save, formdata form, submit form save, formdata form",
            get("/send?q=cats&do=save"),
            listeners=[on("click", "save", "submit", "form")],
        ),
        form_case(
            "submit_during_a_stopped_click",
            algorithm,
            "Only the one by the script is sent.",
            page(cats, named("save")),
            [press("save")],
            "click save, formdata form",
            get("/send?q=cats"),
            listeners=[on("click", "save", "submit", "form"), on("click", "save", "preventDefault")],
        ),
        form_case(
            "submit_twice",
            algorithm,
            "The first one has not left yet when the second one comes. Only the second one is sent.",
            page(cats, '<Button id="plain">More</Button>'),
            [press("plain")],
            "click plain, formdata form, formdata form",
            get("/send?q=dogs"),
            listeners=[
                on("click", "plain", "submit", "form"),
                on("click", "plain", "setValue", "q", value="dogs"),
                on("click", "plain", "submit", "form"),
            ],
        ),
        # The Return key
        form_case(
            "return_with_a_button",
            implicit,
            "It presses the button.",
            page(cats, named("save")),
            [press_return("q")],
            "click save, submit form save, formdata form",
            get("/send?q=cats&do=save"),
        ),
        form_case(
            "return_with_several_buttons",
            implicit,
            "It presses the first submit button of the page, also if it comes before the field.",
            page(named("save") + cats, named("delete")),
            [press_return("q")],
            "click save, submit form save, formdata form",
            get("/send?do=save&q=cats"),
        ),
        form_case(
            "return_with_other_buttons_before_the_submit_button",
            implicit,
            "A button without a `type` and a reset button do not count.",
            page('<Button id="plain">More</Button><Button id="reset" type="reset">Reset</Button>' + cats, named("save")),
            [press_return("q")],
            "click save, submit form save, formdata form",
            get("/send?q=cats&do=save"),
            note=no_type,
        ),
        form_case(
            "return_with_only_a_button_without_a_type",
            implicit,
            "The form has no submit button. It has only one field, so it is sent, and `submit` names no button.",
            page(cats, '<Button id="plain" name="do" value="plain">More</Button>'),
            [press_return("q")],
            "submit form, formdata form",
            get("/send?q=cats"),
            note=no_type,
        ),
        form_case(
            "return_with_a_button_outside_of_the_form",
            implicit,
            "The first button in the page counts, wherever it is.",
            '<Button id="save" type="submit" form="form" name="do" value="save">Save</Button>' + page(cats, named("delete")),
            [press_return("q")],
            "click save, submit form save, formdata form",
            get("/send?do=save&q=cats"),
        ),
        form_case(
            "return_in_a_field_outside_of_the_form",
            implicit,
            "It sends the form that the field belongs to.",
            '<TextField id="q" name="q" value="cats" form="form"/><WebForm id="form" action="/send"/>',
            [press_return("q")],
            "submit form, formdata form",
            get("/send?q=cats"),
        ),
        form_case(
            "return_with_a_hidden_button",
            implicit,
            "A button counts, whether somebody sees it or not.",
            page(cats, named("save", ' hidden="true"')),
            [press_return("q")],
            "click save, submit form save, formdata form",
            get("/send?q=cats&do=save"),
        ),
        form_case(
            "return_with_a_disabled_button",
            implicit,
            "If the first submit button is disabled, nothing happens. The second one does not take its place.",
            page(cats, named("save", ' disabled="true"') + named("delete")),
            [press_return("q")],
        ),
        form_case(
            "return_with_a_stopped_click",
            implicit,
            "The page can stop the `click` of the button, as after a press.",
            page(cats),
            [press_return("q")],
            "click go",
            listeners=[on("click", "go", "preventDefault")],
        ),
        form_case(
            "return_with_a_stopped_keydown",
            implicit,
            "The page hears the key first, and can stop it.",
            page(cats),
            [press_return("q")],
            listeners=[on("keydown", "q", "preventDefault")],
        ),
        form_case(
            "return_without_a_form",
            implicit,
            "The page hears `submit` from the field itself.",
            '<TextField id="alone" name="q" value="cats"/>' + page(""),
            [press_return("alone")],
            "submit alone",
            html=None,
            note="In a browser, there is no `submit` without a form. This one is an event of VML (VML 6.2).",
        ),
        form_case(
            "return_on_a_tv",
            implicit,
            "Nothing happens, because the form has a button, and mostly another field follows.",
            page(cats, named("save")),
            [press_return("q")],
            html=None,
            note="On a TV, this key is the way out of a field (client-spec 4.5). No browser has that.",
            profile={"input": "focus"},
        ),
        form_case(
            "return_on_a_tv_without_a_button",
            implicit,
            "The form is sent as everywhere, because there is no other way to send it.",
            page(cats, ""),
            [press_return("q")],
            "submit form, formdata form",
            get("/send?q=cats"),
            html=None,
            note="client-spec 4.5 only names forms with a submit button.",
            profile={"input": "focus"},
        ),
        form_case(
            "return_without_a_button_in_the_only_field",
            implicit,
            "The form is sent, and `submit` names no button.",
            page(cats, ""),
            [press_return("q")],
            "submit form, formdata form",
            get("/send?q=cats"),
        ),
        form_case(
            "return_without_a_button_in_one_of_two_fields",
            implicit,
            "Nothing is sent, because the user may want to fill in the other one.",
            page(cats + '<SecureField name="pin"/>', ""),
            [press_return("q")],
        ),
        form_case(
            "return_without_a_button_next_to_other_controls",
            implicit,
            "Only text fields with one line count.",
            page(
                cats + '<TextEditor name="bio"/><Toggle name="news"/><Slider name="n" value="0"/>'
                '<Picker name="size"><Text tag="s">Small</Text></Picker>'
                '<DatePicker name="day" selection="2026-12-24" displayedComponents="date"/>',
                "",
            ),
            [press_return("q")],
            "submit form, formdata form",
            get("/send?q=cats&bio=&n=0&day=2026-12-24"),
        ),
        *(
            form_case(
                f"return_without_a_button_next_to_a_{state}_field",
                implicit,
                f"The {state.replace('_', '-')} field counts, so nothing is sent.",
                page(f'{cats}<TextField name="b" value="1" {attribute}="true"/>', ""),
                [press_return("q")],
            )
            for state, attribute in (("disabled", "disabled"), ("read_only", "readonly"))
        ),
        form_case(
            "return_without_a_button_next_to_a_hidden_field",
            implicit,
            "A field that has `hidden` itself does not count.",
            page(cats + '<TextField name="step" value="2" hidden="true"/>', ""),
            [press_return("q")],
            "submit form, formdata form",
            get("/send?q=cats&step=2"),
            note='In HTML, this is `<input type="hidden">`. An `<input hidden>` counts there, so it would stop the form.',
        ),
        form_case(
            "return_without_a_button_next_to_a_hidden_container",
            implicit,
            "A field counts if only something around it has `hidden`.",
            page(cats + '<VStack hidden="true"><TextField name="b" value="1"/></VStack>', ""),
            [press_return("q")],
        ),
        form_case(
            "return_in_a_secure_field",
            implicit,
            "It works in every text field with one line.",
            page('<SecureField id="pin" name="pin" value="1234"/>', named("save")),
            [press_return("pin")],
            "click save, submit form save, formdata form",
            get("/send?pin=1234&do=save"),
        ),
        form_case(
            "return_in_a_text_with_several_lines",
            implicit,
            "It begins a new line there, and does nothing to the form.",
            page('<TextEditor id="bio" name="bio" value="Hi"/>'),
            [press_return("bio")],
        ),
        # Reset
        form_case(
            "a_reset",
            resetting,
            "Every control gets the value again that the page has written. This is what the next press sends.",
            page(
                '<TextField id="q" name="q" value="cats"/><TextField id="empty" name="empty"/>'
                '<TextEditor id="bio" name="bio" value="Hi"/><Toggle id="a" name="a" isOn="true"/><Toggle id="b" name="b"/>'
                '<Picker id="size" name="size" selection="s"><Text tag="s">Small</Text><Text tag="l">Large</Text></Picker>'
                '<Slider id="n" name="n" value="0.5"/>'
                '<DatePicker id="day" name="day" selection="2026-12-24" displayedComponents="date"/>',
                '<Button id="undo" type="reset">Undo</Button>' + GO,
            ),
            [
                typed("q", "dogs"),
                typed("empty", "x"),
                typed("bio", "Bye"),
                edit("a", "checked", False),
                edit("b", "checked", True),
                edit("size", "selection", ["l"]),
                edit("n", "numeric", 0.75),
                edit("day", "date", "2026-12-31"),
                press("undo"),
                press("go"),
            ],
            f"click undo, reset form, {SENT}",
            get("/send?q=cats&empty=&bio=Hi&a=true&size=s&n=0.5&day=2026-12-24"),
        ),
        form_case(
            "a_reset_by_a_script",
            "4.10.3",
            "`reset()` does the same, without a `click`.",
            page(cats),
            [typed("q", "dogs"), script("reset", "form"), press("go")],
            f"reset form, {SENT}",
            get("/send?q=cats"),
        ),
        form_case(
            "a_reset_of_a_hidden_field",
            resetting,
            "A value that a script has set goes, too. `hidden` changes nothing about it.",
            page('<TextField id="step" name="step" value="2" hidden="true"/>'),
            [script("setValue", "step", value="3"), script("reset", "form"), press("go")],
            f"reset form, {SENT}",
            get("/send?step=2"),
            html='<form id="form" action="/send"><input id="step" name="step" value="2" hidden=""/>'
            '<button id="go" type="submit">Go</button></form>',
            note='An `<input type="hidden">` in HTML keeps the value of the script.',
        ),
        form_case(
            "a_reset_after_the_page_has_changed_the_value",
            resetting,
            "The value that the page has written last counts.",
            page(cats),
            [
                typed("q", "dogs"),
                script("setAttribute", "q", name="value", value="birds"),
                typed("q", "fish"),
                script("reset", "form"),
                press("go"),
            ],
            f"reset form, {SENT}",
            get("/send?q=birds"),
        ),
        form_case(
            "a_stopped_reset",
            resetting,
            "Every control keeps its value.",
            page(cats, '<Button id="undo" type="reset">Undo</Button>' + GO),
            [typed("q", "dogs"), press("undo"), press("go")],
            f"click undo, reset form, {SENT}",
            get("/send?q=dogs"),
            listeners=[stops["reset"]],
        ),
        form_case(
            "a_stopped_click_on_the_reset_button",
            buttons,
            "There is no `reset`.",
            page(cats, '<Button id="undo" type="reset">Undo</Button>' + GO),
            [typed("q", "dogs"), press("undo"), press("go")],
            f"click undo, {SENT}",
            get("/send?q=dogs"),
            listeners=[on("click", "undo", "preventDefault")],
        ),
        form_case(
            "a_reset_during_a_reset",
            "4.10.3",
            "It does nothing, so there is only one event.",
            page(cats),
            [typed("q", "dogs"), script("reset", "form"), press("go")],
            f"reset form, {SENT}",
            get("/send?q=cats"),
            listeners=[on("reset", "form", "reset", "form")],
        ),
        form_case(
            "a_reset_button_outside_of_its_form",
            "4.10.18.3",
            "It resets the form that its `form` names.",
            page(cats) + '<Button id="undo" type="reset" form="form">Undo</Button>',
            [typed("q", "dogs"), press("undo"), press("go")],
            f"click undo, reset form, {SENT}",
            get("/send?q=cats"),
        ),
        form_case(
            "a_reset_of_a_disabled_control",
            resetting,
            "It is reset, too.",
            page('<TextField id="q" name="q" value="cats" disabled="true"/>'),
            [
                script("setValue", "q", value="dogs"),
                script("reset", "form"),
                script("removeAttribute", "q", name="disabled"),
                press("go"),
            ],
            f"reset form, {SENT}",
            get("/send?q=cats"),
        ),
        # In `invalid`
        form_case(
            "request_submit_in_invalid",
            algorithm,
            "The form is still being checked, so another `requestSubmit()` does nothing.",
            page('<TextField id="q" name="q" required="true"/>'),
            [press("go")],
            "click go, invalid q",
            wrong={"q": "valueMissing"},
            listeners=[on("invalid", "q", "requestSubmit", "form")],
        ),
        form_case(
            "a_control_that_is_removed_in_invalid",
            "4.10.20.2",
            "Nobody can correct it any more, so the user hears only about the other one.",
            page('<TextField id="a" name="a" required="true"/><TextField id="b" name="b" required="true"/>'),
            [press("go")],
            "click go, invalid a, invalid b",
            wrong={"b": "valueMissing"},
            listeners=[on("invalid", "a", "remove", "a")],
        ),
        # Dialogs
        form_case(
            "a_dialog",
            dialogs,
            "Nothing is sent, so the page hears no `formdata`. The sheet around the form closes, and the page gets the `value` of the button.",
            sheet(answers),
            [press("yes")],
            "click yes, submit form yes",
            dismiss={"id": "form", "return_value": "yes"},
            differs_in={"Firefox": "The page hears `formdata`, as the standard says."},
        ),
        form_case(
            "a_dialog_whose_button_is_removed_in_submit",
            dialogs,
            "The page still gets the `value` of the button that the user has pressed.",
            sheet(f'<HStack id="buttons">{answers}</HStack>'),
            [press("yes")],
            "click yes, submit form yes",
            dismiss={"id": "form", "return_value": "yes"},
            listeners=[on("submit", "form", "remove", "buttons")],
        ),
        form_case(
            "a_dialog_that_closes_without_a_value",
            dialogs,
            "The button has no `value`, so the page gets none.",
            sheet(answers),
            [press("no")],
            "click no, submit form no",
            dismiss={"id": "form", "return_value": None},
            differs_in={"Firefox": "The page gets an empty text."},
        ),
        form_case(
            "a_dialog_that_closes_with_an_empty_value",
            dialogs,
            "An empty `value` is one, too.",
            sheet('<Button id="yes" type="submit" value="">Yes</Button>'),
            [press("yes")],
            "click yes, submit form yes",
            dismiss={"id": "form", "return_value": ""},
        ),
        form_case(
            "return_in_a_dialog",
            dialogs,
            "It presses the first submit button.",
            sheet(cats + answers),
            [press_return("q")],
            "click yes, submit form yes",
            dismiss={"id": "form", "return_value": "yes"},
        ),
        form_case(
            "a_dialog_that_a_script_closes",
            dialogs,
            "Without a button, the page gets an empty text.",
            sheet(answers),
            [script("requestSubmit", "form")],
            "submit form",
            dismiss={"id": "form", "return_value": ""},
            note="By the standard, it gets nothing. No browser does that.",
        ),
        form_case(
            "a_button_that_closes_a_dialog",
            dialogs,
            '`formmethod="dialog"` closes the sheet of a form that would be sent otherwise.',
            sheet(cats + '<Button id="close" type="submit" formmethod="dialog" value="later">Later</Button>' + GO, 'action="/send"'),
            [press("close")],
            "click close, submit form close",
            dismiss={"id": "form", "return_value": "later"},
        ),
        form_case(
            "a_stopped_submit_in_a_dialog",
            dialogs,
            "The sheet stays open.",
            sheet(answers),
            [press("yes")],
            "click yes, submit form yes",
            listeners=[stops["submit"]],
        ),
        form_case(
            "a_dialog_without_a_sheet",
            dialogs,
            "The engine cannot know what is around the form, so it reports the same. The client then does nothing.",
            f'<WebForm id="form" method="dialog">{answers}</WebForm>',
            [press("yes")],
            "click yes, submit form yes",
            dismiss={"id": "form", "return_value": "yes"},
            html=None,
            note="In a browser, nothing happens.",
        ),
    ]


def form_check_cases() -> list[dict[str, Any]]:
    """What is checked. Web platform tests about it: form-validation-*.html, pattern_attribute_v_flag.html,
    form-submit-invalid.html."""
    required, lengths, pattern, limits, steps = "4.10.5.3.4", "4.10.19.4", "4.10.5.3.6", "4.10.5.3.7", "4.10.5.3.8"
    validation, custom, matching = "4.10.21.2", "4.10.21.3", "4.16.3"
    needed = '<TextField id="q" name="q" required="true"/>'

    def page(controls: str, buttons: str = GO) -> str:
        return f'<WebForm id="form" action="/send">{controls}{buttons}</WebForm>'

    def all_patterns(*texts: str) -> str:
        patterns = (r"(.)\1", r".*(?<=\.pdf)", "(?i:a)b", r"\p{Script=Greek}+")
        fields = zip("abcd", patterns, texts, strict=True)
        return "".join(f'<TextField id="{name}" name="{name}" value="{text}" pattern="{escape(one)}"/>' for name, one, text in fields)

    def fails(
        name: str,
        standard: str,
        description: str,
        control: str,
        mistake: str,
        *before: dict[str, Any],
        events: str = "click go, invalid q",
        **more: Any,
    ) -> dict[str, Any]:
        """The control `q` is wrong, so the button sends nothing."""
        steps = [*before, press("go")]
        return form_case(name, standard, description, page(control), steps, events, wrong={"q": mistake}, **more)

    def field(more: str) -> str:
        return f'<TextField id="q" name="q" {more}/>'

    return [
        # required
        fails("a_text_that_is_missing", required, "An empty text is missing.", needed, "valueMissing"),
        fails(
            "a_secure_text_that_is_missing",
            required,
            "It is like every other text.",
            '<SecureField id="q" name="q" required="true"/>',
            "valueMissing",
        ),
        fails(
            "a_long_text_that_is_missing",
            "4.10.11",
            "It is like every other text.",
            '<TextEditor id="q" name="q" required="true"/>',
            "valueMissing",
        ),
        fails(
            "a_text_that_the_user_has_removed",
            required,
            "What counts is the text on the screen.",
            field('value="cats" required="true"'),
            "valueMissing",
            typed("q", ""),
        ),
        fails(
            "a_switch_that_has_to_be_on",
            "4.10.5.1.15",
            "A switch that is off is missing, for example one for the terms of use.",
            '<Toggle id="q" name="q" required="true"/>',
            "valueMissing",
        ),
        fails(
            "a_choice_that_is_missing",
            "4.10.7",
            "The user has to choose something.",
            '<Picker id="q" name="q" required="true"><Text tag="s">Small</Text><Text tag="m">Medium</Text></Picker>',
            "valueMissing",
        ),
        fails(
            "an_empty_choice",
            "4.10.7",
            "A choice with an empty `tag`, such as `Please choose`, does not count.",
            '<Picker id="q" name="q" selection="m" required="true"><Text tag="">Please choose</Text><Text tag="m">Medium</Text>'
            "</Picker>",
            "valueMissing",
            edit("q", "selection", [""]),
        ),
        fails(
            "a_row_that_is_missing",
            "4.10.7",
            "The user has to select at least one row.",
            '<List id="q" name="q" selection="" required="true"><Text tag="a">Inbox</Text><Text tag="b">Drafts</Text></List>',
            "valueMissing",
        ),
        sends(
            "a_list_that_only_arranges_its_rows",
            "4.10.7",
            "Without a `selection`, nobody can select a row, so the list is no control and `required` means nothing for it.",
            '<List name="q" required="true"><TextField name="a" value="1"/><TextField name="b" value="2"/></List>',
            "a=1&b=2",
            html=None,
            note="In a browser, such a list is a `<ul>`.",
        ),
        fails(
            "a_row_with_an_empty_tag",
            "4.10.7",
            "`selection=\"\"` is how a page says that no row is selected. So this row means nothing, as in a picker.",
            '<List id="q" name="q" selection="" required="true"><Text tag="">All folders</Text><Text tag="a">Inbox</Text></List>',
            "valueMissing",
            html=None,
            note="In a browser, only the first option of a closed `<select>` can mean \"Please choose\", and a list is an open one.",
        ),
        fails(
            "a_day_that_is_missing",
            "4.10.7",
            "The user has to select at least one day.",
            '<MultiDatePicker id="q" name="q" required="true"/>',
            "valueMissing",
            html=None,
            note="HTML has no such control. It is like a `<select multiple>` with one option for each day of the calendar.",
        ),
        fails(
            "a_value_of_its_own_that_is_missing",
            required,
            "An empty value is missing.",
            '<Drawing id="q" name="q" required="true"/>',
            "valueMissing",
            html=None,
            note="HTML has no such control. It is like an element of a form that reports `valueMissing` with `setValidity()`.",
        ),
        fails(
            "a_control_that_finds_the_value_wrong",
            validation,
            "Its view can say so, as with `setValidity()`. The form does not send.",
            '''<PriceRange id="q" name="q" value='{"low": 80, "high": 20}'/>''',
            "customError",
            finds_wrong("q", "The lower price is above the upper one."),
            html=None,
            note="HTML has no such control. It is like an element of a form that reports `customError` with `setValidity()`.",
        ),
        sends(
            "a_control_that_finds_nothing_wrong_any_more",
            validation,
            "Its view takes the message away.",
            '''<PriceRange name="price" id="q" value='{"low": 20, "high": 80}'/>''',
            "price%5Blow%5D=20&price%5Bhigh%5D=80",
            finds_wrong("q", "Too low."),
            finds_wrong("q", None),
            html=None,
            note="HTML has no such control. It is like an element of a form that calls `setValidity()` twice.",
        ),
        sends(
            "what_a_read_only_control_finds",
            "4.10.5.3.3",
            "It is not checked, so it sends.",
            '''<PriceRange name="price" id="q" readonly="true" value='{"low": 80, "high": 20}'/>''',
            "price%5Blow%5D=80&price%5Bhigh%5D=20",
            finds_wrong("q", "The lower price is above the upper one."),
            html=None,
            note="HTML has no such control. An element of a form with `readonly` is not checked, whatever it reports.",
        ),
        sends(
            "what_a_disabled_control_finds",
            "4.10.19.5",
            "It is not checked, and it sends nothing.",
            '''<PriceRange name="price" id="q" disabled="true" value='{"low": 80, "high": 20}'/>''',
            "",
            finds_wrong("q", "The lower price is above the upper one."),
            html=None,
            note="HTML has no such control. A disabled element of a form is not checked, whatever it reports.",
        ),
        sends(
            "nothing_is_missing",
            required,
            "Every control has a value.",
            '<TextField name="a" value="1" required="true"/><SecureField name="b" value="2" required="true"/>'
            '<TextEditor name="c" value="3" required="true"/><Toggle name="d" isOn="true" required="true"/>'
            '<Picker name="e" selection="s" required="true"><Text tag="s">Small</Text></Picker>'
            '<List name="f" selection=\'["a"]\' required="true"><Text tag="a">Inbox</Text></List>'
            '<DatePicker name="g" selection="2026-12-24" displayedComponents="date" required="true"/>'
            '<Slider name="h" value="0" required="true"/><ColorPicker name="i" required="true"/>',
            "a=1&b=2&c=3&d=true&e=s&f=a&g=2026-12-24&h=0&i=%23000000",
        ),
        sends(
            "a_space_is_not_missing",
            required,
            "A text that is only a space is a text.",
            '<TextField name="q" value=" " required="true"/>',
            "q=+",
        ),
        sends(
            "not_required",
            required,
            '`required="false"` means no.',
            '<TextField name="q" required="false"/>',
            "q=",
            note='In HTML, `required="false"` requires a value. So the page for a browser has no such attribute.',
        ),
        fails(
            "a_text_without_a_name_that_is_missing",
            validation,
            "It is checked, too, although it would send nothing.",
            '<TextField id="q" required="true"/>',
            "valueMissing",
        ),
        # What is never checked
        sends(
            "disabled_controls_are_not_checked",
            "4.10.19.5",
            "They send nothing, so they cannot be wrong.",
            '<TextField name="a" required="true" disabled="true"/>'
            '<Section disabled="true"><TextField name="b" required="true"/></Section>',
            "",
        ),
        sends(
            "read_only_controls_are_not_checked",
            "4.10.5.3.3",
            "The user could not correct them.",
            '<TextField name="a" required="true" readonly="true"/><TextEditor name="b" required="true" readonly="true"/>'
            '<TextField name="c" type="email" value="ada" readonly="true"/>',
            "a=&b=&c=ada",
        ),
        sends(
            "read_only_inputs_are_not_checked",
            "4.10.5.3.3",
            "HTML says this about every `<input>` with `readonly`, also where the user can still change the value.",
            '<Toggle name="a" required="true" readonly="true"/><Slider id="b" name="b" value="0" readonly="true"/>'
            '<Stepper id="c" name="c" value="1" readonly="true"/><ColorPicker id="d" name="d" readonly="true"/>'
            '<Button name="e" required="true" readonly="true" choosing="false" '
            'style="fileImporter(isPresented: attr(choosing), allowedContentTypes: [.plainText], onCompletion: chosen)">Choose</Button>'
            '<PhotosPicker name="f" required="true" readonly="true"/>',
            "b=0&c=1&d=%23000000&e=&f=",
            *(script("setCustomValidity", control, value="No.") for control in "bcd"),
        ),
        form_case(
            "read_only_choices_and_buttons_are_checked",
            "4.10.5.3.3",
            "In HTML, these are a `<select>` and a `<button>`, which have no `readonly`.",
            page(
                '<Picker id="a" name="a" required="true" readonly="true"><Text tag="s">Small</Text></Picker>'
                '<List id="b" name="b" selection="[]" required="true" readonly="true"><Text tag="x">Inbox</Text></List>',
                '<Button id="go" type="submit" readonly="true">Go</Button>',
            ),
            [script("setCustomValidity", "go", value="No."), press("go")],
            "click go, invalid a, invalid b, invalid go",
            wrong={"a": "valueMissing", "b": "valueMissing", "go": "customError"},
        ),
        sends(
            "hidden_controls_are_not_checked",
            "4.10.5.1.1",
            "The user could not see what is wrong with a control that has `hidden` itself.",
            '<TextField name="a" required="true" hidden="true"/><TextField name="b" value="x" pattern="[0-9]" hidden="true"/>',
            "a=&b=x",
            note='In HTML, this is `<input type="hidden">`. An `<input hidden>` is checked there, and the user sees no message.',
        ),
        form_case(
            "a_wrong_control_in_a_hidden_container",
            validation,
            "It is an ordinary control, so it is checked and nothing is sent. The user cannot be told, only the console says why.",
            page(f'<Section hidden="true">{needed}</Section>'),
            [press("go")],
            "click go, invalid q",
            wrong={"q": "valueMissing"},
            told=None,
        ),
        # minlength and maxlength
        fails(
            "a_text_that_is_too_short",
            lengths,
            "The user has typed fewer characters than `minlength`.",
            field('minlength="3"'),
            "tooShort",
            typed("q", "ab"),
        ),
        sends(
            "a_text_that_is_just_long_enough",
            lengths,
            "`minlength` itself is enough.",
            field('minlength="3"'),
            "q=abc",
            typed("q", "abc"),
        ),
        sends(
            "a_short_text_that_nobody_has_typed",
            lengths,
            "Only what the user types can be too short, and not what the page or a script has written.",
            '<TextField name="a" value="ab" minlength="3"/><TextField id="b" name="b" minlength="3"/>',
            "a=ab&b=ab",
            script("setValue", "b", value="ab"),
        ),
        fails(
            "a_short_text_that_the_page_repeats",
            lengths,
            "A live page writes what the user has typed into `value`, after each letter. It is still the text of the user.",
            field('minlength="3"'),
            "tooShort",
            typed("q", "ab"),
            script("setAttribute", "q", name="value", value="ab"),
        ),
        form_case(
            "short_texts_that_a_server_writes_in_its_own_way",
            lengths,
            "A server gets an address without the spaces around it, and CR and LF for a line break. When that comes back, it is still "
            "the text of the user.",
            page('<TextField id="mail" name="mail" type="email" minlength="9"/><TextEditor id="bio" name="bio" minlength="4"/>'),
            [
                typed("mail", " ada@b.c"),
                script("setAttribute", "mail", name="value", value="ada@b.c"),
                typed("bio", "a\nb"),
                script("setAttribute", "bio", name="value", value="a\r\nb"),
                press("go"),
            ],
            "click go, invalid mail, invalid bio",
            wrong={"mail": "tooShort", "bio": "tooShort"},
        ),
        sends(
            "a_short_text_that_a_script_repeats",
            lengths,
            "What a script writes into the property `value` is its own text, also if it is the same one.",
            field('minlength="3"'),
            "q=ab",
            typed("q", "ab"),
            script("setValue", "q", value="ab"),
        ),
        sends(
            "a_short_text_that_the_page_has_changed",
            lengths,
            "Now it is a text of the page, so its length does not count.",
            field('minlength="3"'),
            "q=AB",
            typed("q", "ab"),
            script("setAttribute", "q", name="value", value="AB"),
            html=None,
            note="In a browser, a new attribute `value` changes nothing once the user has typed something (VML 6.5).",
        ),
        form_case(
            "a_short_text_after_a_reset",
            lengths,
            "`reset()` gives the field the text of the page again, and nobody has typed that one.",
            page(field('value="ab" minlength="3"')),
            [typed("q", "a"), script("reset", "form"), press("go")],
            f"reset form, {SENT}",
            get("/send?q=ab"),
        ),
        sends(
            "an_empty_text_is_not_too_short",
            lengths,
            "Only `required` forbids an empty text.",
            field('value="abc" minlength="3"'),
            "q=",
            typed("q", ""),
        ),
        sends(
            "a_length_in_utf_16",
            lengths,
            "The length is that of a text in JavaScript, in UTF-16 code units. This emoji has two.",
            field('minlength="3"'),
            "q=%F0%9F%98%80a",
            typed("q", "\U0001f600a"),
        ),
        fails(
            "too_short_in_utf_16",
            lengths,
            "An emoji with two code units is shorter than three.",
            field('minlength="3"'),
            "tooShort",
            typed("q", "\U0001f600"),
        ),
        fails(
            "a_long_text_that_is_too_short",
            lengths,
            "A line break counts as one character, although it is sent as two.",
            '<TextEditor id="q" name="q" minlength="4"/>',
            "tooShort",
            typed("q", "a\nb"),
        ),
        fails(
            "a_text_that_is_too_long",
            "4.10.19.3",
            "The page has written a text that is longer than `maxlength`. The user has changed it, but it is still too long.",
            field('value="abcdef" maxlength="4"'),
            "tooLong",
            typed("q", "abcde"),
            note="Nobody can type more than `maxlength` into a field, so this is the only way to get there.",
        ),
        sends(
            "a_text_that_is_just_short_enough",
            "4.10.19.3",
            "`maxlength` itself is allowed.",
            field('value="abcdef" maxlength="4"'),
            "q=abcd",
            typed("q", "abcd"),
        ),
        sends(
            "a_long_text_that_nobody_has_typed",
            "4.10.19.3",
            "Only what the user has changed can be too long, and not what the page or a script has written.",
            '<TextField name="a" value="abcdef" maxlength="4"/><TextField id="b" name="b" maxlength="4"/>',
            "a=abcdef&b=abcdef",
            script("setValue", "b", value="abcdef"),
        ),
        fails(
            "too_long_in_utf_16",
            "4.10.19.3",
            "Two emoji have four code units.",
            field('value="\U0001f600\U0001f600\U0001f600" maxlength="3"'),
            "tooLong",
            typed("q", "\U0001f600\U0001f600"),
        ),
        fails(
            "a_long_text_that_is_too_long",
            "4.10.19.3",
            "A line break counts as one character here, too.",
            '<TextEditor id="q" name="q" value="a&#10;bcde" maxlength="3"/>',
            "tooLong",
            typed("q", "a\nbc"),
        ),
        sends(
            "a_length_that_is_no_number",
            lengths,
            "It does not count.",
            '<TextField id="a" name="a" minlength="x"/><TextField id="b" name="b" minlength="-3"/>',
            "a=1&b=2",
            typed("a", "1"),
            typed("b", "2"),
        ),
        # pattern
        sends(
            "texts_that_fit_their_pattern",
            pattern,
            "`pattern` is a regular expression of JavaScript, with the flag `v`.",
            '<TextField name="a" value="1234" pattern="[0-9]{4}"/><TextField name="b" value="dog" pattern="cat|dog"/>'
            '<TextField name="c" value="Zo\u00eb" pattern="\\p{Lu}\\p{Ll}+"/><TextField name="d" value="\U0001f600" pattern="."/>'
            '<TextField name="e" value="xyz" pattern="[\\p{L}--[a-c]]+"/><SecureField name="f" value="7" pattern="\\d"/>',
            "a=1234&b=dog&c=Zo%C3%AB&d=%F0%9F%98%80&e=xyz&f=7",
        ),
        fails(
            "a_text_that_does_not_fit_its_pattern",
            pattern,
            "It is wrong whoever has written it, also the page itself.",
            field('value="12a4" pattern="[0-9]{4}"'),
            "patternMismatch",
        ),
        fails(
            "a_text_that_only_fits_in_part",
            pattern,
            "The pattern has to fit the whole text.",
            field('value="12345" pattern="[0-9]{4}"'),
            "patternMismatch",
        ),
        fails(
            "a_text_that_only_fits_one_choice_in_part",
            pattern,
            "This also holds for each side of a `|`.",
            field('value="cats" pattern="cat|dog"'),
            "patternMismatch",
        ),
        fails(
            "a_text_in_other_letters_than_its_pattern",
            pattern,
            "Upper and lower case are different.",
            field('value="Cat" pattern="[a-z]+"'),
            "patternMismatch",
        ),
        sends(
            "an_empty_text_fits_every_pattern",
            pattern,
            "Only `required` forbids an empty text.",
            '<TextField name="q" pattern="[0-9]{4}"/>',
            "q=",
        ),
        sends(
            "a_pattern_that_cannot_be_read",
            pattern,
            "It does not count. With the flag `v`, a bracket in a class needs a backslash.",
            '<TextField name="a" value="x" pattern="(abc"/><TextField name="b" value="x" pattern="[(]"/>',
            "a=x&b=x",
        ),
        sends(
            "a_pattern_on_other_controls",
            pattern,
            "It only counts for a text with one line, and not for a number.",
            '<TextEditor name="a" value="x" pattern="[0-9]"/><TextField name="b" type="number" value="12" pattern="[0-9]"/>',
            "a=x&b=12",
        ),
        fails(
            "one_of_several_addresses_that_does_not_fit",
            pattern,
            "With `multiple`, each address has to fit.",
            field('type="email" multiple="true" value="ada@example.com,bob@other.example" pattern=".+@example\\.com"'),
            "patternMismatch",
        ),
        # Numbers
        fails("a_number_that_is_too_low", limits, "It is lower than `min`.", field('type="number" value="0" min="1"'), "rangeUnderflow"),
        fails("a_number_that_is_too_high", limits, "It is higher than `max`.", field('type="number" value="11" max="10"'), "rangeOverflow"),
        sends(
            "numbers_at_their_limits",
            limits,
            "`min` and `max` themselves are allowed.",
            '<TextField name="a" type="number" value="1" min="1" max="10"/><TextField name="b" type="number" value="10" min="1" max="10"/>'
            '<TextField name="c" type="number" value="-5" min="-5"/>',
            "a=1&b=10&c=-5",
        ),
        fails(
            "a_number_between_two_steps",
            steps,
            "Without `step`, only whole numbers are allowed.",
            field('type="number" value="" '),
            "stepMismatch",
            typed("q", "1.5"),
        ),
        fails(
            "steps_begin_at_min",
            steps,
            "From 1 in steps of 2, there are 1, 3 and 5, but not 4.",
            field('type="number" value="4" min="1" step="2"'),
            "stepMismatch",
        ),
        fails(
            "steps_begin_at_the_value_of_the_page",
            steps,
            "Without `min`, they begin at the attribute `value`. From 1.5, there are 0.5 and 2.5, but not 2.",
            field('type="number" value="1.5"'),
            "stepMismatch",
            typed("q", "2"),
        ),
        fails(
            "a_step_that_is_no_step",
            steps,
            "A `step` of 0 or less, or one that is no number, counts as 1.",
            field('type="number" min="0" value="1.5" step="0"'),
            "stepMismatch",
        ),
        sends(
            "numbers_on_a_step",
            steps,
            "They fit, also where a computer cannot write them exactly, such as 0.3. With `any`, every number fits.",
            '<TextField name="a" type="number" value="0.3" min="0" step="0.1"/><TextField name="b" type="number" value="1.234" step="any"/>'
            '<TextField name="c" type="number" value="-4" min="-10" step="2"/><TextField name="d" type="number" value="3" min="1" step="2"/>'
            '<TextField id="e" name="e" type="number" value="1.5"/>',
            "a=0.3&b=1.234&c=-4&d=3&e=2.5",
            typed("e", "2.5"),
        ),
        sends(
            "limits_on_a_text",
            "4.10.5.3",
            "`min`, `max` and `step` only count for a number, and `minlength` does not.",
            '<TextField name="a" value="5" min="7" max="3" step="2"/><TextField id="b" name="b" type="number" minlength="3"/>',
            "a=5&b=7",
            typed("b", "7"),
        ),
        sends(
            "letters_in_a_field_that_becomes_one_for_numbers",
            "4.10.5",
            "When `type` changes, the text has to fit to the new one. No letter does, so the field is empty then, and nothing is wrong.",
            field('type="email"'),
            "q=",
            typed("q", "ada"),
            script("setAttribute", "q", name="type", value="number"),
        ),
        sends(
            "digits_in_a_field_that_becomes_one_for_numbers",
            "4.10.5",
            "This text is a number, so it stays.",
            '<TextField id="q" name="q"/>',
            "q=12",
            typed("q", "12"),
            script("setAttribute", "q", name="type", value="number"),
        ),
        sends(
            "spaces_in_a_field_that_becomes_one_for_an_address",
            "4.10.5",
            "The spaces around an address go.",
            '<TextField id="q" name="q"/>',
            "q=ada%40example.com",
            typed("q", " ada@example.com "),
            script("setAttribute", "q", name="type", value="email"),
        ),
        sends(
            "no_number_in_a_field_that_becomes_one_for_texts",
            "4.10.5",
            "A minus sign alone was no value of the old type, so nothing is left of it.",
            field('type="number"'),
            "q=",
            typed("q", "-"),
            script("setAttribute", "q", name="type", value="text"),
        ),
        fails(
            "a_text_that_is_no_number",
            "4.10.5.1.12",
            "The user has typed only a minus sign. The control has no value then, but it is not empty.",
            field('type="number"'),
            "badInput",
            typed("q", "-"),
        ),
        fails(
            "a_number_that_is_missing",
            "4.10.5.1.12",
            "A text that is no number is no value, if the page has written it.",
            field('type="number" value="many" required="true"'),
            "valueMissing",
        ),
        sends(
            "a_number_that_the_page_has_written_wrong",
            "4.10.5.1.12",
            "It counts as no value. Nothing is wrong with that.",
            '<TextField name="a" type="number" value="many"/><TextField name="b" type="number" value="1,5"/>'
            '<TextField name="c" type="number" value="+5"/>',
            "a=&b=&c=",
        ),
        sends(
            "how_a_number_in_a_text_field_is_sent",
            "4.10.5.1.12",
            "It is a text, so it stays as it was written.",
            '<TextField name="a" type="number" value="1.50" step="any"/><TextField name="b" type="number" value="1e2"/>'
            '<TextField name="c" type="number" value="-0"/><TextField name="d" type="number" value="007"/>',
            "a=1.50&b=1e2&c=-0&d=007",
        ),
        # email and url
        sends(
            "email_addresses",
            "4.10.5.1.5",
            "The rule only looks at the form of an address.",
            '<TextField name="a" type="email" value="ada@example.com"/>'
            '<TextField name="b" type="email" value="ada.lovelace+news@mail.example.com"/>'
            '<TextField name="c" type="email" value="ada@localhost"/><TextField name="d" type="email"/>',
            "a=ada%40example.com&b=ada.lovelace%2Bnews%40mail.example.com&c=ada%40localhost&d=",
        ),
        *(
            fails(
                f"an_email_address_{name}",
                "4.10.5.1.5",
                f"`{address}` is no address.",
                field(f'type="email" value="{address}"'),
                "typeMismatch",
            )
            for name, address in (
                ("without_a_host", "ada"),
                ("with_nothing_after_the_at_sign", "ada@"),
                ("with_nothing_before_the_at_sign", "@example.com"),
                ("with_two_dots_in_the_host", "ada@example..com"),
                ("with_a_space", "ada lovelace@example.com"),
                ("with_a_host_that_begins_with_a_hyphen", "ada@-example.com"),
            )
        ),
        sends(
            "spaces_around_an_email_address",
            "4.10.5.1.5",
            "They are no part of the value.",
            '<TextField name="q" type="email" value=" ada@example.com "/>',
            "q=ada%40example.com",
        ),
        sends(
            "an_email_address_with_other_letters",
            "4.10.5.1.5",
            "The name of the host is written with the letters that every server knows.",
            '<TextField name="q" type="email" value="ada@m\u00fcnchen.example"/>',
            "q=ada%40xn--mnchen-3ya.example",
            note="The standard says that a browser should do this, and the web platform test `email-value-idn.html` requires it.",
            differs_in={
                "Firefox": "It finds the address right, and sends it as it is.",
                "WebKit": "It finds the address wrong.",
            },
        ),
        sends(
            "several_email_addresses",
            "4.10.5.1.5",
            "With `multiple`, there can be several, with commas between them. Spaces around each one are no part of it.",
            '<TextField name="q" type="email" multiple="true" value="ada@example.com , bob@example.com"/>',
            "q=ada%40example.com%2Cbob%40example.com",
        ),
        fails(
            "several_email_addresses_without_multiple",
            "4.10.5.1.5",
            "There can be only one.",
            field('type="email" value="ada@example.com,bob@example.com"'),
            "typeMismatch",
        ),
        fails(
            "a_comma_after_the_last_email_address",
            "4.10.5.1.5",
            "What comes after it is an empty address, and that is wrong.",
            field('type="email" multiple="true" value="ada@example.com,"'),
            "typeMismatch",
        ),
        sends(
            "web_addresses",
            "4.10.5.1.4",
            "Every address with a scheme is right.",
            '<TextField name="a" type="url" value="https://example.com"/><TextField name="b" type="url" value="mailto:ada@example.com"/>'
            '<TextField name="c" type="url" value=" https://example.com/a "/><TextField name="d" type="url"/>',
            "a=https%3A%2F%2Fexample.com&b=mailto%3Aada%40example.com&c=https%3A%2F%2Fexample.com%2Fa&d=",
        ),
        *(
            fails(
                f"a_web_address_{name}",
                "4.10.5.1.4",
                f"`{address}` is no absolute address.",
                field(f'type="url" value="{address}"'),
                "typeMismatch",
            )
            for name, address in (
                ("without_a_scheme", "example.com"),
                ("without_a_host", "https://"),
                ("with_only_a_path", "/news"),
            )
        ),
        # Forms that are not checked
        form_case(
            "a_form_that_is_not_checked",
            "4.10.19.6",
            "With `novalidate`, wrong values are sent, too. Nobody hears `invalid`.",
            f'<WebForm id="form" action="/send" novalidate="true">{needed}{GO}</WebForm>',
            [press("go")],
            SENT,
            get("/send?q="),
        ),
        form_case(
            "a_form_that_is_checked_after_all",
            "4.10.19.6",
            '`novalidate="false"` means that the form is checked.',
            f'<WebForm id="form" action="/send" novalidate="false">{needed}{GO}</WebForm>',
            [press("go")],
            "click go, invalid q",
            wrong={"q": "valueMissing"},
            note='In HTML, `novalidate="false"` turns the checks off. So the page for a browser has no such attribute.',
        ),
        form_case(
            "a_button_that_does_not_check",
            "4.10.19.6",
            "With `formnovalidate`, the button sends the form as it is, for example to save a draft.",
            page(needed, '<Button id="draft" type="submit" formnovalidate="true">Save Draft</Button>' + GO),
            [press("draft")],
            "click draft, submit form draft, formdata form",
            get("/send?q="),
        ),
        form_case(
            "a_button_next_to_one_that_does_not_check",
            "4.10.19.6",
            "`formnovalidate` only counts for the button that was pressed.",
            page(needed, '<Button id="draft" type="submit" formnovalidate="true">Save Draft</Button>' + GO),
            [press("go")],
            "click go, invalid q",
            wrong={"q": "valueMissing"},
        ),
        form_case(
            "return_with_a_button_that_does_not_check",
            "4.10.22.2",
            "Return presses this button, so its `formnovalidate` counts.",
            page(needed, '<Button id="draft" type="submit" formnovalidate="true">Save Draft</Button>'),
            [press_return("q")],
            "click draft, submit form draft, formdata form",
            get("/send?q="),
        ),
        form_case(
            "request_submit_checks",
            "4.10.22.3",
            "`requestSubmit()` checks the values, like a button.",
            page(needed),
            [script("requestSubmit", "form")],
            "invalid q",
            wrong={"q": "valueMissing"},
        ),
        form_case(
            "request_submit_with_a_button_that_does_not_check",
            "4.10.22.3",
            "The `formnovalidate` of the button counts.",
            page(needed, '<Button id="draft" type="submit" formnovalidate="true">Save Draft</Button>'),
            [script("requestSubmit", "form", submitter="draft")],
            "submit form draft, formdata form",
            get("/send?q="),
        ),
        form_case(
            "submit_never_checks",
            "4.10.22.3",
            "`submit()` sends every value.",
            page(needed),
            [script("submit", "form")],
            "formdata form",
            get("/send?q="),
        ),
        form_case(
            "a_wrong_value_in_a_dialog",
            "4.10.22.3",
            "`method=\"dialog\"` checks the values, too. A button for `Cancel` needs `formnovalidate`.",
            '<VStack asking="true" style="sheet(isPresented: attr(asking), content: :question)">'
            f'<WebForm id="form" template="question" method="dialog">{needed}{GO}'
            '<Button id="cancel" type="submit" value="cancel" formnovalidate="true">Cancel</Button></WebForm></VStack>',
            [press("go"), press("cancel")],
            "click go, invalid q, click cancel, submit form cancel",
            dismiss={"id": "form", "return_value": "cancel"},
        ),
        form_case(
            "return_with_a_wrong_value",
            "4.10.22.2",
            "Return presses the button, and the button checks the values.",
            page(needed),
            [press_return("q")],
            "click go, invalid q",
            wrong={"q": "valueMissing"},
        ),
        # What only the page knows
        fails(
            "a_mistake_that_only_the_page_knows",
            custom,
            "`setCustomValidity()` with a text makes a control wrong, whatever its value is.",
            field('value="ada"'),
            "customError",
            script("setCustomValidity", "q", value="This name is taken."),
        ),
        sends(
            "a_mistake_that_the_page_takes_back",
            custom,
            "`setCustomValidity()` with an empty text ends it.",
            field('value="ada"'),
            "q=ada",
            script("setCustomValidity", "q", value="This name is taken."),
            script("setCustomValidity", "q", value=""),
        ),
        fails(
            "a_mistake_of_a_switch_that_only_the_page_knows",
            custom,
            "It works for every kind of control.",
            '<Toggle id="q" name="q" isOn="true"/>',
            "customError",
            script("setCustomValidity", "q", value="Not today."),
        ),
        form_case(
            "a_mistake_of_the_submit_button",
            "4.10.6",
            "A submit button can be wrong, too.",
            page('<TextField name="q" value="ada"/>'),
            [script("setCustomValidity", "go", value="We are closed."), press("go")],
            "click go, invalid go",
            wrong={"go": "customError"},
        ),
        sends(
            "a_mistake_of_a_button_that_does_not_submit",
            "4.10.6",
            "It is never checked.",
            '<TextField name="q" value="ada"/><Button id="plain">More</Button><Button id="undo" type="reset">Undo</Button>',
            "q=ada",
            script("setCustomValidity", "plain", value="No."),
            script("setCustomValidity", "undo", value="No."),
        ),
        sends(
            "a_mistake_of_a_disabled_control",
            "4.10.19.5",
            "It is never checked.",
            '<TextField id="a" name="a" value="1" disabled="true"/><TextField name="q" value="ada"/>',
            "q=ada",
            script("setCustomValidity", "a", value="No."),
        ),
        form_case(
            "the_mistakes_of_a_disabled_field",
            custom,
            "`validity` says what is wrong with a value, also if nobody checks it. The field takes no part in the checks, so it stops nothing.",
            page('<TextField id="mail" name="mail" type="email" value="ada" disabled="true"/>'),
            [
                script("validity", "mail", returns=["typeMismatch"]),
                script("setCustomValidity", "mail", value="Taken"),
                script("validity", "mail", returns=["customError", "typeMismatch"]),
                script("willValidate", "mail", returns=False),
                script("checkValidity", "mail", returns=True),
                script("validationMessage", "mail", returns=""),
                press("go"),
            ],
            SENT,
            get("/send?"),
        ),
        form_case(
            "what_is_missing_where_nobody_can_change_it",
            required,
            "A text that nobody can change is never missing. For a switch, a choice and a file, that makes no difference.",
            page(
                '<TextField id="a" name="a" required="true" disabled="true"/><TextField id="b" name="b" required="true" readonly="true"/>'
                '<TextEditor id="c" name="c" required="true" disabled="true"/><Toggle id="d" name="d" required="true" disabled="true"/>'
                '<Toggle id="e" name="e" required="true" readonly="true"/>'
                '<Picker id="f" name="f" required="true" disabled="true"><Text tag="s">Small</Text></Picker>'
                '<PhotosPicker id="g" name="g" required="true" disabled="true"/>',
            ),
            [
                *(script("validity", control, returns=["valid"]) for control in "abc"),
                *(script("validity", control, returns=["valueMissing"]) for control in "defg"),
                *(script("willValidate", control, returns=False) for control in "abcdefg"),
                press("go"),
            ],
            SENT,
            get("/send?b="),
        ),
        form_case(
            "the_mistakes_of_a_hidden_field",
            "4.10.5.1.1",
            "Only what the page itself says is one, as with `type=\"hidden\"` in HTML.",
            page('<TextField id="step" name="step" value="x" pattern="[0-9]" required="true" hidden="true"/>'),
            [
                script("validity", "step", returns=["valid"]),
                script("setCustomValidity", "step", value="Too late"),
                script("validity", "step", returns=["customError"]),
                script("willValidate", "step", returns=False),
                press("go"),
            ],
            SENT,
            get("/send?step=x"),
        ),
        form_case(
            "the_mistakes_of_buttons",
            "4.10.6",
            "A button only has what the page itself says. Only a submit button is checked.",
            page("", '<Button id="plain">More</Button><Button id="undo" type="reset">Undo</Button>' + GO),
            [
                *(script("validity", button, returns=["valid"]) for button in ("plain", "undo", "go")),
                *(script("setCustomValidity", button, value="We are closed.") for button in ("plain", "undo", "go")),
                *(script("validity", button, returns=["customError"]) for button in ("plain", "undo", "go")),
                *(script("willValidate", button, returns=button == "go") for button in ("plain", "undo", "go")),
                script("validationMessage", "undo", returns=""),
                script("validationMessage", "go", returns="We are closed."),
            ],
        ),
        form_case(
            "line_breaks_in_a_message_of_the_page",
            custom,
            "Each one is a single LF.",
            page(field("")),
            [script("setCustomValidity", "q", value="a\r\nb\rc\n\r\n"), script("validationMessage", "q", returns="a\nb\nc\n\n")],
        ),
        fails(
            "a_mistake_that_stays_after_a_reset",
            custom,
            "`reset()` gives a control its value back, but only the page can end its own mistake.",
            field('value="ada"'),
            "customError",
            script("setCustomValidity", "q", value="This name is taken."),
            script("reset", "form"),
            events="reset form, click go, invalid q",
        ),
        # Patterns that need all regular expressions of JavaScript
        sends(
            "patterns_of_javascript_that_fit",
            pattern,
            "They can refer to a group, look back, change a flag, and name a script.",
            all_patterns("aa", "a.pdf", "Ab", "\u03b1\u03b2"),
            "a=aa&b=a.pdf&c=Ab&d=%CE%B1%CE%B2",
            needs="patterns",
        ),
        form_case(
            "patterns_of_javascript_that_do_not_fit",
            pattern,
            "The same patterns with other texts.",
            page(all_patterns("ab", "a.txt", "AB", "ab")),
            [press("go")],
            "click go, invalid a, invalid b, invalid c, invalid d",
            wrong=dict.fromkeys("abcd", "patternMismatch"),
            needs="patterns",
        ),
        # Everything that a script can read
        form_case(
            "every_mistake_of_a_control",
            "4.10.21.3",
            "`validity` has all of them at the same time, and not only the first one.",
            page(
                '<TextField id="a" type="email" required="true" pattern="[0-9]+" minlength="4"/><TextField id="b" value="abcdef" maxlength="3"/>'
                '<TextField id="c" type="number" min="5" step="2" value="2"/><TextField id="d" type="number" min="0" max="5" value="6.5"/>'
                '<TextField id="e" type="number"/><TextField id="f" required="true"/>',
            ),
            [
                typed("a", "ada"),
                typed("b", "abcde"),
                typed("e", "-"),
                script("setCustomValidity", "f", value="Taken"),
                script("validity", "a", returns=["typeMismatch", "patternMismatch", "tooShort"]),
                script("validity", "b", returns=["tooLong"]),
                script("validity", "c", returns=["rangeUnderflow", "stepMismatch"]),
                script("validity", "d", returns=["rangeOverflow", "stepMismatch"]),
                script("validity", "e", returns=["badInput"]),
                script("validity", "f", returns=["customError", "valueMissing"]),
                script("validationMessage", "f", returns="Taken"),
                *(script("willValidate", control, returns=True) for control in "abcdef"),
                script("setValue", "f", value="Ada"),
                script("setCustomValidity", "f", value=""),
                script("validity", "f", returns=["valid"]),
                script("validationMessage", "f", returns=""),
            ],
        ),
        form_case(
            "user_invalid_after_an_edit",
            matching,
            "`:invalid` matches at once, and `:user-invalid` only when the user has left the field.",
            page('<TextField id="q" name="q" required="true"/><TextField id="mail" name="mail"/>'),
            [
                script("matches", "q", value=":invalid", returns=True),
                script("matches", "q", value=":user-invalid", returns=False),
                typed("q", "a"),
                typed("q", ""),
                typed("mail", "b"),
                script("matches", "q", value=":user-invalid", returns=True),
                script("matches", "q", value=":user-valid", returns=False),
            ],
        ),
        form_case(
            "user_invalid_after_a_refused_press",
            matching,
            "The user has tried to send the form, so this counts for all of its controls.",
            page('<TextField id="q" name="q" required="true"/><TextField id="mail" name="mail"/>'),
            [
                press("go"),
                script("matches", "q", value=":user-invalid", returns=True),
                script("matches", "mail", value=":user-valid", returns=True),
            ],
            "click go, invalid q",
        ),
        form_case(
            "user_invalid_after_a_reset",
            matching,
            "The form starts anew, as if the user had done nothing.",
            page('<TextField id="q" name="q" required="true"/><TextField id="mail" name="mail"/>'),
            [
                press("go"),
                script("reset", "form"),
                script("matches", "q", value=":user-invalid", returns=False),
                script("matches", "mail", value=":user-valid", returns=False),
                script("matches", "q", value=":invalid", returns=True),
            ],
            "click go, invalid q, reset form",
        ),
        # Several mistakes
        form_case(
            "two_wrong_controls",
            validation,
            "Both hear `invalid`, in the order of the page. The user is told about the first one.",
            page(needed + '<TextField id="mail" name="mail" type="email" value="ada"/>'),
            [press("go")],
            "click go, invalid q, invalid mail",
            wrong={"q": "valueMissing", "mail": "typeMismatch"},
        ),
        form_case(
            "a_wrong_control_outside_of_its_form",
            validation,
            "The order of the page counts here, too.",
            '<TextField id="before" name="before" required="true" form="form"/>' + page(needed),
            [press("go")],
            "click go, invalid before, invalid q",
            wrong={"before": "valueMissing", "q": "valueMissing"},
        ),
        form_case(
            "the_first_one_is_stopped",
            validation,
            "If a script stops `invalid`, the page tells the user itself. The app is left with the second control.",
            page(needed + '<TextField id="mail" name="mail" type="email" value="ada"/>'),
            [press("go")],
            "click go, invalid q, invalid mail",
            wrong={"mail": "typeMismatch"},
            listeners=[on("invalid", "q", "preventDefault")],
        ),
        form_case(
            "every_one_is_stopped",
            validation,
            "The app says nothing. The form is still not sent.",
            page(needed),
            [press("go")],
            "click go, invalid q",
            listeners=[on("invalid", "q", "preventDefault")],
        ),
        form_case(
            "the_first_one_is_in_a_hidden_container",
            validation,
            "The user is told about the first control that can be seen.",
            page(f'<Section hidden="true">{needed}</Section><TextField id="mail" name="mail" type="email" value="ada"/>'),
            [press("go")],
            "click go, invalid q, invalid mail",
            wrong={"q": "valueMissing", "mail": "typeMismatch"},
            told="mail",
        ),
        fails(
            "several_mistakes_of_one_control",
            validation,
            "It hears `invalid` only once. The first mistake in the table of the client spec counts, and that is the type.",
            field('type="email" value="ada" pattern=".+@example\\.com"'),
            "typeMismatch",
        ),
        # When it is checked
        form_case(
            "a_mistake_that_the_user_corrects",
            validation,
            "After that, the form is sent.",
            page(needed),
            [press("go"), typed("q", "cats"), press("go")],
            f"click go, invalid q, {SENT}",
            get("/send?q=cats"),
        ),
        form_case(
            "a_mistake_that_is_corrected_in_click",
            validation,
            "The values are checked after `click`, so the form is sent.",
            page(needed),
            [press("go")],
            SENT,
            get("/send?q=cats"),
            listeners=[on("click", "go", "setValue", "q", value="cats")],
        ),
        form_case(
            "a_mistake_that_is_corrected_in_invalid",
            validation,
            "It is too late for this time. The next press sends the form.",
            page(needed),
            [press("go"), press("go")],
            f"click go, invalid q, {SENT}",
            get("/send?q=cats"),
            listeners=[on("invalid", "q", "setValue", "q", value="cats")],
        ),
        form_case(
            "check_validity",
            custom,
            "Every wrong control hears `invalid`, but the user is not told.",
            page(needed),
            [
                script("checkValidity", "form", returns=False),
                script("checkValidity", "q", returns=False),
                script("checkValidity", "go", returns=True),
            ],
            "invalid q, invalid q",
        ),
        form_case(
            "report_validity",
            custom,
            "It is the same, but the user is told.",
            page(needed),
            [script("reportValidity", "form", returns=False)],
            "invalid q",
            wrong={"q": "valueMissing"},
        ),
        form_case(
            "report_validity_of_one_control",
            custom,
            "Only this control hears `invalid`, and the user is told about it.",
            page(needed + '<TextField id="mail" name="mail" type="email" value="ada"/>'),
            [script("reportValidity", "mail", returns=False)],
            "invalid mail",
            wrong={"mail": "typeMismatch"},
        ),
        form_case(
            "report_validity_without_a_mistake",
            custom,
            "Nobody hears anything.",
            page('<TextField id="q" name="q" value="cats" required="true"/>'),
            [script("reportValidity", "form", returns=True), script("checkValidity", "q", returns=True)],
        ),
    ]


def form_file_cases() -> list[dict[str, Any]]:
    """Files."""
    multipart, entry_list, uploads = "4.10.22.8", "4.10.22.4", "4.10.5.1.17"
    cat, dog = ("cat.txt", "text/plain", "Meow"), ("dog.txt", "text/plain", "Woof")

    def picker(more: str = "", arguments: str = "allowedContentTypes: [.plainText]") -> str:
        style = f"fileImporter(isPresented: attr(choosing), {arguments}, onCompletion: chosen)"
        return f'<Button id="file" name="file" choosing="false" style="{style}"{more}>Choose</Button>'

    several = picker(arguments="allowedContentTypes: [.plainText], allowsMultipleSelection: true")

    def page(control: str, attributes: str = 'method="post" enctype="multipart/form-data"') -> str:
        return f'<WebForm id="form" action="/send" {attributes}>{control}{GO}</WebForm>'

    def part(name: str, kind: str, content: str) -> str:
        head = f'Content-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: {kind}'
        return f"--BOUNDARY\r\n{head}\r\n\r\n{content}\r\n"

    def uploads_as(
        name: str, standard: str, description: str, control: str, body: str, *files: tuple[str, str, str], **more: Any
    ) -> dict[str, Any]:
        steps = [*([choose_files("file", *files)] if files else []), press("go")]
        request = post("/send", f"{body}--BOUNDARY--\r\n", MULTIPART)
        return form_case(name, standard, description, page(control), steps, SENT, request, **more)

    nothing = part("", "application/octet-stream", "")
    cats = '--BOUNDARY\r\nContent-Disposition: form-data; name="q"\r\n\r\ncats\r\n'
    photos, photo = '<PhotosPicker id="file" name="file"/>', ("cat.png", "image/png", "Meow")
    text = '--BOUNDARY\r\nContent-Disposition: form-data; name="file"\r\n\r\n'
    return [
        uploads_as("a_file", multipart, "Its part has the name, the type and what is in it.", picker(), part(*cat), cat),
        uploads_as("no_file", entry_list, "An empty file without a name is sent.", picker(), nothing),
        uploads_as("several_files", entry_list, "Each one is a part of its own.", several, part(*cat) + part(*dog), cat, dog),
        form_case(
            "one_of_several_files_fails",
            uploads,
            "The others are the value of the control.",
            page(several),
            [choose_files("file", cat, dog, some_fail=True), press("go")],
            SENT,
            post("/send", f"{part(*cat)}{part(*dog)}--BOUNDARY--\r\n", MULTIPART),
        ),
        form_case(
            "the_only_file_fails",
            uploads,
            "Nothing changes, so the file from before is still there.",
            page(picker()),
            [choose_files("file", cat), choose_files("file", some_fail=True), press("go")],
            SENT,
            post("/send", f"{part(*cat)}--BOUNDARY--\r\n", MULTIPART),
        ),
        form_case(
            "the_events_of_a_file",
            uploads,
            "The page hears `input` and `change`, as from every control.",
            page(picker()),
            [choose_files("file", cat)],
            "input file, change file",
            html=None,
            note="In a browser, only the user can choose files, so the script that runs these cases sets them without an event.",
            event_names=["input", "change"],
        ),
        form_case(
            "another_file",
            uploads,
            "It takes the place of the first one, and is not added to it.",
            page(several),
            [choose_files("file", cat), choose_files("file", dog), press("go")],
            SENT,
            post("/send", f"{part(*dog)}--BOUNDARY--\r\n", MULTIPART),
        ),
        uploads_as(
            "a_file_without_a_type",
            multipart,
            "It is `application/octet-stream`.",
            picker(),
            part("notes", "application/octet-stream", "Meow"),
            ("notes", "", "Meow"),
        ),
        uploads_as(
            "signs_in_the_name_of_a_file",
            multipart,
            "Only the double quote is replaced, as in every name.",
            picker(),
            part("a %22b%22 \u00e9\\\\c%.txt".replace("\\\\", "\\"), "text/plain", "x"),
            ('a "b" \u00e9\\c%.txt', "text/plain", "x"),
        ),
        uploads_as(
            "line_breaks_in_a_file",
            multipart,
            "What is in a file is sent as it is.",
            picker(),
            part("lines.txt", "text/plain", "a\nb\r\nc"),
            ("lines.txt", "text/plain", "a\nb\r\nc"),
        ),
        *(
            form_case(
                f"a_file_{name}",
                "4.10.22.6",
                "Only its name is sent, and not what is in it.",
                page(picker(), attributes),
                [choose_files("file", ("my cat.txt", "text/plain", "Meow")), press("go")],
                SENT,
                request,
            )
            for name, attributes, request in (
                ("with_get", 'method="get"', get("/send?file=my+cat.txt")),
                ("urlencoded", 'method="post"', post("/send", "file=my+cat.txt")),
                ("in_plain_text", 'method="post" enctype="text/plain"', post("/send", "file=my cat.txt\r\n", "text/plain")),
            )
        ),
        form_case(
            "no_file_with_get",
            "4.10.22.6",
            "The value is empty.",
            page(picker(), 'method="get"'),
            [press("go")],
            SENT,
            get("/send?file="),
        ),
        uploads_as(
            "a_photo",
            uploads,
            "`photosPicker` works in the same way as `fileImporter`.",
            '<Button id="file" name="file" choosing="false" style="photosPicker(isPresented: attr(choosing), '
            'selection: attr(photo), matching: .images)">Choose</Button>',
            part("cat.png", "image/png", "Meow"),
            ("cat.png", "image/png", "Meow"),
        ),
        # An element that is a file field by itself
        uploads_as(
            "a_control_for_files",
            uploads,
            "`<PhotosPicker>` chooses a photo without a modifier. The manifest says that it is a control for files.",
            photos,
            part(*photo),
            photo,
        ),
        uploads_as("a_control_for_files_without_a_file", entry_list, "An empty file without a name is sent.", photos, nothing),
        form_case(
            "a_control_for_files_that_has_to_have_one",
            uploads,
            "With `required`, the user has to choose a photo.",
            page(photos.replace("/>", ' required="true"/>')),
            [press("go"), choose_files("file", photo), press("go")],
            f"click go, invalid file, {SENT}",
            post("/send", f"{part(*photo)}--BOUNDARY--\r\n", MULTIPART),
        ),
        uploads_as(
            "a_control_for_files_in_a_disabled_container",
            "4.10.15",
            "It sends nothing.",
            f'<Section disabled="true">{photos}</Section><TextField name="q" value="cats"/>',
            cats,
        ),
        form_case(
            "a_reset_of_a_control_for_files",
            uploads,
            "No photo is chosen after that.",
            page(photos),
            [choose_files("file", photo), script("reset", "form"), press("go")],
            f"reset form, {SENT}",
            post("/send", f"{nothing}--BOUNDARY--\r\n", MULTIPART),
        ),
        uploads_as(
            "a_disabled_element_with_a_file",
            "4.10.19.5",
            "It sends nothing.",
            picker(' disabled="true"') + '<TextField name="q" value="cats"/>',
            cats,
        ),
        uploads_as(
            "a_control_that_also_takes_files",
            uploads,
            "A control sends its own value, and no files.",
            '<TextField id="file" name="file" value="cats" choosing="false" '
            'style="fileImporter(isPresented: attr(choosing), allowedContentTypes: [.plainText], onCompletion: chosen)"/>',
            f"{text}cats\r\n",
            cat,
            html=None,
            note="HTML has no such control. VML 6.5 says that only an element that sends nothing by itself is a file field.",
        ),
        form_case(
            "a_submit_button_that_also_takes_files",
            uploads,
            "It sends its own value, and no files.",
            page("").replace(
                GO,
                '<Button id="file" type="submit" name="file" value="now" choosing="false" style="fileImporter(isPresented: '
                'attr(choosing), allowedContentTypes: [.plainText], onCompletion: chosen)">Send</Button>',
            ),
            [press("file")],
            "click file, submit form file, formdata form",
            post("/send", f"{text}now\r\n--BOUNDARY--\r\n", MULTIPART),
        ),
        form_case(
            "a_file_that_is_missing",
            uploads,
            "With `required`, the user has to choose one.",
            page(picker(' required="true"')),
            [press("go")],
            "click go, invalid file",
            wrong={"file": "valueMissing"},
        ),
        uploads_as(
            "a_file_that_is_not_missing",
            uploads,
            "The user has chosen one.",
            picker(' required="true"'),
            part(*cat),
            cat,
        ),
        form_case(
            "a_reset_of_a_file",
            uploads,
            "No file is chosen after that.",
            page(picker()),
            [choose_files("file", cat), script("reset", "form"), press("go")],
            f"reset form, {SENT}",
            post("/send", f"{nothing}--BOUNDARY--\r\n", MULTIPART),
        ),
    ]


def redirect(location: str, status: int = 303) -> dict[str, Any]:
    return {"status": status, "headers": {"Location": location}, "body": ""}


def answer_case(
    name: str,
    standard: str,
    description: str,
    vml: str,
    steps: list[dict[str, Any]],
    events: str,
    requests: str,
    history: str,
    *,
    answers: list[dict[str, Any]] | None = None,
    page_stays: bool = False,
    can_begin: str = "",
    while_it_loads: bool = False,
    html: str | None = SAME_PAGE,
    **more: Any,
) -> dict[str, Any]:
    """`requests` is written like "POST /send, GET /thanks", and `history` like "/start /page [/thanks#top]", with the entry in
    front in brackets. The user has come to the page from `/start`. `can_begin` is written like `requests`: a browser may ask for
    it, too, before a later plan counts, or because it does not have a page any more. With `while_it_loads`, the steps come before the
    page has loaded completely."""
    case = form_case(name, standard, description, vml, steps, events, html=html, **more)
    for field in ("request", "invalid_controls", "told", "dismiss"):
        del case[field]
    entries = history.split()
    index = next(place for place, entry in enumerate(entries) if entry.startswith("["))
    urls = [APP + entry.strip("[]") for entry in entries]
    asked, begun = ([entry.split() for entry in line.split(", ") if entry] for line in (requests, can_begin))
    differs_in = case.pop("differs_in")
    return {
        **case,
        "answers": answers or [],
        "requests": [{"method": method, "url": APP + path} for method, path in asked],
        "history": {"urls": urls, "index": index},
        "shows": {"url": urls[index], "is_the_same_page": page_stays},
        "differs_in": differs_in,
        **({"can_begin": [{"method": method, "url": APP + path} for method, path in begun]} if begun else {}),
        **({"while_it_loads": True} if while_it_loads else {}),
    }


def form_answer_cases() -> list[dict[str, Any]]:
    """Where the answer leads, and what "back" leads to then."""
    algorithm = "4.10.22.3"
    subscribes = 'action="/newsletter" method="post"'
    other_button = '<Button id="other">Other</Button>'
    entries = "`navigation.entries()` still has the page, but `history.length` does not."

    def page(attributes: str, buttons: str = GO) -> str:
        return f'<WebForm id="form" {attributes}><TextField id="q" name="q" value="cats"/>{buttons}</WebForm>'

    def plans(name: str, description: str, requests: str, history: str, *scripts: dict[str, Any], **more: Any) -> dict[str, Any]:
        """Scripts do several things at once, when somebody presses a button that is not for the form."""
        listeners = [{"on": "other", "event": "click", **script} for script in scripts]
        events, steps = more.pop("events", "click other, formdata form"), more.pop("steps", [press("other")])
        vml = page(subscribes, other_button)
        return answer_case(name, algorithm, description, vml, steps, events, requests, history, listeners=listeners, **more)

    def searches(name: str, description: str, start: str, action: str, requests: str, history: str, **more: Any) -> dict[str, Any]:
        """The user is on the page `start` and sends the form to `action`, without a change."""
        url, vml = APP + start, page(action)
        return answer_case(name, algorithm, description, vml, [press("go")], SENT, requests, history, url=url, **more)

    def by_itself(name: str, description: str, events: str, requests: str, history: str, script: dict[str, Any], **more: Any) -> dict[str, Any]:
        """The page does something when it hears `load`."""
        listeners = [{"on": "window", "event": "load", **script}]
        return answer_case(name, algorithm, description, page(subscribes), [], events, requests, history, listeners=listeners, **more)

    def while_it_steps(name: str, description: str, events: str, history: str, step: dict[str, Any], *before: Any, **more: Any) -> dict[str, Any]:
        """The page has made an entry of its own, as for a sheet, and goes through the history when its form is sent."""
        listeners = [{"on": "form", "event": "submit", **step}]
        steps = [open_address("history.pushState", "/page?sheet"), *before, press("go")]
        more = {"requests": "POST /newsletter", "vml": page(subscribes), "note": not_sure, "differs_in": only_the_form} | more
        return answer_case(name, algorithm, description, steps=steps, events=events, history=history, listeners=listeners, event_names=with_steps, **more)

    thanks = open_address("location.assign", "/thanks")
    sends_form = script("submit", "form")
    goes_back = open_address("history.back")
    with_steps = ["click", "submit", "formdata", "popstate"]
    tests = "https://github.com/web-platform-tests/wpt/blob/master/html/browsers/browsing-the-web"
    says_the_same = (
        "By the standard, the reload would always win. Most browsers let the last plan count, and so does a web platform test: "
        f"{tests}/navigating-across-documents/reload-vs-form-submission-timing.tentative.html."
    )
    at_random = {"Firefox": "Sometimes it loads the page again."}
    not_sure = (
        "By the standard, only the step happens, and the data is lost. The web platform tests that say the same are \"not yet 100% "
        f"sure on this behavior\": {tests}/overlapping-navigations-and-traversals/README.md."
    )
    takes_its_place = "By the standard, the answer takes the place of the page, because it has exactly the same address. No browser does that."
    nothing_wins = "By the standard, a step always counts, and what else a script has planned does not happen."
    after_the_old_entry = "The answer comes after the entry that the page has just left."
    only_the_form = {"Firefox": after_the_old_entry, "WebKit": "It sends the form, but takes no step."}
    return [
        # A redirect keeps the place on the page that was asked for (Fetch, "location URL")
        answer_case(
            "a_redirect_without_a_fragment",
            algorithm,
            "The page comes from the new address, and the user still gets to the place that the form has named.",
            page('action="/comments#new" method="post"'),
            [press("go")],
            SENT,
            "POST /comments, GET /article",
            "/start /page [/article#new]",
            answers=[redirect("/article")],
        ),
        answer_case(
            "a_redirect_with_a_fragment",
            algorithm,
            "The one of the new address counts.",
            page('action="/comments#new" method="post"'),
            [press("go")],
            SENT,
            "POST /comments, GET /article",
            "/start /page [/article#top]",
            answers=[redirect("/article#top")],
        ),
        answer_case(
            "several_redirects_without_a_fragment",
            algorithm,
            "It stays until the last one, also with `get`.",
            page('action="/search#results"'),
            [press("go")],
            SENT,
            "GET /search?q=cats, GET /find, GET /found",
            "/start /page [/found#results]",
            answers=[redirect("/find", 302), redirect("/found", 301)],
        ),
        answer_case(
            "a_redirect_after_a_script",
            algorithm,
            "It is the same for an address that a script opens.",
            page(""),
            [open_address("location.assign", "/comments#new")],
            "",
            "GET /comments, GET /article",
            "/start /page [/article#new]",
            answers=[redirect("/article", 302)],
        ),
        # Several things lead away from the page
        answer_case(
            "a_script_opens_a_page_in_submit",
            algorithm,
            "Both are only planned at first, and the last plan counts. That is the form, because it goes on after `submit`.",
            page(subscribes),
            [press("go")],
            SENT,
            "POST /newsletter",
            "/start /page [/newsletter]",
            can_begin="GET /thanks",
            listeners=[{"on": "form", "event": "submit", **thanks}],
        ),
        answer_case(
            "a_script_opens_a_page_in_click",
            algorithm,
            "The same.",
            page(subscribes),
            [press("go")],
            SENT,
            "POST /newsletter",
            "/start /page [/newsletter]",
            can_begin="GET /thanks",
            listeners=[{"on": "go", "event": "click", **thanks}],
        ),
        plans(
            "an_address_and_then_a_form",
            "The form counts, because it is the last one.",
            "POST /newsletter",
            "/start /page [/newsletter]",
            thanks,
            sends_form,
            can_begin="GET /thanks",
        ),
        plans(
            "a_form_and_then_an_address",
            "The address counts, and the form is never sent.",
            "GET /thanks",
            "/start /page [/thanks]",
            sends_form,
            thanks,
        ),
        plans(
            "a_form_and_then_an_address_in_place_of_the_page",
            "`location.replace()` counts as well.",
            "GET /thanks",
            "/start [/thanks]",
            sends_form,
            open_address("location.replace", "/thanks"),
        ),
        plans(
            "two_addresses",
            "The last one counts here, too.",
            "GET /thanks",
            "/start /page [/thanks]",
            open_address("location.assign", "/another"),
            thanks,
            can_begin="GET /another",
            events="click other",
        ),
        answer_case(
            "another_place_on_the_page_in_submit",
            algorithm,
            "A new fragment leads nowhere else. It changes at once, and the form still goes out.",
            page(subscribes),
            [press("go")],
            SENT,
            "POST /newsletter",
            "/start /page /page#there [/newsletter]",
            listeners=[{"on": "form", "event": "submit", **open_address("location.assign", "#there")}],
        ),
        # A script loads the page again, or goes through the history. Right after a tap, the form sometimes wins against a step to another
        # page in Chrome. So in these two cases, a script presses the button.
        answer_case(
            "a_reload_in_submit",
            algorithm,
            "A reload is only planned at first, too. The form goes on after `submit`, so it is the last plan.",
            page(subscribes),
            [press("go")],
            SENT,
            "POST /newsletter",
            "/start /page [/newsletter]",
            can_begin="GET /page",
            listeners=[{"on": "form", "event": "submit", **open_address("location.reload")}],
            note=says_the_same,
            differs_in=at_random,
        ),
        plans(
            "going_to_the_same_entry_and_then_a_form",
            "`history.go(0)` loads the page again, as `location.reload()` does. The form counts, because it is the last plan.",
            "POST /newsletter",
            "/start /page [/newsletter]",
            {**open_address("history.go"), "by": 0},
            sends_form,
            can_begin="GET /page",
            note=says_the_same,
            differs_in=at_random,
        ),
        plans(
            "a_form_and_then_a_reload",
            "The reload counts, and the form is never sent.",
            "GET /page",
            "/start [/page]",
            sends_form,
            open_address("location.reload"),
            note=says_the_same,
            differs_in={"Firefox": "It sends the form. Its developers have changed that in December 2026, after version 161."},
        ),
        answer_case(
            "a_step_to_another_page_in_submit",
            algorithm,
            "If a step through the history leads to another page, it always counts, and nothing is sent.",
            page(subscribes),
            [script("requestSubmit", "form", submitter="go")],
            SENT.removeprefix("click go, "),
            "",
            "[/start] /page",
            can_begin="POST /newsletter, GET /start",
            listeners=[{"on": "form", "event": "submit", **goes_back}],
            differs_in={"WebKit": "It sends the form, but takes no step."},
        ),
        plans(
            "a_form_and_then_a_step_to_another_page",
            "The same.",
            "",
            "[/start] /page",
            sends_form,
            goes_back,
            steps=[script("click", "other")],
            can_begin="POST /newsletter, GET /start",
        ),
        while_it_steps(
            "a_step_within_the_page_in_submit",
            "A step to another entry of the same page leads nowhere else. So the page hears `popstate`, and the form still goes out.",
            f"{SENT}, popstate window",
            "/start /page [/newsletter]",
            goes_back,
        ),
        while_it_steps(
            "a_step_forward_within_the_page_in_submit",
            "The same.",
            f"popstate window, {SENT}, popstate window",
            "/start /page /page?sheet [/newsletter]",
            open_address("history.forward"),
            goes_back,
        ),
        while_it_steps(
            "the_address_of_a_form_during_a_step",
            "Without an `action`, the form goes to the address that the page has when it is sent. The step comes after that.",
            f"{SENT}, popstate window",
            "/start /page [/page?sheet]",
            goes_back,
            requests="POST /page?sheet",
            vml=page('method="post"'),
        ),
        plans(
            "a_form_and_then_a_step_within_the_page",
            "It does not matter what comes first.",
            "POST /newsletter",
            "/start /page [/newsletter]",
            sends_form,
            {**open_address("history.go"), "by": -1},
            steps=[open_address("history.pushState", "/page?sheet"), press("other")],
            events="click other, formdata form, popstate window",
            event_names=with_steps,
            note=not_sure,
            differs_in={"Firefox": after_the_old_entry, "WebKit": "It takes the step, and does not send the form."},
        ),
        plans(
            "a_step_to_another_page_and_then_an_address",
            "Right after a tap, what a script opens after the step counts more.",
            "GET /thanks",
            "/start /page [/thanks]",
            goes_back,
            thanks,
            events="click other",
            can_begin="GET /start",
            note=nothing_wins,
            differs_in={"Firefox": "It takes the step."},
        ),
        plans(
            "a_step_to_another_page_and_then_a_reload",
            "The same.",
            "GET /page",
            "/start [/page]",
            goes_back,
            open_address("location.reload"),
            events="click other",
            can_begin="GET /start",
            note=nothing_wins,
            differs_in={"Firefox": "It takes the step."},
        ),
        plans(
            "a_step_to_another_page_and_then_an_address_without_a_tap",
            "Otherwise the step counts.",
            "",
            "[/start] /page",
            goes_back,
            thanks,
            steps=[script("click", "other")],
            events="click other",
            can_begin="GET /thanks, GET /start",
            differs_in={"WebKit": "It opens the address."},
        ),
        plans(
            "an_address_and_then_a_step_to_another_page",
            "The step counts here, too.",
            "",
            "[/start] /page",
            thanks,
            goes_back,
            steps=[script("click", "other")],
            events="click other",
            can_begin="GET /thanks, GET /start",
        ),
        plans(
            "a_step_within_the_page_and_then_an_address",
            "The page hears `popstate`, and then the address opens.",
            "GET /thanks",
            "/start /page [/thanks]",
            goes_back,
            thanks,
            steps=[open_address("history.pushState", "/page?sheet"), press("other")],
            events="click other, popstate window",
            event_names=with_steps,
            note=nothing_wins,
            differs_in={"Firefox": after_the_old_entry, "WebKit": "It opens the address, but takes no step."},
        ),
        plans(
            "an_address_and_then_a_step_within_the_page",
            "The step comes later, so the address does not open. Only a form still goes out after it.",
            "",
            "/start [/page] /page?sheet",
            thanks,
            goes_back,
            steps=[open_address("history.pushState", "/page?sheet"), press("other")],
            events="click other, popstate window",
            event_names=with_steps,
            can_begin="GET /thanks",
            page_stays=True,
            differs_in={"Firefox": "It takes the step, and opens the address."},
        ),
        answer_case(
            "a_step_to_nowhere_in_submit",
            algorithm,
            "Nothing comes after the page in the history. So the step does nothing, and the form goes out.",
            page(subscribes),
            [press("go")],
            SENT,
            "POST /newsletter",
            "/start /page [/newsletter]",
            listeners=[{"on": "form", "event": "submit", **open_address("history.forward")}],
        ),
        # A form that leads to the page itself
        searches(
            "the_same_search_again",
            "The address is the one of the page, with the same fragment. So nothing is sent, and everything on the page stays.",
            "/search?q=cats#results",
            'action="/search#results"',
            "",
            "/start [/search?q=cats#results]",
            page_stays=True,
            differs_in={"Chrome": "It adds an entry.", "WebKit": entries},
        ),
        searches(
            "the_same_search_with_another_fragment",
            "Only the fragment changes, as with a link. That is a new entry.",
            "/search?q=cats#top",
            'action="/search#results"',
            "",
            "/start /search?q=cats#top [/search?q=cats#results]",
            page_stays=True,
        ),
        searches(
            "the_same_search_without_a_fragment",
            "Without a fragment, the page is loaded again. It takes the place of the old one.",
            "/search?q=cats",
            'action="/search"',
            "GET /search?q=cats",
            "/start [/search?q=cats]",
            differs_in={"Chrome": "It adds an entry.", "Firefox": entries, "WebKit": entries},
        ),
        searches(
            "the_same_search_that_drops_the_fragment",
            "The new address has no fragment, so the page is loaded again. It is another address, and gets an entry of its own.",
            "/search?q=cats#results",
            'action="/search"',
            "GET /search?q=cats",
            "/start /search?q=cats#results [/search?q=cats]",
        ),
        searches(
            "a_search_for_something_else",
            "The query is another one, so the server gets a request.",
            "/search?q=dogs#results",
            'action="/search#results"',
            "GET /search?q=cats",
            "/start /search?q=dogs#results [/search?q=cats#results]",
        ),
        searches(
            "data_to_the_page_itself",
            "With `post`, the data is always sent, and the answer is another entry. So \"back\" leads to the page with the form.",
            "/page#a",
            'action="/page#a" method="post"',
            "POST /page",
            "/start /page#a [/page#a]",
            note=takes_its_place,
        ),
        searches(
            "data_to_the_page_itself_with_another_fragment",
            "The same with another address.",
            "/page#a",
            'action="/page#b" method="post"',
            "POST /page",
            "/start /page#a [/page#b]",
        ),
        searches(
            "a_form_without_an_action",
            "It goes to the page itself. The data is another query, so this is a new page.",
            "/page",
            "",
            "GET /page?q=cats",
            "/start /page [/page?q=cats]",
        ),
        answer_case(
            "a_redirect_back_to_the_form",
            algorithm,
            "The form goes to another address first, so the page with the form is there twice.",
            page('action="/comments" method="post"'),
            [press("go")],
            SENT,
            "POST /comments, GET /page",
            "/start /page [/page]",
            answers=[redirect("/page")],
        ),
        answer_case(
            "push_state_in_submit",
            algorithm,
            "Without an `action`, the form goes to the address that the page has now.",
            page('method="post"'),
            [press("go")],
            SENT,
            "POST /sent",
            "/start /page /sent [/sent]",
            listeners=[{"on": "form", "event": "submit", **open_address("history.pushState", "/sent")}],
            note=takes_its_place,
        ),
        # A page that only passes the user on
        by_itself(
            "a_page_that_sends_its_form_by_itself",
            "The page has not loaded completely, so the answer takes its place. \"Back\" leads to the page before it.",
            "formdata form",
            "POST /newsletter",
            "/start [/newsletter]",
            sends_form,
        ),
        by_itself(
            "a_page_that_presses_its_button_by_itself",
            "The same after `requestSubmit()`.",
            SENT.removeprefix("click go, "),
            "POST /newsletter",
            "/start [/newsletter]",
            script("requestSubmit", "form", submitter="go"),
        ),
        answer_case(
            "a_form_that_the_user_sends_before_the_page_has_loaded",
            algorithm,
            "The user has already seen the page, so it stays in the history, and \"back\" leads to the form.",
            page(subscribes),
            [press("go")],
            SENT,
            "POST /newsletter",
            "/start /page [/newsletter]",
            while_it_loads=True,
            note="By the standard, the answer takes the place of the page. Chrome and WebKit do that only for a script.",
            differs_in={"Firefox": "The answer takes the place of the page, as the standard says."},
        ),
        answer_case(
            "a_page_that_a_script_opens_after_a_tap_before_the_page_has_loaded",
            algorithm,
            "It is the same for an address.",
            page(subscribes, other_button),
            [press("other")],
            "click other",
            "GET /thanks",
            "/start /page [/thanks]",
            while_it_loads=True,
            listeners=[{"on": "other", "event": "click", **thanks}],
        ),
        by_itself(
            "a_page_that_opens_another_one_by_itself",
            "It is the same for `location.assign()`, as long as the user has not tapped on the page.",
            "",
            "GET /thanks",
            "/start [/thanks]",
            thanks,
            differs_in={"WebKit": entries},
        ),
    ]


def form_script_cases() -> list[dict[str, Any]]:
    """What a script finds. Web platform tests about it: FormData, form-elements-*.html, form-associated custom elements."""
    form_data, travels, members, properties = "4.10.22.4", "4.10.22.3", "4.10.3", "4.10.19.6"
    own_controls, numbers, selections = "4.13.7.3", "4.10.5.4", "4.10.20"
    cats = '<TextField id="q" name="q" value="cats"/>'
    save = '<Button id="save" type="submit" name="do" value="save">Save</Button>'

    def page(controls: str = cats, buttons: str = save, attributes: str = 'action="/send"') -> str:
        return f'<WebForm id="form" {attributes}>{controls}{buttons}</WebForm>'

    rating = '<x-rating id="rating" name="stars"/>'
    # The class of an element in VML, and in HTML.
    define = """
            const Element = globalThis.VMLElement ?? HTMLElement;
            const log = [];
            customElements.define("x-rating", class extends Element {
              static formAssociated = true;
              inside = this.attachInternals();
              formAssociatedCallback(form) { log.push(`belongs to ${form?.id}`); }
              formDisabledCallback(isDisabled) { log.push(`disabled ${isDisabled}`); }
              formResetCallback() { log.push("reset"); }
            });
            const form = document.getElementById("form"), rating = document.getElementById("rating");
"""
    return [
        # FormData
        script_case(
            "form_data",
            form_data,
            "`new FormData(form)` has what the form sends, without a button.",
            page(f'{cats}<Toggle name="news"/><Toggle name="mail" isOn="true"/>'),
            """
            const data = new FormData(document.getElementById("form"));
            return [...data];
            """,
            [["q", "cats"], ["mail", "true"]],
        ),
        script_case(
            "form_data_with_a_button",
            form_data,
            "The second argument is the button that sends the form.",
            page(),
            """
            const data = new FormData(document.getElementById("form"), document.getElementById("save"));
            return [...data];
            """,
            [["q", "cats"], ["do", "save"]],
        ),
        script_case(
            "form_data_fires_formdata",
            form_data,
            "A listener for `formdata` can change the data here, too.",
            page(),
            """
            const form = document.getElementById("form");
            form.addEventListener("formdata", event => { event.formData.append("late", "1"); });
            return [...new FormData(form)];
            """,
            [["q", "cats"], ["late", "1"]],
        ),
        script_case(
            "form_data_with_a_wrong_button",
            form_data,
            "It has to be a submit button of this form.",
            page(buttons=save + '<Button id="more">More</Button>') + '<WebForm id="other"><Button id="far" type="submit">Go</Button></WebForm>',
            """
            const form = document.getElementById("form");
            return ["more", "far"].map(id => {
              try { return new FormData(form, document.getElementById(id)).constructor.name; } catch (error) { return error.name; }
            });
            """,
            ["TypeError", "NotFoundError"],
        ),
        script_case(
            "form_data_in_formdata",
            form_data,
            "While the form collects its data, nobody can start that a second time.",
            page(),
            """
            const form = document.getElementById("form"), names = [];
            form.addEventListener("formdata", () => { try { new FormData(form); } catch (error) { names.push(error.name); } });
            new FormData(form);
            return names;
            """,
            ["InvalidStateError"],
        ),
        # Events
        script_case(
            "how_the_events_of_a_form_travel",
            travels,
            "`submit`, `reset` and `formdata` also reach the window, and `invalid` does not. Nobody can cancel `formdata`.",
            page('<TextField id="q" name="q" required="true"/>'),
            """
            const form = document.getElementById("form"), found = [];
            const names = ["submit", "reset", "formdata", "invalid"];
            for (const name of names) addEventListener(name, event => { found.push([name, event.target.id, event.cancelable]); event.preventDefault(); });
            form.requestSubmit();
            document.getElementById("q").value = "cats";
            form.requestSubmit();
            form.reset();
            new FormData(form);
            return found;
            """,
            [["submit", "form", True], ["reset", "form", True], ["formdata", "form", False]],
        ),
        script_case(
            "invalid_on_the_way_down",
            travels,
            "It does not bubble, but a listener on the form that catches events hears it.",
            page('<TextField id="q" name="q" required="true"/>'),
            """
            const form = document.getElementById("form"), found = [];
            form.addEventListener("invalid", event => { found.push([event.target.id, event.bubbles, event.cancelable]); event.preventDefault(); }, true);
            found.push(form.reportValidity());
            return found;
            """,
            [["q", False, True], False],
        ),
        script_case(
            "the_classes_of_the_events",
            travels,
            "`submit` says which button was pressed, and `formdata` has the data.",
            page(),
            """
            const form = document.getElementById("form"), found = [];
            form.addEventListener("submit", event => { found.push([event.constructor.name, event.submitter?.id ?? null]); event.preventDefault(); });
            form.addEventListener("formdata", event => { found.push([event.constructor.name, event.formData.get("q")]); });
            form.requestSubmit(document.getElementById("save"));
            form.requestSubmit();
            new FormData(form);
            return found;
            """,
            [["SubmitEvent", "save"], ["SubmitEvent", None], ["FormDataEvent", "cats"]],
        ),
        # The form as an object
        script_case(
            "the_controls_of_a_form",
            members,
            "`elements` has all controls and buttons of the form in the order of the page, also one that is somewhere else.",
            f'<TextField id="before" form="form"/>{page()}<TextField id="after"/>',
            """
            const form = document.getElementById("form");
            const ids = [...form.elements].map(element => element.id);
            const owners = ["before", "q", "save", "after"].map(id => document.getElementById(id).form?.id ?? null);
            return [ids, form.length, form.elements.length, form[1].id, form.elements.q.id, form.q.id, owners];
            """,
            [["before", "q", "save"], 3, 3, "q", "q", "q", ["form", "form", "form", None]],
        ),
        script_case(
            "several_controls_with_one_name",
            members,
            "They come as a `RadioNodeList`.",
            page('<TextField id="a" name="tag" value="1"/><TextField id="b" name="tag" value="2"/>'),
            """
            const found = document.getElementById("form").elements.namedItem("tag");
            return [found.constructor.name, found.length, [...found].map(element => element.value)];
            """,
            ["RadioNodeList", 2, ["1", "2"]],
        ),
        script_case(
            "the_forms_of_a_page",
            members,
            "`document.forms` has every form, and finds one by its name.",
            '<WebForm id="a" name="first"/><WebForm id="b"/>',
            """
            return [document.forms.length, [...document.forms].map(form => form.id), document.forms.first.id, document.forms.b.id, document.forms.first.name];
            """,
            [2, ["a", "b"], "a", "b", "first"],
        ),
        script_case(
            "the_properties_of_a_form",
            properties,
            "An address is always a full one, and a word that is not known counts as the default.",
            page(attributes='action="send?a=1" method="PUT" enctype="text/none" target="print" novalidate="true"'),
            """
            const form = document.getElementById("form");
            const found = [form.action, form.method, form.enctype, form.encoding, form.target, form.noValidate];
            form.method = "POST";
            form.enctype = "text/plain";
            form.removeAttribute("action");
            return [...found, form.method, form.getAttribute("method"), form.enctype, form.action];
            """,
            [f"{APP}/send?a=1", "get", URLENCODED, URLENCODED, "print", True, "post", "POST", "text/plain", f"{APP}/page"],
        ),
        script_case(
            "the_properties_of_a_button",
            properties,
            "They are full addresses and known words, too. Without the attribute, `formAction` is the address of the page.",
            page(buttons='<Button id="save" type="submit" formaction="/later" formmethod="post">Save</Button><Button id="go" type="submit">Go</Button>'),
            """
            const [save, go] = ["save", "go"].map(id => document.getElementById(id));
            return [save.formAction, save.formMethod, save.type, go.formAction, go.formMethod, save.form.id];
            """,
            [f"{APP}/later", "post", "submit", f"{APP}/page", "", "form"],
        ),
        # Elements that a script defines
        script_case(
            "an_own_element_sends_a_value",
            own_controls,
            "`setFormValue()` says what it sends. Before that, it sends nothing.",
            page(rating),
            define + """
            const before = [...new FormData(form)];
            rating.inside.setFormValue("5");
            return [before, [...new FormData(form)], [...form.elements].map(element => element.id), rating.inside.form.id];
            """,
            [[], [["stars", "5"]], ["rating", "save"], "form"],
        ),
        script_case(
            "an_own_element_is_checked",
            own_controls,
            "`setValidity()` says what is wrong with it.",
            page(rating),
            define + """
            rating.inside.setValidity({valueMissing: true}, "How many stars?");
            const wrong = [form.checkValidity(), rating.inside.validity.valueMissing, rating.inside.validationMessage, rating.matches(":invalid")];
            rating.inside.setValidity({});
            return [...wrong, form.checkValidity(), rating.inside.willValidate];
            """,
            [False, True, "How many stars?", True, True, True],
        ),
        script_case(
            "an_own_element_hears_about_its_form",
            own_controls,
            "It learns to which form it belongs, when it is disabled, and when the form is reset.",
            page(rating),
            define + """
            rating.setAttribute("disabled", "true");
            rating.removeAttribute("disabled");
            form.reset();
            rating.remove();
            await null;
            return log;
            """,
            ["belongs to form", "disabled true", "disabled false", "reset", "belongs to undefined"],
        ),
        # Values
        script_case(
            "steps_of_a_number",
            numbers,
            "`stepUp()` and `stepDown()` go from one right value to the next, and stop at the end of the range.",
            page('<TextField id="q" type="number" min="1" max="9" step="2" value="5"/>'),
            """
            const field = document.getElementById("q"), found = [];
            field.stepUp(); found.push(field.value);
            field.stepDown(2); found.push(field.value);
            field.stepUp(9); found.push(field.value);
            field.value = "4"; field.stepUp(); found.push(field.value);
            return found;
            """,
            ["7", "3", "9", "5"],
        ),
        script_case(
            "a_value_as_a_number",
            numbers,
            "Without a number, it is `NaN`, which is `null` here.",
            page('<TextField id="q" type="number" value="1.50"/><TextField id="text" value="1.50"/>'),
            """
            const field = document.getElementById("q");
            const found = [field.valueAsNumber, document.getElementById("text").valueAsNumber];
            field.valueAsNumber = 2.5; found.push(field.value);
            field.value = ""; found.push(field.valueAsNumber);
            return found;
            """,
            [1.5, None, "2.5", None],
        ),
        script_case(
            "a_selection_in_a_text",
            selections,
            "The positions are those of a text in JavaScript.",
            page('<TextField id="q" value="Hello"/>'),
            """
            const field = document.getElementById("q"), found = [];
            const note = () => found.push([field.selectionStart, field.selectionEnd]);
            field.setSelectionRange(1, 3); note();
            field.select(); note();
            field.setRangeText("ow", 1, 5, "end"); note(); found.push(field.value);
            return found;
            """,
            [[1, 3], [0, 5], [3, 3], "How"],
        ),
        script_case(
            "a_copy_of_a_control",
            "4.10.5",
            "`cloneNode()` also copies what the user or a script has put in, although no attribute has it.",
            page('<TextField id="q" value="cats"/><Toggle id="news"/>'),
            """
            const [field, toggle] = ["q", "news"].map(id => document.getElementById(id));
            field.value = "dogs"; toggle.checked = true;
            const copies = [field.cloneNode(), toggle.cloneNode()];
            return [copies[0].value, copies[0].getAttribute("value"), copies[1].checked];
            """,
            ["dogs", "cats", True],
        ),
        script_case(
            "the_navigate_event_of_a_form",
            "7.2.6.10",
            "The Navigation API also hears of a form. With `post`, the event has the data. A script can stop it here.",
            page(attributes='action="/send" method="post"'),
            """
            const found = [];
            navigation.addEventListener("navigate", event => {
              found.push([event.navigationType, event.destination.url, event.formData ? [...event.formData] : null, event.cancelable]);
              event.preventDefault();
            });
            const form = document.getElementById("form");
            form.requestSubmit(document.getElementById("save"));
            await new Promise(done => setTimeout(done, 100));
            return found;
            """,
            [["push", f"{APP}/send", [["q", "cats"], ["do", "save"]], True]],
        ),
        script_case(
            "an_attribute_with_signs_in_its_name",
            "13.1.2.3",
            "`getAttribute()`, `setAttribute()` and `matches()` take every name that a page can write, such as `@click`.",
            '<WebForm id="form" action="/send">'
            '<Button id="save" type="submit" @click="open = !open" #item>Save</Button></WebForm>',
            r"""
            const button = document.getElementById("save");
            const found = [button.getAttribute("@click"), button.getAttribute("#item"), button.matches("[\\@click]")];
            button.setAttribute("@keyup.enter", "close");
            button.removeAttribute("@click");
            const copy = button.cloneNode();
            return [...found, button.getAttribute("@keyup.enter"), button.matches("[\\@keyup\\.enter=close]"), button.hasAttribute("@click"), copy.getAttribute("@keyup.enter")];
            """,
            ["open = !open", "", True, "close", True, False, "close"],
            html='<form id="form" action="/send">'
            '<button id="save" type="submit" @click="open = !open" #item>Save</button></form>',
        ),
        script_case(
            "a_name_that_set_attribute_refuses",
            "13.1.2.3",
            "`setAttribute()` throws an `InvalidCharacterError` for an empty name and for one with white space, `/`, `=` or `>`.",
            page(),
            r"""
            const button = document.getElementById("save");
            return ["", "a b", "a\tb", "a\nb", "a/b", "a=b", "a>b", "a\"b", "a'b", "a<b"].map((name) => {
              try {
                button.setAttribute(name, "1");
                return "taken";
              } catch (error) {
                return error.name;
              }
            });
            """,
            ["InvalidCharacterError"] * 7 + ["taken"] * 3,
        ),
    ]


def form_elements() -> list[dict[str, Any]]:
    """What the manifest of a client for SwiftUI says about the elements in the cases (client-spec 3.4)."""
    states = {"multiline": 2, "day_only": 8, "time_only": 9, "opaque": 10, "seconds": 11}

    def state(name: str, attribute: str, value: str | None = None) -> dict[str, Any]:
        return {"state": states[name], "state_name": name, "name": attribute, "value": value}

    def control(tag_name: str, schema: int, alias: str = "", **more: Any) -> dict[str, Any]:
        return {"tag_name": tag_name, "form_role": 2, "control_state_schema": schema, "value_alias": alias, **more}

    ends = {"min_attributes": ["min"], "max_attributes": ["max"]}
    shown = [
        state("day_only", "displayedComponents", "date"),
        state("time_only", "displayedComponents", "hourAndMinute"),
        # Only for a client that can show seconds, such as SwiftUI on Apple Watch
        state("time_only", "displayedComponents", "hourMinuteAndSecond"),
        state("seconds", "displayedComponents", "hourMinuteAndSecond"),
    ]
    # Without one of these attributes, a list only arranges its rows.
    selectable = {"form_role_attributes": ["value", "selection"]}
    others = ("DisclosureGroup", "Form", "HStack", "Section", "Tab", "TableColumn", "TableRow", "TabView", "Text", "ToolbarItem", "VStack")
    return [
        {"tag_name": "WebForm", "form_role": 1},
        {"tag_name": "Button", "form_role": 3},
        control("TextField", 1, "text", state_attributes=[state("multiline", "axis", "vertical")]),
        control("SecureField", 1, "text", value_is_secret=True),
        control("TextEditor", 1, "text", state_attributes=[state("multiline", "")]),
        control("Toggle", 2, "isOn"),
        control("Picker", 3, "selection"),
        control("List", 3, "selection", **selectable),
        control("Table", 3, "selection", **selectable),
        control("Slider", 4, **ends, step_attributes=["step"], default_min="0", default_max="1"),
        control("Stepper", 4, **ends, step_attributes=["step"]),
        control("DatePicker", 5, "selection", default_value="now", **ends, state_attributes=shown),
        control("MultiDatePicker", 6, "selection", **ends),
        control(
            "ColorPicker",
            7,
            "selection",
            default_value="#000000",
            state_attributes=[state("opaque", "supportsOpacity", "false")],
        ),
        control("PhotosPicker", 8),
        # Controls of an app, with a value of their own. One sends its members one by one.
        control("PriceRange", 9, sends_each_member=True),
        control("Drawing", 9),
        *({"tag_name": name, "form_role": 0} for name in others),
    ]


def generate_forms(out_dir: Path) -> dict[str, dict[str, Any]]:
    description = (
        "A page with a <WebForm>, what the user or a script does, and what comes out. client-spec 4.5 and VML 6.5 point to the "
        "HTML standard, and `standard` is its section. `vml` and `html` are what is in the <body>. `html` is the same page for "
        "a browser: scripts/compare-with-browsers.py has run it in Chrome, Firefox and WebKit. If it is null, `note` says why "
        "the result is right. `differs_in` names the browsers that do something else. With \"Sometimes\", one of them does both."
    )
    manifest = (
        "`elements` is what the manifest says about the elements in the cases (client-spec 3.4). A field that is missing there "
        "is empty. `file_modifiers` belongs to the manifest, too. `profile` is the one of the window, which has the time zone "
        "of the user. A case with a `profile` of its own is about another device. A case with `headers` has those that the server "
        "sends with the page."
    )
    steps = (
        "`listeners` are there from the start: when `on` hears `event`, its script does something. `steps` come one after the "
        "other. The user `presses` a button, `presses_return` in a field, `chooses_files` in the dialog of an element, where with "
        "`success` false, there were more, but nobody can read them, or "
        "`edits` a control, which then has this `control_state`. A text in it is the whole text after the edit. What is missing "
        "there is null. With `is_final` false, the user goes on typing. The user `comes_back` after a visit to another page, or "
        "`comes_back_later`, when the engine does not have the page any more and has to build it again. A "
        "`script` is a method of the element `id`, or of the event or its `formData`, or one of the window, such as "
        "`location.assign` with a `url` or `history.go` with a number `by`. `setValue` sets the property `value`, and `value`, `validity`, `willValidate` and "
        "`validationMessage` read one. `matches` asks about the selector in `value`, and `appendChild` moves the element `child`. "
        "If the script gets a result or an error, `returns` or `throws` says which one. For `validity`, it is a list of what is "
        "true in it, with `valid` at the end."
    )
    results = (
        "`events` lists each click, submit, invalid, formdata and reset that the page hears, in this order, with the element "
        "and, for `submit`, the button. A `click` only counts from a button. `request` is what is sent, or null. For "
        "`multipart/form-data`, take what comes after `boundary=` in the content type, and write BOUNDARY in its place, there "
        "and in the body. Then compare the texts. `invalid_controls` lists the wrong controls that the engine reports in the "
        "last step (CRANE_EVENT_INVALID_CONTROLS), and `told` is the one of them that the user sees a message about. `dismiss` "
        'is what the engine reports for `method="dialog"` (CRANE_EVENT_DISMISS): the form, and the value of the button.'
    )
    needs = (
        "`needs` is only there if not every engine can run the case. An engine leaves out what it cannot do: `scripts` (it runs the "
        "JavaScript of a page), `headers` (a test can see all headers of a request), `encodings` (it writes every encoding of the "
        "web), and `patterns` (it reads every regular expression of JavaScript)."
    )
    code = (
        "`script` is the content of an `async` function. It runs once the page is there, and may use everything that a page can. "
        "Where it needs a class for an element of its own, it takes `VMLElement`, or `HTMLElement` in a browser."
    )
    found = "`returns` is what the function gives back, as JSON. A number that is `NaN` is null there."
    ways = (
        "The user has come from https://app.example/start, so this is the first entry of the history. `answers` are those of the "
        "server to the requests that follow from the page, one after the other. After them, it always answers with a page. "
        "`requests` are all that it gets, without the fragment of the address, which no server hears of. `shows` is what the user "
        "sees at the end: the address, and whether it is still the same page, with everything that was typed. `history` has the "
        "address of each entry, and `index` is the one in front. `events` lists the same as in the other files. With `while_it_loads`, "
        "the steps come before the page has loaded completely."
    )
    groups = {
        "data": ("What a form sends.", form_data_cases()),
        "requests": ("How a form is sent.", form_request_cases()),
        "events": ("What happens when a form is sent or reset.", form_event_cases()),
        "checks": ("Which values are wrong, and what happens then.", form_check_cases()),
        "files": ("Files in a form.", form_file_cases()),
        "answers": ("Where the answer to a form leads, and what the history is then.", form_answer_cases()),
        "scripts": ("What a script of the page finds. This needs an engine that runs JavaScript.", form_script_cases()),
    }
    docs = {}
    for group, (title, cases) in groups.items():
        docs[group] = {
            "schema_version": 1,
            "spec_version": CLIENT_SPEC_VERSION,
            "description": f"{title} {description}",
            "manifest_description": manifest,
            "elements": form_elements(),
            "file_modifiers": ["fileImporter", "photosPicker"],
            "profile": {"dir": "ltr", "tz": "Europe/Berlin"},
            "steps_description": code if group == "scripts" else steps,
            "results_description": {"answers": ways, "scripts": found}.get(group, results),
            "needs_description": needs,
            "cases": cases,
        }
        write_json(out_dir / "forms" / f"{group}.json", docs[group])
    return docs


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------


def generate_all(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    wire_manifest = generate_wire_suite(out_dir)
    store_doc = generate_store_suite(out_dir)
    vss_doc = generate_vss_suite(out_dir)
    media_doc = generate_media_features(out_dir)
    prepared_doc = generate_prepared_modifiers(out_dir)
    policies_doc = generate_style_policies(out_dir)
    style_addresses_doc = generate_style_addresses(out_dir)
    security_doc = generate_security_suite(out_dir)
    debug_server_doc = generate_debug_server_suite(out_dir)
    capabilities_doc = generate_capabilities_suite(out_dir)
    unidirectional_doc = generate_unidirectional_suite(out_dir)
    own_sites_doc = generate_own_sites_suite(out_dir)
    leaving_doc = generate_leaving_suite(out_dir)
    stacks_doc = generate_stacks_suite(out_dir)
    files_doc = generate_files_suite(out_dir)
    saved_screens_doc = generate_saved_screens_suite(out_dir)
    back_and_forward_doc = generate_back_and_forward_suite(out_dir)
    within_a_page_doc = generate_within_a_page_suite(out_dir)
    links_doc = generate_links_suite(out_dir)
    loading_doc = generate_loading_suite(out_dir)
    taps_doc = generate_taps_suite(out_dir)
    view_transitions_doc = generate_view_transitions_suite(out_dir)
    restart_doc = generate_restart_suite(out_dir)
    resources_doc = generate_resources_suite(out_dir)
    page_calls_doc = generate_page_calls_suite(out_dir)
    cancelled_requests_doc = generate_cancelled_requests_suite(out_dir)
    style_event_names_doc = generate_style_event_names_suite(out_dir)
    hover_doc = generate_hover_suite(out_dir)
    fonts_doc = generate_fonts_suite(out_dir)
    refresh_doc = generate_refresh_suite(out_dir)
    vml_docs = generate_vml_suite(out_dir)
    control_values_doc = generate_control_values(out_dir)
    form_docs = generate_forms(out_dir)

    return {
        "wire_valid": len(wire_manifest["valid"]),
        "wire_invalid": len(wire_manifest["invalid"]),
        "store_cases": len(store_doc["cases"]),
        "store_scenarios": len(store_doc["scenarios"]),
        "typing_scenarios": len(store_doc["typing_scenarios"]),
        "vss_cases": len(vss_doc["cases"]),
        "media_feature_cases": len(media_doc["cases"]),
        "prepared_modifier_scenarios": len(prepared_doc["scenarios"]),
        "style_policy_cases": len(policies_doc["cases"]),
        "style_address_cases": len(style_addresses_doc["cases"]),
        "address_cases": len(security_doc["address_cases"]),
        "debug_host_cases": len(debug_server_doc["host_cases"]),
        "debug_request_cases": len(debug_server_doc["request_cases"]),
        "capabilities": len(capabilities_doc["canonical_ids"]),
        "unidirectional_rules": len(unidirectional_doc["rules"]),
        "own_site_cases": len(own_sites_doc["cases"]),
        "leaving_scenarios": len(leaving_doc["scenarios"]),
        "leaving_browser_cases": len(leaving_doc["browser_cases"]),
        "stacks_scenarios": len(stacks_doc["scenarios"]),
        "file_answer_cases": len(files_doc["answer_cases"]),
        "file_name_cases": len(files_doc["name_cases"]),
        "file_scenarios": len(files_doc["scenarios"]),
        "saved_screen_scenarios": len(saved_screens_doc["scenarios"]),
        "back_and_forward_scenarios": len(back_and_forward_doc["scenarios"]),
        "within_a_page_scenarios": len(within_a_page_doc["scenarios"]),
        "link_scenarios": len(links_doc["scenarios"]),
        "loading_scenarios": len(loading_doc["scenarios"]),
        "loading_browser_cases": len(loading_doc["browser_cases"]),
        "tap_scenarios": len(taps_doc["scenarios"]),
        "view_transition_scenarios": len(view_transitions_doc["scenarios"]),
        "view_transition_browser_cases": len(view_transitions_doc["browser_cases"]),
        "restart_scenarios": len(restart_doc["scenarios"]),
        "resource_scenarios": len(resources_doc["scenarios"]),
        "resource_browser_cases": sum(scenario["in_a_browser"] for scenario in resources_doc["scenarios"]),
        "page_call_cases": len(page_calls_doc["cases"]),
        "cancelled_request_scenarios": len(cancelled_requests_doc["scenarios"]),
        "style_event_name_cases": len(style_event_names_doc["cases"]),
        "hover_scenarios": len(hover_doc["scenarios"]),
        "font_scenarios": len(fonts_doc["scenarios"]),
        "refresh_scenarios": len(refresh_doc["scenarios"]),
        "boolean_cases": len(vml_docs["booleans"]),
        "raw_text_cases": len(vml_docs["raw_text"]),
        "attribute_cases": len(vml_docs["attributes"]),
        "document_cases": len(vml_docs["documents"]),
        "page_body_cases": len(vml_docs["pages"]),
        "control_value_cases": len(control_values_doc["cases"]),
        "control_value_scenarios": len(control_values_doc["scenarios"]),
        **{f"form_{group}_cases": len(doc["cases"]) for group, doc in form_docs.items()},
    }


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Generate deterministic Fyre TCK fixtures.")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=repo_root / "fixtures",
        help="Output directory for generated fixtures (default: <repo>/fixtures)",
    )
    args = parser.parse_args(argv)
    summary = generate_all(args.out_dir)
    print(f"Generated Fyre TCK fixtures in {args.out_dir}: {json.dumps(summary)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
