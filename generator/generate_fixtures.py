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
import hashlib
import json
import struct
from pathlib import Path
from typing import Any, Callable

CLIENT_SPEC_VERSION = "2.0.0"
VML_SPEC_VERSION = "2.2.0"
VSS_SPEC_VERSION = "1.2.0"
WIRE_VERSION = 2
WIRE_MAGIC = 0x46595202
WIRE_MAGIC_HEX = "02525946"  # Little-endian
MIB = 1024 * 1024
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
        else:
            raise ValueError(f"Unsupported InputEvent tag (only 0..6 allowed): {tag}")

    def write_navigation_event(self, ev: dict[str, Any]) -> None:
        self.write_u64(ev["tab_id"])
        self.write_u8(ev["kind"])
        self.write_str(ev["url"])
        self.write_opt_str(ev["title"])
        self.write_i32(ev["entry_index"])
        self.write_str(ev["entry_key"])
        self.write_u8(ev["presentation_hint"])
        self.write_bool(ev["is_restored"])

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
        self.write_u8(spec.get("control_state_schema", 0))
        self.write_str_list(spec.get("value_attributes", []))
        self.write_str_list(spec.get("presence_attributes", []))
        self.write_opt_str(spec.get("default_value"))
        self.write_bool(bool(spec.get("value_is_secret", False)))
        self.write_str_list(spec.get("min_attributes", []))
        self.write_str_list(spec.get("max_attributes", []))
        self.write_str_list(spec.get("step_attributes", []))
        state_attributes = spec.get("state_attributes", [])
        self.write_u32(len(state_attributes))
        for item in state_attributes:
            self.write_u8(item["state"])
            self.write_str(item["name"])
            self.write_opt_str(item["value"])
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

    add_bundle("control_states_all_8_tags", "ControlState", WireEncoder.write_control_state, [
        {"tag": 0, "kind": "none"},
        {"tag": 1, "kind": "text", "value": "Fyre 🚀", "selection_start": 5, "selection_end": 7},
        {"tag": 2, "kind": "checked", "value": True},
        {"tag": 3, "kind": "selection", "values": ["inbox", "archive"]},
        {"tag": 4, "kind": "numeric", "value": -2.5, "min": -10.0, "max": 10.0, "step": None},
        {"tag": 5, "kind": "date", "value": "2026-12-24T18:30:00Z"},
        {"tag": 6, "kind": "multi_date", "values": ["2026-12-24", "2026-12-31"]},
        {"tag": 7, "kind": "color", "value": "#FF9500"},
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
        "input_events_all_7_tags",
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
        ],
        allowed_tags=[0, 1, 2, 3, 4, 5, 6],
        forbidden_tags=[7],
    )

    def edit(value: str, revision: int, is_final: bool) -> dict[str, Any]:
        return {
            "tag": 1,
            "kind": "edit_control",
            "node_id": 4,
            "state": typed(value),
            "edit_revision": revision,
            "is_final": is_final,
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
        "presentation_hint": 3,
        "presentation_hint_name": "sheet",
        "is_restored": False,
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
    # Whether to send a form a second time. The client has the words for it
    send_again = {**dialog, "id": 10, "kind": 4, "kind_name": "send a form again", "message": "", "default_text": ""}
    add_valid(
        "host_event_dialog_send_again",
        "DialogRequest",
        encode(WireEncoder.write_dialog_request, send_again),
        send_again,
        event_kind=3,
    )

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
    }
    add_valid("host_event_open_url", "OpenURL", encode(WireEncoder.write_open_url, open_url), open_url, event_kind=8)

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

    def definition(tag_name: str, **fields: Any) -> dict[str, Any]:
        return {
            "tag_name": tag_name,
            "observed_attributes": [],
            "form_role": 0,
            "control_state_schema": 0,
            "value_attributes": [],
            "presence_attributes": [],
            "default_value": None,
            "value_is_secret": False,
            "min_attributes": [],
            "max_attributes": [],
            "step_attributes": [],
            "state_attributes": [],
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
                observed_attributes=["destination", "href"],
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
                value_attributes=["value", "text"],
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
                value_attributes=["value", "text"],
                value_is_secret=True,
                default_aria_role="textbox",
                js_properties=["value"],
            ),
            definition(
                "Slider",
                observed_attributes=["min", "max", "step", "disabled"],
                form_role=2,
                control_state_schema=4,
                value_attributes=["value"],
                # `in="0...100"` holds both ends
                min_attributes=["min", "lowerBound", "in"],
                max_attributes=["max", "upperBound", "in"],
                step_attributes=["step"],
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
            # `isOn` has to say `true`, but `checked` only has to be there
            definition(
                "Toggle",
                form_role=2,
                control_state_schema=2,
                value_attributes=["isOn", "checked"],
                presence_attributes=["checked"],
                default_aria_role="switch",
            ),
            # It is open as long as the page does not say anything else
            definition("Section", control_state_schema=2, value_attributes=["isExpanded"], default_value="true"),
            definition("WebForm", form_role=1),
            definition("Button", form_role=3, default_aria_role="button"),
            # Always has several lines
            definition(
                "TextEditor",
                form_role=2,
                control_state_schema=1,
                value_attributes=["value"],
                state_attributes=[state_attribute("multiline", "")],
            ),
            # Without a value, it has the moment when it came into the page
            definition(
                "DatePicker",
                form_role=2,
                control_state_schema=5,
                value_attributes=["selection"],
                default_value="now",
                state_attributes=[
                    state_attribute("day_only", "displayedComponents", "date"),
                    state_attribute("day_only", "displayedComponents", ".date"),
                    state_attribute("time_only", "displayedComponents", "hourAndMinute"),
                ],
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
    enc.write_u8(7)  # Forbidden legacy tag 7 (AttributeMutation)
    enc.write_u64(10)
    enc.write_str("isPresented")
    enc.write_str("false")
    add_invalid(
        "invalid_input_tag_7_attribute_mutation",
        "InputEvent",
        enc.to_bytes(),
        ["InvalidTag"],
        "InputEvent tag 7 (two-way AttributeMutation) is forbidden; only tags 0..6 are valid.",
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

    unknown_state = {**state_attribute("placeholder", "PlaceholderText"), "state": 10}
    add_invalid(
        "invalid_element_state",
        "DialectManifest",
        encode(
            WireEncoder.write_dialect_manifest,
            {**manifest_record, "elements": [definition("TextBox", state_attributes=[unknown_state])]},
        ),
        ["InvalidTag"],
        "The state 10 of an attribute is unknown; only 0 (disabled) to 9 (time_only) are valid.",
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
                    "forbidden_input_event_tags": [7],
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

    # The value of the attribute as XML, and what `attr()` inserts without a type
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
        "ident": ("leading", "leading"),
        "angle": ("45deg", "45deg"),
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
            [f'<Text id="{name}" class="{name}" data-value="{value}">A</Text>' for name, (value, _) in typed.items()]
            + ['<Text id="any" class="any" data-value=".leading">A</Text>'],
            "".join(
                f".{name} {{ tag(attr(data-value type(<{name}>))); tag(attr(data-value type({name}))); }}\n"
                for name in typed
            )
            + ".any { tag(attr(data-value type(*))); }\n",
            {name: [f"tag({inserted})"] * 2 for name, (_, inserted) in typed.items()} | {"any": ["tag(.leading)"]},
        ),
        case(
            "attr_numbers_are_written_out",
            "An integer has only digits and a sign. Any other number is inserted without an exponent and with a digit before the point.",
            [f'<Text id="{name}" data-value="{value}">A</Text>' for name, (value, *_) in numbers.items()],
            "Text { number(attr(data-value type(<number>), 7)); integer(attr(data-value type(<integer>), 7)); length(attr(data-value type(<length>), 7)); }\n",
            {
                name: [f"number({number})", f"integer({integer})", f"length({length})"]
                for name, (_, number, integer, length) in numbers.items()
            },
        ),
        case(
            "attr_types_in_a_style_attribute",
            "XML allows no `<` in an attribute, so the type stands without angle brackets there.",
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
            "`attribute_references` is the list in the manifest. Its arguments keep attr() as it is written, even if the attribute is missing. Only a var() in it is replaced. All other arguments get the value, also those of a call inside an argument.",
            [
                '<VStack id="plain" show="false" style="sheet(isPresented: attr(show), content: :details)"/>',
                '<VStack id="typed" show="false" style="sheet(isPresented: attr(show type(boolean), false), content: :details)"/>',
                '<VStack id="missing" style="sheet(isPresented: attr(show), content: :details)"/>',
                '<VStack id="mixed" query="tea" hint="Find" style="searchable(text: attr(query), prompt: attr(hint))"/>',
                '<VStack id="index" amount="3" style="digitalCrownRotation(attr(amount)).padding(attr(amount))"/>',
                '<VStack id="variable" show="false" style="sheet(isPresented: attr(show, var(--open)))"/>',
                '<VStack id="nested" amount="3" style="overlay(content: digitalCrownRotation(attr(amount)))"/>',
            ],
            "VStack { --open: true; }\n",
            {
                "plain": ["sheet(isPresented: attr(show), content: :details)"],
                "typed": ["sheet(isPresented: attr(show type(boolean), false), content: :details)"],
                "missing": ["sheet(isPresented: attr(show), content: :details)"],
                "mixed": ['searchable(text: attr(query), prompt: "Find")'],
                "index": ["digitalCrownRotation(attr(amount))", "padding(3)"],
                "variable": ["sheet(isPresented: attr(show, true))"],
                "nested": ["overlay(content: digitalCrownRotation(3))"],
            },
            attribute_references=["sheet.isPresented", "searchable.text", "digitalCrownRotation.0"],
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
            '  background(url("/a.png"));\n'
            "}\n",
            {"text": ['background(url("/a.png"))']},
            expects_diagnostic=True,
        ),
        case(
            "secrets_are_hidden",
            "To attr() and to selectors, the value and the text of a <SecureField> and a nonce do not exist. `elements` is what the manifest says about elements with a value.",
            [
                '<SecureField id="secret" value="swordfish" text="swordfish"/>',
                '<TextField id="public" value="swordfish"/>',
                '<Text id="nonce" nonce="r4nd0m">A</Text>',
            ],
            'SecureField { tag(attr(value, "none")); tag(attr(value)); tag(attr(text, "none")); tag(attr(text)); }\n'
            'SecureField[value^="s"] { opacity(0.1); }\n'
            "SecureField[value] { opacity(0.2); }\n"
            'SecureField[text^="s"] { opacity(0.1); }\n'
            "SecureField[text] { opacity(0.2); }\n"
            "SecureField:not([value]) { opacity(0.3); }\n"
            'TextField { tag(attr(value, "none")); }\n'
            'TextField[value^="s"] { opacity(0.1); }\n'
            'Text { tag(attr(nonce, "none")); }\n'
            "Text[nonce] { opacity(0.2); }\n",
            {
                "secret": ['tag("none")', 'tag("none")', "opacity(0.3)"],
                "public": ['tag("swordfish")', "opacity(0.1)"],
                "nonce": ['tag("none")'],
            },
            elements=[text_control("SecureField", ["value", "text"], True), text_control("TextField", ["value", "text"], False)],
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
                    **text_control("TextBox", ["Text"], False),
                    "form_role": 2,
                    "state_attributes": [
                        state_attribute("placeholder", "PlaceholderText"),
                        state_attribute("required", "IsRequired"),
                        state_attribute("read_only", "IsReadOnly"),
                    ],
                },
            ],
        ),
        case(
            "checked_follows_the_value",
            "`:checked` matches a control whose value is true. The manifest says which value counts without an attribute, and instead of one that cannot be read. It also says that `checked` only has to be there.",
            [
                '<Section id="open"/>',
                '<Section id="closed" isExpanded="false"/>',
                '<Section id="unknown_value" isExpanded="maybe"/>',
                '<Toggle id="off"/>',
                '<Toggle id="on" isOn="true"/>',
                '<Toggle id="empty" isOn=""/>',
                '<Toggle id="present" checked=""/>',
            ],
            ":checked { opacity(0.2); }",
            {
                "open": ["opacity(0.2)"],
                "closed": [],
                "unknown_value": ["opacity(0.2)"],
                "off": [],
                "on": ["opacity(0.2)"],
                "empty": [],
                "present": ["opacity(0.2)"],
            },
            elements=[
                {"tag_name": "Section", "control_state_schema": 2, "value_attributes": ["isExpanded"], "default_value": "true"},
                {
                    "tag_name": "Toggle",
                    "control_state_schema": 2,
                    "value_attributes": ["isOn", "checked"],
                    "presence_attributes": ["checked"],
                },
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
                element(4, "TextField", resolved_style_statements=[]),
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
            "description": "A class of the card has changed. The client prepares the image anew, and may build it anew for that. The field next to it keeps its view, and with it the focus and the text.",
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
        "scenarios_description": "Each step is one commit. `prepared_for` says for which modifiers each element is prepared after it. `must_keep_their_view` lists the elements that the client must not build anew.",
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
        "description": "VSS selector case sensitivity, boolean attribute semantics, one-way attr(), var() cycle/bomb caps, @supports probe vectors, and the order of modifiers. `vss` is null if the page has no stylesheet.",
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
        private = f"https://192.168.0.1/{file}"
        refuse("redirect_to_a_private_network", remote, remote, private, redirects=[private])
        refuse("second_redirect_to_a_private_network", remote, remote, moved, private, redirects=[moved, private])
        refuse("redirect_to_a_file", remote, remote, "file:///etc/passwd", redirects=["file:///etc/passwd"])
    return cases


def generate_security_suite(out_dir: Path) -> dict[str, Any]:
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Which addresses a client may use for what (SPEC.md Sections 4.4 and 5.3).",
        "address_cases_description": "`address` is written on `page`, which is null for a deep link. `sites` are the app's own sites. `redirects` are the Location headers that the server sends, one after the other. `resolved` is what the WHATWG URL parser returns for the address and for each redirect, or null. The last entry is the one that is loaded, or refused if `allowed` is false. What a <NavigationLink> to another website does is in fixtures/navigation/own_sites.json.",
        "address_cases": generate_address_cases(),
    }
    write_json(out_dir / "security" / "url_and_injection.json", doc)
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
                "id": "no-input-event-tag-7",
                "pattern": r"input_event_tag\s*=\s*7\b",
                "reason": "InputEvent tags are strictly 0..6; tag 7 MUST be rejected as InvalidTag.",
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
    ) -> dict[str, Any]:
        """`target` is the one in CRANE_EVENT_OPEN_URL, or None if the engine sends no such event."""
        event = {"event_kind": 8, "url": address, "target": target, "has_user_activation": tap}
        return {
            "id": case_id,
            "sites": sites or [app, shop],
            "address": address,
            "via": via,
            "has_user_activation": tap,
            "tab_has_shown_a_document": not first_document,
            "system_has_browser": system_has_browser,
            "expected": {
                "engine_sends": None if target is None else event,
                "result": result,
                "diagnostic": diagnostic,
                "error_screen": first_document,
            },
        }

    no_tap = {"tap": False, "diagnostic": "FYRE-NAV-004"}
    cases = [
        case("link_to_an_own_site", "link", f"{app}/orders", "open_outside"),
        case("link_to_another_site", "link", elsewhere, "open_outside"),
        case("link_to_a_mail_address", "link", "mailto:help@app.example", "open_outside"),
        case("link_to_a_phone_number", "link", "tel:+15551234567", "open_outside"),
        case("link_without_a_browser", "link", elsewhere, "show_address", system_has_browser=False),
        case("navigation_link_to_an_own_site", "navigation_link", f"{app}/orders", "navigate_tab"),
        case("navigation_link_to_the_second_own_site", "navigation_link", f"{shop}/cart", "navigate_tab"),
        case("navigation_link_to_another_site", "navigation_link", elsewhere, "open_outside"),
        case("navigation_link_without_a_browser", "navigation_link", elsewhere, "show_address", system_has_browser=False),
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
        case("window_open_of_an_own_site", "window_open", f"{app}/help", "open_window", target=1),
        case("window_open_of_an_own_site_without_a_tap", "window_open", f"{app}/help", "nothing", target=1, **no_tap),
        case("window_open_of_another_site", "window_open", elsewhere, "open_outside", target=0),
        case("window_open_of_another_site_without_a_tap", "window_open", elsewhere, "nothing", target=0, **no_tap),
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
            "link": "A tap on <Link>, also inside <Text>",
            "navigation_link": "A tap on <NavigationLink>",
            "script": "A script of the page navigates",
            "redirect": "The server or the page redirects",
            "window_open": "window.open",
            "app": "The app itself opens the address, for example after the user has chosen a menu item of the app",
        },
        "results": {
            "navigate_tab": "The tab shows the address",
            "open_window": "A window of the app shows the address. An app with a single window shows it in the tab",
            "open_outside": "The system opens the address, a website in its browser",
            "show_address": "The user sees the address, because the system has no browser",
            "nothing": "Nothing opens",
        },
        "expected_description": "engine_sends: the CRANE_EVENT_OPEN_URL for the client, or null. Its has_user_activation is true for five seconds after a tap, and false for the first address of a tab. error_screen: the client also shows the lifecycle screen `error`.",
        "cases": cases,
    }
    write_json(out_dir / "navigation" / "own_sites.json", doc)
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
    ) -> dict[str, Any]:
        fonts = [] if font_of is None else [font_event(font_of, "Brand", f"{app}/fonts/brand.ttf")]
        navigation = {
            "event_kind": 2,
            "kind": 0,
            "url": ops[0]["url"],
            "title": None,
            "entry_index": entry,
            "entry_key": f"entry-{entry}",
            "presentation_hint": 0,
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

    form_page = shows(0, [reset("/form", form(1))], {3: ""}, [])
    help_page = shows(1, [reset("/help", body(11, [element(12, "Text")]))], {}, [])
    typed = [form_page, types(3, "te", 1), types(3, "tea", 2)]
    # The engine has kept the page, or it has built it again from its source.
    restored = [reset("/form", form(1, "tea"), is_from_cache=True), answer(3, "tea", 2)]
    rebuilt = [reset("/form", form(21), is_from_cache=True)]

    # The third of four rows is at the top when the user leaves the page.
    scrolled = [shows(0, [reset("/orders", orders(1, 4))], {}, []), user_scrolls(2, 300.0), user_scrolls(3, 900.0, 6), help_page]
    same_place = [row_to_top(6), scroll_to(2, 300.0)]
    new_place = [row_to_top(26), scroll_to(22, 300.0)]
    orders_again = [reset("/orders", orders(1, 4), is_from_cache=True), *same_place]
    orders_rebuilt = [reset("/orders", orders(21, 4), is_from_cache=True), *new_place]
    orders_reloaded = [reset("/orders", orders(21, 4)), *new_place]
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
            "description": "The engine does not have the page any more. Its elements have new node IDs. The same elements at the same place keep their views (SPEC.md Section 9.1), but the text comes from the new page, and the numbers of the edits start again.",
            "client_drops_covered_views": False,
            "steps": [*typed, help_page, shows(0, rebuilt, {23: ""}, [22, 23, 24]), types(23, "t", 1)],
        },
        {
            "id": "back_to_a_page_that_was_built_again_without_its_views",
            "description": "Neither the engine nor the client has the page any more. Everything starts again.",
            "client_drops_covered_views": True,
            "steps": [*typed, help_page, shows(0, rebuilt, {23: ""}, []), types(23, "t", 1)],
        },
        {
            "id": "forward_to_a_page_that_has_waited",
            "description": "\"Forward\" brings a page back in the same way.",
            "client_drops_covered_views": False,
            "steps": [
                help_page,
                shows(2, [reset("/form", form(1))], {3: ""}, []),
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
            "steps": [*typed, shows(1, [reset("/form", form(21))], {23: ""}, []), types(23, "t", 1)],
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
        "scenarios_description": "Each one is about one tab. `receives` lists the events of the engine that belong together: a commit, the fonts of the page and the navigation event. `texts` is what the text fields of the page show after them. `must_keep_their_view` lists the elements in the <body> that have a view already and keep it, by their node ID in the new page. `client_drops_covered_views` says that the client drops the views of a page as soon as another one covers or replaces it. A client that never does that skips these scenarios, and one that always does it skips the others. `sent_edit_revision` is the number of the `edit_control` that the client sends. `carries_out` lists the commands for scrolling that the client carries out, and none of them is animated. `user_scrolls` moves a view with a finger, a wheel or a key until it comes to rest, a list with the row `comes_to_rest_at_row` at the top. `reports` are the calls that the client then makes, `update_scroll` also for the steps before: `crane_geometry_update_scroll`, `crane_geometry_update_first_row` and `crane_mock_host_notify_layout_updated`. `sends` lists the `custom_event`s for fonts. The file of a font is there at once.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "navigation" / "back_and_forward.json", doc)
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
        "description": "Calls from a page to the app: who may call, which calls need a tap, and the error that the page gets (SPEC.md Sections 7.4 and 8.2). The client answers every call exactly once.",
        "app": {
            "sites": [app, "https://shop.example:8443"],
            "native_functions": ["deleteDraft", "pause", "thumbnail"],
            "capability_ids": sorted({target for target, *_ in capability_calls}),
        },
        "capability_calls": [
            {"target": target, "method": method, "needs_tap": needs_tap}
            for target, method, needs_tap, *_ in capability_calls
        ]
        + [{"target": "fyre.files", "method": "read", "needs_tap": False}],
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

    def gets_call(call_id: int, expected: dict[str, Any]) -> dict[str, Any]:
        call = {"event_kind": 9, "id": call_id, "target": "fyre.filePicker", "method": "pick"}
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
            "description": "The engine cancels what the old page has left open, and sends the new page after that.",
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
    refused_names = [
        "click", "dblclick", "contextmenu", "input", "beforeinput", "change", "submit", "reset",
        "focus", "blur", "focusin", "focusout", "dismiss", "close", "cancel", "toggle", "refresh",
        "load", "error", "scroll", "wheel", "select", "copy", "cut", "paste", "drop",
    ]
    refused_prefixes = ["key", "mouse", "pointer", "touch", "drag", "composition"]

    refused = refused_names + refused_prefixes
    refused += ["CLICK", "Submit", "dblClick", "focusIn"]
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
        "monkey",
        "swipe",
        "größeChanged",
        "clic\u212a",  # The Kelvin sign, which Unicode turns into a "k" in lower case
    ]
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "Event names that a modifier must refuse with FYRE-MOD-002, and names that it accepts (SPEC.md Section 4.2, Events From Styles). The comparison ignores the case of ASCII letters only, so the last case is fine: it ends in a Kelvin sign (U+212A), not in a K.",
        "diagnostic": "FYRE-MOD-002",
        "refused_names": refused_names,
        "refused_prefixes": refused_prefixes,
        "cases": [{"name": name, "refused": True} for name in refused]
        + [{"name": name, "refused": False} for name in allowed],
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
            explicit(name, "", default, default, warning),
            explicit(name, name, default, default, warning),
        ]
        booleans += [explicit(name, value, default, default, warning) for value in unknown_values]
    for name in ("isPresented", "isExpanded", "aria-hidden", "aria-disabled", "aria-selected", "aria-expanded"):
        booleans += [
            explicit(name, "true", False, True),
            explicit(name, "false", False, False),
            explicit(name, "", False, False, warning),
        ]
    booleans += [explicit("animate", "false", True, False), explicit("animate", "", True, True, warning)]
    write_json(out_dir / "vml" / "boolean_attributes.json", {
        "schema_version": 1,
        "vml_spec_version": VML_SPEC_VERSION,
        "description": "Boolean attributes (VML SPEC.md Section 3.4). The client reports a wrong value, unless the attribute holds the value of a control: the engine reports that one (see control_values.json). `value` is null if the attribute is missing. `default` is the value that the element has without an attribute of the kind `explicit`.",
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
    return {"booleans": booleans, "raw_text": raw_cases, "pages": pages}


def generate_control_values(out_dir: Path) -> dict[str, Any]:
    elements = [
        {
            "tag_name": "Toggle",
            "control_state_schema": 2,
            "value_attributes": ["isOn", "checked"],
            "presence_attributes": ["checked"],
        },
        {"tag_name": "CheckBox", "control_state_schema": 2, "value_attributes": ["IsChecked"]},
        {"tag_name": "Section", "control_state_schema": 2, "value_attributes": ["isExpanded"], "default_value": "true"},
        {"tag_name": "TextField", "control_state_schema": 1, "value_attributes": ["value", "text"]},
        {
            "tag_name": "List",
            "control_state_schema": 3,
            "value_attributes": ["selection"],
            "state_attributes": [state_attribute("multiple", "multiple")],
        },
        {
            "tag_name": "Slider",
            "control_state_schema": 4,
            "value_attributes": ["value"],
            "min_attributes": ["min", "lowerBound"],
            "max_attributes": ["max", "upperBound"],
            "step_attributes": ["step"],
        },
        {"tag_name": "RatingControl", "control_state_schema": 4, "value_attributes": ["Value"], "default_value": "3"},
        {"tag_name": "PinField", "control_state_schema": 4, "value_attributes": ["value"], "value_is_secret": True},
        {"tag_name": "DatePicker", "control_state_schema": 5, "value_attributes": ["selection"]},
        {"tag_name": "MultiDatePicker", "control_state_schema": 6, "value_attributes": ["selection"]},
        {"tag_name": "ColorPicker", "control_state_schema": 7, "value_attributes": ["selection"]},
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
        ('<Toggle isOn=""/>', gives(off, warning("Toggle", "isOn", "", "false"))),
        ('<Toggle isOn="isOn"/>', gives(off, warning("Toggle", "isOn", "isOn", "false"))),
        ('<Toggle isOn="TRUE"/>', gives(off, warning("Toggle", "isOn", "TRUE", "false"))),
        ('<Toggle id="wifi" isOn="yes"/>', gives(off, warning("Toggle", "wifi", "isOn", "yes", "false"))),
        ('<Toggle checked=""/>', gives(on)),
        ('<Toggle checked="checked"/>', gives(on)),
        ('<Toggle checked="true"/>', gives(on)),
        ('<Toggle checked="false"/>', gives(off)),
        ('<Toggle checked="yes"/>', gives(off, warning("Toggle", "checked", "yes", "false"))),
        ('<CheckBox IsChecked=""/>', gives(off, warning("CheckBox", "IsChecked", "", "false"))),
        # The first attribute counts, also if it cannot be read.
        ('<Toggle isOn="false" checked=""/>', gives(off)),
        ('<Toggle isOn="yes" checked=""/>', gives(off, warning("Toggle", "isOn", "yes", "false"))),
        # The default counts without a value, and instead of one that cannot be read.
        ("<Section/>", gives(on)),
        ('<Section isExpanded="false"/>', gives(off)),
        ('<Section isExpanded="no"/>', gives(on, warning("Section", "isExpanded", "no", "true"))),
        ('<Section isExpanded=""/>', gives(on, warning("Section", "isExpanded", "", "true"))),
        # Everything can be a text.
        ("<TextField/>", gives(typed(""))),
        ('<TextField text="Ada"/>', gives(typed("Ada"))),
        ('<TextField value="" text="Ada"/>', gives(typed(""))),
        ('<TextField value=" NaN "/>', gives(typed(" NaN "))),
        ("<TextField value='[\"a\"]'/>", gives(typed('["a"]'))),
        # A JSON list of texts is a list. Everything else is one text, or texts between commas if several can be chosen.
        ("<List/>", gives(chosen())),
        ('<List selection=""/>', gives(chosen())),
        ('<List selection="inbox"/>', gives(chosen("inbox"))),
        ('<List selection="inbox, archive"/>', gives(chosen("inbox, archive"))),
        ('<List selection="inbox, archive" multiple=""/>', gives(chosen("inbox", "archive"))),
        ("<List selection='[\"inbox\", \"archive\"]'/>", gives(chosen("inbox", "archive"))),
        ("<List selection=' [\"a, b\", \"\"] ' multiple=\"\"/>", gives(chosen("a, b", ""))),
        ('<List selection="[]"/>', gives(chosen())),
        ('<List selection="[1, 2]"/>', gives(chosen("[1, 2]"))),
        ('<List selection="[draft]"/>', gives(chosen("[draft]"))),
        ("<List selection='[\"inbox\"'/>", gives(chosen('["inbox"'))),
        # Without a value and a default, a number is the lowest one of its range, or 0.
        ("<Slider/>", gives(number(0.0))),
        ('<Slider min="-2" max="2" step="0.5"/>', gives(number(-2.0, -2.0, 2.0, 0.5))),
        ('<Slider value="" min="1"/>', gives(number(1.0, 1.0))),
        ('<Slider value=" 42.5 " lowerBound="1" upperBound="1e2"/>', gives(number(42.5, 1.0, 100.0))),
        ('<Slider value="loud" min="1"/>', gives(number(1.0, 1.0), warning("Slider", "value", "loud", "1"))),
        ('<Slider value="NaN"/>', gives(number(0.0), warning("Slider", "value", "NaN", "0"))),
        ('<Slider value="Infinity"/>', gives(number(0.0), warning("Slider", "value", "Infinity", "0"))),
        ('<Slider value="0x10"/>', gives(number(0.0), warning("Slider", "value", "0x10", "0"))),
        ('<Slider value="1e999"/>', gives(number(0.0), warning("Slider", "value", "1e999", "0"))),
        ('<Slider value="1,5"/>', gives(number(0.0), warning("Slider", "value", "1,5", "0"))),
        (
            '<Slider id="volume" value="5" min="NaN" max="loud" step="a"/>',
            gives(
                number(5.0),
                warning("Slider", "volume", "min", "NaN"),
                warning("Slider", "volume", "max", "loud"),
                warning("Slider", "volume", "step", "a"),
            ),
        ),
        ('<Slider value="5" min="1" lowerBound="NaN" max=""/>', gives(number(5.0, 1.0))),
        ("<RatingControl/>", gives(number(3.0))),
        ('<RatingControl Value="0"/>', gives(number(0.0))),
        ('<RatingControl Value="good"/>', gives(number(3.0), warning("RatingControl", "Value", "good", "3"))),
        # A date is a day, with or without a time.
        ("<DatePicker/>", gives(date(""))),
        ('<DatePicker selection=""/>', gives(date(""))),
        ('<DatePicker selection=" 2026-12-24 "/>', gives(date("2026-12-24"))),
        ('<DatePicker selection="2026-12-24T18:30:00Z"/>', gives(date("2026-12-24T18:30:00Z"))),
        ('<DatePicker selection="2026-12-24T18:30:00.5+01:00"/>', gives(date("2026-12-24T18:30:00.5+01:00"))),
        ('<DatePicker selection="2026-12-24 18:30"/>', gives(date("2026-12-24 18:30"))),
        ('<DatePicker selection="tomorrow"/>', gives(date(""), warning("DatePicker", "selection", "tomorrow"))),
        ('<DatePicker selection="24.12.2026"/>', gives(date(""), warning("DatePicker", "selection", "24.12.2026"))),
        ('<DatePicker selection="2026-02-29"/>', gives(date(""), warning("DatePicker", "selection", "2026-02-29"))),
        ('<DatePicker selection="2026-12-24T24:30"/>', gives(date(""), warning("DatePicker", "selection", "2026-12-24T24:30"))),
        # Of several dates, only the wrong ones are left out.
        ("<MultiDatePicker/>", gives(dates())),
        ('<MultiDatePicker selection="2026-12-24, 2026-12-31"/>', gives(dates("2026-12-24", "2026-12-31"))),
        ("<MultiDatePicker selection='[\"2026-12-24\", \"2026-12-31\"]'/>", gives(dates("2026-12-24", "2026-12-31"))),
        (
            '<MultiDatePicker selection="2026-12-24, tomorrow"/>',
            gives(dates("2026-12-24"), warning("MultiDatePicker", "selection", "2026-12-24, tomorrow")),
        ),
        ('<MultiDatePicker selection="tomorrow"/>', gives(dates(), warning("MultiDatePicker", "selection", "tomorrow"))),
        # A color is one that CSS knows.
        ("<ColorPicker/>", gives(color(""))),
        ('<ColorPicker selection="#FF9500"/>', gives(color("#FF9500"))),
        ('<ColorPicker selection=" RebeccaPurple "/>', gives(color("RebeccaPurple"))),
        ('<ColorPicker selection="rgb(255 149 0 / 50%)"/>', gives(color("rgb(255 149 0 / 50%)"))),
        ('<ColorPicker selection="FF9500"/>', gives(color(""), warning("ColorPicker", "selection", "FF9500"))),
        ('<ColorPicker selection="reddish"/>', gives(color(""), warning("ColorPicker", "selection", "reddish"))),
        # A secret is in no message.
        ('<PinField id="pin" value="12a4"/>', gives(number(0.0), warning("PinField", "pin", "value", "0", hides="12a4"))),
        ('<Toggle isOn="t0ken" hidden=""/>', gives(off, warning("Toggle", "isOn", "false", hides="t0ken"))),
        ('<Toggle isOn="t0ken" hidden="false"/>', gives(off, warning("Toggle", "isOn", "t0ken", "false"))),
        # These are not the value of the control. The client reports them.
        ('<Toggle isOn="true" disabled="yes" animate="yes"/>', gives(on)),
    ]
    cases = [{"vml": vml, "expected": expected} for vml, expected in values]

    def loads(vml: str, expected: dict[str, Any]) -> dict[str, Any]:
        return {"loads": vml, "expected": expected}

    def page_sets(name: str, value: str, expected: dict[str, Any]) -> dict[str, Any]:
        return {"page_sets": {"name": name, "value": value}, "expected": expected}

    def page_removes(name: str, expected: dict[str, Any]) -> dict[str, Any]:
        return {"page_removes": name, "expected": expected}

    def user_changes(state: dict[str, Any]) -> dict[str, Any]:
        return {"user_changes": state, "expected": gives(state)}

    def script_changes(state: dict[str, Any]) -> dict[str, Any]:
        return {"script_changes": state, "expected": gives(state)}

    says_yes = warning("Toggle", "isOn", "yes", "false")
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
                loads('<Slider value="2"/>', gives(number(2.0))),
                user_changes(number(7.0)),
                page_sets("min", "3", gives(number(7.0, 3.0))),
            ],
        },
        {
            "id": "other_attributes_without_an_edit",
            "description": "Without a value, the number follows the lowest one, and `multiple` makes a list of the text.",
            "steps": [
                loads("<Slider/>", gives(number(0.0))),
                page_sets("min", "3", gives(number(3.0, 3.0))),
                loads('<List selection="inbox, archive"/>', gives(chosen("inbox, archive"))),
                page_sets("multiple", "", gives(chosen("inbox", "archive"))),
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
            "id": "the_next_attribute_holds_the_value",
            "description": "A wrong attribute only matters while it counts.",
            "steps": [
                loads('<Toggle isOn="true" checked="yes"/>', gives(on)),
                page_removes("isOn", gives(off, warning("Toggle", "checked", "yes", "false"))),
                page_sets("isOn", "true", gives(on)),
            ],
        },
    ]
    doc = {
        "schema_version": 1,
        "spec_version": CLIENT_SPEC_VERSION,
        "description": "What the engine reads as the value of a control, and what it says about one that it cannot read (client SPEC.md Section 3.4). `elements` is what the manifest says about the elements. A field that is missing there is empty. `vml` is all that the page has in its <body>. `control_state` is the state that the client gets. `warnings` lists the messages of CRANE_EVENT_CONSOLE with the level 3, in this order. Each one has every text of `contains` and none of `hides`.",
        "elements": elements,
        "cases": cases,
        "scenarios_description": "Each step changes the control or its page. `expected` has the state after it, and the messages that come with it. `loads` opens a page with this element. `page_sets` and `page_removes` change an attribute, `script_changes` sets the value without one, and `user_changes` is an edit that the client sends. `asks_for_a_copy` asks for a full copy of the page, and `reloads` opens the page again.",
        "scenarios": scenarios,
    }
    write_json(out_dir / "vml" / "control_values.json", doc)
    return doc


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
    security_doc = generate_security_suite(out_dir)
    capabilities_doc = generate_capabilities_suite(out_dir)
    unidirectional_doc = generate_unidirectional_suite(out_dir)
    own_sites_doc = generate_own_sites_suite(out_dir)
    saved_screens_doc = generate_saved_screens_suite(out_dir)
    back_and_forward_doc = generate_back_and_forward_suite(out_dir)
    page_calls_doc = generate_page_calls_suite(out_dir)
    cancelled_requests_doc = generate_cancelled_requests_suite(out_dir)
    style_event_names_doc = generate_style_event_names_suite(out_dir)
    hover_doc = generate_hover_suite(out_dir)
    fonts_doc = generate_fonts_suite(out_dir)
    vml_docs = generate_vml_suite(out_dir)
    control_values_doc = generate_control_values(out_dir)

    return {
        "wire_valid": len(wire_manifest["valid"]),
        "wire_invalid": len(wire_manifest["invalid"]),
        "store_cases": len(store_doc["cases"]),
        "store_scenarios": len(store_doc["scenarios"]),
        "typing_scenarios": len(store_doc["typing_scenarios"]),
        "vss_cases": len(vss_doc["cases"]),
        "media_feature_cases": len(media_doc["cases"]),
        "prepared_modifier_scenarios": len(prepared_doc["scenarios"]),
        "address_cases": len(security_doc["address_cases"]),
        "capabilities": len(capabilities_doc["canonical_ids"]),
        "unidirectional_rules": len(unidirectional_doc["rules"]),
        "own_site_cases": len(own_sites_doc["cases"]),
        "saved_screen_scenarios": len(saved_screens_doc["scenarios"]),
        "back_and_forward_scenarios": len(back_and_forward_doc["scenarios"]),
        "page_call_cases": len(page_calls_doc["cases"]),
        "cancelled_request_scenarios": len(cancelled_requests_doc["scenarios"]),
        "style_event_name_cases": len(style_event_names_doc["cases"]),
        "hover_scenarios": len(hover_doc["scenarios"]),
        "font_scenarios": len(fonts_doc["scenarios"]),
        "boolean_cases": len(vml_docs["booleans"]),
        "raw_text_cases": len(vml_docs["raw_text"]),
        "page_body_cases": len(vml_docs["pages"]),
        "control_value_cases": len(control_values_doc["cases"]),
        "control_value_scenarios": len(control_values_doc["scenarios"]),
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
