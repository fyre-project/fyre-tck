#!/usr/bin/env python3
"""Deterministic golden fixture generator for the Fyre Technology Compatibility Kit (fyre-tck).

Produces bit-for-bit reproducible binary (.bin) and declarative (.json) fixtures matching:
  - crane-mock v0.3.0 (FYRE_WIRE_V1, magic 0x46595201 / LE bytes 01 52 59 46)
  - Fyre Client Specification v1.2.0
  - VML 2.1.0 & VSS 1.1.0

Zero external dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

WIRE_MAGIC = 0x46595201  # Little-endian bytes: 01 52 59 46 ("FYR\x01")
U64_MAX = (1 << 64) - 1  # 18446744073709551615


# ---------------------------------------------------------------------------
# FYRE_WIRE_V1 Encoder (matches crane-mock/src/wire.zig bit-for-bit)
# ---------------------------------------------------------------------------


class WireEncoder:
    """Strict little-endian FYRE_WIRE_V1 binary encoder."""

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
            children = node.get("children", [])
            self.write_u32(len(children))
            for child in reversed(children):
                stack.append(child)

    def write_render_op(self, op: dict[str, Any]) -> None:
        op_type = op["op"]
        if op_type == "reset_document":
            self.write_u8(0)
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
        else:
            raise ValueError(f"Unknown RenderOp type: {op_type}")

    def write_render_commit(self, commit: dict[str, Any]) -> None:
        self.write_u32(WIRE_MAGIC)
        self.write_u64(commit["tab_id"])
        self.write_u64(commit["sequence"])
        self.write_u64(commit["timestamp_ns"])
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
            self.write_opt_str(ev.get("detail_json"))
        else:
            raise ValueError(f"Unsupported InputEvent tag (only 0..6 allowed): {tag}")

    def write_font_face_payload(self, ff: dict[str, Any]) -> None:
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
        self.write_bool(bool(spec.get("form_associated", False)))
        self.write_u8(spec.get("control_state_schema", 0))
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
        self.write_str_list(manifest["native_functions"])
        self.write_str_list(manifest["capability_ids"])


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


def generate_wire_suite(out_dir: Path) -> dict[str, Any]:
    wire_dir = out_dir / "wire"
    wire_dir.mkdir(parents=True, exist_ok=True)

    valid_entries: list[dict[str, Any]] = []
    invalid_entries: list[dict[str, Any]] = []

    # 1. render_commit_basic
    commit_basic: dict[str, Any] = {
        "schema_version": 1,
        "wire_version": 1,
        "record_kind": "RenderCommit",
        "magic_hex": "01525946",
        "tab_id": 1,
        "sequence": 1,
        "timestamp_ns": 1734192000000000000,
        "style_table": [
            "padding(16)",
            "foregroundStyle(#007AFF)",
            "cornerRadius(12)",
        ],
        "ops": [
            {
                "op": "reset_document",
                "tag": 0,
                "root": {
                    "id": 1,
                    "kind": 1,
                    "tag_name": "VStack",
                    "text_value": "",
                    "attributes": [{"key": "spacing", "value": "12"}],
                    "control_state": {"kind": "none"},
                    "interaction_states": 0,
                    "resolved_style_statements": None,
                    "children": [
                        {
                            "id": 2,
                            "kind": 1,
                            "tag_name": "Text",
                            "text_value": "",
                            "attributes": [],
                            "control_state": {"kind": "none"},
                            "interaction_states": 0,
                            "resolved_style_statements": ["font(.headline)"],
                            "children": [
                                {
                                    "id": 3,
                                    "kind": 2,
                                    "tag_name": "",
                                    "text_value": "Hello Fyre",
                                    "attributes": [],
                                    "control_state": {"kind": "none"},
                                    "interaction_states": 0,
                                    "resolved_style_statements": None,
                                    "children": [],
                                }
                            ],
                        },
                        {
                            "id": 4,
                            "kind": 1,
                            "tag_name": "TextField",
                            "text_value": "",
                            "attributes": [{"key": "placeholder", "value": "Name"}],
                            "control_state": {
                                "kind": "text",
                                "value": "",
                                "selection_start": 0,
                                "selection_end": 0,
                            },
                            "interaction_states": 4,
                            "resolved_style_statements": None,
                            "children": [],
                        },
                        {
                            "id": 5,
                            "kind": 1,
                            "tag_name": "Toggle",
                            "text_value": "",
                            "attributes": [{"key": "role", "value": "switch"}],
                            "control_state": {"kind": "checked", "value": False},
                            "interaction_states": 0,
                            "resolved_style_statements": None,
                            "children": [],
                        },
                    ],
                },
            },
            {
                "op": "set_attribute",
                "tag": 3,
                "node_id": 1,
                "name": "data-theme",
                "value": "dark",
            },
            {
                "op": "set_control_state",
                "tag": 6,
                "node_id": 4,
                "state": {
                    "kind": "text",
                    "value": "Fyre 🚀",
                    "selection_start": 7,
                    "selection_end": 7,
                },
                "acknowledged_edit_revision": 42,
            },
            {
                "op": "set_control_state",
                "tag": 6,
                "node_id": 5,
                "state": {"kind": "checked", "value": True},
                "acknowledged_edit_revision": 0,
            },
            {
                "op": "set_interned_styles",
                "tag": 12,
                "node_id": 1,
                "indices": [0, 2],
            },
        ],
    }
    enc = WireEncoder()
    enc.write_render_commit(commit_basic)
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "render_commit_basic.bin", raw)
    commit_basic["byte_length"] = len(raw)
    commit_basic["sha256"] = sha
    write_json(wire_dir / "render_commit_basic.json", commit_basic)
    valid_entries.append({
        "name": "render_commit_basic",
        "bin": "render_commit_basic.bin",
        "json": "render_commit_basic.json",
        "record_kind": "RenderCommit",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # 2. render_commit_u64_max
    commit_u64_max: dict[str, Any] = {
        "schema_version": 1,
        "wire_version": 1,
        "record_kind": "RenderCommit",
        "magic_hex": "01525946",
        "tab_id": U64_MAX,
        "tab_id_str": str(U64_MAX),
        "sequence": U64_MAX,
        "sequence_str": str(U64_MAX),
        "timestamp_ns": U64_MAX,
        "timestamp_ns_str": str(U64_MAX),
        "style_table": [],
        "ops": [
            {
                "op": "reset_document",
                "tag": 0,
                "root": {
                    "id": U64_MAX,
                    "id_str": str(U64_MAX),
                    "kind": 1,
                    "tag_name": "VStack",
                    "text_value": "",
                    "attributes": [],
                    "control_state": {"kind": "none"},
                    "interaction_states": 0,
                    "resolved_style_statements": None,
                    "children": [],
                },
            },
            {
                "op": "set_control_state",
                "tag": 6,
                "node_id": U64_MAX,
                "node_id_str": str(U64_MAX),
                "state": {
                    "kind": "numeric",
                    "value": 99.5,
                    "min": 0.0,
                    "max": 100.0,
                    "step": 0.5,
                },
                "acknowledged_edit_revision": U64_MAX,
                "acknowledged_edit_revision_str": str(U64_MAX),
            },
        ],
    }
    enc = WireEncoder()
    enc.write_render_commit(commit_u64_max)
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "render_commit_u64_max.bin", raw)
    commit_u64_max["byte_length"] = len(raw)
    commit_u64_max["sha256"] = sha
    write_json(wire_dir / "render_commit_u64_max.json", commit_u64_max)
    valid_entries.append({
        "name": "render_commit_u64_max",
        "bin": "render_commit_u64_max.bin",
        "json": "render_commit_u64_max.json",
        "record_kind": "RenderCommit",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # 3. input_events_all_7_tags (tags 0..6 ONLY; length-prefixed frame bundle)
    input_events: list[dict[str, Any]] = [
        {
            "tag": 0,
            "kind": "activate",
            "node_id": 42,
        },
        {
            "tag": 1,
            "kind": "edit_control",
            "node_id": 4,
            "state": {
                "kind": "text",
                "value": "hello",
                "selection_start": 5,
                "selection_end": 5,
            },
            "edit_revision": 7,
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
        {
            "tag": 3,
            "kind": "ime",
            "node_id": 4,
            "phase": 1,
            "phase_name": "update",
            "text": "にほん",
        },
        {
            "tag": 4,
            "kind": "focus",
            "node_id": None,
        },
        {
            "tag": 5,
            "kind": "hover",
            "node_id": 42,
            "is_hovering": True,
        },
        {
            "tag": 6,
            "kind": "custom_event",
            "node_id": 99,
            "name": "dismiss",
            "detail_json": '{"reason":"escape"}',
        },
    ]
    bundle_enc = WireEncoder()
    bundle_enc.write_u32(len(input_events))
    events_meta: list[dict[str, Any]] = []
    for ev in input_events:
        ev_enc = WireEncoder()
        ev_enc.write_input_event(ev)
        ev_bytes = ev_enc.to_bytes()
        bundle_enc.write_u32(len(ev_bytes))
        bundle_enc.write_raw(ev_bytes)
        entry = dict(ev)
        entry["byte_length"] = len(ev_bytes)
        entry["hex"] = ev_bytes.hex()
        events_meta.append(entry)
    raw = bundle_enc.to_bytes()
    sha = write_bin(wire_dir / "input_events_all_7_tags.bin", raw)
    input_events_json: dict[str, Any] = {
        "schema_version": 1,
        "wire_version": 1,
        "record_kind": "InputEventBundle",
        "framing": "u32_count_plus_u32_len_prefixed_frames",
        "allowed_tags": [0, 1, 2, 3, 4, 5, 6],
        "forbidden_tags": [7],
        "count": len(events_meta),
        "events": events_meta,
        "byte_length": len(raw),
        "sha256": sha,
    }
    write_json(wire_dir / "input_events_all_7_tags.json", input_events_json)
    valid_entries.append({
        "name": "input_events_all_7_tags",
        "bin": "input_events_all_7_tags.bin",
        "json": "input_events_all_7_tags.json",
        "record_kind": "InputEventBundle",
        "framing": "u32_count_plus_u32_len_prefixed_frames",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # 4. font_face_binary (CRANE_EVENT_FONT_FACE kind 7, raw non-UTF-8 binary SFNT bytes + node_id)
    raw_sfnt = bytes([
        0x00, 0x01, 0x00, 0x00,  # TrueType sfnt version 1.0
        0xFF, 0xFE, 0x80, 0xC0,  # Deliberately invalid UTF-8 bytes
        0x00, 0x0C, 0x00, 0x80,
        0x00, 0x03, 0x00, 0x40,
        0xDE, 0xAD, 0xBE, 0xEF,
    ])
    font_face_doc: dict[str, Any] = {
        "schema_version": 1,
        "wire_version": 1,
        "record_kind": "FontFacePayload",
        "event_kind": 7,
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
    enc = WireEncoder()
    enc.write_font_face_payload(font_face_doc)
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "font_face_binary.bin", raw)
    font_face_doc["byte_length"] = len(raw)
    font_face_doc["sha256"] = sha
    write_json(wire_dir / "font_face_binary.json", font_face_doc)
    valid_entries.append({
        "name": "font_face_binary",
        "bin": "font_face_binary.bin",
        "json": "font_face_binary.json",
        "record_kind": "FontFacePayload",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # 5. css_env_physical (5 f64 physical CSS Env 1 clockwise insets + keyboard_height)
    css_env_doc: dict[str, Any] = {
        "schema_version": 1,
        "wire_version": 1,
        "record_kind": "CSSEnv",
        "field_order": [
            "safe_area_top",
            "safe_area_right",
            "safe_area_bottom",
            "safe_area_left",
            "keyboard_height",
        ],
        "safe_area_top": 59.0,
        "safe_area_right": 0.0,
        "safe_area_bottom": 34.0,
        "safe_area_left": 12.5,
        "keyboard_height": 336.25,
    }
    enc = WireEncoder()
    enc.write_css_env(css_env_doc)
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "css_env_physical.bin", raw)
    css_env_doc["byte_length"] = len(raw)
    css_env_doc["sha256"] = sha
    write_json(wire_dir / "css_env_physical.json", css_env_doc)
    valid_entries.append({
        "name": "css_env_physical",
        "bin": "css_env_physical.bin",
        "json": "css_env_physical.json",
        "record_kind": "CSSEnv",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # 6. deep_tree_2000 (2,000-level deep SubtreeNode inside RenderCommit.ResetDocument)
    depth = 2000
    leaf: dict[str, Any] = {
        "id": depth + 1,
        "kind": 2,  # text
        "tag_name": "",
        "text_value": "deep-leaf-2000",
        "attributes": [],
        "control_state": {"kind": "none"},
        "interaction_states": 0,
        "resolved_style_statements": None,
        "children": [],
    }
    cur = leaf
    for level in range(depth, 0, -1):
        cur = {
            "id": level,
            "kind": 1,  # element
            "tag_name": "VStack",
            "text_value": "",
            "attributes": [],
            "control_state": {"kind": "none"},
            "interaction_states": 0,
            "resolved_style_statements": None,
            "children": [cur],
        }
    deep_commit = {
        "tab_id": 1,
        "sequence": 1,
        "timestamp_ns": 0,
        "style_table": [],
        "ops": [{"op": "reset_document", "root": cur}],
    }
    enc = WireEncoder()
    enc.write_render_commit(deep_commit)
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "deep_tree_2000.bin", raw)
    deep_tree_doc: dict[str, Any] = {
        "schema_version": 1,
        "wire_version": 1,
        "record_kind": "RenderCommit",
        "magic_hex": "01525946",
        "tab_id": 1,
        "sequence": 1,
        "timestamp_ns": 0,
        "op_count": 1,
        "op_kind": "reset_document",
        "depth": depth,
        "total_nodes": depth + 1,
        "root_id": 1,
        "root_tag": "VStack",
        "leaf_id": depth + 1,
        "leaf_kind": 2,
        "leaf_text": "deep-leaf-2000",
        "byte_length": len(raw),
        "sha256": sha,
    }
    write_json(wire_dir / "deep_tree_2000.json", deep_tree_doc)
    valid_entries.append({
        "name": "deep_tree_2000",
        "bin": "deep_tree_2000.bin",
        "json": "deep_tree_2000.json",
        "record_kind": "RenderCommit",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # 7. dialect_manifest_basic (bonus canonical DialectManifest verifying PascalCase Link/Title & canonical capability IDs)
    manifest_doc: dict[str, Any] = {
        "schema_version": 1,
        "wire_version": 1,
        "record_kind": "DialectManifest",
        "magic_hex": "01525946",
        "dialect": "swiftui",
        "content_type": "text/swiftui+vml",
        "vss_media_type": "text/swiftui+vss",
        "elements": [
            {
                "tag_name": "VStack",
                "observed_attributes": ["spacing", "alignment"],
                "form_associated": False,
                "control_state_schema": 0,
                "default_aria_role": "group",
                "template_slots": [],
                "context_specific_modifiers": False,
                "js_properties": [],
                "js_methods": [],
                "dispatched_events": [],
            },
            {
                "tag_name": "Link",
                "observed_attributes": ["destination", "href"],
                "form_associated": False,
                "control_state_schema": 0,
                "default_aria_role": "link",
                "template_slots": ["label"],
                "context_specific_modifiers": False,
                "js_properties": ["destination"],
                "js_methods": [],
                "dispatched_events": ["activate"],
            },
            {
                "tag_name": "Title",
                "observed_attributes": ["aria-level"],
                "form_associated": False,
                "control_state_schema": 0,
                "default_aria_role": "heading",
                "template_slots": [],
                "context_specific_modifiers": True,
                "js_properties": [],
                "js_methods": [],
                "dispatched_events": [],
            },
            {
                "tag_name": "TextField",
                "observed_attributes": ["placeholder", "disabled"],
                "form_associated": True,
                "control_state_schema": 1,
                "default_aria_role": "textbox",
                "template_slots": ["label"],
                "context_specific_modifiers": False,
                "js_properties": ["value", "disabled"],
                "js_methods": ["focus", "blur"],
                "dispatched_events": ["input", "change", "submit"],
            },
        ],
        "modifiers": ["padding", "foregroundStyle", "cornerRadius", "font"],
        "native_functions": ["hapticFeedback"],
        "capability_ids": [
            "fyre.clipboard",
            "fyre.filePicker",
            "fyre.share",
            "fyre.haptics",
        ],
    }
    enc = WireEncoder()
    enc.write_dialect_manifest(manifest_doc)
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "dialect_manifest_basic.bin", raw)
    manifest_doc["byte_length"] = len(raw)
    manifest_doc["sha256"] = sha
    write_json(wire_dir / "dialect_manifest_basic.json", manifest_doc)
    valid_entries.append({
        "name": "dialect_manifest_basic",
        "bin": "dialect_manifest_basic.bin",
        "json": "dialect_manifest_basic.json",
        "record_kind": "DialectManifest",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # -----------------------------------------------------------------------
    # Invalid / Adversarial Wire Fixtures (ALL MUST BE REJECTED CLEANLY)
    # -----------------------------------------------------------------------

    # A. invalid_magic.bin
    enc = WireEncoder()
    enc.write_u32(0xDEADBEEF)  # Wrong magic
    enc.write_u64(1)
    enc.write_u64(1)
    enc.write_u64(0)
    enc.write_u32(0)  # style_table count
    enc.write_u32(0)  # op_count
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "invalid_magic.bin", raw)
    invalid_entries.append({
        "name": "invalid_magic",
        "bin": "invalid_magic.bin",
        "record_kind": "RenderCommit",
        "expected_errors": ["InvalidMagic"],
        "reason": "Magic bytes EF BE AD DE do not match FYRE_WIRE_V1 magic 01 52 59 46 (0x46595201).",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # B. invalid_input_tag_7_attribute_mutation.bin
    enc = WireEncoder()
    enc.write_u8(7)  # Forbidden legacy tag 7 (AttributeMutation)
    enc.write_u64(10)
    enc.write_str("isPresented")
    enc.write_str("false")
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "invalid_input_tag_7_attribute_mutation.bin", raw)
    invalid_entries.append({
        "name": "invalid_input_tag_7_attribute_mutation",
        "bin": "invalid_input_tag_7_attribute_mutation.bin",
        "record_kind": "InputEvent",
        "expected_errors": ["InvalidTag"],
        "reason": "InputEvent tag 7 (two-way AttributeMutation) is forbidden; only tags 0..6 are valid.",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # C. invalid_utf8_in_string.bin
    enc = WireEncoder()
    enc.write_u32(WIRE_MAGIC)
    enc.write_u64(1)
    enc.write_u64(1)
    enc.write_u64(1000)
    enc.write_u32(1)  # 1 string in style_table
    enc.write_bytes(b"bad\xff\xfeutf8")  # Invalid UTF-8 inside str field
    enc.write_u32(0)  # 0 ops
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "invalid_utf8_in_string.bin", raw)
    invalid_entries.append({
        "name": "invalid_utf8_in_string",
        "bin": "invalid_utf8_in_string.bin",
        "record_kind": "RenderCommit",
        "expected_errors": ["InvalidUtf8"],
        "reason": "Contains invalid UTF-8 bytes 0xFF 0xFE inside a UTF-8 str field in style_table.",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # D. oom_prealloc_bomb_str_list.bin (exact 32-byte frame with style_table count = 0xFFFFFFFF)
    enc = WireEncoder()
    enc.write_u32(WIRE_MAGIC)   # 4 bytes
    enc.write_u64(1)            # 8 bytes
    enc.write_u64(1)            # 8 bytes
    enc.write_u64(0)            # 8 bytes
    enc.write_u32(0xFFFFFFFF)   # 4 bytes -> total 32 bytes!
    raw = enc.to_bytes()
    assert len(raw) == 32
    sha = write_bin(wire_dir / "oom_prealloc_bomb_str_list.bin", raw)
    invalid_entries.append({
        "name": "oom_prealloc_bomb_str_list",
        "bin": "oom_prealloc_bomb_str_list.bin",
        "record_kind": "RenderCommit",
        "expected_errors": ["LimitExceeded", "UnexpectedEof"],
        "reason": "32-byte frame declaring style_table count=0xFFFFFFFF (~76 GiB preallocation bomb).",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # E. oom_prealloc_bomb_ops.bin (36-byte frame with op_count = 0xFFFFFFFF)
    enc = WireEncoder()
    enc.write_u32(WIRE_MAGIC)
    enc.write_u64(1)
    enc.write_u64(1)
    enc.write_u64(0)
    enc.write_u32(0)            # style_table count = 0
    enc.write_u32(0xFFFFFFFF)   # op_count = 0xFFFFFFFF
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "oom_prealloc_bomb_ops.bin", raw)
    invalid_entries.append({
        "name": "oom_prealloc_bomb_ops",
        "bin": "oom_prealloc_bomb_ops.bin",
        "record_kind": "RenderCommit",
        "expected_errors": ["LimitExceeded", "UnexpectedEof"],
        "reason": "Tiny 36-byte frame declaring op_count=0xFFFFFFFF.",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # F. oom_prealloc_bomb_children.bin (tiny frame with SubtreeNode child_count = 0xFFFFFFFF)
    enc = WireEncoder()
    enc.write_u32(WIRE_MAGIC)
    enc.write_u64(1)
    enc.write_u64(1)
    enc.write_u64(0)
    enc.write_u32(0)            # style_table count = 0
    enc.write_u32(1)            # op_count = 1
    enc.write_u8(0)             # RenderOp.reset_document
    enc.write_u64(1)            # node id = 1
    enc.write_u8(1)             # kind = element
    enc.write_str("VStack")     # tag_name
    enc.write_str("")           # text_value
    enc.write_u32(0)            # attributes count = 0
    enc.write_u8(0)             # control_state = none
    enc.write_u32(0)            # interaction_states = 0
    enc.write_u8(0)             # resolved_style_statements = None
    enc.write_u32(0xFFFFFFFF)   # child_count = 0xFFFFFFFF!
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "oom_prealloc_bomb_children.bin", raw)
    invalid_entries.append({
        "name": "oom_prealloc_bomb_children",
        "bin": "oom_prealloc_bomb_children.bin",
        "record_kind": "RenderCommit",
        "expected_errors": ["LimitExceeded", "UnexpectedEof"],
        "reason": "Tiny frame declaring SubtreeNode child_count=0xFFFFFFFF.",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # G. trailing_bytes.bin (valid RenderCommit + 1 extra trailing byte)
    minimal_commit = {
        "tab_id": 1,
        "sequence": 1,
        "timestamp_ns": 0,
        "style_table": [],
        "ops": [
            {
                "op": "reset_document",
                "root": {
                    "id": 1,
                    "kind": 1,
                    "tag_name": "VStack",
                    "text_value": "",
                    "attributes": [],
                    "control_state": {"kind": "none"},
                    "interaction_states": 0,
                    "resolved_style_statements": None,
                    "children": [],
                },
            }
        ],
    }
    enc = WireEncoder()
    enc.write_render_commit(minimal_commit)
    enc.write_u8(0xFF)  # 1 illegal trailing byte
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "trailing_bytes.bin", raw)
    invalid_entries.append({
        "name": "trailing_bytes",
        "bin": "trailing_bytes.bin",
        "record_kind": "RenderCommit",
        "expected_errors": ["TrailingBytes"],
        "reason": "Valid RenderCommit followed by 1 unconsumed trailing byte (0xFF).",
        "byte_length": len(raw),
        "sha256": sha,
    })

    # H. truncated_frame.bin (truncated mid-SubtreeNode)
    enc = WireEncoder()
    enc.write_u32(WIRE_MAGIC)
    enc.write_u64(1)
    enc.write_u64(1)
    enc.write_u64(0)
    enc.write_u32(0)       # style_table count = 0
    enc.write_u32(1)       # op_count = 1
    enc.write_u8(0)        # RenderOp.reset_document
    enc.write_u64(1)       # node id = 1
    enc.write_u8(1)        # kind = element
    enc.write_u32(6)       # tag_name length = 6 ("VStack")
    enc.write_raw(b"VSt")  # Truncated mid-string!
    raw = enc.to_bytes()
    sha = write_bin(wire_dir / "truncated_frame.bin", raw)
    invalid_entries.append({
        "name": "truncated_frame",
        "bin": "truncated_frame.bin",
        "record_kind": "RenderCommit",
        "expected_errors": ["UnexpectedEof"],
        "reason": "Truncated mid-SubtreeNode tag_name field (declared 6 bytes, only 3 remain).",
        "byte_length": len(raw),
        "sha256": sha,
    })

    manifest = {
        "schema_version": 1,
        "wire_version": 1,
        "magic_u32": WIRE_MAGIC,
        "magic_hex_le": "01525946",
        "crane_mock_version": "0.3.0",
        "client_spec_version": "1.2.0",
        "valid": valid_entries,
        "invalid": invalid_entries,
    }
    write_json(wire_dir / "manifest.json", manifest)
    return manifest


# ---------------------------------------------------------------------------
# Suite 2: NodeStore Sequence & Atomicity (fixtures/store/)
# ---------------------------------------------------------------------------


def generate_store_suite(out_dir: Path) -> dict[str, Any]:
    doc = {
        "schema_version": 1,
        "spec_version": "1.2.0",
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
                                "root": {"id": 1, "kind": 1, "tag_name": "VStack", "children": []},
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
                                    "tag_name": "VStack",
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
                                    "tag_name": "VStack",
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
                "description": "After applying sequence u64::MAX (18446744073709551615), the next expected sequence wraps to 1 (NOT 0, NOT rejected as stale).",
                "initial_last_sequence": U64_MAX,
                "initial_last_sequence_str": str(U64_MAX),
                "initial_tree": {
                    "id": 1,
                    "kind": 1,
                    "tag_name": "VStack",
                    "attributes": [{"key": "step", "value": "max"}],
                    "children": [],
                },
                "steps": [
                    {
                        "name": "reject_wrap_to_zero",
                        "commit": {
                            "sequence": 0,
                            "sequence_str": "0",
                            "ops": [
                                {"op": "set_attribute", "node_id": 1, "name": "step", "value": "zero"}
                            ],
                        },
                        "expected_accepted": False,
                        "expected_diagnostic": "FYRE-BRIDGE-001",
                        "expected_last_sequence_str": str(U64_MAX),
                        "expected_attr_step": "max",
                    },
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
                            "root": {"id": 1, "kind": 1, "tag_name": "VStack", "attributes": [], "children": []},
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
                                "tag_name": "VStack",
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
    }
    write_json(out_dir / "store" / "sequence_and_atomicity.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 3: VSS 1.0 / 1.1 Conformance (fixtures/vss/)
# ---------------------------------------------------------------------------


def generate_vss_suite(out_dir: Path) -> dict[str, Any]:
    bomb_lines = ['  --v0: "aaaaaaaaaa";']
    for i in range(1, 21):
        bomb_lines.append(f"  --v{i}: var(--v{i - 1}) var(--v{i - 1});")
    bomb_vss = "VStack {\n" + "\n".join(bomb_lines) + "\n  accessibilityLabel(var(--v20));\n  padding(8);\n}\n"

    doc = {
        "schema_version": 1,
        "vss_spec_version": "1.1.0",
        "crane_mock_version": "0.3.0",
        "description": "VSS selector case sensitivity, boolean attribute semantics, one-way attr(), var() cycle/bomb caps, and @supports probe vectors.",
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
        ],
    }
    write_json(out_dir / "vss" / "vss_conformance.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 4: Security — URL Sanitization & Injection Matrix (fixtures/security/)
# ---------------------------------------------------------------------------


def generate_security_suite(out_dir: Path) -> dict[str, Any]:
    all_contexts = ["navigation", "link", "share", "image", "font", "deep_link"]
    doc = {
        "schema_version": 1,
        "spec_version": "1.2.0",
        "description": "Canonical URL allow/deny matrix and font filename extension allowlist enforced by SafeAttributes, Link handlers, FyreImageLoader, FyreFontRegistry, and capability bridges.",
        "contexts": all_contexts,
        "url_vectors": [
            # Denied everywhere
            {"url": "javascript:alert(1)", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "xss_scheme"},
            {"url": "JAVASCRIPT:alert(1)", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "xss_scheme_upper"},
            {"url": ":javascript:alert(1)", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "malformed_colon_scheme"},
            {"url": "  javascript:alert(1)", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "leading_whitespace_scheme"},
            {"url": "vbscript:msgbox(1)", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "vbscript_scheme"},
            {"url": "file:///etc/passwd", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "local_file_scheme"},
            {"url": "intent://scan/#Intent;end", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "android_intent_scheme"},
            {"url": "content://settings/secure", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "android_content_scheme"},
            {"url": "data:text/html,<script>alert(1)</script>", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "data_html_xss"},
            {"url": "data:image/svg+xml,<svg onload=alert(1)>", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "data_svg_xss"},
            {"url": "https://example.com/\r\nX-Injected: 1", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "crlf_injection"},
            {"url": "https://example.com/\u0000evil", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "null_byte_injection"},
            {"url": "https://example.com/%0d%0aSet-Cookie:a=1", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "percent_crlf_injection"},
            {"url": "https://example.com/%00evil", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "percent_null_injection"},
            {"url": "//evil.example/phish", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "protocol_relative_bypass"},
            {"url": "fyre://showcase/../../etc/passwd", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "dot_dot_traversal"},
            {"url": "fyre://showcase/%2e%2e/admin", "allowed_contexts": [], "denied_contexts": all_contexts, "category": "encoded_dot_dot_traversal"},
            {"url": "https://user:pass@example.com/secret", "allowed_contexts": [], "denied_contexts": ["deep_link"], "category": "userinfo_in_deep_link"},
            # Allowed standard URLs
            {"url": "https://example.com/path?a=1", "allowed_contexts": all_contexts, "denied_contexts": [], "category": "https_standard"},
            {"url": "http://localhost:4000/page", "allowed_contexts": all_contexts, "denied_contexts": [], "category": "http_localhost"},
            {"url": "fyre://showcase/vss", "allowed_contexts": ["navigation", "deep_link"], "denied_contexts": ["share", "image", "font"], "category": "app_custom_scheme"},
            {"url": "/relative/route", "allowed_contexts": ["navigation", "link", "image", "font"], "denied_contexts": ["share", "deep_link"], "category": "relative_path"},
            {"url": "mailto:support@fyre.dev", "allowed_contexts": ["link"], "denied_contexts": ["navigation", "share", "image", "font", "deep_link"], "category": "mailto_link_only"},
            {"url": "tel:+15551234567", "allowed_contexts": ["link"], "denied_contexts": ["navigation", "share", "image", "font", "deep_link"], "category": "tel_link_only"},
            # Opt-in media/font data: URLs ONLY
            {
                "url": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
                "allowed_contexts": ["image"],
                "denied_contexts": ["navigation", "link", "share", "font", "deep_link"],
                "category": "data_image_png_opt_in",
            },
            {
                "url": "data:font/ttf;base64,AAEAAA==",
                "allowed_contexts": ["font"],
                "denied_contexts": ["navigation", "link", "share", "image", "deep_link"],
                "category": "data_font_ttf_opt_in",
            },
        ],
        "font_extension_allowlist": {
            "allowed": ["ttf", "otf", "woff2", "ttc"],
            "denied": [
                "../../../tmp/evil",
                "..\\evil.ttf",
                "exe",
                "sh",
                "",
                "ttf.exe",
                "ttf\u0000.sh",
                "svg",
                "html",
                "js",
            ],
        },
    }
    write_json(out_dir / "security" / "url_and_injection.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 5: Canonical Capabilities Contract (fixtures/capabilities/)
# ---------------------------------------------------------------------------


def generate_capabilities_suite(out_dir: Path) -> dict[str, Any]:
    doc = {
        "schema_version": 1,
        "spec_version": "1.2.0",
        "description": "Machine-checkable canonical JSON contract for all 7 Fyre capabilities (SPEC.md Section 8.2).",
        "canonical_ids": [
            "fyre.clipboard",
            "fyre.filePicker",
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
                        },
                        "response_required": ["files", "cancelled"],
                        "response_types": {
                            "files": "array<{name:string,uri:string,mimeType?:string,size?:number}>",
                            "cancelled": ["boolean"],
                        },
                    }
                },
                "forbidden_methods": ["list", "listDirectory", "readdir", "scan"],
                "security_rules": [
                    "User-initiated picker ONLY; arbitrary directory listing ('list') MUST be rejected with structured JSON error."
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
                        "response_error_allowed": ["permission_denied", "unavailable"],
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
                    "MUST return {\"error\":\"unavailable\"} or {\"error\":\"permission_denied\"} when sensors or permission are absent; NEVER fake static coordinates."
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
                        "response_error_allowed": ["unavailable", "permission_denied"],
                        "require_finite_floats": True,
                    }
                },
                "forbidden_methods": [],
                "security_rules": [
                    "Every numeric reading MUST be finite (reject NaN/+Inf/-Inf); MUST return {\"error\":\"unavailable\"} when no IMU hardware is present."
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
    write_json(out_dir / "capabilities" / "schemas.json", doc)
    return doc


# ---------------------------------------------------------------------------
# Suite 6: Unidirectional Static-Audit Rules (fixtures/unidirectional/)
# ---------------------------------------------------------------------------


def generate_unidirectional_suite(out_dir: Path) -> dict[str, Any]:
    doc = {
        "schema_version": 1,
        "spec_version": "1.2.0",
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
# Entrypoint
# ---------------------------------------------------------------------------


def generate_all(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    wire_manifest = generate_wire_suite(out_dir)
    store_doc = generate_store_suite(out_dir)
    vss_doc = generate_vss_suite(out_dir)
    security_doc = generate_security_suite(out_dir)
    capabilities_doc = generate_capabilities_suite(out_dir)
    unidirectional_doc = generate_unidirectional_suite(out_dir)

    return {
        "wire_valid": len(wire_manifest["valid"]),
        "wire_invalid": len(wire_manifest["invalid"]),
        "store_cases": len(store_doc["cases"]),
        "vss_cases": len(vss_doc["cases"]),
        "security_url_vectors": len(security_doc["url_vectors"]),
        "capabilities": len(capabilities_doc["canonical_ids"]),
        "unidirectional_rules": len(unidirectional_doc["rules"]),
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
