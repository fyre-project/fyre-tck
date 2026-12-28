#!/usr/bin/env python3
"""Fyre Technology Compatibility Kit (fyre-tck) runner CLI.

Zero external dependencies (Python 3 stdlib only).

Usage:
  scripts/run-tck.py --self-test [--json]
  scripts/run-tck.py --client fyre-swiftui [--json]
  scripts/run-tck.py --all [--json]
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

WIRE_MAGIC = 0x46595202  # LE bytes: 02 52 59 46
MAX_TREE_NODES = 500_000
MAX_COMMIT_OPS = 100_000
MAX_LIST_ITEMS = 500_000
MAX_STRING_BYTES = 32 * 1024 * 1024
MAX_FRAME_BYTES = 64 * 1024 * 1024
MIN_SUBTREE_NODE_WIRE_BYTES = 32
MIN_LIFECYCLE_TEMPLATE_WIRE_BYTES = 34


# ---------------------------------------------------------------------------
# Independent Strict FYRE_WIRE_V2 Decoder (matches crane-mock/src/wire.zig)
# ---------------------------------------------------------------------------


class WireDecodeError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class StrictWireDecoder:
    """Strict, iterative FYRE_WIRE_V2 decoder enforcing pre-alloc bounds & UTF-8."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.nodes_used = 0
        self.ops_used = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def check_frame_budget(self) -> None:
        if len(self.data) > MAX_FRAME_BYTES:
            raise WireDecodeError("LimitExceeded", "Frame exceeds MAX_FRAME_BYTES")

    def check_list_prealloc(self, count: int, max_items: int, min_item_bytes: int) -> None:
        if count > max_items:
            raise WireDecodeError("LimitExceeded", f"List count {count} exceeds max {max_items}")
        if min_item_bytes > 0 and count * min_item_bytes > self.remaining():
            raise WireDecodeError(
                "UnexpectedEof",
                f"Declared {count} items require at least {count * min_item_bytes} bytes, only {self.remaining()} left",
            )

    def read_u8(self) -> int:
        if self.remaining() < 1:
            raise WireDecodeError("UnexpectedEof", "EOF reading u8")
        v = self.data[self.pos]
        self.pos += 1
        return v

    def read_bool(self) -> bool:
        return self.read_u8() != 0

    def read_u16(self) -> int:
        if self.remaining() < 2:
            raise WireDecodeError("UnexpectedEof", "EOF reading u16")
        (v,) = struct.unpack_from("<H", self.data, self.pos)
        self.pos += 2
        return v

    def read_u32(self) -> int:
        if self.remaining() < 4:
            raise WireDecodeError("UnexpectedEof", "EOF reading u32")
        (v,) = struct.unpack_from("<I", self.data, self.pos)
        self.pos += 4
        return v

    def read_i32(self) -> int:
        if self.remaining() < 4:
            raise WireDecodeError("UnexpectedEof", "EOF reading i32")
        (v,) = struct.unpack_from("<i", self.data, self.pos)
        self.pos += 4
        return v

    def read_u64(self) -> int:
        if self.remaining() < 8:
            raise WireDecodeError("UnexpectedEof", "EOF reading u64")
        (v,) = struct.unpack_from("<Q", self.data, self.pos)
        self.pos += 8
        return v

    def read_f64(self) -> float:
        if self.remaining() < 8:
            raise WireDecodeError("UnexpectedEof", "EOF reading f64")
        (v,) = struct.unpack_from("<d", self.data, self.pos)
        self.pos += 8
        return v

    def read_bytes(self) -> bytes:
        length = self.read_u32()
        if length > MAX_STRING_BYTES:
            raise WireDecodeError("LimitExceeded", f"Byte slice length {length} exceeds MAX_STRING_BYTES")
        if length > self.remaining():
            raise WireDecodeError("UnexpectedEof", f"Need {length} bytes, only {self.remaining()} remain")
        out = self.data[self.pos : self.pos + length]
        self.pos += length
        return out

    def read_enum(self, name: str, highest: int) -> int:
        value = self.read_u8()
        if value > highest:
            raise WireDecodeError("InvalidTag", f"Invalid {name} {value}")
        return value

    def read_opt_bytes(self) -> bytes | None:
        present = self.read_u8()
        if present == 0:
            return None
        return self.read_bytes()

    def read_str(self) -> str:
        raw = self.read_bytes()
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise WireDecodeError("InvalidUtf8", f"Invalid UTF-8 in str field: {exc}") from exc

    def read_opt_str(self) -> str | None:
        present = self.read_u8()
        if present == 0:
            return None
        return self.read_str()

    def read_opt_u64(self) -> int | None:
        present = self.read_u8()
        if present == 0:
            return None
        return self.read_u64()

    def read_opt_i32(self) -> int | None:
        present = self.read_u8()
        if present == 0:
            return None
        return self.read_i32()

    def read_opt_f64(self) -> float | None:
        present = self.read_u8()
        if present == 0:
            return None
        return self.read_f64()

    def read_str_list(self) -> list[str]:
        count = self.read_u32()
        self.check_list_prealloc(count, MAX_LIST_ITEMS, 4)
        return [self.read_str() for _ in range(count)]

    def read_opt_str_list(self) -> list[str] | None:
        present = self.read_u8()
        if present == 0:
            return None
        return self.read_str_list()

    def read_kv_list(self) -> list[dict[str, str]]:
        count = self.read_u32()
        self.check_list_prealloc(count, MAX_LIST_ITEMS, 8)
        return [{"key": self.read_str(), "value": self.read_str()} for _ in range(count)]

    def read_control_state(self) -> dict[str, Any]:
        tag = self.read_u8()
        if tag == 0:
            return {"kind": "none"}
        if tag == 1:
            return {
                "kind": "text",
                "value": self.read_str(),
                "selection_start": self.read_opt_i32(),
                "selection_end": self.read_opt_i32(),
            }
        if tag == 2:
            return {"kind": "checked", "value": self.read_bool()}
        if tag == 3:
            return {"kind": "selection", "values": self.read_str_list()}
        if tag == 4:
            return {
                "kind": "numeric",
                "value": self.read_f64(),
                "min": self.read_opt_f64(),
                "max": self.read_opt_f64(),
                "step": self.read_opt_f64(),
            }
        if tag == 5:
            return {"kind": "date", "value": self.read_str()}
        if tag == 6:
            return {"kind": "multi_date", "values": self.read_str_list()}
        if tag == 7:
            return {"kind": "color", "value": self.read_str()}
        if tag == 8:
            return {"kind": "files", "values": self.read_str_list()}
        if tag == 9:
            return {"kind": "json", "value": self.read_str()}
        raise WireDecodeError("InvalidTag", f"Invalid ControlState tag {tag}")

    def read_subtree_node(self) -> dict[str, Any]:
        """Iterative pre-order decoder (zero recursion; safe at 2,000+ depth)."""
        self.check_frame_budget()
        stack: list[tuple[dict[str, Any], int]] = []
        pending_children = 0

        while True:
            if stack and pending_children > 0:
                pending_children -= 1
            if self.nodes_used >= MAX_TREE_NODES:
                raise WireDecodeError("LimitExceeded", "Exceeded MAX_TREE_NODES")
            self.nodes_used += 1

            node_id = self.read_u64()
            kind = self.read_u8()
            if kind > 6:
                raise WireDecodeError("InvalidTag", f"Invalid NodeKind {kind}")

            node: dict[str, Any] = {
                "id": node_id,
                "kind": kind,
                "tag_name": self.read_str(),
                "text_value": self.read_str(),
                "attributes": self.read_kv_list(),
                "control_state": self.read_control_state(),
                "interaction_states": self.read_u32(),
                "resolved_style_statements": self.read_opt_str_list(),
                "prepared_modifiers": self.read_u8(),
                "children": [],
            }

            child_count = self.read_u32()
            if child_count > 0:
                next_pending = pending_children + child_count
                remaining_nodes = MAX_TREE_NODES - self.nodes_used
                self.check_list_prealloc(next_pending, remaining_nodes, MIN_SUBTREE_NODE_WIRE_BYTES)
                pending_children = next_pending
                stack.append((node, child_count))
                continue

            completed = node
            while stack:
                parent, expected = stack[-1]
                parent["children"].append(completed)
                if len(parent["children"]) < expected:
                    break
                stack.pop()
                completed = parent
            else:
                return completed

    def read_lifecycle_templates(self) -> list[dict[str, Any]]:
        count = self.read_u32()
        self.check_list_prealloc(count, MAX_LIST_ITEMS, MIN_LIFECYCLE_TEMPLATE_WIRE_BYTES)
        return [
            {
                "kind": self.read_enum("LifecycleKind", 3),
                "presentation": self.read_enum("LifecyclePresentation", 2),
                "root": self.read_subtree_node(),
            }
            for _ in range(count)
        ]

    def read_render_op(self) -> dict[str, Any]:
        tag = self.read_u8()
        if tag == 0:
            return {
                "op": "reset_document",
                "tag": 0,
                "url": self.read_str(),
                "title": self.read_opt_str(),
                "is_from_cache": self.read_bool(),
                "clears_saved_templates": self.read_bool(),
                "templates": self.read_lifecycle_templates(),
                "root": self.read_subtree_node(),
            }
        if tag == 1:
            return {
                "op": "insert_subtree",
                "tag": 1,
                "parent_id": self.read_u64(),
                "previous_sibling_id": self.read_opt_u64(),
                "node": self.read_subtree_node(),
            }
        if tag == 2:
            return {"op": "remove_node", "tag": 2, "node_id": self.read_u64()}
        if tag == 3:
            return {
                "op": "set_attribute",
                "tag": 3,
                "node_id": self.read_u64(),
                "name": self.read_str(),
                "value": self.read_str(),
            }
        if tag == 4:
            return {
                "op": "remove_attribute",
                "tag": 4,
                "node_id": self.read_u64(),
                "name": self.read_str(),
            }
        if tag == 5:
            return {
                "op": "set_text",
                "tag": 5,
                "node_id": self.read_u64(),
                "text": self.read_str(),
            }
        if tag == 6:
            return {
                "op": "set_control_state",
                "tag": 6,
                "node_id": self.read_u64(),
                "state": self.read_control_state(),
                "acknowledged_edit_revision": self.read_u64(),
            }
        if tag == 7:
            return {"op": "set_focus", "tag": 7, "node_id": self.read_opt_u64()}
        if tag == 8:
            return {
                "op": "set_interaction_states",
                "tag": 8,
                "node_id": self.read_u64(),
                "states": self.read_u32(),
            }
        if tag == 9:
            return {
                "op": "scroll_to",
                "tag": 9,
                "node_id": self.read_u64(),
                "x": self.read_f64(),
                "y": self.read_f64(),
                "animated": self.read_bool(),
            }
        if tag == 10:
            node_id = self.read_u64()
            anchor = self.read_enum("ScrollAnchor", 5)
            return {
                "op": "scroll_into_view",
                "tag": 10,
                "node_id": node_id,
                "anchor": anchor,
                "animated": self.read_bool(),
            }
        if tag == 11:
            return {
                "op": "set_resolved_styles",
                "tag": 11,
                "node_id": self.read_u64(),
                "statements": self.read_opt_str_list(),
            }
        if tag == 12:
            node_id = self.read_u64()
            count = self.read_u32()
            self.check_list_prealloc(count, MAX_LIST_ITEMS, 4)
            indices = [self.read_u32() for _ in range(count)]
            return {"op": "set_interned_styles", "tag": 12, "node_id": node_id, "indices": indices}
        if tag == 13:
            return {
                "op": "set_prepared_modifiers",
                "tag": 13,
                "node_id": self.read_u64(),
                "prepared_modifiers": self.read_u8(),
            }
        raise WireDecodeError("InvalidTag", f"Invalid RenderOp tag {tag}")

    def read_render_commit(self) -> dict[str, Any]:
        self.check_frame_budget()
        magic = self.read_u32()
        if magic != WIRE_MAGIC:
            raise WireDecodeError("InvalidMagic", f"Expected 0x{WIRE_MAGIC:08X}, got 0x{magic:08X}")
        tab_id = self.read_u64()
        sequence = self.read_u64()
        timestamp_ns = self.read_u64()
        animation = self.read_opt_str()
        style_table = self.read_str_list()
        op_count = self.read_u32()
        if op_count > MAX_COMMIT_OPS or self.ops_used > MAX_COMMIT_OPS - op_count:
            raise WireDecodeError("LimitExceeded", f"op_count {op_count} exceeds MAX_COMMIT_OPS")
        self.ops_used += op_count
        self.check_list_prealloc(op_count, MAX_COMMIT_OPS, 2)
        ops = [self.read_render_op() for _ in range(op_count)]
        return {
            "tab_id": tab_id,
            "sequence": sequence,
            "timestamp_ns": timestamp_ns,
            "animation": animation,
            "style_table": style_table,
            "ops": ops,
        }

    def read_input_event(self) -> dict[str, Any]:
        tag = self.read_u8()
        if tag == 0:
            ev: dict[str, Any] = {"tag": 0, "kind": "activate", "node_id": self.read_u64()}
        elif tag == 1:
            node_id = self.read_u64()
            state = self.read_control_state()
            edit_rev = self.read_u64()
            is_final = self.read_bool()
            is_from_user = self.read_bool()
            ev = {
                "tag": 1,
                "kind": "edit_control",
                "node_id": node_id,
                "state": state,
                "edit_revision": edit_rev,
                "is_final": is_final,
                "is_from_user": is_from_user,
            }
        elif tag == 2:
            ev = {
                "tag": 2,
                "kind": "key",
                "node_id": self.read_opt_u64(),
                "key": self.read_str(),
                "code": self.read_str(),
                "is_down": self.read_bool(),
                "modifiers": self.read_u32(),
            }
        elif tag == 3:
            node_id = self.read_u64()
            phase = self.read_enum("IMEPhase", 3)
            ev = {"tag": 3, "kind": "ime", "node_id": node_id, "phase": phase, "text": self.read_str()}
        elif tag == 4:
            ev = {"tag": 4, "kind": "focus", "node_id": self.read_opt_u64()}
        elif tag == 5:
            ev = {"tag": 5, "kind": "hover", "node_id": self.read_u64(), "is_hovering": self.read_bool()}
        elif tag == 6:
            ev = {
                "tag": 6,
                "kind": "custom_event",
                "node_id": self.read_u64(),
                "name": self.read_str(),
                "detail_json": self.read_opt_str(),
                "is_from_user": self.read_bool(),
            }
        elif tag == 7:
            ev = {"tag": 7, "kind": "set_validity", "node_id": self.read_u64(), "message": self.read_opt_str()}
        else:
            raise WireDecodeError("InvalidTag", f"Forbidden or unknown InputEvent tag {tag}")
        return ev

    def read_navigation_event(self) -> dict[str, Any]:
        return {
            "tab_id": self.read_u64(),
            "kind": self.read_enum("NavigationKind", 3),
            "url": self.read_str(),
            "title": self.read_opt_str(),
            "entry_index": self.read_i32(),
            "entry_key": self.read_str(),
            "presentation_hint": self.read_enum("PresentationHint", 5),
            "is_restored": self.read_bool(),
            "source_node_id": self.read_opt_u64(),
        }

    def read_dialog_request(self) -> dict[str, Any]:
        return {
            "id": self.read_u64(),
            "tab_id": self.read_u64(),
            "kind": self.read_enum("DialogKind", 4),
            "origin": self.read_str(),
            "message": self.read_str(),
            "default_text": self.read_str(),
        }

    def read_console_message(self) -> dict[str, Any]:
        return {"tab_id": self.read_u64(), "level": self.read_enum("ConsoleLevel", 4), "message": self.read_str()}

    def read_navigation_failure(self) -> dict[str, Any]:
        return {
            "tab_id": self.read_u64(),
            "url": self.read_str(),
            "message": self.read_str(),
            "status_code": self.read_opt_i32(),
            "is_offline": self.read_bool(),
        }

    def read_navigation_started(self) -> dict[str, Any]:
        return {
            "tab_id": self.read_u64(),
            "url": self.read_str(),
            "entry_key": self.read_opt_str(),
            "presentation_hint": self.read_enum("PresentationHint", 5),
            "source_node_id": self.read_opt_u64(),
        }

    def read_navigation_aborted(self) -> dict[str, Any]:
        return {"tab_id": self.read_u64(), "reason": self.read_enum("AbortReason", 5)}

    def read_connection_state(self) -> dict[str, Any]:
        tag = self.read_enum("ConnectionState", 4)
        if tag == 3:
            return {"tag": tag, "kind": "disconnected", "reason": self.read_opt_str()}
        if tag == 4:
            return {"tag": tag, "kind": "error", "failure": self.read_navigation_failure()}
        return {"tag": tag, "kind": ("launch", "connecting", "connected")[tag]}

    def read_font_face_payload(self) -> dict[str, Any]:
        tab_id = self.read_u64()
        node_id = self.read_u64()
        family = self.read_str()
        weight = self.read_u16()
        style = self.read_enum("FontStyle", 2)
        display = self.read_enum("FontDisplay", 4)
        src_url = self.read_opt_str()
        font_bytes = self.read_opt_bytes()
        return {
            "tab_id": tab_id,
            "node_id": node_id,
            "family": family,
            "weight": weight,
            "style": style,
            "display": display,
            "src_url": src_url,
            "font_bytes_hex": None if font_bytes is None else font_bytes.hex(),
        }

    def read_open_url(self) -> dict[str, Any]:
        return {
            "tab_id": self.read_u64(),
            "url": self.read_str(),
            "target": self.read_enum("OpenURLTarget", 1),
            "has_user_activation": self.read_bool(),
            "window_name": self.read_opt_str(),
            "window_features": self.read_str(),
        }

    def read_call(self) -> dict[str, Any]:
        return {
            "id": self.read_u64(),
            "tab_id": self.read_u64(),
            "node_id": self.read_u64(),
            "origin": self.read_str(),
            "url": self.read_str(),
            "has_user_activation": self.read_bool(),
            "target": self.read_str(),
            "method": self.read_str(),
            "argument_json": self.read_str(),
        }

    def read_measure(self) -> dict[str, Any]:
        return {"tab_id": self.read_u64(), "mode": self.read_enum("MeasureMode", 2)}

    def read_hover(self) -> dict[str, Any]:
        return {"tab_id": self.read_u64(), "is_wanted": self.read_bool()}

    def read_request_cancelled(self) -> dict[str, Any]:
        return {"tab_id": self.read_u64(), "kind": self.read_enum("RequestKind", 1), "id": self.read_u64()}

    def read_invalid_controls(self) -> dict[str, Any]:
        tab_id = self.read_u64()
        count = self.read_u32()
        self.check_list_prealloc(count, MAX_LIST_ITEMS, 12)
        return {
            "tab_id": tab_id,
            "controls": [{"node_id": self.read_u64(), "message": self.read_str()} for _ in range(count)],
        }

    def read_before_unload(self) -> dict[str, Any]:
        return {"tab_id": self.read_u64(), "entry_index": self.read_i32()}

    def read_tab_destroyed(self) -> dict[str, Any]:
        return {"tab_id": self.read_u64()}

    def read_activated(self) -> dict[str, Any]:
        return {"tab_id": self.read_u64(), "node_id": self.read_u64()}

    def read_refreshed(self) -> dict[str, Any]:
        return {"tab_id": self.read_u64(), "node_id": self.read_u64(), "has_waited": self.read_bool()}

    def read_file_offer(self) -> dict[str, Any]:
        return {
            "id": self.read_u64(),
            "tab_id": self.read_u64(),
            "url": self.read_str(),
            "name": self.read_str(),
            "type": self.read_str(),
            "size": self.read_opt_u64(),
            "is_attachment": self.read_bool(),
            "has_user_activation": self.read_bool(),
        }

    def read_file_progress(self) -> dict[str, Any]:
        return {
            "id": self.read_u64(),
            "tab_id": self.read_u64(),
            "received": self.read_u64(),
            "state": self.read_enum("FileState", 3),
        }

    def read_file_response(self) -> dict[str, Any]:
        return {"path": self.read_opt_str()}

    def read_devtools_options(self) -> dict[str, Any]:
        return {
            "enabled": self.read_bool(),
            "host": self.read_str(),
            "port": self.read_u16(),
            "enable_mcp": self.read_bool(),
            "mcp_port": self.read_u16(),
        }

    def read_devtools_info(self) -> dict[str, Any]:
        return {
            "active": self.read_bool(),
            "inspector_url": self.read_str(),
            "frontend_url": self.read_str(),
            "mcp_url": self.read_str(),
            "bearer_token": self.read_str(),
            "port": self.read_u16(),
        }

    def read_web_frame(self) -> dict[str, Any]:
        return {"url": self.read_str(), "policy": self.read_str(), "referrer_policy": self.read_str()}

    def read_resource_request(self) -> dict[str, Any]:
        request = {
            "id": self.read_u64(),
            "node_id": self.read_u64(),
            "kind": self.read_enum("ResourceKind", 4),
            "url": self.read_str(),
            "accept": self.read_str(),
            "max_bytes": self.read_opt_u64(),
            "known_version": self.read_opt_str(),
        }
        has_range = self.read_bool()
        return {**request, "range": {"offset": self.read_u64(), "length": self.read_opt_u64()} if has_range else None}

    def read_resource_event(self) -> dict[str, Any]:
        event = {"id": self.read_u64(), "tab_id": self.read_u64(), "part": self.read_enum("ResourcePart", 3)}
        if event["part"] == 0:
            return event | {
                "url": self.read_str(),
                "status": self.read_u16(),
                "type": self.read_str(),
                "size": self.read_opt_u64(),
                "offset": self.read_u64(),
                "version": self.read_opt_str(),
                "can_be_kept": self.read_bool(),
            }
        if event["part"] == 1:
            return event | {"bytes_hex": self.read_bytes().hex()}
        return event if event["part"] == 2 else event | {"reason": self.read_enum("ResourceFailure", 3)}

    def read_dismiss(self) -> dict[str, Any]:
        return {"tab_id": self.read_u64(), "node_id": self.read_u64(), "return_value": self.read_opt_str()}

    def read_client_profile(self) -> dict[str, Any]:
        return {"dialect": self.read_str(), "media_type": self.read_str(), "params": self.read_kv_list()}

    def read_dialect_capabilities(self) -> dict[str, Any]:
        return {
            "dialect": self.read_str(),
            "elements": self.read_str_list(),
            "modifiers": self.read_str_list(),
            "has_signature_probe": self.read_bool(),
        }

    def read_css_env(self) -> dict[str, float]:
        return {
            "safe_area_top": self.read_f64(),
            "safe_area_right": self.read_f64(),
            "safe_area_bottom": self.read_f64(),
            "safe_area_left": self.read_f64(),
            "keyboard_height": self.read_f64(),
        }

    def read_reachability_state(self) -> dict[str, Any]:
        return {
            "is_connected": self.read_bool(),
            "is_expensive": self.read_bool(),
            "is_constrained": self.read_bool(),
            "interface_kind": self.read_str(),
        }

    def read_dialog_response(self) -> dict[str, Any]:
        return {"accepted": self.read_bool(), "text": self.read_opt_str()}

    def read_call_response(self) -> dict[str, Any]:
        tag = self.read_enum("CallResponse", 2)
        if tag == 0:
            return {"tag": tag, "kind": "value", "json": self.read_str()}
        if tag == 1:
            return {"tag": tag, "kind": "error", "name": self.read_str(), "message": self.read_str()}
        return {"tag": tag, "kind": "bytes", "data_hex": self.read_bytes().hex()}

    def read_element_definition_spec(self) -> dict[str, Any]:
        tag_name = self.read_str()
        observed = self.read_str_list()
        form_role = self.read_enum("FormRole", 3)
        form_role_attributes = self.read_str_list()
        schema = self.read_u8()
        if schema > 9:
            raise WireDecodeError("InvalidTag", f"Invalid ControlStateSchema {schema}")
        value_alias = self.read_str()
        value_attributes = self.read_str_list()
        presence_attributes = self.read_str_list()
        default_value = self.read_opt_str()
        value_is_secret = self.read_bool()
        sends_each_member = self.read_bool()
        min_attributes = self.read_str_list()
        max_attributes = self.read_str_list()
        step_attributes = self.read_str_list()
        default_min = self.read_opt_str()
        default_max = self.read_opt_str()
        state_count = self.read_u32()
        self.check_list_prealloc(state_count, MAX_LIST_ITEMS, 6)
        state_attributes = [
            {"state": self.read_enum("ElementState", 11), "name": self.read_str(), "value": self.read_opt_str()}
            for _ in range(state_count)
        ]
        link_attributes = self.read_str_list()
        link_opens = self.read_enum("LinkOpens", 2)
        selection_start_attribute = self.read_str()
        selection_end_attribute = self.read_str()
        role = self.read_str()
        slots = self.read_str_list()
        ctx_mods = self.read_bool()
        js_props = self.read_str_list()
        js_methods = self.read_str_list()
        events = self.read_str_list()
        return {
            "tag_name": tag_name,
            "observed_attributes": observed,
            "form_role": form_role,
            "form_role_attributes": form_role_attributes,
            "control_state_schema": schema,
            "value_alias": value_alias,
            "value_attributes": value_attributes,
            "presence_attributes": presence_attributes,
            "default_value": default_value,
            "value_is_secret": value_is_secret,
            "sends_each_member": sends_each_member,
            "min_attributes": min_attributes,
            "max_attributes": max_attributes,
            "step_attributes": step_attributes,
            "default_min": default_min,
            "default_max": default_max,
            "state_attributes": state_attributes,
            "link_attributes": link_attributes,
            "link_opens": link_opens,
            "selection_start_attribute": selection_start_attribute,
            "selection_end_attribute": selection_end_attribute,
            "default_aria_role": role,
            "template_slots": slots,
            "context_specific_modifiers": ctx_mods,
            "js_properties": js_props,
            "js_methods": js_methods,
            "dispatched_events": events,
        }

    def read_dialect_manifest(self) -> dict[str, Any]:
        self.check_frame_budget()
        magic = self.read_u32()
        if magic != WIRE_MAGIC:
            raise WireDecodeError("InvalidMagic", f"Expected 0x{WIRE_MAGIC:08X}, got 0x{magic:08X}")
        dialect = self.read_str()
        content_type = self.read_str()
        vss_media_type = self.read_str()
        elem_count = self.read_u32()
        self.check_list_prealloc(elem_count, MAX_LIST_ITEMS, 76)
        elements = [self.read_element_definition_spec() for _ in range(elem_count)]
        modifiers = self.read_str_list()
        attribute_references = self.read_str_list()
        prepared_modifiers = self.read_str_list()
        file_modifiers = self.read_str_list()
        native_functions = self.read_str_list()
        capability_ids = self.read_str_list()
        validation_messages = self.read_kv_list()
        return {
            "dialect": dialect,
            "content_type": content_type,
            "vss_media_type": vss_media_type,
            "elements": elements,
            "modifiers": modifiers,
            "attribute_references": attribute_references,
            "prepared_modifiers": prepared_modifiers,
            "file_modifiers": file_modifiers,
            "native_functions": native_functions,
            "capability_ids": capability_ids,
            "validation_messages": validation_messages,
        }


RECORD_READERS = {
    "SubtreeNode": StrictWireDecoder.read_subtree_node,
    "ControlState": StrictWireDecoder.read_control_state,
    "RenderCommit": StrictWireDecoder.read_render_commit,
    "InputEvent": StrictWireDecoder.read_input_event,
    "NavigationEvent": StrictWireDecoder.read_navigation_event,
    "DialogRequest": StrictWireDecoder.read_dialog_request,
    "ConsoleMessage": StrictWireDecoder.read_console_message,
    "NavigationFailure": StrictWireDecoder.read_navigation_failure,
    "NavigationStarted": StrictWireDecoder.read_navigation_started,
    "NavigationAborted": StrictWireDecoder.read_navigation_aborted,
    "ConnectionState": StrictWireDecoder.read_connection_state,
    "FontFacePayload": StrictWireDecoder.read_font_face_payload,
    "OpenURL": StrictWireDecoder.read_open_url,
    "Call": StrictWireDecoder.read_call,
    "Measure": StrictWireDecoder.read_measure,
    "RequestCancelled": StrictWireDecoder.read_request_cancelled,
    "Hover": StrictWireDecoder.read_hover,
    "InvalidControls": StrictWireDecoder.read_invalid_controls,
    "Dismiss": StrictWireDecoder.read_dismiss,
    "BeforeUnload": StrictWireDecoder.read_before_unload,
    "TabDestroyed": StrictWireDecoder.read_tab_destroyed,
    "Activated": StrictWireDecoder.read_activated,
    "Refreshed": StrictWireDecoder.read_refreshed,
    "FileOffer": StrictWireDecoder.read_file_offer,
    "FileProgress": StrictWireDecoder.read_file_progress,
    "ResourceEvent": StrictWireDecoder.read_resource_event,
    "ResourceRequest": StrictWireDecoder.read_resource_request,
    "WebFrame": StrictWireDecoder.read_web_frame,
    "ClientProfile": StrictWireDecoder.read_client_profile,
    "DialectCapabilities": StrictWireDecoder.read_dialect_capabilities,
    "CSSEnv": StrictWireDecoder.read_css_env,
    "ReachabilityState": StrictWireDecoder.read_reachability_state,
    "DialogResponse": StrictWireDecoder.read_dialog_response,
    "CallResponse": StrictWireDecoder.read_call_response,
    "FileResponse": StrictWireDecoder.read_file_response,
    "DevToolsOptions": StrictWireDecoder.read_devtools_options,
    "DevToolsInfo": StrictWireDecoder.read_devtools_info,
    "DialectManifest": StrictWireDecoder.read_dialect_manifest,
}


def decode_record(kind: str, raw: bytes) -> dict[str, Any]:
    decoder = StrictWireDecoder(raw)
    record = RECORD_READERS[kind](decoder)
    if decoder.remaining() != 0:
        raise WireDecodeError("TrailingBytes", f"{decoder.remaining()} trailing bytes after {kind}")
    return record


def split_bundle(raw: bytes) -> list[bytes]:
    decoder = StrictWireDecoder(raw)
    frames = [decoder.read_bytes() for _ in range(decoder.read_u32())]
    if decoder.remaining() != 0:
        raise WireDecodeError("TrailingBytes", f"{decoder.remaining()} trailing bytes after the bundle")
    return frames


# ---------------------------------------------------------------------------
# Self-Test Logic
# ---------------------------------------------------------------------------


def collect_tree_hashes(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            hashes[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


def find_differences(decoded: Any, expected: Any, where: str) -> list[str]:
    """Compare every decoded field with the JSON file, which may hold extra notes."""
    if isinstance(decoded, dict):
        return [
            difference
            for key, value in decoded.items()
            for difference in find_differences(value, expected.get(key, "(missing)"), f"{where}.{key}")
        ]
    if isinstance(decoded, list) and isinstance(expected, list) and len(decoded) == len(expected):
        return [
            difference
            for index, value in enumerate(decoded)
            for difference in find_differences(value, expected[index], f"{where}[{index}]")
        ]
    return [] if decoded == expected else [f"{where}: decoded {decoded!r}, expected {expected!r}"]


def verify_wire_fixtures_python(fixtures_dir: Path) -> tuple[bool, list[str]]:
    errors: list[str] = []
    wire_dir = fixtures_dir / "wire"
    manifest = json.loads((wire_dir / "manifest.json").read_text(encoding="utf-8"))

    for entry in manifest["valid"]:
        name, kind = entry["name"], entry["record_kind"]
        raw = (wire_dir / entry["bin"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            errors.append(f"{entry['bin']}: sha256 mismatch")
            continue
        expected = json.loads((wire_dir / entry["json"]).read_text(encoding="utf-8"))
        try:
            if kind.endswith("Bundle"):
                records = [decode_record(kind.removesuffix("Bundle"), frame) for frame in split_bundle(raw)]
                errors += find_differences(records, expected["records"], name)
            elif name == "deep_tree_2000":
                node = decode_record(kind, raw)["ops"][0]["root"]
                steps = 0
                while node["children"]:
                    node = node["children"][0]
                    steps += 1
                if steps != expected["depth"] or node["id"] != expected["leaf_id"] or node["text_value"] != expected["leaf_text"]:
                    errors.append(f"deep_tree_2000: depth/leaf mismatch (steps={steps}, leaf_id={node['id']})")
            else:
                errors += find_differences(decode_record(kind, raw), expected, name)
        except WireDecodeError as exc:
            errors.append(f"{name}: unexpected decode error {exc}")

    for entry in manifest["invalid"]:
        raw = (wire_dir / entry["bin"]).read_bytes()
        expected_errs = set(entry["expected_errors"])
        try:
            decode_record(entry["record_kind"], raw)
            errors.append(f"{entry['name']}: expected rejection {sorted(expected_errs)}, but decoded successfully!")
        except WireDecodeError as exc:
            if exc.code not in expected_errs:
                errors.append(f"{entry['name']}: got {exc.code}, expected one of {sorted(expected_errs)}")

    return (len(errors) == 0, errors)


# Record kinds whose functions in crane-mock/src/wire.zig have another name, or None if there are none.
ZIG_RECORD_NAMES = {"ReachabilityState": "Reachability", "ConsoleMessage": None}

ZIG_WIRE_VERIFY_TEMPLATE = r"""
const std = @import("std");
const wire = @import("wire.zig");

const Valid = struct { file: []const u8, record: []const u8, is_bundle: bool };
const Invalid = struct { file: []const u8, record: []const u8, errors: []const []const u8 };

const valid = [_]Valid{
%VALID%
};
const invalid = [_]Invalid{
%INVALID%
};

fn Record(comptime name: []const u8) type {
    const Result = @typeInfo(@TypeOf(@field(wire.Decoder, "read" ++ name))).@"fn".return_type.?;
    return @typeInfo(Result).error_union.payload;
}

fn read(comptime name: []const u8, dec: *wire.Decoder) wire.WireError!Record(name) {
    const function = @field(wire.Decoder, "read" ++ name);
    if (@typeInfo(@TypeOf(function)).@"fn".params.len == 1) return function(dec);
    return function(dec, std.testing.allocator);
}

fn deinit(comptime name: []const u8, record: *Record(name)) void {
    if (@hasDecl(Record(name), "deinit")) record.deinit(std.testing.allocator);
}

fn expectRoundTrip(comptime name: []const u8, bytes: []const u8) !void {
    var dec = wire.Decoder.init(bytes);
    var record = try read(name, &dec);
    defer deinit(name, &record);
    try std.testing.expectEqual(bytes.len, dec.pos);

    var enc = wire.Encoder.init(std.testing.allocator);
    defer enc.deinit();
    const write = @field(wire.Encoder, "write" ++ name);
    const by_value = @typeInfo(@TypeOf(write)).@"fn".params[1].type.? == Record(name);
    try write(&enc, if (by_value) record else &record);
    try std.testing.expectEqualSlices(u8, bytes, enc.buf.items);
}

test "fyre-tck valid wire fixtures survive a round trip through crane-mock wire.zig" {
    inline for (valid) |fixture| {
        errdefer std.debug.print("in {s}\n", .{fixture.file});
        const bytes = @embedFile(fixture.file);
        if (fixture.is_bundle) {
            var bundle = wire.Decoder.init(bytes);
            for (0..try bundle.readU32()) |_| try expectRoundTrip(fixture.record, try bundle.readBytesBorrowed());
            try std.testing.expectEqual(bytes.len, bundle.pos);
        } else {
            try expectRoundTrip(fixture.record, bytes);
        }
    }
}

// A round trip does not notice two fields of the same type that are swapped in both directions.
test "fyre-tck fields arrive where crane-mock expects them" {
    const expectEqual = std.testing.expectEqual;
    const expectEqualStrings = std.testing.expectEqualStrings;
    {
        var dec = wire.Decoder.init(@embedFile("render_commit_lifecycle_templates.bin"));
        var commit = try read("RenderCommit", &dec);
        defer deinit("RenderCommit", &commit);
        try expectEqual(1, commit.tab_id);
        try expectEqual(5, commit.sequence);
        try expectEqualStrings("https://app.example/orders", commit.ops[0].reset_document.url);
        try expectEqualStrings("Orders", commit.ops[0].reset_document.title.?);
        try expectEqual(false, commit.ops[0].reset_document.is_from_cache);
        try expectEqual(true, commit.ops[0].reset_document.clears_saved_templates);
        try expectEqual(4, commit.ops[0].reset_document.templates.len);
    }
    {
        var dec = wire.Decoder.init(@embedFile("host_event_dialog_request.bin"));
        var dialog = try read("DialogRequest", &dec);
        defer deinit("DialogRequest", &dialog);
        try expectEqual(9, dialog.id);
        try expectEqual(1, dialog.tab_id);
        try expectEqualStrings("https://app.example", dialog.origin);
        try expectEqualStrings("What is your name?", dialog.message);
        try expectEqualStrings("Ada", dialog.default_text);
    }
    {
        var dec = wire.Decoder.init(@embedFile("font_face_binary.bin"));
        var face = try read("FontFacePayload", &dec);
        defer deinit("FontFacePayload", &face);
        try expectEqual(1, face.tab_id);
        try expectEqual(77, face.node_id);
    }
    {
        var dec = wire.Decoder.init(@embedFile("host_event_call.bin"));
        var call = try read("Call", &dec);
        defer deinit("Call", &call);
        try expectEqual(12, call.id);
        try expectEqual(1, call.tab_id);
        try expectEqual(0, call.node_id);
        try expectEqualStrings("https://app.example", call.origin);
        try expectEqualStrings("https://app.example/orders/5", call.url);
        try expectEqualStrings("fyre.clipboard", call.target);
        try expectEqualStrings("write", call.method);
    }
    {
        var bundle = wire.Decoder.init(@embedFile("devtools_infos.bin"));
        for (0..try bundle.readU32()) |i| {
            var dec = wire.Decoder.init(try bundle.readBytesBorrowed());
            var info = try read("DevToolsInfo", &dec);
            defer deinit("DevToolsInfo", &info);
            if (i != 1) continue;
            try expectEqualStrings("ws://127.0.0.1:9222/devtools/page/1", info.inspector_url);
            try expectEqualStrings("http://127.0.0.1:9222/", info.frontend_url);
            try expectEqualStrings("http://127.0.0.1:9333/mcp", info.mcp_url);
            try expectEqualStrings("0123456789abcdef" ** 4, info.bearer_token);
        }
    }
    {
        var dec = wire.Decoder.init(@embedFile("dialect_manifest_basic.bin"));
        var manifest = try read("DialectManifest", &dec);
        defer deinit("DialectManifest", &manifest);
        const text = manifest.elements[3];
        try expectEqualStrings("TextField", text.tag_name);
        try expectEqual(.required, text.state_attributes[0].state);
        try expectEqualStrings("required", text.state_attributes[0].name);
        try expectEqual(null, text.state_attributes[0].value);
        try expectEqualStrings("selectionStart", text.selection_start_attribute);
        try expectEqualStrings("selectionEnd", text.selection_end_attribute);
        try expectEqualStrings("textbox", text.default_aria_role);
        const list = manifest.elements[7];
        try expectEqual(.disabled, list.state_attributes[0].state);
        try expectEqualStrings("IsEnabled", list.state_attributes[0].name);
        try expectEqualStrings("False", list.state_attributes[0].value.?);
        const field = manifest.elements[4];
        try expectEqualStrings("SecureField", field.tag_name);
        try expectEqualStrings("text", field.value_alias);
        try expectEqual(0, field.value_attributes.len);
        try expectEqual(true, field.value_is_secret);
        try expectEqual(false, field.context_specific_modifiers);
        const slider = manifest.elements[5];
        try expectEqualStrings("Slider", slider.tag_name);
        try expectEqualStrings("min", slider.min_attributes[0]);
        try expectEqualStrings("max", slider.max_attributes[0]);
        try expectEqualStrings("step", slider.step_attributes[0]);
        try expectEqualStrings("0", slider.default_min.?);
        try expectEqualStrings("1", slider.default_max.?);
        try expectEqualStrings("slider", slider.default_aria_role);
        const toggle = manifest.elements[8];
        try expectEqualStrings("Toggle", toggle.tag_name);
        try expectEqualStrings("isOn", toggle.value_alias);
        try expectEqual(null, toggle.default_value);
        try expectEqualStrings("true", manifest.elements[9].default_value.?);
        const range = manifest.elements[10];
        try expectEqualStrings("PriceRange", range.tag_name);
        try expectEqual(.json, range.control_state_schema);
        try expectEqual(true, range.sends_each_member);
        const link = manifest.elements[1];
        try expectEqualStrings("Link", link.tag_name);
        try expectEqualStrings("destination", link.link_attributes[0]);
        try expectEqual(1, link.link_attributes.len);
        try expectEqual(.in_browser, link.link_opens);
        try expectEqualStrings("link", link.default_aria_role);
        const photos = manifest.elements[manifest.elements.len - 1];
        try expectEqualStrings("PhotosPicker", photos.tag_name);
        try expectEqual(.files, photos.control_state_schema);
        try expectEqual(0, photos.form_role_attributes.len);
        const rows = manifest.elements[manifest.elements.len - 2];
        try expectEqualStrings("List", rows.tag_name);
        try expectEqualStrings("value", rows.form_role_attributes[0]);
        try expectEqualStrings("selection", rows.form_role_attributes[1]);
        try expectEqualStrings("selection", rows.value_alias);
        try expectEqualStrings("sheet.isPresented", manifest.attribute_references[0]);
        try expectEqualStrings("scaleEffect", manifest.prepared_modifiers[0]);
        try expectEqualStrings("fileImporter", manifest.file_modifiers[0]);
        try expectEqualStrings("hapticFeedback", manifest.native_functions[0]);
        try expectEqualStrings("tooShort", manifest.validation_messages[1].key);
        for (manifest.elements) |element| {
            const role: @TypeOf(element.form_role) = if (std.mem.eql(u8, element.tag_name, "WebForm"))
                .form
            else if (std.mem.eql(u8, element.tag_name, "Button"))
                .button
            else if (element.control_state_schema != .none and !std.mem.eql(u8, element.tag_name, "Section") and
                !std.mem.eql(u8, element.tag_name, "RatingControl") and !std.mem.eql(u8, element.tag_name, "OrderList"))
                .control
            else
                .none;
            try expectEqual(role, element.form_role);
        }
    }
    {
        var dec = wire.Decoder.init(@embedFile("css_env_physical.bin"));
        const env = try read("CSSEnv", &dec);
        try expectEqual(59.0, env.safe_area_top);
        try expectEqual(0.0, env.safe_area_right);
        try expectEqual(34.0, env.safe_area_bottom);
        try expectEqual(12.5, env.safe_area_left);
        try expectEqual(336.25, env.keyboard_height);
    }
}

test "fyre-tck invalid wire fixtures rejected cleanly with zero leaks by crane-mock wire.zig" {
    inline for (invalid) |fixture| {
        errdefer std.debug.print("in {s}\n", .{fixture.file});
        var dec = wire.Decoder.init(@embedFile(fixture.file));
        if (read(fixture.record, &dec)) |decoded| {
            var record = decoded;
            deinit(fixture.record, &record);
            return error.DecodedAnInvalidFixture;
        } else |err| {
            for (fixture.errors) |expected| {
                if (std.mem.eql(u8, expected, @errorName(err))) break;
            } else return err;
        }
    }
}
"""


ZIG_ADDRESS_VERIFY_TEMPLATE = r"""
const std = @import("std");
const capi = @import("capi.zig");
const wire = @import("wire.zig");

const Address = struct { id: []const u8, base: []const u8, address: []const u8, resolved: ?[]const u8 };
const addresses = [_]Address{
%ADDRESSES%
};

test "fyre-tck addresses lead where crane_resolve_url says" {
    for (addresses) |case| {
        errdefer std.debug.print("in {s}\n", .{case.id});
        var out: capi.COwnedBytes = .{};
        const status = capi.crane_resolve_url(.fromSlice(case.address), .fromSlice(case.base), &out);
        defer capi.crane_bytes_free(out);
        const expected = case.resolved orelse {
            try std.testing.expectEqual(capi.Status.parse_failed, status);
            continue;
        };
        try std.testing.expectEqual(capi.Status.ok, status);
        var dec = wire.Decoder.init(out.ptr.?[0..out.len]);
        try std.testing.expectEqualStrings(expected, try dec.readStrBorrowed());
        try std.testing.expectEqualStrings(expected[0..std.mem.indexOfScalar(u8, expected, ':').?], try dec.readStrBorrowed());
        _ = try dec.readStrBorrowed(); // host
        _ = try dec.readOptI32(); // port
        // No address of the kit has an @ anywhere else, apart from a mail address.
        const has_at = std.mem.indexOfScalar(u8, expected, '@') != null and !std.mem.startsWith(u8, expected, "mailto:");
        try std.testing.expectEqual(has_at, try dec.readBool());
        try dec.expectEnd();
    }
}
"""


ZIG_DEBUG_SERVER_VERIFY = r"""
const std = @import("std");
const capi = @import("capi.zig");
const wire = @import("wire.zig");

test "fyre-tck who can reach the servers of a debug build" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Suite = struct { host_cases: []const struct { id: []const u8, host: []const u8, in_address: ?[]const u8 } };
    const suite = try std.json.parseFromSliceLeaky(Suite, arena, @embedFile("debug_server.json"), .{ .ignore_unknown_fields = true });
    for (suite.host_cases) |case| {
        errdefer std.debug.print("in {s}\n", .{case.id});
        const host = capi.crane_mock_host_create(&.{ .struct_size = @sizeOf(capi.MockHostOptions), .mode = 0, .dialect = .fromSlice("swiftui"), .on_event = null, .event_ctx = null });
        defer capi.crane_mock_host_destroy(host);
        _ = capi.crane_mock_host_start(host);
        var enc = wire.Encoder.init(arena);
        try enc.writeDevToolsOptions(&.{ .host = case.host, .port = 9222, .enable_mcp = true, .mcp_port = 9333 });
        var out: capi.COwnedBytes = .{};
        const status = capi.crane_mock_host_start_devtools(host, .fromSlice(enc.buf.items), &out);
        defer capi.crane_bytes_free(out);
        const in_address = case.in_address orelse {
            try std.testing.expectEqual(capi.Status.invalid_argument, status);
            try std.testing.expectEqual(0, out.len);
            continue;
        };
        try std.testing.expectEqual(capi.Status.ok, status);
        var dec = wire.Decoder.init(out.ptr.?[0..out.len]);
        const info = try dec.readDevToolsInfo(arena);
        try std.testing.expect(info.active);
        for ([_][]const u8{ "ws://{s}:9222/devtools/page/1", "http://{s}:9222/", "http://{s}:9333/mcp" }, [_][]const u8{ info.inspector_url, info.frontend_url, info.mcp_url }) |expected, found| {
            try std.testing.expectEqualStrings(try std.mem.replaceOwned(u8, arena, expected, "{s}", in_address), found);
        }
    }
}
"""


ZIG_CONTROL_VALUES_VERIFY = r"""
const std = @import("std");
const mock_host = @import("mock_host.zig");
const types = @import("types.zig");
const wire = @import("wire.zig");

const State = struct {
    kind: std.meta.Tag(types.ControlState),
    value: std.json.Value = .null,
    values: []const []const u8 = &.{},
    min: ?f64 = null,
    max: ?f64 = null,
    step: ?f64 = null,

    fn read(self: State) types.ControlState {
        return switch (self.kind) {
            .none => .none,
            .text => .{ .text = .{ .value = self.value.string } },
            .checked => .{ .checked = self.value.bool },
            .selection => .{ .selection = self.values },
            .numeric => .{ .numeric = .{ .value = self.value.float, .min = self.min, .max = self.max, .step = self.step } },
            .date => .{ .date = self.value.string },
            .multi_date => .{ .multi_date = self.values },
            .color => .{ .color = self.value.string },
            .files => .{ .files = self.values },
            .json => .{ .json = self.value.string },
        };
    }
};
const Expected = struct {
    control_state: State,
    warnings: []const struct { contains: []const []const u8, hides: []const []const u8 },
    events: ?[]const []const u8 = null,
};
const Step = struct {
    loads: ?[]const u8 = null,
    page_sets: ?struct { name: []const u8, value: []const u8 } = null,
    page_removes: ?[]const u8 = null,
    user_changes: ?State = null,
    client_keeps: ?State = null,
    script_changes: ?State = null,
    asks_for_a_copy: bool = false,
    reloads: bool = false,
    comes_back_later: bool = false,
    expected: Expected,
};
const Suite = struct {
    elements: []types.ElementDefinitionSpec,
    profile: std.json.ArrayHashMap([]const u8),
    cases: []const struct { vml: []const u8, expected: Expected },
    scenarios: []const struct { id: []const u8, steps: []const Step },
    refused: []const struct { id: []const u8, element: types.ElementDefinitionSpec },
};

const Client = struct {
    arena: std.mem.Allocator,
    host: *mock_host.MockHost = undefined,
    tab_id: types.TabID = undefined,
    last_edit: u64 = 0,
    messages: std.ArrayList([]const u8) = .empty,
    /// What the page has heard about its control in this step
    events: std.ArrayList([]const u8) = .empty,

    fn onPageEvent(ctx: ?*anyopaque, _: types.TabID, payload: []const u8) bool {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        var dec = wire.Decoder.init(payload);
        const event = dec.readPageEvent(self.arena) catch @panic("an event that nobody can read");
        for ([_][]const u8{ "input", "change" }) |name| if (std.mem.eql(u8, event.name, name)) {
            self.events.append(self.arena, name) catch @panic("out of memory");
        };
        return false;
    }

    fn onEvent(ctx: ?*anyopaque, kind: mock_host.EventKind, _: types.TabID, payload: []const u8) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        if (kind != .console) return;
        const message = self.arena.dupe(u8, payload) catch @panic("out of memory");
        self.messages.append(self.arena, message) catch @panic("out of memory");
    }

    /// The only element of the page
    fn control(self: *Client) !types.SubtreeNode {
        var dec = wire.Decoder.init(try self.host.query(self.arena, .tab_tree, self.tab_id));
        return (try dec.readSubtreeNode(self.arena)).children[0];
    }

    fn emit(self: *Client, op: types.RenderOp) !void {
        _ = try self.host.emitOpsSlice(self.tab_id, &.{op}, null, null, false);
    }

    fn run(self: *Client, step: Step) !void {
        self.messages.clearRetainingCapacity();
        self.events.clearRetainingCapacity();
        if (step.loads) |vml| _ = try self.host.loadVML(self.tab_id, "https://app.example/", vml, false);
        const id = (try self.control()).id;
        if (step.page_sets) |attribute| try self.emit(.{ .set_attribute = .{ .node_id = id, .name = attribute.name, .value = attribute.value } });
        if (step.page_removes) |name| try self.emit(.{ .remove_attribute = .{ .node_id = id, .name = name } });
        if (step.script_changes) |state| try self.emit(.{ .set_control_state = .{ .node_id = id, .state = state.read() } });
        if (step.user_changes orelse step.client_keeps) |state| {
            self.last_edit += 1;
            const is_from_user = step.user_changes != null;
            const edit = types.InputEvent{ .edit_control = .{ .node_id = id, .state = state.read(), .edit_revision = self.last_edit, .is_from_user = is_from_user } };
            self.host.dispatchInput(self.tab_id, &edit, null);
        }
        if (step.asks_for_a_copy) self.host.requestResync(self.tab_id);
        if (step.reloads) self.host.reload(self.tab_id);
        if (step.comes_back_later) {
            _ = try self.host.loadVML(self.tab_id, "https://app.example/another", "<Text/>", false);
            self.host.notifyMemoryPressure(1);
            self.host.goHistory(self.tab_id, -1);
        }

        const state = (try self.control()).control_state;
        errdefer {
            std.debug.print("found {f}\n", .{std.json.fmt(state, .{})});
            for (self.messages.items) |payload| std.debug.print("message: {s}\n", .{payload[13..]});
        }
        try std.testing.expect(step.expected.control_state.read().eql(state));
        const events = step.expected.events orelse &.{};
        try std.testing.expectEqual(events.len, self.events.items.len);
        for (events, self.events.items) |expected, found| try std.testing.expectEqualStrings(expected, found);
        try std.testing.expectEqual(step.expected.warnings.len, self.messages.items.len);
        for (step.expected.warnings, self.messages.items) |warning, payload| {
            var dec = wire.Decoder.init(payload);
            try std.testing.expectEqual(self.tab_id, try dec.readU64());
            try std.testing.expectEqual(@intFromEnum(types.ConsoleLevel.warning), try dec.readU8());
            const message = try dec.readStrBorrowed();
            for (warning.contains) |text| try std.testing.expect(std.mem.indexOf(u8, message, text) != null);
            for (warning.hides) |text| try std.testing.expect(std.mem.indexOf(u8, message, text) == null);
        }
    }
};

test "fyre-tck values of controls are read as the kit says" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const options = std.json.ParseOptions{ .ignore_unknown_fields = true };
    const suite = try std.json.parseFromSliceLeaky(Suite, arena.allocator(), @embedFile("control_values.json"), options);

    var client = Client{ .arena = arena.allocator() };
    client.host = try .create(std.testing.allocator, .local_vml, "swiftui", .{ .zig = .{ .func = Client.onEvent, .ctx = &client } });
    defer client.host.destroy();
    client.host.start();
    try client.host.setEventHook(.{ .zig = .{ .func = Client.onPageEvent, .ctx = &client } });
    try client.host.registerDialectManifest(&.{ .dialect = "swiftui", .elements = suite.elements });
    for (suite.refused) |case| {
        errdefer std.debug.print("in {s}\n", .{case.id});
        var elements = [_]types.ElementDefinitionSpec{case.element};
        try std.testing.expectError(error.InvalidArgument, client.host.registerDialectManifest(&.{ .dialect = "swiftui", .elements = &elements }));
    }
    client.host.setTime(%NOW%);
    var params: std.ArrayList(types.KeyValue) = .empty;
    var profile = suite.profile.map.iterator();
    while (profile.next()) |entry| try params.append(arena.allocator(), .{ .key = entry.key_ptr.*, .value = entry.value_ptr.* });
    client.tab_id = try client.host.createTab(null, &.{ .params = params.items });
    for (suite.cases) |case| {
        errdefer std.debug.print("in {s}\n", .{case.vml});
        try client.run(.{ .loads = case.vml, .expected = case.expected });
    }
    for (suite.scenarios) |scenario| for (scenario.steps, 1..) |step, number| {
        errdefer std.debug.print("in step {d} of {s}\n", .{ number, scenario.id });
        try client.run(step);
    };
}
"""


ZIG_FORMS_VERIFY = r"""
const std = @import("std");
const capi = @import("capi.zig");
const types = @import("types.zig");
const wire = @import("wire.zig");

const State = struct {
    kind: std.meta.Tag(types.ControlState),
    value: std.json.Value = .null,
    values: []const []const u8 = &.{},

    fn read(self: State) types.ControlState {
        return switch (self.kind) {
            .none => .none,
            .text => .{ .text = .{ .value = self.value.string } },
            .checked => .{ .checked = self.value.bool },
            .selection => .{ .selection = self.values },
            .numeric => .{ .numeric = .{ .value = switch (self.value) {
                .integer => |number| @floatFromInt(number),
                else => self.value.float,
            } } },
            .date => .{ .date = self.value.string },
            .multi_date => .{ .multi_date = self.values },
            .color => .{ .color = self.value.string },
            .files => .{ .files = self.values },
            .json => .{ .json = self.value.string },
        };
    }
};
const File = struct { name: []const u8, type: []const u8, content: []const u8 };
/// A step, or what a listener does when `on` hears `event`
const Action = struct {
    on: []const u8 = "",
    event: []const u8 = "",
    user: ?[]const u8 = null,
    script: ?[]const u8 = null,
    /// What the view of a control does, with its `message`
    view: ?[]const u8 = null,
    message: ?[]const u8 = null,
    id: []const u8 = "",
    name: ?[]const u8 = null,
    value: ?[]const u8 = null,
    submitter: ?[]const u8 = null,
    /// For `appendChild`
    child: ?[]const u8 = null,
    control_state: ?State = null,
    is_final: bool = true,
    files: []const File = &.{},
    success: bool = true,
    returns: ?std.json.Value = null,
    throws: ?[]const u8 = null,
    /// For a method of the window
    url: ?[]const u8 = null,
    by: ?i64 = null,
    /// For `dispatchEvent`
    interface: ?[]const u8 = null,
};
const Event = struct { event: []const u8, id: []const u8, submitter: ?[]const u8 };
const Request = struct { method: []const u8, url: []const u8, content_type: ?[]const u8 = null, body: ?[]const u8 = null };
const Answer = struct { status: u16 = 200, headers: std.json.ArrayHashMap([]const u8) = .{}, body: []const u8 };
const History = struct { urls: []const []const u8, index: i32 };
const Shown = struct { url: []const u8, is_the_same_page: bool };
const InvalidControl = struct { id: []const u8, mistake: []const u8 };
const Dismiss = struct { id: []const u8, return_value: ?[]const u8 };
/// What the client opens outside of the tab
const Opened = struct { url: []const u8, target: u8, window_name: ?[]const u8 };
const Case = struct {
    name: []const u8,
    url: []const u8,
    vml: []const u8,
    /// What this engine cannot do: run JavaScript, send real headers, write every encoding, and read every pattern
    needs: []const []const u8 = &.{},
    listeners: []const Action = &.{},
    steps: []const Action = &.{},
    events: []const Event = &.{},
    request: ?Request = null,
    invalid_controls: []const InvalidControl = &.{},
    dismiss: ?Dismiss = null,
    opens: ?Opened = null,
    // Only in answers.json
    answers: []const Answer = &.{},
    requests: []const Request = &.{},
    history: ?History = null,
    shows: ?Shown = null,
    /// The steps come before the page has loaded completely.
    while_it_loads: bool = false,
    /// Null if it is the one of all others
    profile: ?std.json.ArrayHashMap([]const u8) = null,
    /// What the server sends with the page
    headers: std.json.ArrayHashMap([]const u8) = .{},
    /// The events that count
    event_names: []const []const u8 = &.{ "click", "submit", "invalid", "formdata", "reset" },
};
const Suite = struct {
    elements: []types.ElementDefinitionSpec,
    file_modifiers: []const []const u8,
    profile: std.json.ArrayHashMap([]const u8),
    cases: []const Case,
};

/// The texts for the user. Here, each one is its own key.
const messages = blk: {
    const keys = [_][]const u8{
        "badInput",        "valueMissing",          "valueMissing.checked", "valueMissing.selection", "valueMissing.files",
        "typeMismatch.email", "typeMismatch.url",   "patternMismatch",      "patternMismatch.title",  "tooLong",
        "tooShort",        "rangeUnderflow",        "rangeOverflow",        "stepMismatch",
    };
    var list: [keys.len]types.KeyValue = undefined;
    for (&list, keys) |*entry, key| entry.* = .{ .key = key, .value = key };
    break :blk list;
};

/// The client, the scripts of the page and the server
const World = struct {
    arena: std.mem.Allocator,
    host: @typeInfo(@TypeOf(capi.crane_mock_host_create)).@"fn".return_type.?,
    tab_id: u64 = 0,
    case: *const Case = undefined,
    /// The `id` of each element, and the other way round
    names: std.AutoHashMapUnmanaged(u64, []const u8) = .empty,
    nodes: std.StringHashMapUnmanaged(u64) = .empty,
    files: std.ArrayList(File) = .empty,
    last_edit: u64 = 0,
    has_page: bool = false,
    /// The first element of the page, as soon as it is there
    first: ?u64 = null,
    events: std.ArrayList(Event) = .empty,
    requests: std.ArrayList(Request) = .empty,
    invalid_controls: std.ArrayList(InvalidControl) = .empty,
    dismiss: ?Dismiss = null,
    opens: ?Opened = null,
    answers: []const Answer = &.{},
    history: ?History = null,
    shows: ?Shown = null,
    /// What else has gone wrong
    mistake: ?[]const u8 = null,

    fn of(ctx: ?*anyopaque) *World {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn copy(self: *World, text: []const u8) []const u8 {
        return self.arena.dupe(u8, text) catch @panic("out of memory");
    }

    fn nameOf(self: *World, node_id: u64) []const u8 {
        return if (node_id == 0) "window" else self.names.get(node_id) orelse "?";
    }

    fn encode(self: *World) wire.Encoder {
        return .init(self.arena);
    }

    // --- What the client gets

    fn onEvent(ctx: ?*anyopaque, kind: u32, _: u64, payload: capi.CBytes) callconv(.c) void {
        const self = of(ctx);
        self.hear(kind, payload.toSlice().?) catch |err| std.debug.panic("{t}", .{err});
    }

    fn hear(self: *World, kind: u32, payload: []const u8) !void {
        var dec = wire.Decoder.init(payload);
        switch (kind) {
            5 => {
                const failure = try dec.readNavigationFailure(self.arena);
                self.mistake = try std.fmt.allocPrint(self.arena, "{s} fails: {s}", .{ failure.url, failure.message });
            },
            8 => {
                const open_url = try dec.readOpenURL(self.arena);
                self.opens = .{ .url = open_url.url, .target = @intFromEnum(open_url.target), .window_name = open_url.window_name };
            },
            9 => {
                const call = try dec.readCall(self.arena);
                const argument = try std.json.parseFromSliceLeaky(struct { id: []const u8, offset: usize, length: usize }, self.arena, call.argument_json, .{});
                const content = self.files.items[try std.fmt.parseInt(usize, argument.id, 10)].content;
                var enc = self.encode();
                try enc.writeCallResponse(&.{ .bytes = content[argument.offset..][0..argument.length] });
                capi.crane_mock_host_respond_call(self.host, call.id, .fromSlice(enc.buf.items));
            },
            13 => {
                self.invalid_controls.clearRetainingCapacity();
                const invalid = try dec.readInvalidControls(self.arena);
                for (invalid.controls) |control| {
                    // Everything else is a text of the page.
                    const is_known = for (messages) |message| {
                        if (std.mem.eql(u8, message.key, control.message)) break true;
                    } else false;
                    const end = std.mem.indexOfScalar(u8, control.message, '.') orelse control.message.len;
                    try self.invalid_controls.append(self.arena, .{
                        .id = self.nameOf(control.node_id),
                        .mistake = if (is_known) control.message[0..end] else "customError",
                    });
                }
            },
            14 => {
                const dismiss = try dec.readDismiss(self.arena);
                self.dismiss = .{ .id = self.nameOf(dismiss.node_id), .return_value = dismiss.return_value };
            },
            else => {},
        }
    }

    // --- What the server gets

    fn serve(self: *World, url: []const u8) !void {
        try std.testing.expectEqual(.ok, capi.crane_mock_host_register_dynamic_route(self.host, .fromSlice(url), onRequest, self, null, false));
    }

    /// The first request gets the page of the case.
    fn onRequest(ctx: ?*anyopaque, request_wire: capi.CBytes) callconv(.c) capi.COwnedBytes {
        const self = of(ctx);
        if (!self.has_page) {
            self.has_page = true;
            return self.respond(&.{ .headers = self.case.headers, .body = self.pageWithStyles() catch @panic("out of memory") });
        }
        var dec = wire.Decoder.init(request_wire.toSlice().?);
        const asked = dec.readRouteRequest(self.arena) catch @panic("a broken request");
        var content_type = asked.content_type;
        var body: ?[]const u8 = if (std.mem.eql(u8, asked.method, "POST")) asked.body else null;
        const key = "boundary=";
        if (content_type) |written| if (std.mem.indexOf(u8, written, key)) |start| {
            const boundary = written[start + key.len ..];
            body = std.mem.replaceOwned(u8, self.arena, body.?, boundary, "BOUNDARY") catch @panic("out of memory");
            content_type = std.mem.replaceOwned(u8, self.arena, written, boundary, "BOUNDARY") catch @panic("out of memory");
        };
        self.requests.append(self.arena, .{ .method = asked.method, .url = asked.url, .content_type = content_type, .body = body }) catch @panic("out of memory");

        // Without other answers, the page stays, so that more can happen on it.
        if (self.case.history == null) return self.respond(&.{ .status = 204, .body = "" });
        if (self.answers.len == 0) return self.respond(&.{ .body = "<Text/>" });
        defer self.answers = self.answers[1..];
        return self.respond(&self.answers[0]);
    }

    fn respond(self: *World, answer: *const Answer) capi.COwnedBytes {
        var headers: std.ArrayList(types.KeyValue) = .empty;
        const all = &answer.headers.map;
        for (all.keys(), all.values()) |key, value| headers.append(self.arena, .{ .key = key, .value = value }) catch @panic("out of memory");
        var enc = self.encode();
        enc.writeRouteResponse(&.{ .status = answer.status, .location = all.get("Location"), .headers = headers.items, .body = answer.body }) catch @panic("out of memory");
        const owned = capi.crane_alloc_bytes(enc.buf.items.len);
        @memcpy(owned.ptr.?[0..owned.len], enc.buf.items);
        return owned;
    }

    /// Each selector that a script asks about gets a style of its own. An element that has it matches the selector.
    fn pageWithStyles(self: *World) ![]const u8 {
        var styles: std.ArrayList(u8) = .empty;
        for (self.case.steps, 1..) |step, number| {
            if (std.mem.eql(u8, step.script orelse continue, "matches")) try styles.print(self.arena, "{s} {{ matches({d}); }}\n", .{ step.value.?, number });
        }
        if (styles.items.len == 0) return self.case.vml;
        return std.fmt.allocPrint(self.arena, "<vml><head><style>{s}</style></head><body>{s}</body></vml>", .{ styles.items, self.case.vml });
    }

    fn matches(self: *World, node_id: u64, selector: []const u8) !bool {
        const number = for (self.case.steps, 1..) |step, i| {
            if (std.mem.eql(u8, step.script orelse continue, "matches") and std.mem.eql(u8, step.value.?, selector)) break i;
        } else unreachable;
        const style = try std.fmt.allocPrint(self.arena, "matches({d})", .{number});
        return types.containsString((try self.find(node_id)).resolved_style_statements orelse &.{}, style);
    }

    fn find(self: *World, node_id: u64) !types.SubtreeNode {
        var tree = try self.query(3);
        var stack: std.ArrayList(types.SubtreeNode) = .empty;
        try stack.append(self.arena, try tree.readSubtreeNode(self.arena));
        while (stack.pop()) |node| {
            if (node.id == node_id) return node;
            try stack.appendSlice(self.arena, node.children);
        }
        return error.NotInThePage;
    }

    // --- What the page hears

    fn onPageEvent(ctx: ?*anyopaque, _: u64, event_wire: capi.CBytes) callconv(.c) bool {
        const self = of(ctx);
        var dec = wire.Decoder.init(event_wire.toSlice().?);
        const event = dec.readPageEvent(self.arena) catch @panic("a broken event");
        // Every page hears `load`, also the one before and the answer.
        if (std.mem.eql(u8, event.name, "load")) {
            if (!self.has_page or self.first != null) return false;
            self.findElements() catch |err| std.debug.panic("{t}", .{err});
            if (self.case.while_it_loads) self.takeSteps() catch |err| std.debug.panic("{t}", .{err});
        }
        const id = self.nameOf(event.node_id);
        for (self.case.event_names) |name| {
            if (!std.mem.eql(u8, event.name, name)) continue;
            const submitter = if (event.submitter) |button| self.nameOf(button) else null;
            self.events.append(self.arena, .{ .event = event.name, .id = id, .submitter = submitter }) catch @panic("out of memory");
        }
        var is_canceled = false;
        for (self.case.listeners) |listener| {
            if (!std.mem.eql(u8, listener.on, id) or !std.mem.eql(u8, listener.event, event.name)) continue;
            if (std.mem.eql(u8, listener.script.?, "preventDefault")) {
                is_canceled = true;
            } else self.runScript(listener, event.node_id) catch |err| std.debug.panic("{t}", .{err});
        }
        return is_canceled;
    }

    // --- What happens on the page

    fn dispatch(self: *World, event: types.InputEvent) !void {
        var enc = self.encode();
        try enc.writeInputEvent(&event);
        capi.crane_mock_host_dispatch_input(self.host, self.tab_id, .fromSlice(enc.buf.items));
    }

    fn emit(self: *World, op: types.RenderOp) !void {
        var enc = self.encode();
        try enc.writeU32(1);
        try enc.writeRenderOp(&op);
        try std.testing.expectEqual(.ok, capi.crane_mock_host_emit_ops(self.host, self.tab_id, .fromSlice(enc.buf.items), .fromSlice(""), false, 0, null));
    }

    fn act(self: *World, step: Action) !void {
        if (step.view) |does| {
            try std.testing.expectEqualStrings("set_validity", does);
            return self.dispatch(.{ .set_validity = .{ .node_id = self.nodes.get(step.id).?, .message = step.message } });
        }
        const action = step.user orelse return self.runScript(step, 0);
        const comes_back_later = std.mem.eql(u8, action, "comes_back_later");
        if (comes_back_later or std.mem.eql(u8, action, "comes_back")) {
            capi.crane_mock_host_navigate(self.host, self.tab_id, .fromSlice("https://app.example/another"), 0);
            if (comes_back_later) capi.crane_mock_host_notify_memory_pressure(self.host, 1);
            capi.crane_mock_host_go_history(self.host, self.tab_id, -1);
            if (comes_back_later) try self.findElements();
            return;
        }
        const node_id = self.nodes.get(step.id).?;
        if (std.mem.eql(u8, action, "presses")) return self.dispatch(.{ .activate = node_id });
        if (std.mem.eql(u8, action, "edits")) {
            self.last_edit += 1;
            return self.dispatch(.{ .edit_control = .{ .node_id = node_id, .state = step.control_state.?.read(), .edit_revision = self.last_edit, .is_final = step.is_final } });
        }
        // An on-screen keyboard tells nothing about the key.
        if (std.mem.eql(u8, action, "presses_return")) return self.dispatch(.{ .custom_event = .{ .node_id = node_id, .name = "submit", .detail_json = null, .is_from_user = true } });
        try std.testing.expectEqualStrings("chooses_files", action);

        const Record = struct { id: []const u8, name: []const u8, type: []const u8, size: usize };
        const records = try self.arena.alloc(Record, step.files.len);
        for (step.files, records) |file, *record| {
            record.* = .{ .id = try std.fmt.allocPrint(self.arena, "{d}", .{self.files.items.len}), .name = file.name, .type = file.type, .size = file.content.len };
            try self.files.append(self.arena, file);
        }
        // `fileImporter` names its event, and `photosPicker` does not.
        const start = std.mem.indexOf(u8, self.case.vml, "onCompletion: ");
        const name = if (start) |i| self.case.vml[i + "onCompletion: ".len ..] else "change";
        const end = std.mem.indexOfNone(u8, name, std.ascii.letters) orelse name.len;
        const detail = try std.json.Stringify.valueAlloc(self.arena, .{ .success = step.success, .files = records, .text = [_][]const u8{} }, .{});
        try self.dispatch(.{ .custom_event = .{ .node_id = node_id, .name = name[0..end], .detail_json = detail, .is_from_user = true } });
    }

    /// `target` is the element that hears the event right now. The methods of the event belong to it.
    fn runScript(self: *World, action: Action, target: u64) !void {
        const script = action.script.?;
        const is_for_window = std.mem.indexOfScalar(u8, script, '.') != null;
        const node_id = if (is_for_window) 0 else if (action.id.len > 0) self.nodes.get(action.id).? else target;
        if (std.mem.eql(u8, script, "setAttribute")) {
            if (std.mem.eql(u8, action.name.?, "id")) {
                try self.names.put(self.arena, node_id, action.value.?);
                try self.nodes.put(self.arena, action.value.?, node_id);
            }
            return self.emit(.{ .set_attribute = .{ .node_id = node_id, .name = action.name.?, .value = action.value.? } });
        }
        if (std.mem.eql(u8, script, "appendChild")) {
            const parent, const child = .{ try self.find(node_id), try self.find(self.nodes.get(action.child.?).?) };
            const last = if (parent.children.len > 0) parent.children[parent.children.len - 1].id else null;
            return self.emit(.{ .insert_subtree = .{ .parent_id = node_id, .previous_sibling_id = last, .node = child } });
        }
        if (std.mem.eql(u8, script, "matches")) {
            const found = try self.matches(node_id, action.value.?);
            if (found != action.returns.?.bool) self.mistake = try std.fmt.allocPrint(self.arena, "{s} matches {s}: {}", .{ action.id, action.value.?, found });
            return;
        }
        if (std.mem.eql(u8, script, "removeAttribute")) return self.emit(.{ .remove_attribute = .{ .node_id = node_id, .name = action.name.? } });
        if (std.mem.eql(u8, script, "remove")) return self.emit(.{ .remove_node = node_id });

        var arguments: std.ArrayList([]const u8) = .empty;
        for ([_]?[]const u8{ action.name, action.value, action.interface, action.url }) |argument| if (argument) |text| try arguments.append(self.arena, text);
        if (action.by) |delta| try arguments.append(self.arena, try std.fmt.allocPrint(self.arena, "{d}", .{delta}));
        if (action.submitter) |button| try arguments.append(self.arena, try std.fmt.allocPrint(self.arena, "{d}", .{self.nodes.get(button).?}));
        var enc = self.encode();
        try enc.writeStrList(arguments.items);
        const method = if (std.mem.eql(u8, script, "setValue")) "value" else script;
        var answer: capi.COwnedBytes = undefined;
        try std.testing.expectEqual(.ok, capi.crane_mock_host_run_script(self.host, self.tab_id, node_id, .fromSlice(method), .fromSlice(enc.buf.items), &answer));
        defer capi.crane_bytes_free(answer);
        var dec = wire.Decoder.init(answer.ptr.?[0..answer.len]);
        const response = try dec.readCallResponse(self.arena);
        const found = switch (response) {
            .value => |json| if (std.mem.eql(u8, script, "validity")) try self.listOf(json) else json,
            .@"error" => |exception| exception.name,
            .bytes => unreachable,
        };
        const expected = action.throws orelse if (action.returns) |value| try std.json.Stringify.valueAlloc(self.arena, value, .{}) else found;
        if (!std.mem.eql(u8, expected, found) or (response == .@"error") != (action.throws != null)) {
            self.mistake = try std.fmt.allocPrint(self.arena, "{s} returns {s} and not {s}", .{ script, found, expected });
        }
    }

    /// What is true in a `ValidityState`
    fn listOf(self: *World, json: []const u8) ![]const u8 {
        const validity = try std.json.parseFromSliceLeaky(std.json.ArrayHashMap(bool), self.arena, json, .{});
        var names: std.ArrayList([]const u8) = .empty;
        for (validity.map.keys(), validity.map.values()) |name, is_true| if (is_true) try names.append(self.arena, name);
        return std.json.Stringify.valueAlloc(self.arena, names.items, .{});
    }

    fn run(self: *World, case: *const Case, profile_wire: []const u8) !void {
        self.case = case;
        try std.testing.expectEqual(.ok, capi.crane_mock_host_create_tab(self.host, .fromSlice(""), .fromSlice(profile_wire), false, &self.tab_id));
        defer capi.crane_mock_host_close_tab(self.host, self.tab_id, false);
        self.answers = case.answers;
        if (case.history != null) capi.crane_mock_host_navigate(self.host, self.tab_id, .fromSlice("https://app.example/start"), 0);
        capi.crane_mock_host_navigate(self.host, self.tab_id, .fromSlice(case.url), 0);
        try std.testing.expect(self.has_page);
        if (self.first == null) try self.findElements();
        if (!case.while_it_loads) try self.takeSteps();
        if (case.history != null) try self.look();
    }

    fn takeSteps(self: *World) !void {
        for (self.case.steps) |step| {
            self.invalid_controls.clearRetainingCapacity();
            try self.act(step);
        }
    }

    fn findElements(self: *World) !void {
        var tree = try self.query(3);
        const root = try tree.readSubtreeNode(self.arena);
        self.first = root.children[0].id;
        self.nodes.clearRetainingCapacity();
        var stack: std.ArrayList(types.SubtreeNode) = .empty;
        try stack.append(self.arena, root);
        while (stack.pop()) |node| {
            // The first element with an `id` counts.
            var i = node.children.len;
            while (i > 0) : (i -= 1) try stack.append(self.arena, node.children[i - 1]);
            const id = node.getAttribute("id") orelse continue;
            try self.names.put(self.arena, node.id, id);
            if (!self.nodes.contains(id)) try self.nodes.put(self.arena, id, node.id);
        }
    }

    fn query(self: *World, kind: u32) !wire.Decoder {
        var found: capi.COwnedBytes = undefined;
        try std.testing.expectEqual(.ok, capi.crane_mock_host_query(self.host, kind, self.tab_id, &found));
        defer capi.crane_bytes_free(found);
        return .init(self.copy(found.ptr.?[0..found.len]));
    }

    /// Where the user is at the end
    fn look(self: *World) !void {
        var entries = try self.query(4);
        const index = try entries.readI32();
        try std.testing.expectEqual(0, try entries.readI32());
        const urls = try self.arena.alloc([]const u8, try entries.readU32());
        for (urls) |*url| url.* = try entries.readStrOwned(self.arena);
        self.history = .{ .urls = urls, .index = index };
        var tree = try self.query(3);
        self.shows = .{ .url = urls[@intCast(index)], .is_the_same_page = (try tree.readSubtreeNode(self.arena)).children[0].id == self.first.? };
    }

    fn check(self: *World) !void {
        try std.testing.expectEqual(null, self.mistake);
        try std.testing.expectEqualDeep(self.case.events, self.events.items);
        try std.testing.expectEqualDeep(self.case.invalid_controls, self.invalid_controls.items);
        try std.testing.expectEqualDeep(self.case.dismiss, self.dismiss);
        try std.testing.expectEqualDeep(self.case.opens, self.opens);
        if (self.case.history != null) {
            try std.testing.expectEqualDeep(self.case.history, self.history);
            try std.testing.expectEqualDeep(self.case.shows, self.shows);
            for (self.requests.items) |*request| {
                const end = std.mem.indexOfScalar(u8, request.url, '#') orelse request.url.len;
                request.* = .{ .method = request.method, .url = request.url[0..end] };
            }
            return std.testing.expectEqualDeep(self.case.requests, self.requests.items);
        }
        const expected: []const Request = if (self.case.request) |*request| request[0..1] else &.{};
        try std.testing.expectEqualDeep(expected, self.requests.items);
    }
};

fn encodeProfile(arena: std.mem.Allocator, profile: *const std.json.ArrayHashMap([]const u8)) ![]const u8 {
    var params: std.ArrayList(types.KeyValue) = .empty;
    for (profile.map.keys(), profile.map.values()) |key, value| try params.append(arena, .{ .key = key, .value = value });
    var enc = wire.Encoder.init(arena);
    try enc.writeClientProfile(&.{ .params = params.items });
    return enc.buf.items;
}

fn runForms(comptime file: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const suite = try std.json.parseFromSliceLeaky(Suite, arena, @embedFile(file), .{ .ignore_unknown_fields = true });

    var manifest = wire.Encoder.init(arena);
    try manifest.writeDialectManifest(&.{ .dialect = "swiftui", .elements = suite.elements, .file_modifiers = suite.file_modifiers, .validation_messages = @constCast(&messages) });
    var failures: usize = 0;
    var skipped: usize = 0;
    for (suite.cases) |*case| {
        if (case.needs.len > 0) {
            skipped += 1;
            continue;
        }
        var world = World{ .arena = arena, .host = undefined };
        const options = capi.MockHostOptions{ .struct_size = @sizeOf(capi.MockHostOptions), .mode = 0, .dialect = .fromSlice("swiftui"), .on_event = World.onEvent, .event_ctx = &world };
        world.host = capi.crane_mock_host_create(&options);
        defer capi.crane_mock_host_destroy(world.host);
        _ = capi.crane_mock_host_start(world.host);
        try std.testing.expectEqual(.ok, capi.crane_mock_host_register_dialect_manifest(world.host, .fromSlice(manifest.buf.items), null));
        capi.crane_mock_host_set_event_hook(world.host, World.onPageEvent, &world, null);
        // Every other address fails.
        for ([_][]const u8{ case.url, "https://app.example/send", if (case.request) |request| request.url else "/send" }) |url| try world.serve(url);
        for (case.requests) |request| try world.serve(request.url);
        for ([_][]const u8{ "/start", "/another" }) |url| _ = capi.crane_mock_host_register_route(world.host, .fromSlice(url), .fromSlice("<Text/>"), false);
        try world.run(case, try encodeProfile(arena, if (case.profile) |*own| own else &suite.profile));
        world.check() catch {
            failures += 1;
            std.debug.print("in {s}: {f}\n", .{ case.name, std.json.fmt(.{
                .mistake = world.mistake,
                .events = world.events.items,
                .requests = world.requests.items,
                .invalid_controls = world.invalid_controls.items,
                .dismiss = world.dismiss,
                .opens = world.opens,
                .history = world.history,
                .shows = world.shows,
            }, .{}) });
        };
    }
    std.debug.print("{s}: {d} of {d} cases pass, {d} skipped\n", .{ file, suite.cases.len - skipped - failures, suite.cases.len - skipped, skipped });
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck what a form sends" {
    try runForms("forms_data.json");
}

test "fyre-tck how a form is sent" {
    try runForms("forms_requests.json");
}

test "fyre-tck what happens when a form is sent or reset" {
    try runForms("forms_events.json");
}

test "fyre-tck which values of a form are wrong" {
    try runForms("forms_checks.json");
}

test "fyre-tck files in a form" {
    try runForms("forms_files.json");
}

test "fyre-tck where the answer to a form leads" {
    try runForms("forms_answers.json");
}

test "fyre-tck what a script finds" {
    try runForms("forms_scripts.json");
}
"""

# What leads out of a page, how several stacks share the history, what an answer of a server is, and where the data of a form goes.
ZIG_NAVIGATION_VERIFY = r"""
const std = @import("std");
const capi = @import("capi.zig");
const types = @import("types.zig");
const wire = @import("wire.zig");

const Answer = struct {
    status: u16,
    headers: std.json.ArrayHashMap([]const u8) = .{},
    location: ?[]const u8 = null,
    body: []const u8 = "",
    body_hex: ?[]const u8 = null,
    ending: types.BodyEnding = .complete,
    needs_ms: u64 = 0,
};
/// What somebody does, and what comes out of it
const Step = struct {
    user: ?[]const u8 = null,
    script: ?[]const u8 = null,
    app: ?[]const u8 = null,
    client: ?[]const u8 = null,
    server: ?[]const u8 = null,
    system: ?[]const u8 = null,
    time_passes_ms: ?u64 = null,
    disk_has_room_for: ?u64 = null,
    url: []const u8 = "",
    by: i64 = 1,
    to: f64 = 0,
    presentation_hint: u8 = 0,
    by_a_router: bool = false,
    /// The element that is clicked, or into which the user types. A script can stop the `click`.
    id: ?[]const u8 = null,
    stopped: bool = false,
    accepted: bool = false,
    listener: ?[]const u8 = null,
    answers_after_ms: u64 = 0,
    answers: []const Answer = &.{},
    body: []const u8 = "",
    ending: types.BodyEnding = .complete,
    result: []const u8 = "",
    expected: []const std.json.Value = &.{},
    /// What the server sends if it has waited for this step. Null for the page.
    answer: ?Answer = null,
    /// What a script does during the `click`
    calls: []const Step = &.{},
    // Only with several stacks
    tab: []const u8 = "",
    text: []const u8 = "",
    client_calls: []const struct { call: enum { returnToEntry, forgetEntry, restoreTab, navigate }, url: []const u8, left: []const []const u8 = &.{}, result: []const u8 = "ok" } = &.{},
    history: struct { urls: []const []const u8 = &.{}, index: i32 = 0 } = .{},
    stacks: std.json.ArrayHashMap([]const []const u8) = .{},
    while_it_loads: ?struct { url: []const u8 } = null,
    /// The name of a view transition, and its types
    transition: []const u8 = "",
    types: []const []const u8 = &.{},
    /// The name of a promise that a script gives to `waitUntil`, and the exception that it gets instead
    promise: []const u8 = "",
    throws: ?[]const u8 = null,
    // Only with a scroll view
    value: ?[]const u8 = null,
    scrolled_to: ?f64 = null,
    focus: ?[]const u8 = null,
    target: ?[]const u8 = null,
    // Only with a restart
    max_bytes: usize = 0,
    is_damaged: bool = false,
    sites: []const []const u8 = &.{},
    state: ?[]const u8 = null,
    typed: std.json.ArrayHashMap(std.json.Value) = .{},
    key: ?[]const u8 = null,
    session_storage: std.json.ArrayHashMap([]const u8) = .{},
};
/// What the engine wants from the client
const Command = struct { op: []const u8, id: []const u8, y: ?i64 = null, anchor: ?u8 = null };
const Page = struct { url: []const u8, listener: ?[]const u8 = null, answers_after_ms: u64 = 0, is_touched: bool = false };

const site = "https://app.example";
/// With a text field for each tab that a page can have, and with a link for a push and one in place
const some_page = "<WebForm method=\"post\"><Button type=\"submit\"/><TextField id=\"inbox\"/><TextField id=\"settings\"/><TextField id=\"help\"/>" ++
    "<NavigationLink id=\"push\"/><HyperlinkButton id=\"in place\"/></WebForm>";

/// The client, the scripts of the page and the server of an app with one tab. `log` has what they get, as it stands in the cases.
const App = struct {
    arena: std.mem.Allocator,
    host: @typeInfo(@TypeOf(capi.crane_mock_host_create)).@"fn".return_type.? = undefined,
    tab_id: u64 = 0,
    log: std.ArrayList([]const u8) = .empty,
    /// The app's own sites, and what the server has besides a few pages that are always there
    sites: []const []const u8 = &.{site},
    paths: []const []const u8 = &.{},
    /// What the client has kept of the tab for the time after a restart
    saved: []const u8 = "",
    answers: []const Answer = &.{},
    /// The key of the entry with which an address came last
    keys: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// The tab that the user has chosen on the page, and how often something was typed
    tab: []const u8 = "inbox",
    edits: u64 = 0,
    /// Where the next page sends its form while it loads
    form_of_new_page: ?[]const u8 = null,
    /// What the server answers without `answers`, and which events of the page count
    page: []const u8 = some_page,
    /// What it has at `/other`, if that is something else
    other_page: ?[]const u8 = null,
    events: []const []const u8 = &.{"beforeunload"},
    /// What the client tells the engine about its elements
    elements: []const types.ElementDefinitionSpec = &.{
        .{ .tag_name = "WebForm", .form_role = .form },
        .{ .tag_name = "Button", .form_role = .button },
        .{ .tag_name = "TextField", .form_role = .control, .control_state_schema = .text },
        .{ .tag_name = "NavigationLink", .link_attributes = &.{"destination"}, .link_opens = .push },
        .{ .tag_name = "Link", .link_attributes = &.{"destination"}, .link_opens = .in_browser },
        .{ .tag_name = "HyperlinkButton", .link_attributes = &.{"NavigateUri"} },
    },
    stops_clicks: bool = false,
    calls: []const Step = &.{},
    /// If there are any, the server waits for one of these steps before it answers. This many of them have begun.
    steps: []const Step = &.{},
    begun: usize = 0,
    is_wrong: bool = false,
    /// The answer of the server is a step of its own. The client also notes how a page loads, and when a click is over.
    answers_later: bool = false,
    /// The client also notes how a page loads, as with `steps`.
    shows_loading: bool = false,
    /// With `steps`, the client also notes when a page begins to load, and at which entry. This is the last index of each key.
    places: std.StringHashMapUnmanaged(i32) = .empty,
    /// The number that the engine has given to each view transition, and to each promise
    transitions: std.StringHashMapUnmanaged([]const u8) = .empty,
    promises: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// The client also writes down which element gets another attribute.
    shows_changes: bool = false,
    /// The IDs of the elements that were clicked. If there are any, a navigation event also has the one that has led there.
    clicked: ?std.AutoHashMapUnmanaged(u64, []const u8) = null,
    /// What a script has taken out of the page. The user can still tap it.
    removed: u64 = 0,
    /// Where the scroll view `main` is. Without `geometry`, the page has none.
    geometry: @typeInfo(@TypeOf(capi.crane_geometry_create)).@"fn".return_type.? = null,
    position: f64 = 0,
    entry_that_can_ask: i32 = -1,
    question: u64 = 0,
    /// The last file, where the client wants it, and the request to which the server still sends something
    file: u64 = 0,
    path: []const u8 = "",
    request: u64 = 0,

    fn start(self: *App, sites: []const []const u8) !void {
        const options = capi.MockHostOptions{ .struct_size = @sizeOf(capi.MockHostOptions), .mode = 0, .dialect = .fromSlice("swiftui"), .on_event = onEvent, .event_ctx = self };
        self.host = capi.crane_mock_host_create(&options);
        _ = capi.crane_mock_host_start(self.host);
        // Everything below takes no time.
        capi.crane_mock_host_set_time(self.host, 0);
        var enc = wire.Encoder.init(self.arena);
        try enc.writeDialectManifest(&.{ .dialect = "swiftui", .elements = try self.arena.dupe(types.ElementDefinitionSpec, self.elements) });
        try std.testing.expectEqual(.ok, capi.crane_mock_host_register_dialect_manifest(self.host, .fromSlice(enc.buf.items), null));
        capi.crane_mock_host_set_event_hook(self.host, onPageEvent, self, null);
        capi.crane_mock_host_set_dialog_hook(self.host, onAnswer, self, null);
        capi.crane_mock_host_set_sites(self.host, .fromSlice(try self.list(sites)));
        for ([_][]const u8{ site ++ "/", site ++ "/form", site ++ "/done", site ++ "/report", site ++ "/files/42", "https://pay.example/receipt" }) |url| try self.serve(url);
    }

    fn serve(self: *App, url: []const u8) !void {
        try std.testing.expectEqual(.ok, capi.crane_mock_host_register_dynamic_route(self.host, .fromSlice(url), onRequest, self, null, false));
    }

    fn openTab(self: *App, url: []const u8, is_script_closable: bool) !void {
        try std.testing.expectEqual(.ok, capi.crane_mock_host_create_tab(self.host, .fromSlice(url), .{}, is_script_closable, &self.tab_id));
    }

    fn openPages(self: *App, pages: []const Page, is_script_closable: bool) !void {
        try self.openTab("", is_script_closable);
        for (pages) |page| {
            capi.crane_mock_host_navigate(self.host, self.tab_id, .fromSlice(page.url), 1);
            if (page.listener != null) try self.listen(page.listener, page.answers_after_ms);
            if (page.is_touched) try self.dispatch(.{ .key = .{ .node_id = null, .key = "a", .code = "KeyA", .is_down = true, .modifiers = 0 } });
        }
        self.log.clearRetainingCapacity();
    }

    /// The app starts, and its tab opens the first page.
    fn launch(self: *App) !void {
        try self.start(self.sites);
        for (self.paths) |path| try self.serve(path);
        try self.openPages(&.{.{ .url = site ++ "/" }}, false);
        if (self.geometry != null) try std.testing.expectEqual(.ok, capi.crane_mock_host_set_geometry(self.host, self.tab_id, self.geometry));
    }

    /// The system ends the app and starts it again. The new engine knows nothing of the old one.
    fn restart(self: *App, step: *const Step) !void {
        var saved: capi.COwnedBytes = undefined;
        try std.testing.expectEqual(.ok, capi.crane_mock_host_save_tab(self.host, self.tab_id, step.max_bytes, &saved));
        defer capi.crane_bytes_free(saved);
        try std.testing.expect(saved.len <= step.max_bytes);
        self.saved = try self.arena.dupe(u8, saved.ptr.?[0..if (step.is_damaged) saved.len / 2 else saved.len]);
        capi.crane_mock_host_destroy(self.host);
        if (self.geometry != null) {
            capi.crane_geometry_destroy(self.geometry);
            self.geometry = capi.crane_geometry_create();
        }
        if (step.sites.len > 0) self.sites = step.sites;
        self.answers = &.{};
        try self.launch();
        self.answers = step.answers;
    }

    // --- What everybody gets

    fn note(self: *App, value: anytype) void {
        self.noteWith(.{}, value);
    }

    fn noteWith(self: *App, options: std.json.Stringify.Options, value: anytype) void {
        const text = std.json.Stringify.valueAlloc(self.arena, value, options) catch @panic("out of memory");
        self.log.append(self.arena, text) catch @panic("out of memory");
    }

    fn onRequest(ctx: ?*anyopaque, request_wire: capi.CBytes) callconv(.c) capi.COwnedBytes {
        const self: *App = @ptrCast(@alignCast(ctx.?));
        return self.answer(request_wire.toSlice().?) catch @panic("a broken request");
    }

    fn answer(self: *App, request_wire: []const u8) !capi.COwnedBytes {
        var dec = wire.Decoder.init(request_wire);
        const request = try dec.readRouteRequest(self.arena);
        if (request.header("Range")) |range| {
            self.note(.{ .server_gets = .{ .method = request.method, .url = request.url, .range = range, .if_range = request.header("If-Range") } });
        } else {
            // No browser sends the fragment.
            const url = request.url[0 .. std.mem.indexOfScalar(u8, request.url, '#') orelse request.url.len];
            self.note(.{ .server_gets = .{ .method = request.method, .url = url } });
        }

        const known_answer = try self.nextAnswer(request.url);
        if (known_answer) |next| {
            if (next.ending == .more_follows or next.ending == .later) self.request = request.id;
            capi.crane_mock_host_advance_clock(self.host, next.needs_ms);
        }
        const is_other = std.mem.startsWith(u8, request.url, site ++ "/other");
        const bytes = try self.encode(known_answer, if (is_other) self.other_page orelse self.page else self.page);
        const copy = capi.crane_alloc_bytes(bytes.len);
        @memcpy(copy.ptr.?[0..copy.len], bytes);
        return copy;
    }

    fn nextAnswer(self: *App, url: []const u8) !?Answer {
        if (self.answers_later) return .{ .status = 200, .ending = .later };
        if (self.steps.len > 0) return self.waitForAnswer(url);
        if (self.answers.len == 0) return null;
        defer self.answers = self.answers[1..];
        return self.answers[0];
    }

    /// Without an answer, the server sends `page`.
    fn encode(self: *App, known_answer: ?Answer, page: []const u8) ![]const u8 {
        var enc = wire.Encoder.init(self.arena);
        if (known_answer) |next| {
            var headers: std.ArrayList(types.KeyValue) = .empty;
            for (next.headers.map.keys(), next.headers.map.values()) |key, value| try headers.append(self.arena, .{ .key = key, .value = value });
            const bytes = if (next.body_hex) |hex| try std.fmt.hexToBytes(try self.arena.alloc(u8, hex.len / 2), hex) else next.body;
            try enc.writeRouteResponse(&.{
                .status = next.status,
                .content_type = next.headers.map.get("Content-Type") orelse "",
                .location = next.location orelse next.headers.map.get("Location"),
                .headers = headers.items,
                .body = bytes,
                .ending = next.ending,
            });
        } else try enc.writeRouteResponse(&.{ .body = page });
        return enc.buf.items;
    }

    fn onPageEvent(ctx: ?*anyopaque, _: u64, event_wire: capi.CBytes) callconv(.c) bool {
        const self: *App = @ptrCast(@alignCast(ctx.?));
        var dec = wire.Decoder.init(event_wire.toSlice().?);
        const event = dec.readPageEvent(self.arena) catch @panic("a broken event");
        if (std.mem.eql(u8, event.name, "load")) if (self.form_of_new_page) |url| {
            self.form_of_new_page = null;
            const form_node = self.formTo(url) catch @panic("no form");
            self.run(form_node.id, "submit", &.{}) catch @panic("the form is not sent");
        };
        const is_click = std.mem.eql(u8, event.name, "click");
        const is_stopped = is_click and self.stops_clicks;
        const is_about_an_element = is_click or std.mem.eql(u8, event.name, "refresh");
        for (self.events) |name| if (std.mem.eql(u8, event.name, name)) {
            const id = if (is_about_an_element) self.nameOf(event.node_id) catch @panic("an unknown element") else null;
            self.noteWith(.{ .emit_null_optional_fields = false }, .{ .page_hears = event.name, .id = id });
        };
        if (is_about_an_element) self.runCalls();
        return is_stopped;
    }

    /// The script that has opened a dialog goes on.
    fn onAnswer(ctx: ?*anyopaque, _: u64, _: capi.CBytes) callconv(.c) void {
        const self: *App = @ptrCast(@alignCast(ctx.?));
        self.runCalls();
    }

    fn runCalls(self: *App) void {
        const calls = self.calls;
        self.calls = &.{};
        for (calls) |*call| self.act(call) catch @panic("a script has failed");
    }

    fn onEvent(ctx: ?*anyopaque, kind: u32, _: u64, payload: capi.CBytes) callconv(.c) void {
        const self: *App = @ptrCast(@alignCast(ctx.?));
        self.hear(kind, payload.toSlice().?) catch @panic("a broken event");
    }

    fn hear(self: *App, kind: u32, payload: []const u8) !void {
        var dec = wire.Decoder.init(payload);
        switch (kind) {
            1 => if (self.shows_changes) {
                for ((try dec.readRenderCommit(self.arena)).ops) |op| if (op == .set_attribute) {
                    self.note(.{ .client_gets = .{ .event_kind = kind, .changes = try self.nameOf(op.set_attribute.node_id) } });
                };
            } else if (self.geometry != null) {
                var commands: std.ArrayList(Command) = .empty;
                for ((try dec.readRenderCommit(self.arena)).ops) |op| switch (op) {
                    .reset_document => self.position = 0,
                    .scroll_to => |place| {
                        self.position = place.y;
                        try commands.append(self.arena, .{ .op = "scroll_to", .id = try self.nameOf(place.node_id), .y = @intFromFloat(place.y) });
                    },
                    .scroll_into_view => |target| {
                        self.position = try self.placeOf(target.node_id);
                        try commands.append(self.arena, .{ .op = "scroll_into_view", .id = try self.nameOf(target.node_id), .anchor = @intFromEnum(target.anchor) });
                    },
                    .set_focus => |node_id| try commands.append(self.arena, .{ .op = "set_focus", .id = try self.nameOf(node_id.?) }),
                    else => {},
                };
                if (commands.items.len > 0) self.noteWith(.{ .emit_null_optional_fields = false }, .{ .client_gets = .{ .event_kind = kind, .commands = commands.items } });
            },
            2 => {
                const event = try dec.readNavigationEvent(self.arena);
                const known = try self.keys.getOrPut(self.arena, event.url);
                known.value_ptr.* = event.entry_key;
                try self.places.put(self.arena, event.entry_key, event.entry_index);
                var source: ?std.json.Value = null;
                if (self.clicked) |clicked| source = if (event.source_node_id) |id| .{ .string = clicked.get(id).? } else .null;
                self.noteWith(.{ .emit_null_optional_fields = false }, .{ .client_gets = .{
                    .event_kind = kind,
                    .kind = @intFromEnum(event.kind),
                    .url = event.url,
                    .entry_index = event.entry_index,
                    .presentation_hint = @intFromEnum(event.presentation_hint),
                    .is_restored = event.is_restored,
                    .source = source,
                } });
            },
            3 => {
                const dialog = try dec.readDialogRequest(self.arena);
                self.question = dialog.id;
                self.note(.{ .client_gets = .{ .event_kind = kind, .kind = @intFromEnum(dialog.kind), .origin = dialog.origin, .message = dialog.message, .default_text = dialog.default_text } });
            },
            4 => {
                _ = try dec.readU64();
                const level = try dec.readU8();
                if (level == 3) self.note(.{ .client_gets = .{ .event_kind = kind, .level = level } }) else self.note(.{ .client_gets = .{ .event_kind = kind } });
            },
            5 => {
                const failure = try dec.readNavigationFailure(self.arena);
                self.note(.{ .client_gets = .{ .event_kind = kind, .url = failure.url, .status_code = failure.status_code, .is_offline = failure.is_offline } });
            },
            8 => {
                const open_url = try dec.readOpenURL(self.arena);
                self.note(.{ .client_gets = .{
                    .event_kind = kind,
                    .url = open_url.url,
                    .target = @intFromEnum(open_url.target),
                    .has_user_activation = open_url.has_user_activation,
                    .window_name = open_url.window_name,
                    .window_features = open_url.window_features,
                } });
            },
            11 => self.note(.{ .client_gets = .{ .event_kind = kind, .kind = @intFromEnum((try dec.readRequestCancelled()).kind) } }),
            15 => {
                self.entry_that_can_ask = (try dec.readBeforeUnload()).entry_index;
                self.note(.{ .client_gets = .{ .event_kind = kind, .entry_index = self.entry_that_can_ask } });
            },
            16 => self.note(.{ .client_gets = .{ .event_kind = kind } }),
            17 => {
                const file = try dec.readFileOffer(self.arena);
                self.file = file.id;
                self.note(.{ .client_gets = .{
                    .event_kind = kind,
                    .url = file.url,
                    .name = file.name,
                    .type = file.media_type,
                    .size = file.size,
                    .is_attachment = file.is_attachment,
                    .has_user_activation = file.has_user_activation,
                } });
            },
            18 => {
                const progress = try dec.readFileProgress();
                self.note(.{ .client_gets = .{ .event_kind = kind, .received = progress.received, .state = @intFromEnum(progress.state) } });
            },
            19 => if (self.steps.len > 0 or self.answers_later or self.shows_loading) {
                const started = try dec.readNavigationStarted(self.arena);
                self.note(.{ .client_gets = .{
                    .event_kind = kind,
                    .url = started.url,
                    .entry_index = if (started.entry_key) |key| self.places.get(key).? else null,
                    .presentation_hint = @intFromEnum(started.presentation_hint),
                    .source = if (started.source_node_id) |id| self.clicked.?.get(id).? else null,
                } });
            },
            20 => if (self.steps.len > 0 or self.answers_later or self.shows_loading) {
                self.note(.{ .client_gets = .{ .event_kind = kind, .reason = @intFromEnum((try dec.readNavigationAborted()).reason) } });
            },
            22 => if (self.answers_later) {
                self.note(.{ .client_gets = .{ .event_kind = kind, .id = self.clicked.?.get((try dec.readActivated()).node_id).? } });
            },
            23 => {
                const refreshed = try dec.readRefreshed();
                self.note(.{ .client_gets = .{ .event_kind = kind, .id = self.clicked.?.get(refreshed.node_id).?, .has_waited = refreshed.has_waited } });
            },
            else => {},
        }
    }

    // --- What somebody does

    fn list(self: *App, texts: []const []const u8) ![]const u8 {
        var enc = wire.Encoder.init(self.arena);
        try enc.writeStrList(texts);
        return enc.buf.items;
    }

    fn dispatch(self: *App, event: types.InputEvent) !void {
        var enc = wire.Encoder.init(self.arena);
        try enc.writeInputEvent(&event);
        capi.crane_mock_host_dispatch_input(self.host, self.tab_id, .fromSlice(enc.buf.items));
    }

    fn run(self: *App, node_id: u64, name: []const u8, arguments: []const []const u8) !void {
        try std.testing.expectEqual(.ok, capi.crane_mock_host_run_script(self.host, self.tab_id, node_id, .fromSlice(name), .fromSlice(try self.list(arguments)), null));
    }

    /// What a script gets, as JSON
    fn ask(self: *App, name: []const u8, arguments: []const []const u8) ![]const u8 {
        return (try self.responseTo(name, arguments)).value;
    }

    /// The same if there is no page. Then there is no script either, and nothing that it could find.
    fn find(self: *App, name: []const u8, arguments: []const []const u8) ![]const u8 {
        const found = try self.responseTo(name, arguments);
        return if (found == .value) found.value else "null";
    }

    fn responseTo(self: *App, name: []const u8, arguments: []const []const u8) !types.CallResponse {
        var response: capi.COwnedBytes = undefined;
        try std.testing.expectEqual(.ok, capi.crane_mock_host_run_script(self.host, self.tab_id, 0, .fromSlice(name), .fromSlice(try self.list(arguments)), &response));
        defer capi.crane_bytes_free(response);
        var dec = wire.Decoder.init(response.ptr.?[0..response.len]);
        return dec.readCallResponse(self.arena);
    }

    /// Begins a view transition, changes its types, or ends its `update`.
    fn move(self: *App, step: *const Step, name: []const u8) !void {
        var arguments: std.ArrayList([]const u8) = .empty;
        if (self.transitions.get(step.transition)) |number| try arguments.append(self.arena, number);
        try arguments.appendSlice(self.arena, step.types);
        const value = try self.ask(name, arguments.items);
        if (!self.transitions.contains(step.transition)) try self.transitions.put(self.arena, step.transition, value);
    }

    fn listen(self: *App, listener: ?[]const u8, answers_after_ms: u64) !void {
        const does = std.meta.stringToEnum(enum { cancels, does_nothing, hangs }, listener.?).?;
        const time = try std.fmt.allocPrint(self.arena, "{d}", .{answers_after_ms});
        try self.run(0, "addEventListener", switch (does) {
            .cancels => &.{ "beforeunload", "preventDefault", time },
            .hangs => &.{ "beforeunload", "hang" },
            .does_nothing => &.{"beforeunload"},
        });
    }

    fn respondFile(self: *App, path: ?[]const u8) !void {
        var enc = wire.Encoder.init(self.arena);
        try enc.writeFileResponse(&.{ .path = path });
        capi.crane_mock_host_respond_file(self.host, self.file, .fromSlice(enc.buf.items));
    }

    fn query(self: *App, kind: u32) !wire.Decoder {
        var found: capi.COwnedBytes = undefined;
        try std.testing.expectEqual(.ok, capi.crane_mock_host_query(self.host, kind, self.tab_id, &found));
        defer capi.crane_bytes_free(found);
        return .init(try self.arena.dupe(u8, if (found.ptr) |bytes| bytes[0..found.len] else ""));
    }

    /// All elements of the page in front, each one before those in it. None if there is no page.
    fn everything(self: *App) ![]const types.SubtreeNode {
        var dec = try self.query(3);
        if (dec.remaining() == 0) return &.{};
        var found: std.ArrayList(types.SubtreeNode) = .empty;
        try found.append(self.arena, try dec.readSubtreeNode(self.arena));
        var i: usize = 0;
        while (i < found.items.len) : (i += 1) try found.insertSlice(self.arena, i + 1, found.items[i].children);
        return found.items;
    }

    /// The element that somebody is about to click
    fn withId(self: *App, id: []const u8) !u64 {
        for (try self.everything()) |node| if (std.mem.eql(u8, node.getAttribute("id") orelse continue, id)) {
            if (self.clicked) |*clicked| try clicked.put(self.arena, node.id, id);
            return node.id;
        };
        return error.NoSuchElement;
    }

    fn nameOf(self: *App, node_id: u64) ![]const u8 {
        for (try self.everything()) |node| if (node.id == node_id) return node.getAttribute("id") orelse node.tag_name;
        return error.NoSuchElement;
    }

    /// How far down an element is. Everything in the stack is 2,000 points high. A text field is alone in a box.
    fn placeOf(self: *App, node_id: u64) !f64 {
        for (try self.everything()) |node| if (std.mem.eql(u8, node.tag_name, "VStack")) for (node.children, 0..) |child, i| {
            if (child.id == node_id or (child.children.len > 0 and child.children[0].id == node_id)) return @floatFromInt(i * 2000);
        };
        return error.NotInTheStack;
    }

    /// Compares what is on the screen with what the step says.
    fn look(self: *App, step: *const Step) !void {
        if (step.scrolled_to) |position| try std.testing.expectEqual(position, self.position);
        var focus: ?[]const u8 = null;
        var target: ?[]const u8 = null;
        for (try self.everything()) |node| {
            if (node.interaction_states & types.InteractionStates.focus != 0) focus = node.getAttribute("id");
            for (node.resolved_style_statements orelse &.{}) |style| if (std.mem.eql(u8, style, "bold()")) {
                target = node.getAttribute("id");
            };
        }
        try std.testing.expectEqualDeep(step.focus, focus);
        try std.testing.expectEqualDeep(step.target, target);
    }

    fn expectHistory(self: *App, step: *const Step) !void {
        var history = try self.query(4);
        try std.testing.expectEqual(step.history.index, try history.readI32());
        _ = try history.readI32();
        try std.testing.expectEqual(step.history.urls.len, try history.readU32());
        for (step.history.urls) |url| try std.testing.expectEqualStrings(url, try history.readStrBorrowed());
    }

    /// Compares what the page has kept with what the step says. `keys` are all that a script could have in `sessionStorage`.
    fn expectKept(self: *App, step: *const Step, keys: []const []const u8) !void {
        try std.testing.expectEqual(step.scrolled_to, self.position);
        try std.testing.expectEqualStrings(step.state orelse "null", try self.find("history.state", &.{}));
        for (keys) |key| {
            const value = try std.json.Stringify.valueAlloc(self.arena, step.session_storage.map.get(key), .{});
            try std.testing.expectEqualStrings(value, try self.find("sessionStorage.getItem", &.{key}));
        }
        for (try self.everything()) |node| {
            const typed = step.typed.map.get(node.getAttribute("id") orelse continue);
            switch (node.control_state) {
                .text => |text| try std.testing.expectEqualStrings(if (typed) |value| value.string else "", text.value),
                .checked => |is_on| try std.testing.expectEqual(if (typed) |value| value.bool else false, is_on),
                else => {},
            }
        }
    }

    /// The scroll view is at `position`.
    fn reportPosition(self: *App, is_from_user: bool) !void {
        for (try self.everything()) |node| if (std.mem.eql(u8, node.getAttribute("id") orelse continue, "main")) {
            capi.crane_geometry_update_scroll(self.geometry, node.id, .{ .offset_y = self.position, .content_height = 10_000, .viewport_height = 800 }, is_from_user);
            return capi.crane_mock_host_notify_layout_updated(self.host, self.tab_id);
        };
    }

    /// The form of the page in front
    fn form(self: *App) !types.SubtreeNode {
        var dec = try self.query(3);
        return (try dec.readSubtreeNode(self.arena)).children[0];
    }

    /// The text field in the tab that the user has chosen
    fn field(self: *App) !types.SubtreeNode {
        for ((try self.form()).children) |child| {
            if (std.mem.eql(u8, child.getAttribute("id") orelse continue, self.tab)) return child;
        }
        return error.NoSuchTab;
    }

    /// A client knows an entry by its key.
    fn returnTo(self: *App, url: []const u8, left: []const []const u8) !void {
        const keys = try self.arena.alloc([]const u8, left.len);
        for (left, keys) |one, *key| key.* = self.keys.get(one).?;
        capi.crane_mock_host_return_to_entry(self.host, self.tab_id, .fromSlice(self.keys.get(url).?), .fromSlice(url), .fromSlice(try self.list(keys)));
    }

    fn change(self: *App, op: types.RenderOp) !void {
        var ops = wire.Encoder.init(self.arena);
        try ops.writeU32(1);
        try ops.writeRenderOp(&op);
        try std.testing.expectEqual(.ok, capi.crane_mock_host_emit_ops(self.host, self.tab_id, .fromSlice(ops.buf.items), .fromSlice(""), false, 0, null));
    }

    fn setAttribute(self: *App, node_id: u64, name: []const u8, value: []const u8) !void {
        try self.change(.{ .set_attribute = .{ .node_id = node_id, .name = name, .value = value } });
    }

    /// A script calls `confirm()`, and waits for the answer.
    fn openDialog(self: *App) !void {
        var enc = wire.Encoder.init(self.arena);
        try enc.writeDialogRequest(&.{ .id = 1, .tab_id = self.tab_id, .kind = .confirm, .origin = site, .message = "Really?" });
        capi.crane_mock_host_emit_dialog(self.host, .fromSlice(enc.buf.items));
    }

    /// A script calls `waitUntil` of the last `refresh` of an element.
    fn waitUntil(self: *App, step: *const Step) !void {
        var response: capi.COwnedBytes = undefined;
        const status = capi.crane_mock_host_run_script(self.host, self.tab_id, try self.withId(step.id.?), .fromSlice("event.waitUntil"), .{}, &response);
        try std.testing.expectEqual(.ok, status);
        defer capi.crane_bytes_free(response);
        var dec = wire.Decoder.init(response.ptr.?[0..response.len]);
        const result = try dec.readCallResponse(self.arena);
        if (step.throws) |name| return std.testing.expectEqualStrings(name, result.@"error".name);
        try self.promises.put(self.arena, step.promise, result.value);
    }

    /// Changes the address of the form, and returns it.
    fn formTo(self: *App, url: []const u8) !types.SubtreeNode {
        const form_node = try self.form();
        try self.setAttribute(form_node.id, "action", url);
        return form_node;
    }

    /// The user taps a link with this address. A page without one stands for the same.
    fn follow(self: *App, url: []const u8, hint: u8) !void {
        const name, const attribute = if (hint == 1) .{ "push", "destination" } else .{ "in place", "NavigateUri" };
        const link = self.withId(name) catch return capi.crane_mock_host_navigate(self.host, self.tab_id, .fromSlice(url), hint);
        try self.setAttribute(link, attribute, url);
        try self.dispatch(.{ .activate = link });
    }

    fn act(self: *App, step: *const Step) !void {
        if (step.answers.len > 0) self.answers = step.answers;
        if (step.while_it_loads) |script| self.form_of_new_page = script.url;
        const host, const tab_id = .{ self.host, self.tab_id };
        if (step.time_passes_ms) |time| return capi.crane_mock_host_advance_clock(host, time);
        if (step.disk_has_room_for) |bytes| return capi.crane_mock_host_set_disk_space(host, bytes);
        if (step.system != null) return self.restart(step);
        if (step.script) |name| {
            if (step.listener != null) return self.listen(step.listener, step.answers_after_ms);
            if (std.mem.eql(u8, name, "removeEventListener")) return self.run(0, name, &.{"beforeunload"});
            if (std.mem.eql(u8, name, "click")) {
                self.stops_clicks = step.stopped;
                return self.run(try self.withId(step.id.?), name, &.{});
            }
            if (std.mem.eql(u8, name, "submit")) return self.run(try self.withId(step.id.?), name, &.{});
            if (std.mem.eql(u8, name, "setAttribute")) return self.setAttribute(try self.withId(step.id.?), "title", "New");
            if (std.mem.eql(u8, name, "confirm")) return self.openDialog();
            if (std.mem.eql(u8, name, "event.waitUntil")) return self.waitUntil(step);
            if (std.mem.eql(u8, name, "promise.settled")) return self.run(0, name, &.{self.promises.get(step.promise).?});
            if (std.mem.eql(u8, name, "remove")) {
                self.removed = try self.withId(step.id.?);
                return self.change(.{ .remove_node = self.removed });
            }
            if (step.transition.len > 0) return self.move(step, name);
            if (std.mem.eql(u8, name, "form.submit")) return self.run((try self.formTo(step.url)).id, "submit", &.{});
            if (std.mem.eql(u8, name, "history.go")) return self.run(0, name, &.{try std.fmt.allocPrint(self.arena, "{d}", .{step.by})});
            if (step.key) |key| return self.run(0, name, &.{ key, step.value.? });
            if (step.value) |value| return self.run(0, name, if (step.url.len > 0) &.{ step.url, value } else &.{value});
            return self.run(0, name, if (step.url.len > 0) &.{step.url} else &.{});
        }
        if (step.server != null and self.answers_later) {
            const result = capi.crane_mock_host_send_answer(host, self.request, .fromSlice(try self.encode(step.answer, self.page)));
            return std.testing.expectEqual(.sent, result);
        }
        if (step.server != null) {
            const result = capi.crane_mock_host_send_body(host, self.request, .fromSlice(step.body), @intFromEnum(step.ending));
            return std.testing.expectEqualStrings(step.result, @tagName(result));
        }
        const Action = enum { taps, pulls, types, switches_on, scrolls, chooses_a_tab, opens, follows_a_link, sends_the_form, goes_back, goes_to_another_stack, reloads, retries, retries_the_file, closes_the_window, goes_through_the_history, answers, opens_a_tab, names_a_place, refuses_the_file, says_that_memory_is_critical, stops };
        switch (std.meta.stringToEnum(Action, step.user orelse step.app orelse step.client.?).?) {
            .types => if (step.text.len > 0) {
                self.edits += 1;
                const node_id = if (step.id) |id| try self.withId(id) else (try self.field()).id;
                try self.dispatch(.{ .edit_control = .{ .node_id = node_id, .state = .{ .text = .{ .value = step.text } }, .edit_revision = self.edits, .is_final = true } });
            } else try self.dispatch(.{ .key = .{ .node_id = null, .key = "a", .code = "KeyA", .is_down = true, .modifiers = 0 } }),
            .switches_on => {
                self.edits += 1;
                try self.dispatch(.{ .edit_control = .{ .node_id = try self.withId(step.id.?), .state = .{ .checked = true }, .edit_revision = self.edits, .is_final = true } });
            },
            .scrolls => {
                self.position = step.to;
                try self.reportPosition(true);
            },
            .chooses_a_tab => self.tab = step.tab,
            .says_that_memory_is_critical => capi.crane_mock_host_notify_memory_pressure(host, 1),
            .opens => if (step.by_a_router) {
                // Without an address, only the script knows where the link leads.
                try self.dispatch(.{ .activate = try self.withId("push") });
                try self.run(0, "history.pushState", &.{step.url});
            } else capi.crane_mock_host_navigate(host, tab_id, .fromSlice(step.url), step.presentation_hint),
            .follows_a_link => try self.follow(step.url, step.presentation_hint),
            .taps => {
                self.stops_clicks, self.calls = .{ step.stopped, step.calls };
                try self.dispatch(.{ .activate = self.withId(step.id.?) catch self.removed });
            },
            .pulls => {
                self.calls = step.calls;
                try self.dispatch(.{ .custom_event = .{ .node_id = try self.withId(step.id.?), .name = "refresh", .detail_json = null, .is_from_user = true } });
            },
            .sends_the_form => try self.dispatch(.{ .activate = (try self.formTo(step.url)).children[0].id }),
            // With several stacks, the client names the entries.
            .goes_back => if (step.client_calls.len == 0) capi.crane_mock_host_go_history(host, tab_id, -step.by),
            .goes_to_another_stack => try self.returnTo(step.url, &.{}),
            .reloads => capi.crane_mock_host_reload(host, tab_id),
            .stops => capi.crane_mock_host_stop(host, tab_id),
            .retries => capi.crane_mock_host_retry(host, tab_id, step.user != null),
            .retries_the_file => capi.crane_mock_host_retry_file(host, self.file),
            .closes_the_window => capi.crane_mock_host_close_tab(host, tab_id, step.user != null),
            .goes_through_the_history => capi.crane_mock_host_go_history(host, tab_id, step.by),
            .answers => {
                self.calls = step.calls;
                var enc = wire.Encoder.init(self.arena);
                try enc.writeDialogResponse(&.{ .accepted = step.accepted });
                capi.crane_mock_host_respond_dialog(host, self.question, .fromSlice(enc.buf.items));
            },
            .opens_a_tab => try self.openTab(step.url, false),
            .names_a_place => try self.respondFile(self.path),
            .refuses_the_file => try self.respondFile(null),
        }
    }

    /// False if something else has happened than the step says
    fn check(self: *App, step: *const Step) !bool {
        self.log.clearRetainingCapacity();
        try self.act(step);
        for (step.client_calls) |call| switch (call.call) {
            .returnToEntry => try self.returnTo(call.url, call.left),
            .forgetEntry => capi.crane_mock_host_forget_entry(self.host, self.tab_id, .fromSlice(self.keys.get(call.url).?)),
            .navigate => capi.crane_mock_host_navigate(self.host, self.tab_id, .fromSlice(call.url), 0),
            .restoreTab => {
                const status = capi.crane_mock_host_restore_tab(self.host, self.tab_id, .fromSlice(self.saved), .fromSlice(self.keys.get(call.url).?));
                try std.testing.expectEqualStrings(call.result, @tagName(status));
            },
        };
        return self.hasHappened(step);
    }

    fn hasHappened(self: *App, step: *const Step) !bool {
        var is_same = step.expected.len == self.log.items.len;
        for (step.expected, 0..) |value, i| {
            const expected = try std.json.Stringify.valueAlloc(self.arena, value, .{});
            is_same = is_same and std.mem.eql(u8, expected, self.log.items[i]);
        }
        return is_same;
    }

    /// Compares the last one of `steps` with what has happened since, and returns the next one.
    fn begin(self: *App) !?*const Step {
        if (self.begun > 0 and !self.is_wrong and !try self.hasHappened(&self.steps[self.begun - 1])) {
            self.is_wrong = true;
            std.debug.print("in step {d}, this has happened:\n", .{self.begun});
            for (self.log.items) |line| std.debug.print("  {s}\n", .{line});
        }
        self.log.clearRetainingCapacity();
        if (self.begun == self.steps.len) return null;
        defer self.begun += 1;
        return &self.steps[self.begun];
    }

    /// What everybody does while the server works on its answer. The page of the last request always comes first.
    fn waitForAnswer(self: *App, url: []const u8) !?Answer {
        while (try self.begin()) |step| {
            if (step.server == null) {
                try self.act(step);
                continue;
            }
            if (!std.mem.eql(u8, step.url, url)) self.is_wrong = true;
            return step.answer;
        }
        self.is_wrong = true;
        return null;
    }

    fn play(self: *App, steps: []const Step) !void {
        for (steps, 1..) |*step, number| {
            if (try self.check(step)) continue;
            std.debug.print("in step {d}, this has happened:\n", .{number});
            for (self.log.items) |line| std.debug.print("  {s}\n", .{line});
            return error.SomethingElseHasHappened;
        }
    }
};

fn parse(comptime Suite: type, arena: std.mem.Allocator, comptime file: []const u8) !Suite {
    return std.json.parseFromSliceLeaky(Suite, arena, @embedFile(file), .{ .ignore_unknown_fields = true });
}

test "fyre-tck a page asks before the user leaves it" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Scenario = struct { id: []const u8, pages: []const Page, is_script_closable: bool, entry_that_can_ask: i32, steps: []const Step };
    const suite = try parse(struct { scenarios: []const Scenario }, arena, "leaving.json");
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        var app = App{ .arena = arena };
        try app.start(&.{site});
        defer capi.crane_mock_host_destroy(app.host);
        for (scenario.pages) |page| try app.serve(page.url);
        try app.openPages(scenario.pages, scenario.is_script_closable);
        try std.testing.expectEqual(scenario.entry_that_can_ask, app.entry_that_can_ask);
        app.play(scenario.steps) catch {
            failures += 1;
            std.debug.print("in {s}\n", .{scenario.id});
        };
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck several stacks share one history" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const suite = try parse(struct { scenarios: []const struct { id: []const u8, steps: []const Step } }, arena, "stacks.json");
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        var app = App{ .arena = arena, .events = &.{ "beforeunload", "popstate" }, .paths = &.{
            "/mail", "/other", "/profile", "/password", "/reply", "/answer", "/about", "/question", "/order", "/start", "/login",
        } };
        try app.launch();
        defer capi.crane_mock_host_destroy(app.host);
        for (scenario.steps, 1..) |*step, number| {
            errdefer std.debug.print("in step {d} of {s}\n", .{ number, scenario.id });
            if (step.listener == null and step.script != null and std.mem.eql(u8, step.script.?, "addEventListener")) {
                try app.listen("cancels", 0);
                continue;
            }
            app.play(step[0..1]) catch {
                failures += 1;
                std.debug.print("in step {d} of {s}\n", .{ number, scenario.id });
                break;
            };
            try app.expectHistory(step);
            // While the engine asks whether to send a form again, the user can already look at its page.
            app.tab = step.tab;
            const stack = step.stacks.map.get(step.tab).?;
            const front = step.history.urls[@intCast(step.history.index)];
            if (stack.len > 0 and !std.mem.eql(u8, stack[stack.len - 1], front)) continue;
            try std.testing.expectEqualStrings(step.text, (try app.field()).control_state.text.value);
        }
    }
    try std.testing.expectEqual(0, failures);
}

// Another stack still shows each of the pages, so the user leaves none of them. Whatever step counts at the end, the page to which the
// other one leads waits as it was.
test "fyre-tck three threads go to two pages at the same time" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var app = App{ .arena = arena_state.allocator() };
    try app.start(&.{site});
    defer capi.crane_mock_host_destroy(app.host);
    const mail, const other = .{ site ++ "/mail", site ++ "/other" };
    for ([_][]const u8{ mail, other }) |url| try app.serve(url);
    try app.openPages(&.{ .{ .url = site ++ "/" }, .{ .url = mail } }, false);
    try app.act(&.{ .user = "types", .text = "Ada" });
    try app.act(&.{ .user = "opens", .url = other, .presentation_hint = 1 });
    // The hook of the pages would run in all threads.
    capi.crane_mock_host_set_event_hook(app.host, null, null, null);
    for (0..200) |round| {
        errdefer std.debug.print("in round {d}\n", .{round});
        var waiting = std.atomic.Value(usize).init(3);
        var threads: [3]std.Thread = undefined;
        for (&threads, [_][]const u8{ mail, site ++ "/", mail }) |*thread, url| thread.* = try std.Thread.spawn(.{}, struct {
            fn run(host: @TypeOf(app.host), tab_id: u64, entry: []const u8, address: []const u8, others: *std.atomic.Value(usize)) void {
                _ = others.fetchSub(1, .acq_rel);
                while (others.load(.acquire) > 0) std.Thread.yield() catch {};
                capi.crane_mock_host_return_to_entry(host, tab_id, .fromSlice(entry), .fromSlice(address), .fromSlice(""));
            }
        }.run, .{ app.host, app.tab_id, app.keys.get(url).?, url, &waiting });
        for (threads) |thread| thread.join();
        try app.returnTo(mail, &.{});
        try std.testing.expectEqualStrings("Ada", (try app.field()).control_state.text.value);
        try app.returnTo(other, &.{});
    }
}

test "fyre-tck steps and jumps within a page" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Scenario = struct { id: []const u8, url: []const u8, vml: []const u8, other: ?struct { vml: []const u8 }, steps: []const Step };
    const suite = try parse(struct { scenarios: []const Scenario }, arena, "within_a_page.json");
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        var app = App{ .arena = arena, .page = scenario.vml, .events = &.{ "beforeunload", "popstate", "hashchange" }, .geometry = capi.crane_geometry_create() };
        if (scenario.other) |other| app.other_page = other.vml;
        defer capi.crane_geometry_destroy(app.geometry);
        try app.start(&.{site});
        defer capi.crane_mock_host_destroy(app.host);
        // Without the site, a route also answers to an address with a place.
        for ([_][]const u8{ "/article", "/other" }) |path| try app.serve(path);
        try app.openPages(&.{}, false);
        try std.testing.expectEqual(.ok, capi.crane_mock_host_set_geometry(app.host, app.tab_id, app.geometry));
        capi.crane_mock_host_navigate(app.host, app.tab_id, .fromSlice(scenario.url), 0);
        for (scenario.steps, 1..) |*step, number| {
            errdefer std.debug.print("in step {d} of {s}\n", .{ number, scenario.id });
            try app.reportPosition(false);
            app.play(step[0..1]) catch {
                failures += 1;
                std.debug.print("in step {d} of {s}\n", .{ number, scenario.id });
                break;
            };
            try app.look(step);
        }
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck a link, and a router that opens the next page itself" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Scenario = struct { id: []const u8, url: []const u8, vml: []const u8, steps: []const Step };
    const suite = try parse(struct { elements: []const types.ElementDefinitionSpec, scenarios: []const Scenario }, arena, "links.json");
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        errdefer std.debug.print("in {s}\n", .{scenario.id});
        var app = App{ .arena = arena, .page = scenario.vml, .events = &.{ "click", "beforeunload", "popstate", "hashchange" }, .elements = suite.elements, .clicked = .empty };
        try app.start(&.{site});
        defer capi.crane_mock_host_destroy(app.host);
        for ([_][]const u8{ "/mail", "/orders", "/profile", "/search" }) |path| try app.serve(path);
        try app.openPages(&.{.{ .url = scenario.url }}, false);
        app.play(scenario.steps) catch {
            failures += 1;
            std.debug.print("in {s}\n", .{scenario.id});
        };
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck what a client hears while a page loads" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Scenario = struct { id: []const u8, starts_empty: bool, steps: []const Step };
    const suite = try parse(struct { elements: []const types.ElementDefinitionSpec, vml: []const u8, first_steps: []const Step, scenarios: []const Scenario }, arena, "loading.json");
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        errdefer std.debug.print("in {s}\n", .{scenario.id});
        var app = App{ .arena = arena, .page = suite.vml, .elements = suite.elements, .clicked = .empty };
        try app.start(&.{site});
        defer capi.crane_mock_host_destroy(app.host);
        // Without the site, a route also answers to an address with a query.
        for ([_][]const u8{ "/start", "/news", "/prices", "/search", "/orders", "/login", "/help" }) |path| try app.serve(path);
        try app.openTab("", false);
        const first: []const Step = if (scenario.starts_empty) &.{} else suite.first_steps;
        app.steps = try std.mem.concat(arena, Step, &.{ first, scenario.steps });
        while (try app.begin()) |step| {
            if (step.server != null) app.is_wrong = true else try app.act(step);
        }
        if (!app.is_wrong) continue;
        failures += 1;
        std.debug.print("in {s}\n", .{scenario.id});
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck when a click is over" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Scenario = struct { id: []const u8, steps: []const Step };
    const suite = try parse(struct { url: []const u8, elements: []const types.ElementDefinitionSpec, vml: []const u8, scenarios: []const Scenario }, arena, "taps.json");
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        errdefer std.debug.print("in {s}\n", .{scenario.id});
        var app = App{ .arena = arena, .page = suite.vml, .events = &.{ "click", "beforeunload", "popstate", "hashchange" }, .elements = suite.elements, .clicked = .empty, .shows_changes = true };
        try app.start(&.{site});
        defer capi.crane_mock_host_destroy(app.host);
        for ([_][]const u8{ "/mail", "/orders", "/help", "/search" }) |path| try app.serve(path);
        try app.openPages(&.{.{ .url = suite.url }}, true);
        app.answers_later = true;
        app.play(scenario.steps) catch {
            failures += 1;
            std.debug.print("in {s}\n", .{scenario.id});
        };
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck how long a page needs after the user has pulled it down" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const suite = try parse(struct { url: []const u8, vml: []const u8, scenarios: []const struct { id: []const u8, steps: []const Step } }, arena, "refresh.json");
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        errdefer std.debug.print("in {s}\n", .{scenario.id});
        var app = App{ .arena = arena, .page = suite.vml, .events = &.{"refresh"}, .clicked = .empty, .shows_changes = true };
        try app.start(&.{site});
        defer capi.crane_mock_host_destroy(app.host);
        for ([_][]const u8{ "/mail", "/next" }) |path| try app.serve(path);
        try app.openPages(&.{.{ .url = suite.url }}, false);
        app.play(scenario.steps) catch {
            failures += 1;
            std.debug.print("in {s}\n", .{scenario.id});
        };
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck what a script says about its next page" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Scenario = struct { id: []const u8, steps: []const Step };
    const suite = try parse(struct { url: []const u8, elements: []const types.ElementDefinitionSpec, vml: []const u8, scenarios: []const Scenario }, arena, "view_transitions.json");
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        errdefer std.debug.print("in {s}\n", .{scenario.id});
        var app = App{ .arena = arena, .page = suite.vml, .events = &.{ "click", "beforeunload", "popstate", "hashchange" }, .elements = suite.elements, .clicked = .empty, .shows_changes = true };
        try app.start(&.{site});
        defer capi.crane_mock_host_destroy(app.host);
        for ([_][]const u8{ "/orders", "/orders/new", "/orders/5", "/orders/43", "/search", "/thanks", "/b" }) |path| try app.serve(path);
        try app.openPages(&.{.{ .url = suite.url }}, false);
        app.play(scenario.steps) catch {
            failures += 1;
            std.debug.print("in {s}\n", .{scenario.id});
        };
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck what is there again after a restart" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Scenario = struct { id: []const u8, steps: []const Step };
    const suite = try parse(struct { sites: []const []const u8, elements: []const types.ElementDefinitionSpec, vml: []const u8, scenarios: []const Scenario }, arena, "restart.json");
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        var app = App{
            .arena = arena,
            .sites = suite.sites,
            .paths = &.{ "/orders", "/orders/42", "/item", "/help", "/thanks", "https://shop.example/" },
            .page = suite.vml,
            .events = &.{ "beforeunload", "popstate" },
            .elements = suite.elements,
            .clicked = .empty,
            .shows_loading = true,
            .geometry = capi.crane_geometry_create(),
        };
        defer capi.crane_geometry_destroy(app.geometry);
        try app.launch();
        defer capi.crane_mock_host_destroy(app.host);
        for (scenario.steps, 1..) |*step, number| {
            errdefer std.debug.print("in step {d} of {s}\n", .{ number, scenario.id });
            try app.reportPosition(false);
            app.play(step[0..1]) catch {
                failures += 1;
                std.debug.print("in step {d} of {s}\n", .{ number, scenario.id });
                break;
            };
            try app.expectHistory(step);
            try app.expectKept(step, &.{ "cart", "draft" });
        }
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck which addresses a link can have" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Case = struct {
        id: []const u8,
        page: ?[]const u8,
        sites: []const []const u8,
        address: []const u8,
        used_for: []const u8,
        expected: struct { allowed: bool, resolved: []const ?[]const u8 },
    };
    for ((try parse(struct { address_cases: []const Case }, arena, "url_and_injection.json")).address_cases) |case| {
        const element = switch (std.meta.stringToEnum(enum { link, navigation_link }, case.used_for) orelse continue) {
            .link => "Link",
            .navigation_link => "NavigationLink",
        };
        errdefer std.debug.print("in {s}\n", .{case.id});
        var app = App{ .arena = arena };
        try app.start(case.sites);
        defer capi.crane_mock_host_destroy(app.host);
        if (case.expected.allowed) try app.serve(case.expected.resolved[0].?);
        try app.openTab("", false);
        const page = try std.fmt.allocPrint(arena, "<{s} id=\"a\"/>", .{element});
        try std.testing.expectEqual(.ok, capi.crane_mock_host_load_vml(app.host, app.tab_id, .fromSlice(case.page.?), .fromSlice(page), null));
        const node_id = try app.withId("a");
        // As a script writes it. The parser would change some of the letters.
        try app.setAttribute(node_id, "destination", case.address);
        app.log.clearRetainingCapacity();
        try app.dispatch(.{ .activate = node_id });
        const expected = if (!case.expected.allowed)
            "{\"client_gets\":{\"event_kind\":4}}"
        else if (std.mem.eql(u8, case.used_for, "link"))
            try std.fmt.allocPrint(arena, "{{\"client_gets\":{{\"event_kind\":8,\"url\":\"{s}\",\"target\":0,\"has_user_activation\":true,\"window_name\":null,\"window_features\":\"\"}}}}", .{case.expected.resolved[0].?})
        else
            try std.fmt.allocPrint(arena, "{{\"server_gets\":{{\"method\":\"GET\",\"url\":\"{s}\"}}}}", .{case.expected.resolved[0].?});
        // A page of the app hears `beforeunload` first.
        const leads_to_page = case.expected.allowed and !std.mem.eql(u8, case.used_for, "link");
        try std.testing.expectEqualStrings(expected, app.log.items[@intFromBool(leads_to_page)]);
        if (!leads_to_page) try std.testing.expectEqual(1, app.log.items.len);
    }
}

test "fyre-tck a file from a server" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Scenario = struct { id: []const u8, something_is_there: bool, steps: []const Step, on_the_disk: ?[]const u8 };
    const suite = try parse(struct { scenarios: []const Scenario }, arena, "files.json");
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        var folder = std.testing.tmpDir(.{});
        defer folder.cleanup();
        const root = try folder.dir.realPathFileAlloc(std.testing.io, ".", arena);
        var app = App{ .arena = arena, .path = try std.fs.path.join(arena, &.{ root, "file" }) };
        if (scenario.something_is_there) try folder.dir.writeFile(std.testing.io, .{ .sub_path = "file", .data = "mine" });
        try app.start(&.{site});
        defer capi.crane_mock_host_destroy(app.host);
        if (scenario.steps[0].app == null) try app.openPages(&.{.{ .url = site ++ "/" }}, false);
        app.play(scenario.steps) catch {
            failures += 1;
            std.debug.print("in {s}\n", .{scenario.id});
        };
        const found = folder.dir.readFileAlloc(std.testing.io, "file", arena, .unlimited) catch null;
        try std.testing.expectEqualDeep(scenario.on_the_disk, @as(?[]const u8, found));
    }
    try std.testing.expectEqual(0, failures);
}

/// What an answer to a link leads to
const Outcome = struct {
    result: []const u8,
    failure: ?struct { event_kind: u32, status_code: ?i32, is_offline: bool } = null,
    file: ?struct { name: []const u8, type: []const u8, size: ?u64, is_attachment: bool } = null,

    fn of(arena: std.mem.Allocator, url: []const u8, answer: Answer) !Outcome {
        var app = App{ .arena = arena };
        try app.start(&.{site});
        defer capi.crane_mock_host_destroy(app.host);
        try app.openPages(&.{.{ .url = site ++ "/" }}, false);
        app.answers = &.{answer};
        // Without the site, a route also answers to addresses with a query.
        try app.serve(url[site.len .. std.mem.indexOfAny(u8, url, "?#") orelse url.len]);
        capi.crane_mock_host_navigate(app.host, app.tab_id, .fromSlice(url), 0);
        const Message = struct { client_gets: ?struct {
            event_kind: u32,
            status_code: ?i32 = null,
            is_offline: bool = false,
            name: []const u8 = "",
            type: []const u8 = "",
            size: ?u64 = null,
            is_attachment: bool = false,
        } = null };
        for (app.log.items) |line| {
            const message = (try std.json.parseFromSliceLeaky(Message, arena, line, .{ .ignore_unknown_fields = true })).client_gets orelse continue;
            switch (message.event_kind) {
                2 => return .{ .result = "shows_the_page" },
                5 => return .{ .result = "fails", .failure = .{ .event_kind = 5, .status_code = message.status_code, .is_offline = message.is_offline } },
                17 => return .{ .result = "is_a_file", .file = .{ .name = message.name, .type = message.type, .size = message.size, .is_attachment = message.is_attachment } },
                else => {},
            }
        }
        return .{ .result = "changes_nothing" };
    }
};

test "fyre-tck which answers are files" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Case = struct { id: []const u8, url: []const u8, status: u16, headers: std.json.ArrayHashMap([]const u8), body: []const u8 = "", body_hex: ?[]const u8 = null, expected: Outcome };
    for ((try parse(struct { answer_cases: []const Case }, arena, "files.json")).answer_cases) |case| {
        errdefer std.debug.print("in {s}\n", .{case.id});
        const answer = Answer{ .status = case.status, .headers = case.headers, .body = case.body, .body_hex = case.body_hex };
        try std.testing.expectEqualDeep(case.expected, try Outcome.of(arena, case.url, answer));
    }
}

test "fyre-tck the name of a file" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Case = struct { id: []const u8, content_disposition: ?[]const u8, url: []const u8, type: []const u8, name: []const u8 };
    for ((try parse(struct { name_cases: []const Case }, arena, "files.json")).name_cases) |case| {
        errdefer std.debug.print("in {s}\n", .{case.id});
        var answer = Answer{ .status = 200, .body = "a,b" };
        try answer.headers.map.put(arena, "Content-Type", case.type);
        if (case.content_disposition) |header| try answer.headers.map.put(arena, "Content-Disposition", header);
        const file = (try Outcome.of(arena, case.url, answer)).file orelse return error.NoFile;
        try std.testing.expectEqualStrings(case.name, file.name);
    }
}

test "fyre-tck where an address leads" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Case = struct {
        id: []const u8,
        sites: []const []const u8,
        address: []const u8,
        via: []const u8,
        has_user_activation: bool,
        tab_has_shown_a_document: bool,
        window_name: ?[]const u8,
        window_features: []const u8,
        answers: []const Answer = &.{},
        expected: struct { result: []const u8, engine_sends: ?std.json.Value },
    };
    for ((try parse(struct { cases: []const Case }, arena, "own_sites.json")).cases) |case| {
        // With an address of the app itself, the client decides.
        const via = std.meta.stringToEnum(enum { link, navigation_link, script, redirect, form_get, form_post, window_open }, case.via) orelse continue;
        errdefer std.debug.print("in {s}\n", .{case.id});
        const end = std.mem.indexOfScalar(u8, case.address, '?') orelse case.address.len;
        const field = if (end < case.address.len) "<TextField name=\"q\" value=\"cats\"/>" else "";
        const method = if (via == .form_post) "post" else "get";
        const page = switch (via) {
            .link => try std.fmt.allocPrint(arena, "<Link destination=\"{s}\"/>", .{case.address}),
            .navigation_link => try std.fmt.allocPrint(arena, "<NavigationLink destination=\"{s}\"/>", .{case.address}),
            else => try std.fmt.allocPrint(arena, "<WebForm action=\"{s}\" method=\"{s}\"><Button type=\"submit\"/>{s}</WebForm>", .{ case.address[0..end], method, field }),
        };
        var app = App{ .arena = arena };
        try app.start(case.sites);
        defer capi.crane_mock_host_destroy(app.host);
        const first, const passing = .{ try std.mem.concat(arena, u8, &.{ case.sites[0], "/" }), try std.mem.concat(arena, u8, &.{ case.sites[0], "/passing" }) };
        // An address can also lead to the first page again.
        for ([_][]const u8{ case.address, first, "https://bank.example/pay", site ++ "/thanks", passing }) |url| try app.serve(url);
        app.answers = if (via == .redirect) &.{.{ .status = 302, .location = case.address }} else case.answers;
        if (case.tab_has_shown_a_document) {
            try app.openTab("", false);
            try std.testing.expectEqual(.ok, capi.crane_mock_host_load_vml(app.host, app.tab_id, .fromSlice(first), .fromSlice(page), null));
            app.log.clearRetainingCapacity();
            const is_form = via == .form_get or via == .form_post;
            const is_link = via == .link or via == .navigation_link;
            if (case.has_user_activation and !is_form and !is_link) try app.dispatch(.{ .key = .{ .node_id = null, .key = "a", .code = "KeyA", .is_down = true, .modifiers = 0 } });
            // The document is the first node, then come the link, or the form and its button.
            if (is_link and case.has_user_activation) {
                try app.dispatch(.{ .activate = 2 });
            } else if (is_link) {
                try app.run(2, "click", &.{});
            } else if (is_form and case.has_user_activation) {
                try app.dispatch(.{ .activate = 3 });
            } else if (is_form) {
                try app.run(2, "submit", &.{});
            } else if (via == .script) {
                try app.run(0, "location.assign", &.{case.address});
            } else if (via == .window_open) {
                const arguments = [_][]const u8{ case.address, case.window_name orelse "_blank", case.window_features };
                try app.run(0, "window.open", if (case.window_features.len > 0) &arguments else arguments[0..2]);
            } else capi.crane_mock_host_navigate(app.host, app.tab_id, .fromSlice(passing), 0);
        } else try app.openTab(passing, false);

        const sent = if (case.expected.engine_sends) |value| try std.fmt.allocPrint(arena, "{{\"client_gets\":{f}}}", .{std.json.fmt(value, .{})}) else null;
        var pages: usize = 0;
        var failures: usize = 0;
        var has_sent = false;
        for (app.log.items) |line| {
            if (std.mem.indexOf(u8, line, "\"event_kind\":2,") != null) pages += 1;
            if (std.mem.indexOf(u8, line, "\"event_kind\":5,") != null) failures += 1;
            if (std.mem.indexOf(u8, line, "\"event_kind\":8,") == null) continue;
            try std.testing.expectEqualStrings(sent.?, line);
            has_sent = true;
        }
        try std.testing.expectEqual(@intFromBool(std.mem.eql(u8, case.expected.result, "navigate_tab")), pages);
        try std.testing.expectEqual(@intFromBool(std.mem.eql(u8, case.expected.result, "fails")), failures);
        try std.testing.expectEqual(sent != null, has_sent);
    }
}
"""

# What the engine makes of the styles of each page. Which modifiers there are, only a client can say, so the cases with `capabilities` are left out.
ZIG_STYLES_VERIFY = r"""
const std = @import("std");
const capi = @import("capi.zig");
const types = @import("types.zig");
const wire = @import("wire.zig");

const Case = struct {
    /// Null for a subcase
    id: ?[]const u8 = null,
    /// Empty for a case that only has subcases
    vml: []const u8 = "",
    vss: ?[]const u8 = null,
    dialect: []const u8 = "swiftui",
    elements: []types.ElementDefinitionSpec = &.{},
    attribute_references: []const []const u8 = &.{},
    capabilities: ?std.json.Value = null,
    subcases: []const Case = &.{},
    expected: struct {
        resolved_styles_by_id: std.json.ArrayHashMap([]const []const u8) = .{},
        fonts: ?[]const Font = null,
        hides: []const []const u8 = &.{},
    } = .{},
};
const Font = struct { family: []const u8, src_url: ?[]const u8 };

/// What the client hears about a page
const Client = struct {
    arena: std.mem.Allocator,
    fonts: std.ArrayList(Font) = .empty,
    messages: std.ArrayList([]const u8) = .empty,

    fn onEvent(ctx: ?*anyopaque, kind: u32, _: u64, payload: capi.CBytes) callconv(.c) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        self.read(kind, payload.toSlice().?) catch @panic("a broken message");
    }

    fn read(self: *Client, kind: u32, payload: []const u8) !void {
        var dec = wire.Decoder.init(payload);
        if (kind == 7) {
            const font = try dec.readFontFacePayload(self.arena);
            try self.fonts.append(self.arena, .{ .family = font.family, .src_url = font.src_url });
        } else if (kind == 4) {
            _ = try dec.readU64();
            _ = try dec.readU8();
            try self.messages.append(self.arena, try dec.readStrOwned(self.arena));
        }
    }
};

fn find(node: *const types.SubtreeNode, id: []const u8) ?*const types.SubtreeNode {
    if (std.mem.eql(u8, node.getAttribute("id") orelse "", id)) return node;
    return for (node.children) |*child| {
        if (find(child, id)) |found| break found;
    } else null;
}

/// Returns how many elements have other styles than the kit says.
fn check(arena: std.mem.Allocator, case: *const Case) !usize {
    if (case.vml.len == 0 or case.capabilities != null) return 0;
    var client = Client{ .arena = arena };
    const options = capi.MockHostOptions{ .struct_size = @sizeOf(capi.MockHostOptions), .mode = 0, .dialect = .fromSlice(case.dialect), .on_event = Client.onEvent, .event_ctx = &client };
    const host = capi.crane_mock_host_create(&options);
    defer capi.crane_mock_host_destroy(host);
    _ = capi.crane_mock_host_start(host);
    var manifest = wire.Encoder.init(arena);
    try manifest.writeDialectManifest(&.{ .dialect = case.dialect, .elements = case.elements, .attribute_references = case.attribute_references });
    try std.testing.expectEqual(.ok, capi.crane_mock_host_register_dialect_manifest(host, .fromSlice(manifest.buf.items), null));
    var tab_id: u64 = 0;
    try std.testing.expectEqual(.ok, capi.crane_mock_host_create_tab(host, .{}, .{}, false, &tab_id));
    const has_link = std.mem.indexOf(u8, case.vml, "/styles/app.vss") != null;
    if (has_link) _ = capi.crane_mock_host_register_stylesheet(host, .fromSlice("/styles/app.vss"), .fromSlice("text/swiftui+vss"), .fromSlice(case.vss.?), false);
    const sheet = if (case.vss) |vss| try std.fmt.allocPrint(arena, "<style>{s}</style>", .{vss}) else "";
    const page = if (has_link) case.vml else try std.fmt.allocPrint(arena, "<vml><head>{s}</head><body>{s}</body></vml>", .{ sheet, case.vml });
    try std.testing.expectEqual(.ok, capi.crane_mock_host_load_vml(host, tab_id, .fromSlice("https://app.example/"), .fromSlice(page), null));

    var tree: capi.COwnedBytes = undefined;
    try std.testing.expectEqual(.ok, capi.crane_mock_host_query(host, 3, tab_id, &tree));
    defer capi.crane_bytes_free(tree);
    var dec = wire.Decoder.init(tree.ptr.?[0..tree.len]);
    const root = try dec.readSubtreeNode(arena);
    var failures: usize = 0;
    var expected = case.expected.resolved_styles_by_id.map.iterator();
    while (expected.next()) |entry| {
        const styles = find(&root, entry.key_ptr.*).?.resolved_style_statements orelse &.{};
        if (types.stringSliceEql(styles, entry.value_ptr.*)) continue;
        failures += 1;
        std.debug.print("in {?s}: {s} has {f}\n", .{ case.id, entry.key_ptr.*, std.json.fmt(styles, .{}) });
    }
    const fonts = case.expected.fonts orelse return failures;
    try std.testing.expectEqualDeep(fonts, client.fonts.items);
    try std.testing.expect(client.messages.items.len > 0);
    for (client.messages.items) |message| for (case.expected.hides) |secret| {
        try std.testing.expect(std.mem.indexOf(u8, message, secret) == null);
    };
    return failures;
}

test "fyre-tck the styles of a page, and what loads for it" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const suite = try std.json.parseFromSliceLeaky(struct { cases: []const Case }, arena, @embedFile("vss_conformance.json"), .{ .ignore_unknown_fields = true });
    var failures: usize = 0;
    for (suite.cases) |*case| {
        errdefer std.debug.print("in {?s}\n", .{case.id});
        failures += try check(arena, case);
        for (case.subcases) |*subcase| failures += try check(arena, subcase);
    }
    try std.testing.expectEqual(0, failures);
}
"""


ZIG_RESOURCES_VERIFY = r"""
const std = @import("std");
const capi = @import("capi.zig");
const types = @import("types.zig");
const wire = @import("wire.zig");

const Answer = struct {
    status: u16 = 200,
    headers: std.json.ArrayHashMap([]const u8) = .{},
    body: []const u8 = "",
    /// So many letters `a`
    body_size: usize = 0,
    /// The name of one of the fonts of the suite
    font: ?[]const u8 = null,
    ending: enum { complete, more_follows, broken, nothing } = .complete,
};
/// What somebody does, and what comes out of it
const Step = struct {
    client: ?enum { wants, asks, shows, cancels, opens, closes_the_tab, loses_the_network } = null,
    server: ?enum { answers, sends } = null,
    id: u64 = 0,
    element: ?[]const u8 = null,
    kind: types.ResourceKind = .image,
    url: []const u8 = "",
    accept: []const u8 = "",
    max_bytes: ?u64 = null,
    range: ?types.ByteRange = null,
    knows_it: bool = false,
    cancels_after_part: ?u8 = null,
    base: []const u8 = "",
    urls: []const []const u8 = &.{},
    allowed: []const bool = &.{},
    web_frame: ?types.WebFrame = null,
    headers: []const [2][]const u8 = &.{},
    presentation_hint: u8 = 0,
    answer: ?Answer = null,
    body: []const u8 = "",
    font: ?[]const u8 = null,
    from: usize = 0,
    ending: types.BodyEnding = .complete,
    result: []const u8 = "",
    answers: []const Answer = &.{},
    expected: []const std.json.Value = &.{},
};
const Suite = struct {
    url: []const u8,
    vml: []const u8,
    cached: struct { url: []const u8, answer: Answer },
    fonts: std.json.ArrayHashMap([]const u8) = .{},
    scenarios: []const struct { id: []const u8, headers: []const [2][]const u8, steps: []const Step },
};

/// A client with one tab, and the servers of all websites. `log` has what they get, as it stands in the scenarios.
const App = struct {
    arena: std.mem.Allocator,
    suite: *const Suite,
    host: @typeInfo(@TypeOf(capi.crane_mock_host_create)).@"fn".return_type.? = undefined,
    tab_id: u64 = 0,
    log: std.ArrayList([]const u8) = .empty,
    page_headers: []const [2][]const u8 = &.{},
    answers: []const Answer = &.{},
    /// The last request
    request: u64 = 0,
    /// The bytes that have come since the last other event
    bytes: std.ArrayList(u8) = .empty,
    bytes_of: u64 = 0,
    /// How large the engine has said that the last font is, and which file is one
    font_size: ?u64 = null,
    font_id: ?u64 = null,
    cancels_after_part: ?u8 = null,
    version: ?[]const u8 = null,
    image_before: u64 = 0,
    font_in_the_head: u64 = 0,

    fn start(self: *App, url: []const u8, stylesheets: []const [2][]const u8) !void {
        const options = capi.MockHostOptions{ .struct_size = @sizeOf(capi.MockHostOptions), .mode = 0, .dialect = .fromSlice("swiftui"), .on_event = onEvent, .event_ctx = self };
        self.host = capi.crane_mock_host_create(&options);
        _ = capi.crane_mock_host_start(self.host);
        for (stylesheets) |sheet| {
            try std.testing.expectEqual(.ok, capi.crane_mock_host_register_stylesheet(self.host, .fromSlice(sheet[0]), .fromSlice("text/swiftui+vss"), .fromSlice(sheet[1]), false));
        }
        try self.serve(url, onPage, false);
        try std.testing.expectEqual(.ok, capi.crane_mock_host_create_tab(self.host, .fromSlice(url), .{}, false, &self.tab_id));
    }

    fn serve(self: *App, url: []const u8, handler: @typeInfo(@TypeOf(capi.crane_mock_host_register_dynamic_route)).@"fn".params[2].type.?, is_cached: bool) !void {
        try std.testing.expectEqual(.ok, capi.crane_mock_host_register_dynamic_route(self.host, .fromSlice(url), handler, self, null, is_cached));
    }

    // --- What everybody gets

    fn note(self: *App, value: anytype) void {
        const text = std.json.Stringify.valueAlloc(self.arena, value, .{ .emit_null_optional_fields = false }) catch @panic("out of memory");
        self.log.append(self.arena, text) catch @panic("out of memory");
    }

    fn noteBytes(self: *App) void {
        const count = self.bytes.items.len;
        if (count == 0) return;
        if (self.font_id == self.bytes_of) {
            const tables = self.tablesOf(self.bytes.items) catch &.{};
            if (self.font_size != count) std.debug.print("this font has {d} bytes, and not {?d}\n", .{ count, self.font_size });
            self.note(.{ .client_gets = .{ .event_kind = 21, .id = self.bytes_of, .part = 1, .tables = if (self.font_size == count) tables else &.{} } });
            self.bytes = .empty;
            return;
        }
        const is_long = count > 100;
        self.note(.{ .client_gets = .{
            .event_kind = 21,
            .id = self.bytes_of,
            .part = 1,
            .bytes = if (is_long) null else @as(?[]const u8, self.bytes.items),
            .count = if (is_long) @as(?usize, count) else null,
        } });
        self.bytes = .empty;
    }

    /// The names of the tables in a font. Each one has a place of its own, and the sum of the whole file is right.
    fn tablesOf(self: *App, font: []const u8) ![]const []const u8 {
        const number = struct {
            fn at(data: []const u8, place: usize) !u32 {
                return if (place + 4 > data.len) error.BrokenFont else std.mem.readInt(u32, data[place..][0..4], .big);
            }
        };
        const count = try number.at(font, 4) >> 16;
        var names: std.ArrayList([]const u8) = .empty;
        var free = 12 + 16 * count;
        for (0..count) |i| {
            const record = 12 + 16 * i;
            const place, const length = .{ try number.at(font, record + 8), try number.at(font, record + 12) };
            if (place < free or place % 4 != 0 or length == 0 or place + length > font.len) return error.BrokenFont;
            free = place + length;
            const name = font[record..][0..4];
            if (i > 0 and std.mem.order(u8, names.items[i - 1], name) != .lt) return error.BrokenFont;
            try names.append(self.arena, name);
        }
        var sum: u32 = 0;
        for (0..font.len / 4) |i| sum +%= try number.at(font, 4 * i);
        return if (sum == 0xB1B0AFBA and font.len % 4 == 0) names.items else error.BrokenFont;
    }

    fn fontNamed(self: *App, name: []const u8) ![]const u8 {
        const text = self.suite.fonts.map.get(name).?;
        const decoder = std.base64.standard.Decoder;
        const font = try self.arena.alloc(u8, try decoder.calcSizeForSlice(text));
        try decoder.decode(font, text);
        return font;
    }

    fn onPage(ctx: ?*anyopaque, _: capi.CBytes) callconv(.c) capi.COwnedBytes {
        const self: *App = @ptrCast(@alignCast(ctx.?));
        var headers: std.ArrayList(types.KeyValue) = .empty;
        for (self.page_headers) |header| headers.append(self.arena, .{ .key = header[0], .value = header[1] }) catch @panic("out of memory");
        return encode(self.arena, &.{ .headers = headers.items, .body = self.suite.vml });
    }

    fn onCache(ctx: ?*anyopaque, _: capi.CBytes) callconv(.c) capi.COwnedBytes {
        const self: *App = @ptrCast(@alignCast(ctx.?));
        return encode(self.arena, &(self.responseOf(&self.suite.cached.answer) catch @panic("out of memory")));
    }

    fn onRequest(ctx: ?*anyopaque, request_wire: capi.CBytes) callconv(.c) capi.COwnedBytes {
        const self: *App = @ptrCast(@alignCast(ctx.?));
        var dec = wire.Decoder.init(request_wire.toSlice().?);
        const request = dec.readRouteRequest(self.arena) catch @panic("a broken request");
        self.request = request.id;
        self.noteBytes();
        self.note(.{ .server_gets = .{
            .url = request.url,
            .origin = request.header("Origin"),
            .accept = if (std.mem.eql(u8, request.accept, "*/*")) null else @as(?[]const u8, request.accept),
            .range = request.header("Range"),
            .if_none_match = request.header("If-None-Match"),
            .if_modified_since = request.header("If-Modified-Since"),
        } });
        if (self.answers.len == 0) return encode(self.arena, &.{ .ending = .later });
        defer self.answers = self.answers[1..];
        if (self.answers[0].ending == .nothing) return .{};
        return encode(self.arena, &(self.responseOf(&self.answers[0]) catch @panic("out of memory")));
    }

    fn responseOf(self: *App, answer: *const Answer) !types.RouteResponse {
        var headers: std.ArrayList(types.KeyValue) = .empty;
        for (answer.headers.map.keys(), answer.headers.map.values()) |key, value| try headers.append(self.arena, .{ .key = key, .value = value });
        const letters = try self.arena.alloc(u8, answer.body_size);
        @memset(letters, 'a');
        return .{
            .status = answer.status,
            .content_type = answer.headers.map.get("Content-Type") orelse "",
            .location = answer.headers.map.get("Location"),
            .headers = headers.items,
            .body = if (letters.len > 0) letters else if (answer.font) |name| try self.fontNamed(name) else answer.body,
            .ending = std.meta.stringToEnum(types.BodyEnding, @tagName(answer.ending)).?,
        };
    }

    fn encode(arena: std.mem.Allocator, response: *const types.RouteResponse) capi.COwnedBytes {
        var enc = wire.Encoder.init(arena);
        enc.writeRouteResponse(response) catch @panic("out of memory");
        const copy = capi.crane_alloc_bytes(enc.buf.items.len);
        @memcpy(copy.ptr.?[0..copy.len], enc.buf.items);
        return copy;
    }

    fn onEvent(ctx: ?*anyopaque, kind: u32, _: u64, payload: capi.CBytes) callconv(.c) void {
        const self: *App = @ptrCast(@alignCast(ctx.?));
        self.hear(kind, payload.toSlice().?) catch @panic("a broken event");
    }

    fn hear(self: *App, kind: u32, payload: []const u8) !void {
        var dec = wire.Decoder.init(payload);
        if (kind == 7) self.font_in_the_head = (try dec.readFontFacePayload(self.arena)).node_id;
        if (kind == 4) {
            self.noteBytes();
            self.note(.{ .client_gets = .{ .event_kind = kind } });
        }
        if (kind != 21) return;
        const event = try dec.readResourceEvent(self.arena);
        if (event.part != .bytes or self.bytes_of != event.id) self.noteBytes();
        const part = @intFromEnum(event.part);
        switch (event.part) {
            .answer => |answer| {
                self.version = answer.version;
                self.font_size = answer.size;
                self.note(.{ .client_gets = .{
                    .event_kind = kind,
                    .id = event.id,
                    .part = part,
                    .url = answer.url,
                    .status = answer.status,
                    .type = answer.media_type,
                    .size = if (self.font_id == event.id) null else answer.size,
                    .offset = answer.offset,
                    .has_version = answer.version != null,
                    .can_be_kept = answer.can_be_kept,
                } });
            },
            .bytes => |bytes| {
                try std.testing.expect(bytes.len > 0 and bytes.len <= 256 * 1024);
                self.bytes_of = event.id;
                try self.bytes.appendSlice(self.arena, bytes);
            },
            .end => self.note(.{ .client_gets = .{ .event_kind = kind, .id = event.id, .part = part } }),
            .failure => |reason| self.note(.{ .client_gets = .{ .event_kind = kind, .id = event.id, .part = part, .reason = @intFromEnum(reason) } }),
        }
        if (self.cancels_after_part == part) capi.crane_mock_host_cancel_resource(self.host, event.id);
    }

    // --- What somebody does

    fn body(self: *App) !types.SubtreeNode {
        var found: capi.COwnedBytes = undefined;
        try std.testing.expectEqual(.ok, capi.crane_mock_host_query(self.host, 3, self.tab_id, &found));
        defer capi.crane_bytes_free(found);
        var dec = wire.Decoder.init(found.ptr.?[0..found.len]);
        return dec.readSubtreeNode(self.arena);
    }

    fn image(self: *App) !u64 {
        return (try self.body()).children[0].children[0].id;
    }

    fn idOf(self: *App, element: []const u8) !u64 {
        const Element = enum { image, @"image of the page before", @"font in the head", nobody };
        return switch (std.meta.stringToEnum(Element, element).?) {
            .image => self.image(),
            .@"image of the page before" => self.image_before,
            .@"font in the head" => self.font_in_the_head,
            .nobody => 999_999,
        };
    }

    fn wants(self: *App, step: *const Step) !void {
        self.font_id = if (step.kind == .font) step.id else null;
        var enc = wire.Encoder.init(self.arena);
        try enc.writeResourceRequest(&.{
            .id = step.id,
            .node_id = if (step.element) |element| try self.idOf(element) else 0,
            .kind = step.kind,
            .url = step.url,
            .accept = step.accept,
            .max_bytes = step.max_bytes,
            .known_version = if (step.knows_it) self.version else null,
            .range = step.range,
        });
        try std.testing.expectEqual(.ok, capi.crane_mock_host_load_resource(self.host, self.tab_id, .fromSlice(enc.buf.items)));
    }

    fn asks(self: *App, step: *const Step) !void {
        var enc = wire.Encoder.init(self.arena);
        try enc.writeStrList(step.urls);
        const node_id = if (step.element) |element| try self.idOf(element) else 0;
        var answers: capi.COwnedBytes = undefined;
        try std.testing.expectEqual(.ok, capi.crane_mock_host_check_resources(self.host, self.tab_id, node_id, @intFromEnum(step.kind), .fromSlice(step.base), .fromSlice(enc.buf.items), &answers));
        defer capi.crane_bytes_free(answers);
        try std.testing.expectEqual(step.urls.len, answers.len);
        for (step.urls, step.allowed, 0..) |url, is_allowed, i| {
            if (answers.ptr.?[i] == @intFromBool(is_allowed)) continue;
            std.debug.print("the answer for {s} is {d}\n", .{ url, answers.ptr.?[i] });
            return error.AnotherAnswer;
        }
    }

    fn shows(self: *App, step: *const Step) !void {
        const node_id = if (step.element) |element| try self.idOf(element) else 0;
        var answer: capi.COwnedBytes = undefined;
        try std.testing.expectEqual(.ok, capi.crane_mock_host_web_frame(self.host, self.tab_id, node_id, .fromSlice(step.url), &answer));
        defer capi.crane_bytes_free(answer);
        const expected = step.web_frame orelse return std.testing.expectEqual(0, answer.len);
        try std.testing.expect(answer.len > 0);
        var dec = wire.Decoder.init(answer.ptr.?[0..answer.len]);
        try std.testing.expectEqualDeep(expected, try dec.readWebFrame(self.arena));
        try dec.expectEnd();
    }

    fn act(self: *App, step: *const Step) !void {
        self.answers = step.answers;
        self.cancels_after_part = step.cancels_after_part;
        if (step.server) |action| {
            var enc = wire.Encoder.init(self.arena);
            if (action == .answers) try enc.writeRouteResponse(&(try self.responseOf(&step.answer.?)));
            const result = switch (action) {
                .answers => capi.crane_mock_host_send_answer(self.host, self.request, .fromSlice(enc.buf.items)),
                .sends => capi.crane_mock_host_send_body(self.host, self.request, .fromSlice(if (step.font) |name| (try self.fontNamed(name))[step.from..] else step.body), @intFromEnum(step.ending)),
            };
            try std.testing.expectEqualStrings(step.result, @tagName(result));
        } else switch (step.client.?) {
            .wants => try self.wants(step),
            .asks => try self.asks(step),
            .shows => try self.shows(step),
            .cancels => capi.crane_mock_host_cancel_resource(self.host, step.id),
            .opens => {
                self.image_before = try self.image();
                self.page_headers = step.headers;
                try self.serve(step.url, onPage, false);
                capi.crane_mock_host_navigate(self.host, self.tab_id, .fromSlice(step.url), step.presentation_hint);
            },
            .closes_the_tab => capi.crane_mock_host_close_tab(self.host, self.tab_id, false),
            .loses_the_network => capi.crane_mock_host_set_simulated_offline(self.host, true),
        }
        self.noteBytes();
        if (self.answers.len > 0) return error.TheServerHasNotBeenAsked;
    }

    fn play(self: *App, steps: []const Step) !void {
        for (steps) |step| for (step.expected) |value| if (value.object.get("server_gets")) |request| try self.serve(request.object.get("url").?.string, onRequest, false);
        try self.serve(self.suite.cached.url, onCache, true);
        for (steps, 1..) |*step, number| {
            self.log.clearRetainingCapacity();
            errdefer {
                std.debug.print("in step {d}, this has happened:\n", .{number});
                for (self.log.items) |line| std.debug.print("  {s}\n", .{line});
            }
            try self.act(step);
            var is_same = step.expected.len == self.log.items.len;
            for (step.expected, 0..) |value, i| {
                const expected = try std.json.Stringify.valueAlloc(self.arena, value, .{});
                is_same = is_same and std.mem.eql(u8, expected, self.log.items[i]);
            }
            if (!is_same) return error.SomethingElseHasHappened;
        }
    }
};

test "fyre-tck the files of a page" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const suite = try std.json.parseFromSliceLeaky(Suite, arena, @embedFile("resources.json"), .{ .ignore_unknown_fields = true });
    var failures: usize = 0;
    for (suite.scenarios) |scenario| {
        var app = App{ .arena = arena, .suite = &suite, .page_headers = scenario.headers };
        try app.start(suite.url, &.{});
        defer capi.crane_mock_host_destroy(app.host);
        app.play(scenario.steps) catch |err| {
            std.debug.print("{s}: {s}\n", .{ scenario.id, @errorName(err) });
            failures += 1;
        };
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck which styles of a page its server allows" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Case = struct { id: []const u8, headers: []const [2][]const u8, vml: []const u8, expected: struct { styles: []const []const u8, messages: usize } };
    const Policies = struct { url: []const u8, stylesheets: std.json.ArrayHashMap([]const u8), cases: []const Case };
    const policies = try std.json.parseFromSliceLeaky(Policies, arena, @embedFile("policies.json"), .{ .ignore_unknown_fields = true });
    var stylesheets: std.ArrayList([2][]const u8) = .empty;
    for (policies.stylesheets.map.keys(), policies.stylesheets.map.values()) |url, rules| try stylesheets.append(arena, .{ url, rules });
    var failures: usize = 0;
    for (policies.cases) |case| {
        const suite = Suite{ .url = policies.url, .vml = case.vml, .cached = undefined, .scenarios = &.{} };
        var app = App{ .arena = arena, .suite = &suite, .page_headers = case.headers };
        try app.start(policies.url, stylesheets.items);
        defer capi.crane_mock_host_destroy(app.host);
        // There is nothing else in the log than the messages in the console.
        const statements = (try app.body()).children[0].resolved_style_statements orelse &.{};
        var is_same = statements.len == case.expected.styles.len and app.log.items.len == case.expected.messages;
        for (statements[0..@min(statements.len, case.expected.styles.len)], 0..) |statement, i| {
            const expected = try std.fmt.allocPrint(arena, "{s}()", .{case.expected.styles[i]});
            is_same = is_same and std.mem.eql(u8, expected, statement);
        }
        if (is_same) continue;
        std.debug.print("{s}: {d} messages, and these styles count:", .{ case.id, app.log.items.len });
        for (statements) |statement| std.debug.print(" {s}", .{statement});
        std.debug.print("\n", .{});
        failures += 1;
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck which address a modifier means" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Case = struct { id: []const u8, stylesheets: std.json.ArrayHashMap([]const u8), vml: []const u8, expected: struct { statement: []const u8 } };
    const addresses = try std.json.parseFromSliceLeaky(struct { url: []const u8, cases: []const Case }, arena, @embedFile("addresses.json"), .{ .ignore_unknown_fields = true });
    var failures: usize = 0;
    for (addresses.cases) |case| {
        var stylesheets: std.ArrayList([2][]const u8) = .empty;
        for (case.stylesheets.map.keys(), case.stylesheets.map.values()) |url, rules| try stylesheets.append(arena, .{ url, rules });
        const suite = Suite{ .url = addresses.url, .vml = case.vml, .cached = undefined, .scenarios = &.{} };
        var app = App{ .arena = arena, .suite = &suite };
        try app.start(addresses.url, stylesheets.items);
        defer capi.crane_mock_host_destroy(app.host);
        const statements = (try app.body()).children[0].resolved_style_statements orelse &.{};
        // There is nothing else in the log than the messages in the console.
        if (statements.len == 1 and std.mem.eql(u8, statements[0], case.expected.statement) and app.log.items.len == 0) continue;
        std.debug.print("{s}: {d} messages, and the client gets", .{ case.id, app.log.items.len });
        for (statements) |statement| std.debug.print(" {s}", .{statement});
        std.debug.print(", not {s}\n", .{case.expected.statement});
        failures += 1;
    }
    try std.testing.expectEqual(0, failures);
}

test "fyre-tck from where a page loads its images and its fonts" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Case = struct { id: []const u8, page: ?[]const u8, address: []const u8, used_for: []const u8, redirects: []const []const u8, expected: struct { allowed: bool, resolved: []const ?[]const u8 } };
    const cases = (try std.json.parseFromSliceLeaky(struct { address_cases: []const Case }, arena, @embedFile("url_and_injection.json"), .{ .ignore_unknown_fields = true })).address_cases;
    const suite = Suite{ .url = "", .vml = "<AsyncImage/>", .cached = undefined, .scenarios = &.{} };
    var failures: usize = 0;
    for (cases) |case| {
        const kind = std.meta.stringToEnum(types.ResourceKind, case.used_for) orelse continue;
        var app = App{ .arena = arena, .suite = &suite };
        try app.start(case.page.?, &.{});
        defer capi.crane_mock_host_destroy(app.host);
        for (case.expected.resolved) |url| if (url) |known| if (!std.mem.startsWith(u8, known, "data:")) try app.serve(known, App.onRequest, false);
        const answers = try arena.alloc(Answer, case.redirects.len + 1);
        for (answers, 0..) |*answer, i| {
            answer.* = .{ .status = if (i < case.redirects.len) 302 else 200 };
            // Another website lets the page use its fonts.
            try answer.headers.map.put(arena, "Access-Control-Allow-Origin", "*");
            if (i < case.redirects.len) try answer.headers.map.put(arena, "Location", case.redirects[i]);
        }
        app.answers = answers;
        try app.wants(&.{ .id = 1, .kind = kind, .url = case.address });
        const last = app.log.items[app.log.items.len - 1];
        // There is no real font at any of these addresses, which the engine says with the reason 3. But it has asked for it.
        const loads = std.mem.eql(u8, last, "{\"client_gets\":{\"event_kind\":21,\"id\":1,\"part\":2}}") or
            std.mem.eql(u8, last, "{\"client_gets\":{\"event_kind\":21,\"id\":1,\"part\":3,\"reason\":3}}");
        const is_refused = std.mem.eql(u8, last, "{\"client_gets\":{\"event_kind\":21,\"id\":1,\"part\":3,\"reason\":1}}");
        if (loads == case.expected.allowed and is_refused != loads) continue;
        std.debug.print("{s}: {s}\n", .{ case.id, last });
        failures += 1;
    }
    try std.testing.expectEqual(0, failures);
}
"""


ZIG_ATTRIBUTES_VERIFY = r"""
const std = @import("std");
const types = @import("types.zig");
const vml_parser = @import("vml_parser.zig");
const vml_serializer = @import("vml_serializer.zig");

const Element = struct { tag_name: []const u8, attributes: std.json.ArrayHashMap([]const u8) };
const Case = struct { id: []const u8, vml: []const u8, expected: struct { elements: ?[]const Element = null } };

/// The elements of the document in its order, with all of their attributes
fn expectElements(allocator: std.mem.Allocator, document: *const types.SubtreeNode, expected: []const Element) !void {
    var stack: std.ArrayList(*const types.SubtreeNode) = .empty;
    try stack.append(allocator, document);
    var found: usize = 0;
    while (stack.pop()) |node| {
        var index = node.children.len;
        while (index > 0) : (index -= 1) try stack.append(allocator, &node.children[index - 1]);
        if (node.kind != .element and node.kind != .template) continue;
        try std.testing.expect(found < expected.len);
        try std.testing.expectEqualStrings(expected[found].tag_name, node.tag_name);
        try std.testing.expectEqual(expected[found].attributes.map.count(), node.attributes.len);
        for (node.attributes) |attribute| {
            try std.testing.expectEqualStrings(expected[found].attributes.map.get(attribute.key).?, attribute.value);
        }
        found += 1;
    }
    try std.testing.expectEqual(expected.len, found);
}

test "fyre-tck attributes are read and written as the kit says" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const options = std.json.ParseOptions{ .ignore_unknown_fields = true };
    const suite = try std.json.parseFromSliceLeaky(struct { cases: []const Case }, allocator, @embedFile("attributes.json"), options);
    for (suite.cases) |case| {
        errdefer std.debug.print("in {s}\n", .{case.id});
        var next_id: types.NodeID = 1;
        const document = vml_parser.parseRaw(allocator, case.vml, null, &next_id) catch |err| {
            try std.testing.expectEqual(error.MalformedVML, err);
            try std.testing.expect(case.expected.elements == null);
            continue;
        };
        const expected = case.expected.elements orelse return error.TheParserTookIt;
        try expectElements(allocator, &document, expected);
        // The engine writes the page so that it says the same.
        const written = try vml_serializer.serialize(allocator, &document);
        const again = try vml_parser.parseRaw(allocator, written, null, &next_id);
        try expectElements(allocator, &again, expected);
    }
}
"""


# What a whole document and a part of one can hold.
ZIG_DOCUMENTS_VERIFY = r"""
const std = @import("std");
const types = @import("types.zig");
const vml_parser = @import("vml_parser.zig");

const NotShown = struct { in: []const u8, text: []const u8 };
const Page = struct { id: []const u8, vml: []const u8, expected: struct { body: []const []const u8, not_shown: ?NotShown } };
const Part = struct { id: []const u8, part: []const u8, expected: struct { elements: ?[]const []const u8 = null } };

/// The names of the elements in `node`, in the order of the document
fn addNames(allocator: std.mem.Allocator, names: *std.ArrayList([]const u8), node: *const types.SubtreeNode) std.mem.Allocator.Error!void {
    for (node.children) |*child| {
        if (child.kind == .element) try names.append(allocator, child.tag_name);
        try addNames(allocator, names, child);
    }
}

fn expectNames(allocator: std.mem.Allocator, node: *const types.SubtreeNode, expected: []const []const u8) !void {
    var names: std.ArrayList([]const u8) = .empty;
    try addNames(allocator, &names, node);
    try std.testing.expectEqual(expected.len, names.items.len);
    for (expected, names.items) |wanted, name| try std.testing.expectEqualStrings(wanted, name);
}

test "fyre-tck documents and parts are read as the kit says" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const options = std.json.ParseOptions{ .ignore_unknown_fields = true };
    const Suite = struct { documents: []const Page, parts: []const Part };
    const suite = try std.json.parseFromSliceLeaky(Suite, allocator, @embedFile("documents.json"), options);
    for (suite.documents) |case| {
        errdefer std.debug.print("in {s}\n", .{case.id});
        var next_id: types.NodeID = 1;
        const page = try vml_parser.parseEnvelope(allocator, case.vml, null, &next_id);
        try expectNames(allocator, &page.root, case.expected.body);
        if (case.expected.not_shown) |expected| {
            const found = page.not_shown orelse return error.NothingIsNoted;
            try std.testing.expectEqualStrings(expected.in, found.in);
            try std.testing.expectEqualStrings(expected.text, found.first_words);
        } else try std.testing.expect(page.not_shown == null);
    }
    for (suite.parts) |case| {
        errdefer std.debug.print("in {s}\n", .{case.id});
        var next_id: types.NodeID = 1;
        const document = vml_parser.parseRaw(allocator, case.part, null, &next_id) catch |err| {
            try std.testing.expectEqual(error.MalformedVML, err);
            try std.testing.expect(case.expected.elements == null);
            continue;
        };
        try expectNames(allocator, &document, case.expected.elements orelse return error.TheParserTookIt);
    }
}
"""


def zig_control_values_source(suite: dict[str, Any]) -> str:
    now = datetime.fromisoformat(suite["now"])
    return ZIG_CONTROL_VALUES_VERIFY.replace("%NOW%", str(int(now.timestamp())))


def zig_string(text: str) -> str:
    return '"' + "".join(f"\\x{byte:02x}" for byte in text.encode("utf-8")) + '"'


def zig_address_verify_source(cases: list[dict[str, Any]]) -> str:
    """Resolves each address of the kit, and then its redirects, each against the address before it."""
    lines = []
    for case in cases:
        base = case["page"] or ""
        for address, resolved in zip([case["address"], *case["redirects"]], case["expected"]["resolved"], strict=True):
            expected = "null" if resolved is None else zig_string(resolved)
            fields = f'.id = "{case["id"]}", .base = {zig_string(base)}, .address = {zig_string(address)}'
            lines.append(f"    .{{ {fields}, .resolved = {expected} }},")
            base = resolved or ""
    return ZIG_ADDRESS_VERIFY_TEMPLATE.replace("%ADDRESSES%", "\n".join(lines))


def zig_wire_verify_source(manifest: dict[str, Any]) -> str:
    def record_name(entry: dict[str, Any]) -> str | None:
        kind = entry["record_kind"].removesuffix("Bundle")
        return ZIG_RECORD_NAMES.get(kind, kind)

    def lines(entries: list[dict[str, Any]], extra: Callable[[dict[str, Any]], str]) -> str:
        return "\n".join(
            f'    .{{ .file = "{entry["bin"]}", .record = "{record_name(entry)}", {extra(entry)} }},'
            for entry in entries
            if record_name(entry) is not None
        )

    def is_bundle(entry: dict[str, Any]) -> str:
        return f".is_bundle = {str(entry['record_kind'].endswith('Bundle')).lower()}"

    def errors(entry: dict[str, Any]) -> str:
        return f".errors = &.{{ {', '.join(json.dumps(name) for name in entry['expected_errors'])} }}"

    return ZIG_WIRE_VERIFY_TEMPLATE.replace("%VALID%", lines(manifest["valid"], is_bundle)).replace(
        "%INVALID%", lines(manifest["invalid"], errors)
    )


def run_zig_crane_mock_verify(repo_root: Path, crane_mock_dir: Path) -> dict[str, Any]:
    zig_bin = shutil.which("zig")
    sources = crane_mock_dir / "src"
    if not zig_bin or not (sources / "wire.zig").is_file():
        return {
            "status": "SKIP",
            "reason": "zig or crane-mock/src/wire.zig not available in environment",
        }

    with tempfile.TemporaryDirectory(prefix="fyre-tck-zig-") as tmp:
        tmp_path = Path(tmp)
        for source in sources.glob("*.zig"):
            shutil.copy2(source, tmp_path / source.name)
        wire_dir = repo_root / "fixtures" / "wire"
        for bin_file in wire_dir.glob("*.bin"):
            shutil.copy2(bin_file, tmp_path / bin_file.name)
        control_values = repo_root / "fixtures" / "vml" / "control_values.json"
        shutil.copy2(control_values, tmp_path)
        shutil.copy2(repo_root / "fixtures" / "vml" / "attributes.json", tmp_path)
        shutil.copy2(repo_root / "fixtures" / "vml" / "documents.json", tmp_path)
        names = ("own_sites", "leaving", "stacks", "within_a_page", "links", "loading", "taps", "view_transitions", "restart", "files")
        others = (
            "vss/vss_conformance.json", "vss/policies.json", "vss/addresses.json", "security/url_and_injection.json", "security/debug_server.json",
            "resources/resources.json", "events/refresh.json",
        )  # fmt: skip
        for file in (*others, *(f"navigation/{name}.json" for name in names)):
            shutil.copy2(repo_root / "fixtures" / file, tmp_path)
        for forms_file in (repo_root / "fixtures" / "forms").glob("*.json"):
            shutil.copy2(forms_file, tmp_path / f"forms_{forms_file.name}")
        manifest = json.loads((wire_dir / "manifest.json").read_text(encoding="utf-8"))
        security = json.loads((repo_root / "fixtures" / "security" / "url_and_injection.json").read_text(encoding="utf-8"))
        checks = {
            "tck_verify.zig": zig_wire_verify_source(manifest),
            "tck_addresses.zig": zig_address_verify_source(security["address_cases"]),
            "tck_debug_server.zig": ZIG_DEBUG_SERVER_VERIFY,
            "tck_forms.zig": ZIG_FORMS_VERIFY,
            "tck_navigation.zig": ZIG_NAVIGATION_VERIFY,
            "tck_styles.zig": ZIG_STYLES_VERIFY,
            "tck_resources.zig": ZIG_RESOURCES_VERIFY,
            "tck_control_values.zig": zig_control_values_source(json.loads(control_values.read_text(encoding="utf-8"))),
            "tck_attributes.zig": ZIG_ATTRIBUTES_VERIFY,
            "tck_documents.zig": ZIG_DOCUMENTS_VERIFY,
        }
        for name, source_text in checks.items():
            (tmp_path / name).write_text(source_text, encoding="utf-8")
        # One file for all of them, because the engine takes long to compile.
        imports = "".join(f'    _ = @import("{name}");\n' for name in checks)
        (tmp_path / "tck_all.zig").write_text(f"test {{\n{imports}}}\n", encoding="utf-8")
        # The build goes with the folder. Otherwise each run would leave it in the global cache.
        proc = subprocess.run(
            [zig_bin, "test", "--cache-dir", "cache", "--test-filter", "fyre-tck", "tck_all.zig"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return {
                "status": "FAIL",
                "returncode": proc.returncode,
                "stderr": (proc.stderr or proc.stdout).strip(),
            }
        return {"status": "PASS", "zig_version": _zig_version(zig_bin)}


def _zig_version(zig_bin: str) -> str:
    proc = subprocess.run([zig_bin, "version"], capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def validate_json_suites(fixtures_dir: Path) -> tuple[bool, list[str]]:
    errors: list[str] = []
    required_files = [
        "wire/manifest.json",
        "store/sequence_and_atomicity.json",
        "navigation/own_sites.json",
        "navigation/leaving.json",
        "navigation/stacks.json",
        "navigation/files.json",
        "navigation/saved_screens.json",
        "navigation/back_and_forward.json",
        "navigation/within_a_page.json",
        "navigation/links.json",
        "navigation/loading.json",
        "navigation/taps.json",
        "navigation/view_transitions.json",
        "navigation/restart.json",
        "resources/resources.json",
        "calls/page_calls.json",
        "calls/cancelled_requests.json",
        "events/style_event_names.json",
        "events/hover.json",
        "events/fonts.json",
        "events/refresh.json",
        "vml/boolean_attributes.json",
        "vml/raw_text.json",
        "vml/attributes.json",
        "vml/documents.json",
        "vml/page_body.json",
        "vml/control_values.json",
        "forms/data.json",
        "forms/requests.json",
        "forms/events.json",
        "forms/checks.json",
        "forms/files.json",
        "forms/answers.json",
        "forms/scripts.json",
        "vss/vss_conformance.json",
        "vss/media_features.json",
        "vss/prepared_modifiers.json",
        "vss/policies.json",
        "vss/addresses.json",
        "security/url_and_injection.json",
        "security/debug_server.json",
        "capabilities/schemas.json",
        "unidirectional/banned_patterns.json",
    ]
    for rel in required_files:
        p = fixtures_dir / rel
        if not p.is_file():
            errors.append(f"Missing required fixture file: {rel}")
            continue
        try:
            json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid JSON in {rel}: {exc}")

    # Verify canonical capabilities count and regex compilation
    if not errors:
        caps = json.loads((fixtures_dir / "capabilities/schemas.json").read_text(encoding="utf-8"))
        expected_ids = {
            "fyre.clipboard",
            "fyre.filePicker",
            "fyre.files",
            "fyre.share",
            "fyre.haptics",
            "fyre.geolocation",
            "fyre.motion",
            "fyre.notifications",
        }
        if set(caps["canonical_ids"]) != expected_ids or set(caps["capabilities"].keys()) != expected_ids:
            errors.append("capabilities/schemas.json does not match the 8 canonical fyre.* capability IDs")

        banned = json.loads((fixtures_dir / "unidirectional/banned_patterns.json").read_text(encoding="utf-8"))
        for rule in banned["rules"]:
            try:
                re.compile(rule["pattern"])
            except re.error as exc:
                errors.append(f"Invalid regex in rule {rule['id']}: {exc}")

    return (len(errors) == 0, errors)


def run_self_test(repo_root: Path, crane_mock_dir: Path) -> tuple[int, dict[str, Any]]:
    fixtures_dir = repo_root / "fixtures"
    results: dict[str, Any] = {"mode": "self-test", "checks": {}}

    # 1. Validate JSON fixture suites
    suites_ok, suite_errors = validate_json_suites(fixtures_dir)
    results["checks"]["json_suites"] = {
        "status": "PASS" if suites_ok else "FAIL",
        "errors": suite_errors,
    }

    # 2. Prove deterministic regeneration
    with tempfile.TemporaryDirectory(prefix="fyre-tck-det-") as tmp:
        tmp_fixtures = Path(tmp) / "fixtures"
        gen_script = repo_root / "generator" / "generate_fixtures.py"
        proc = subprocess.run(
            [sys.executable, str(gen_script), "--out-dir", str(tmp_fixtures)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            results["checks"]["determinism"] = {
                "status": "FAIL",
                "error": proc.stderr.strip() or proc.stdout.strip(),
            }
        else:
            committed_hashes = collect_tree_hashes(fixtures_dir)
            regen_hashes = collect_tree_hashes(tmp_fixtures)
            if committed_hashes == regen_hashes:
                results["checks"]["determinism"] = {
                    "status": "PASS",
                    "file_count": len(committed_hashes),
                }
            else:
                diffs = sorted(set(committed_hashes.items()) ^ set(regen_hashes.items()))
                results["checks"]["determinism"] = {
                    "status": "FAIL",
                    "diffs": [f"{k}: {v}" for k, v in diffs[:10]],
                }

    # 3. Independent Python wire decoder validation
    wire_ok, wire_errors = verify_wire_fixtures_python(fixtures_dir)
    results["checks"]["python_wire_decoder"] = {
        "status": "PASS" if wire_ok else "FAIL",
        "errors": wire_errors,
    }

    # 4. The engine itself: the records of wire.zig, the addresses of crane_resolve_url, the parser and the values of controls
    zig_res = run_zig_crane_mock_verify(repo_root, crane_mock_dir)
    results["checks"]["zig_crane_mock"] = zig_res

    failed = any(c["status"] == "FAIL" for c in results["checks"].values())
    results["overall"] = "FAIL" if failed else "PASS"
    return (1 if failed else 0, results)


# ---------------------------------------------------------------------------
# Static Audit + Client Adapter Execution
# ---------------------------------------------------------------------------


def audit_repo_static(
    target_dir: Path,
    banned_config: dict[str, Any],
    check_license: bool = True,
) -> dict[str, Any]:
    """Run unidirectional banned-pattern audit and MIT license check on a repository."""
    if not target_dir.is_dir():
        return {
            "status": "FAIL",
            "path": str(target_dir),
            "error": "Repository directory does not exist",
            "violations": [],
        }

    scan_exts = set(banned_config["scan_extensions"])
    exclude_dirs = set(banned_config["exclude_dirs"])
    exclude_globs = banned_config.get("exclude_path_globs", [])
    compiled_rules = [(r["id"], re.compile(r["pattern"]), r["reason"]) for r in banned_config["rules"]]

    violations: list[dict[str, Any]] = []
    files_scanned = 0

    for root, dirnames, filenames in os.walk(target_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in exclude_dirs)
        for fname in sorted(filenames):
            fpath = Path(root) / fname
            if fpath.suffix.lower() not in scan_exts:
                continue
            rel = fpath.relative_to(target_dir).as_posix()
            full_posix = fpath.as_posix()
            if any(fnmatch.fnmatch(full_posix, g) or fnmatch.fnmatch(rel, g) for g in exclude_globs):
                continue
            files_scanned += 1
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for lineno, line in enumerate(content.splitlines(), start=1):
                for rule_id, regex, _reason in compiled_rules:
                    if regex.search(line):
                        violations.append({
                            "rule": rule_id,
                            "file": rel,
                            "line": lineno,
                            "snippet": line.strip()[:140],
                        })

    license_issues: list[str] = []
    if check_license:
        lic = target_dir / "LICENSE"
        if not lic.is_file():
            license_issues.append("Missing LICENSE file")
        else:
            lic_text = lic.read_text(encoding="utf-8", errors="ignore")
            if "MIT License" not in lic_text:
                license_issues.append("LICENSE does not contain 'MIT License'")
            if "Copyright (c) 2026 Brian Cardarella" not in lic_text:
                license_issues.append("LICENSE missing 'Copyright (c) 2026 Brian Cardarella'")

    ok = len(violations) == 0 and len(license_issues) == 0
    return {
        "status": "PASS" if ok else "FAIL",
        "path": str(target_dir),
        "files_scanned": files_scanned,
        "violations": violations,
        "license_issues": license_issues,
    }


def run_client_adapter(client_dir: Path, tck_dir: Path, timeout_sec: int = 300) -> dict[str, Any]:
    adapter = client_dir / "scripts" / "run-tck-adapter.sh"
    if not adapter.is_file():
        return {
            "status": "SKIP",
            "adapter": str(adapter),
            "reason": "Missing scripts/run-tck-adapter.sh",
        }
    env = os.environ.copy()
    env["FYRE_TCK_DIR"] = str(tck_dir)
    try:
        proc = subprocess.run(
            ["bash", str(adapter)],
            cwd=client_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "FAIL",
            "adapter": str(adapter),
            "reason": f"Adapter timed out after {timeout_sec}s",
        }

    return {
        "status": "PASS" if proc.returncode == 0 else "FAIL",
        "adapter": str(adapter),
        "returncode": proc.returncode,
        "stdout_tail": "\n".join(proc.stdout.strip().splitlines()[-15:]),
        "stderr_tail": "\n".join(proc.stderr.strip().splitlines()[-15:]),
    }


def discover_clients(fyre_root: Path) -> list[str]:
    ignore = {"fyre-tck", "fyre-brand", "www"}
    clients: list[str] = []
    if not fyre_root.is_dir():
        return clients
    for entry in sorted(fyre_root.iterdir()):
        if entry.is_dir() and entry.name.startswith("fyre-") and entry.name not in ignore:
            clients.append(entry.name)
    return clients


def run_targets(
    repo_root: Path,
    fyre_root: Path,
    projects_root: Path,
    client_names: list[str],
    include_core_repos: bool,
) -> tuple[int, dict[str, Any]]:
    banned_cfg = json.loads((repo_root / "fixtures" / "unidirectional" / "banned_patterns.json").read_text(encoding="utf-8"))

    report: dict[str, Any] = {
        "mode": "all" if include_core_repos else "client",
        "tck_dir": str(repo_root),
        "core_audits": {},
        "clients": {},
    }

    all_passed = True

    if include_core_repos:
        for core_name in ("crane-mock", "client-spec", "vml-spec", "vss-spec"):
            core_path = projects_root / core_name
            if core_path.is_dir():
                check_lic = core_name == "crane-mock" or (core_path / "LICENSE").is_file()
                audit = audit_repo_static(core_path, banned_cfg, check_license=check_lic)
                report["core_audits"][core_name] = audit
                if audit["status"] != "PASS":
                    all_passed = False

    for name in client_names:
        cpath = Path(name) if Path(name).is_absolute() else fyre_root / name
        cname = cpath.name
        static_res = audit_repo_static(cpath, banned_cfg, check_license=True)
        adapter_res = (
            run_client_adapter(cpath, repo_root)
            if cpath.is_dir()
            else {"status": "FAIL", "reason": "Client directory not found"}
        )

        if static_res["status"] == "FAIL" or adapter_res["status"] == "FAIL":
            overall = "FAIL"
            all_passed = False
        elif adapter_res["status"] == "SKIP":
            overall = "SKIP"
            all_passed = False
        else:
            overall = "PASS"

        report["clients"][cname] = {
            "status": overall,
            "static_audit": static_res,
            "adapter": adapter_res,
        }

    report["overall"] = "PASS" if all_passed else "FAIL"
    return (0 if all_passed else 1, report)


def print_human_report(report: dict[str, Any]) -> None:
    if report.get("mode") == "self-test":
        print(f"=== Fyre TCK Self-Test: {report['overall']} ===")
        for name, info in report["checks"].items():
            status = info["status"]
            extra = ""
            if "file_count" in info:
                extra = f" ({info['file_count']} files deterministic)"
            elif "zig_version" in info:
                extra = f" (zig {info['zig_version']})"
            elif "reason" in info:
                extra = f" ({info['reason']})"
            print(f"  [{status}] {name}{extra}")
            for err in info.get("errors", []):
                print(f"      - {err}")
            if info.get("error"):
                print(f"      - {info['error']}")
            if info.get("stderr"):
                print(f"      - {info['stderr']}")
        return

    print(f"=== Fyre TCK Conformance Report: {report['overall']} ===")
    if report.get("core_audits"):
        print("Core & Spec Static Audits:")
        for name, audit in report["core_audits"].items():
            v_count = len(audit.get("violations", []))
            l_count = len(audit.get("license_issues", []))
            print(f"  [{audit['status']}] {name} (scanned={audit.get('files_scanned', 0)}, violations={v_count}, license_issues={l_count})")
            for v in audit.get("violations", [])[:5]:
                print(f"      - {v['file']}:{v['line']} [{v['rule']}] {v['snippet']}")
            for li in audit.get("license_issues", []):
                print(f"      - license: {li}")

    print("Clients:")
    for name, info in report.get("clients", {}).items():
        st = info["static_audit"]
        ad = info["adapter"]
        v_count = len(st.get("violations", []))
        l_count = len(st.get("license_issues", []))
        print(f"  [{info['status']}] {name}: static={st['status']} (violations={v_count}, license={l_count}), adapter={ad['status']}")
        if ad.get("reason"):
            print(f"      - adapter: {ad['reason']}")
        for v in st.get("violations", [])[:5]:
            print(f"      - {v['file']}:{v['line']} [{v['rule']}] {v['snippet']}")
        for li in st.get("license_issues", []):
            print(f"      - license: {li}")


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    default_fyre_root = repo_root.parent
    default_projects_root = default_fyre_root.parent

    parser = argparse.ArgumentParser(description="Fyre Technology Compatibility Kit (fyre-tck) runner")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--self-test", action="store_true", help="Validate fixtures, determinism, Python decoder, and Zig wire.zig")
    group.add_argument("--client", action="append", metavar="NAME", help="Audit and run TCK adapter for specific client(s)")
    group.add_argument("--all", action="store_true", help="Audit specs, crane-mock, and all clients under fyre workspace")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    parser.add_argument("--fyre-root", type=Path, default=default_fyre_root, help="Directory containing fyre-* client repositories")
    parser.add_argument("--projects-root", type=Path, default=default_projects_root, help="Parent directory containing crane-mock & *-spec repos")
    args = parser.parse_args(argv)

    if args.self_test:
        rc, report = run_self_test(repo_root, args.projects_root / "crane-mock")
    elif args.client:
        rc, report = run_targets(repo_root, args.fyre_root, args.projects_root, args.client, include_core_repos=False)
    else:
        clients = discover_clients(args.fyre_root)
        rc, report = run_targets(repo_root, args.fyre_root, args.projects_root, clients, include_core_repos=True)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human_report(report)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
