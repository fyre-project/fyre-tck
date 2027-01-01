#!/usr/bin/env python3
"""Self-tests for the Fyre Technology Compatibility Kit (fyre-tck).

Run via:
  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import ast
import base64
import binascii
import contextlib
import copy
import datetime
import hashlib
import importlib.util
import io
import ipaddress
import itertools
import json
import math
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
import zoneinfo
from decimal import Decimal
from email.header import decode_header, make_header
from pathlib import Path
from typing import Any
from urllib.parse import unquote, unquote_to_bytes, urljoin, urlsplit
from xml.etree import ElementTree
from xml.sax.saxutils import unescape

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"
WIRE_DIR = FIXTURES_DIR / "wire"

MAGIC_BYTES_LE = b"\x02\x52\x59\x46"  # 0x46595202 little-endian
MAX_TREE_NODES = 500_000
MAX_COMMIT_OPS = 100_000
MAX_LIST_ITEMS = 500_000
MAX_STRING_BYTES = 32 * 1024 * 1024
MIN_NODE_BYTES = 32
MIN_TEMPLATE_BYTES = 2 + MIN_NODE_BYTES
U64_MAX = (1 << 64) - 1


# ---------------------------------------------------------------------------
# Independent FYRE_WIRE_V2 Decoder (zero shared code with generator/)
# ---------------------------------------------------------------------------


class IndependentWireError(Exception):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


class IndependentWireDecoder:
    def __init__(self, buf: bytes) -> None:
        self._buf = memoryview(buf)
        self._off = 0
        self._nodes = 0
        self._ops = 0

    def _rem(self) -> int:
        return len(self._buf) - self._off

    def _take(self, n: int) -> bytes:
        if n < 0 or n > self._rem():
            raise IndependentWireError("UnexpectedEof", f"need {n}, have {self._rem()}")
        chunk = bytes(self._buf[self._off : self._off + n])
        self._off += n
        return chunk

    def _check_prealloc(self, count: int, cap: int, min_each: int) -> None:
        if count > cap:
            raise IndependentWireError("LimitExceeded", f"count={count} > cap={cap}")
        if min_each > 0 and count * min_each > self._rem():
            raise IndependentWireError("UnexpectedEof", f"count={count} * {min_each} > rem={self._rem()}")

    def u8(self) -> int:
        return self._take(1)[0]

    def flag(self) -> bool:
        return self.u8() != 0

    def u16(self) -> int:
        return struct.unpack("<H", self._take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self._take(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self._take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self._take(8))[0]

    def f64(self) -> float:
        return struct.unpack("<d", self._take(8))[0]

    def raw_bytes(self) -> bytes:
        n = self.u32()
        if n > MAX_STRING_BYTES:
            raise IndependentWireError("LimitExceeded", f"bytes len={n}")
        return self._take(n)

    def utf8_str(self) -> str:
        raw = self.raw_bytes()
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise IndependentWireError("InvalidUtf8", str(exc)) from exc

    def opt_str(self) -> str | None:
        return self.utf8_str() if self.u8() != 0 else None

    def opt_bytes(self) -> bytes | None:
        return self.raw_bytes() if self.u8() != 0 else None

    def opt_u64(self) -> int | None:
        return self.u64() if self.u8() != 0 else None

    def opt_i32(self) -> int | None:
        return self.i32() if self.u8() != 0 else None

    def opt_f64(self) -> float | None:
        return self.f64() if self.u8() != 0 else None

    def str_list(self) -> list[str]:
        n = self.u32()
        self._check_prealloc(n, MAX_LIST_ITEMS, 4)
        return [self.utf8_str() for _ in range(n)]

    def opt_str_list(self) -> list[str] | None:
        return self.str_list() if self.u8() != 0 else None

    def kv_list(self) -> list[dict[str, str]]:
        n = self.u32()
        self._check_prealloc(n, MAX_LIST_ITEMS, 8)
        return [{"key": self.utf8_str(), "value": self.utf8_str()} for _ in range(n)]

    def control_state(self) -> dict[str, Any]:
        t = self.u8()
        if t == 0:
            return {"kind": "none"}
        if t == 1:
            return {
                "kind": "text",
                "value": self.utf8_str(),
                "selection_start": self.opt_i32(),
                "selection_end": self.opt_i32(),
            }
        if t == 2:
            return {"kind": "checked", "value": self.flag()}
        if t == 3:
            return {"kind": "selection", "values": self.str_list()}
        if t == 4:
            return {
                "kind": "numeric",
                "value": self.f64(),
                "min": self.opt_f64(),
                "max": self.opt_f64(),
                "step": self.opt_f64(),
            }
        if t == 5:
            return {"kind": "date", "value": self.utf8_str()}
        if t == 6:
            return {"kind": "multi_date", "values": self.str_list()}
        if t == 7:
            return {"kind": "color", "value": self.utf8_str()}
        if t == 8:
            return {"kind": "files", "values": self.str_list()}
        if t == 9:
            return {"kind": "json", "value": self.utf8_str()}
        raise IndependentWireError("InvalidTag", f"ControlState tag={t}")

    def subtree_node(self) -> dict[str, Any]:
        """Strictly iterative pre-order SubtreeNode decoder."""
        frames: list[tuple[dict[str, Any], int]] = []
        pending = 0
        while True:
            if frames and pending > 0:
                pending -= 1
            if self._nodes >= MAX_TREE_NODES:
                raise IndependentWireError("LimitExceeded", "MAX_TREE_NODES")
            self._nodes += 1

            nid = self.u64()
            kind = self.u8()
            if kind > 6:
                raise IndependentWireError("InvalidTag", f"NodeKind={kind}")

            node = {
                "id": nid,
                "kind": kind,
                "tag_name": self.utf8_str(),
                "text_value": self.utf8_str(),
                "attributes": self.kv_list(),
                "control_state": self.control_state(),
                "interaction_states": self.u32(),
                "resolved_style_statements": self.opt_str_list(),
                "prepared_modifiers": self.u8(),
                "children": [],
            }
            c_count = self.u32()
            if c_count > 0:
                next_pending = pending + c_count
                self._check_prealloc(next_pending, MAX_TREE_NODES - self._nodes, MIN_NODE_BYTES)
                pending = next_pending
                frames.append((node, c_count))
                continue

            done = node
            while frames:
                parent, need = frames[-1]
                parent["children"].append(done)
                if len(parent["children"]) < need:
                    break
                frames.pop()
                done = parent
            else:
                return done

    def choice(self, name: str, highest: int) -> int:
        value = self.u8()
        if value > highest:
            raise IndependentWireError("InvalidTag", f"{name}={value}")
        return value

    def lifecycle_templates(self) -> list[dict[str, Any]]:
        n = self.u32()
        self._check_prealloc(n, MAX_LIST_ITEMS, MIN_TEMPLATE_BYTES)
        return [
            {
                "kind": self.choice("LifecycleKind", 3),
                "presentation": self.choice("LifecyclePresentation", 2),
                "root": self.subtree_node(),
            }
            for _ in range(n)
        ]

    def render_op(self) -> dict[str, Any]:
        tag = self.u8()
        if tag == 0:
            return {
                "op": "reset_document",
                "tag": 0,
                "url": self.utf8_str(),
                "title": self.opt_str(),
                "is_from_cache": self.flag(),
                "clears_saved_templates": self.flag(),
                "templates": self.lifecycle_templates(),
                "root": self.subtree_node(),
            }
        if tag == 1:
            return {
                "op": "insert_subtree",
                "tag": 1,
                "parent_id": self.u64(),
                "previous_sibling_id": self.opt_u64(),
                "node": self.subtree_node(),
            }
        if tag == 2:
            return {"op": "remove_node", "tag": 2, "node_id": self.u64()}
        if tag == 3:
            return {
                "op": "set_attribute",
                "tag": 3,
                "node_id": self.u64(),
                "name": self.utf8_str(),
                "value": self.utf8_str(),
            }
        if tag == 4:
            return {"op": "remove_attribute", "tag": 4, "node_id": self.u64(), "name": self.utf8_str()}
        if tag == 5:
            return {"op": "set_text", "tag": 5, "node_id": self.u64(), "text": self.utf8_str()}
        if tag == 6:
            return {
                "op": "set_control_state",
                "tag": 6,
                "node_id": self.u64(),
                "state": self.control_state(),
                "acknowledged_edit_revision": self.u64(),
            }
        if tag == 7:
            return {"op": "set_focus", "tag": 7, "node_id": self.opt_u64()}
        if tag == 8:
            return {"op": "set_interaction_states", "tag": 8, "node_id": self.u64(), "states": self.u32()}
        if tag == 9:
            return {
                "op": "scroll_to",
                "tag": 9,
                "node_id": self.u64(),
                "x": self.f64(),
                "y": self.f64(),
                "animated": self.flag(),
            }
        if tag == 10:
            nid = self.u64()
            anchor = self.choice("ScrollAnchor", 5)
            return {"op": "scroll_into_view", "tag": 10, "node_id": nid, "anchor": anchor, "animated": self.flag()}
        if tag == 11:
            return {"op": "set_resolved_styles", "tag": 11, "node_id": self.u64(), "statements": self.opt_str_list()}
        if tag == 12:
            nid = self.u64()
            cnt = self.u32()
            self._check_prealloc(cnt, MAX_LIST_ITEMS, 4)
            return {"op": "set_interned_styles", "tag": 12, "node_id": nid, "indices": [self.u32() for _ in range(cnt)]}
        if tag == 13:
            return {"op": "set_prepared_modifiers", "tag": 13, "node_id": self.u64(), "prepared_modifiers": self.u8()}
        raise IndependentWireError("InvalidTag", f"RenderOp tag={tag}")

    def finish(self) -> None:
        if self._rem() != 0:
            raise IndependentWireError("TrailingBytes", f"{self._rem()} trailing bytes")

    def magic(self) -> None:
        magic = self._take(4)
        if magic != MAGIC_BYTES_LE:
            raise IndependentWireError("InvalidMagic", magic.hex())

    def render_commit(self) -> dict[str, Any]:
        self.magic()
        tab_id = self.u64()
        sequence = self.u64()
        timestamp_ns = self.u64()
        animation = self.opt_str()
        style_table = self.str_list()
        op_count = self.u32()
        if op_count > MAX_COMMIT_OPS:
            raise IndependentWireError("LimitExceeded", f"op_count={op_count}")
        self._check_prealloc(op_count, MAX_COMMIT_OPS, 2)
        ops = [self.render_op() for _ in range(op_count)]
        return {
            "tab_id": tab_id,
            "sequence": sequence,
            "timestamp_ns": timestamp_ns,
            "animation": animation,
            "style_table": style_table,
            "ops": ops,
        }

    def input_event(self) -> dict[str, Any]:
        tag = self.u8()
        if tag == 0:
            return {"tag": 0, "kind": "activate", "node_id": self.u64()}
        if tag == 1:
            return {
                "tag": 1,
                "kind": "edit_control",
                "node_id": self.u64(),
                "state": self.control_state(),
                "edit_revision": self.u64(),
                "is_final": self.flag(),
                "is_from_user": self.flag(),
            }
        if tag == 2:
            return {
                "tag": 2,
                "kind": "key",
                "node_id": self.opt_u64(),
                "key": self.utf8_str(),
                "code": self.utf8_str(),
                "is_down": self.flag(),
                "modifiers": self.u32(),
            }
        if tag == 3:
            return {
                "tag": 3,
                "kind": "ime",
                "node_id": self.u64(),
                "phase": self.choice("IMEPhase", 3),
                "text": self.utf8_str(),
            }
        if tag == 4:
            return {"tag": 4, "kind": "focus", "node_id": self.opt_u64()}
        if tag == 5:
            return {"tag": 5, "kind": "hover", "node_id": self.u64(), "is_hovering": self.flag()}
        if tag == 6:
            return {
                "tag": 6,
                "kind": "custom_event",
                "node_id": self.u64(),
                "name": self.utf8_str(),
                "detail_json": self.opt_str(),
                "is_from_user": self.flag(),
            }
        if tag == 7:
            return {"tag": 7, "kind": "set_validity", "node_id": self.u64(), "message": self.opt_str()}
        raise IndependentWireError("InvalidTag", f"InputEvent tag={tag}")

    def navigation_event(self) -> dict[str, Any]:
        return {
            "tab_id": self.u64(),
            "kind": self.choice("NavigationKind", 3),
            "url": self.utf8_str(),
            "title": self.opt_str(),
            "entry_index": self.i32(),
            "entry_key": self.utf8_str(),
            "presentation_hint": self.choice("PresentationHint", 5),
            "is_restored": self.flag(),
            "source_node_id": self.opt_u64(),
        }

    def dialog_request(self) -> dict[str, Any]:
        return {
            "id": self.u64(),
            "tab_id": self.u64(),
            "kind": self.choice("DialogKind", 4),
            "origin": self.utf8_str(),
            "message": self.utf8_str(),
            "default_text": self.utf8_str(),
        }

    def console_message(self) -> dict[str, Any]:
        return {"tab_id": self.u64(), "level": self.choice("ConsoleLevel", 4), "message": self.utf8_str()}

    def navigation_failure(self) -> dict[str, Any]:
        return {
            "tab_id": self.u64(),
            "url": self.utf8_str(),
            "message": self.utf8_str(),
            "status_code": self.opt_i32(),
            "is_offline": self.flag(),
        }

    def navigation_started(self) -> dict[str, Any]:
        return {
            "tab_id": self.u64(),
            "url": self.utf8_str(),
            "entry_key": self.opt_str(),
            "presentation_hint": self.choice("PresentationHint", 5),
            "source_node_id": self.opt_u64(),
        }

    def navigation_aborted(self) -> dict[str, Any]:
        return {"tab_id": self.u64(), "reason": self.choice("AbortReason", 5)}

    def connection_state(self) -> dict[str, Any]:
        tag = self.choice("ConnectionState", 4)
        state: dict[str, Any] = {
            "tag": tag,
            "kind": ("launch", "connecting", "connected", "disconnected", "error")[tag],
        }
        if tag == 3:
            state["reason"] = self.opt_str()
        elif tag == 4:
            state["failure"] = self.navigation_failure()
        return state

    def font_face(self) -> dict[str, Any]:
        face: dict[str, Any] = {
            "tab_id": self.u64(),
            "node_id": self.u64(),
            "family": self.utf8_str(),
            "weight": self.u16(),
            "style": self.choice("FontStyle", 2),
            "display": self.choice("FontDisplay", 4),
            "src_url": self.opt_str(),
        }
        font_bytes = self.opt_bytes()
        face["font_bytes_hex"] = None if font_bytes is None else font_bytes.hex()
        return face

    def open_url(self) -> dict[str, Any]:
        return {
            "tab_id": self.u64(),
            "url": self.utf8_str(),
            "target": self.choice("OpenURLTarget", 1),
            "has_user_activation": self.flag(),
            "window_name": self.opt_str(),
            "window_features": self.utf8_str(),
        }

    def call(self) -> dict[str, Any]:
        return {
            "id": self.u64(),
            "tab_id": self.u64(),
            "node_id": self.u64(),
            "origin": self.utf8_str(),
            "url": self.utf8_str(),
            "has_user_activation": self.flag(),
            "target": self.utf8_str(),
            "method": self.utf8_str(),
            "argument_json": self.utf8_str(),
        }

    def measure(self) -> dict[str, Any]:
        return {"tab_id": self.u64(), "mode": self.choice("MeasureMode", 2)}

    def hover(self) -> dict[str, Any]:
        return {"tab_id": self.u64(), "is_wanted": self.flag()}

    def invalid_controls(self) -> dict[str, Any]:
        tab_id = self.u64()
        count = self.u32()
        self._check_prealloc(count, MAX_LIST_ITEMS, 12)
        return {
            "tab_id": tab_id,
            "controls": [{"node_id": self.u64(), "message": self.utf8_str()} for _ in range(count)],
        }

    def dismiss(self) -> dict[str, Any]:
        return {"tab_id": self.u64(), "node_id": self.u64(), "return_value": self.opt_str()}

    def request_cancelled(self) -> dict[str, Any]:
        return {"tab_id": self.u64(), "kind": self.choice("RequestKind", 1), "id": self.u64()}

    def before_unload(self) -> dict[str, Any]:
        return {"tab_id": self.u64(), "entry_index": self.i32()}

    def tab_destroyed(self) -> dict[str, Any]:
        return {"tab_id": self.u64()}

    def activated(self) -> dict[str, Any]:
        return {"tab_id": self.u64(), "node_id": self.u64()}

    def refreshed(self) -> dict[str, Any]:
        return {"tab_id": self.u64(), "node_id": self.u64(), "has_waited": self.flag()}

    def file_offer(self) -> dict[str, Any]:
        return {
            "id": self.u64(),
            "tab_id": self.u64(),
            "url": self.utf8_str(),
            "name": self.utf8_str(),
            "type": self.utf8_str(),
            "size": self.opt_u64(),
            "is_attachment": self.flag(),
            "has_user_activation": self.flag(),
        }

    def file_progress(self) -> dict[str, Any]:
        return {
            "id": self.u64(),
            "tab_id": self.u64(),
            "received": self.u64(),
            "state": self.choice("FileState", 3),
        }

    def file_response(self) -> dict[str, Any]:
        return {"path": self.opt_str()}

    def devtools_options(self) -> dict[str, Any]:
        return {
            "enabled": self.flag(),
            "host": self.utf8_str(),
            "port": self.u16(),
            "enable_mcp": self.flag(),
            "mcp_port": self.u16(),
        }

    def devtools_info(self) -> dict[str, Any]:
        return {
            "active": self.flag(),
            "inspector_url": self.utf8_str(),
            "frontend_url": self.utf8_str(),
            "mcp_url": self.utf8_str(),
            "bearer_token": self.utf8_str(),
            "port": self.u16(),
        }

    def web_frame(self) -> dict[str, Any]:
        return {name: self.utf8_str() for name in ("url", "policy", "referrer_policy")}

    def resource_request(self) -> dict[str, Any]:
        request = {
            "id": self.u64(),
            "node_id": self.u64(),
            "kind": self.choice("ResourceKind", 4),
            "url": self.utf8_str(),
            "accept": self.utf8_str(),
            "max_bytes": self.opt_u64(),
            "known_version": self.opt_str(),
            "range": None,
        }
        if self.flag():
            request["range"] = {"offset": self.u64(), "length": self.opt_u64()}
        return request

    def resource_event(self) -> dict[str, Any]:
        event = {"id": self.u64(), "tab_id": self.u64(), "part": self.choice("ResourcePart", 3)}
        match event["part"]:
            case 0:
                event |= {"url": self.utf8_str(), "status": self.u16(), "type": self.utf8_str(), "size": self.opt_u64()}
                event |= {"offset": self.u64(), "version": self.opt_str(), "can_be_kept": self.flag()}
            case 1:
                event["bytes_hex"] = self.raw_bytes().hex()
            case 3:
                event["reason"] = self.choice("ResourceFailure", 3)
        return event

    def client_profile(self) -> dict[str, Any]:
        return {"dialect": self.utf8_str(), "media_type": self.utf8_str(), "params": self.kv_list()}

    def dialect_capabilities(self) -> dict[str, Any]:
        return {
            "dialect": self.utf8_str(),
            "elements": self.str_list(),
            "modifiers": self.str_list(),
            "has_signature_probe": self.flag(),
        }

    def css_env(self) -> dict[str, float]:
        return {
            "safe_area_top": self.f64(),
            "safe_area_right": self.f64(),
            "safe_area_bottom": self.f64(),
            "safe_area_left": self.f64(),
            "keyboard_height": self.f64(),
        }

    def reachability_state(self) -> dict[str, Any]:
        return {
            "is_connected": self.flag(),
            "is_expensive": self.flag(),
            "is_constrained": self.flag(),
            "interface_kind": self.utf8_str(),
        }

    def dialog_response(self) -> dict[str, Any]:
        return {"accepted": self.flag(), "text": self.opt_str()}

    def call_response(self) -> dict[str, Any]:
        tag = self.choice("CallResponse", 2)
        if tag == 0:
            return {"tag": 0, "kind": "value", "json": self.utf8_str()}
        if tag == 1:
            return {"tag": 1, "kind": "error", "name": self.utf8_str(), "message": self.utf8_str()}
        return {"tag": 2, "kind": "bytes", "data_hex": self.raw_bytes().hex()}

    def state_attributes(self) -> list[dict[str, Any]]:
        count = self.u32()
        self._check_prealloc(count, MAX_LIST_ITEMS, 6)
        return [
            {"state": self.choice("ElementState", 11), "name": self.utf8_str(), "value": self.opt_str()}
            for _ in range(count)
        ]

    def dialect_manifest(self) -> dict[str, Any]:
        self.magic()
        dialect = self.utf8_str()
        content_type = self.utf8_str()
        vss_media_type = self.utf8_str()
        ecount = self.u32()
        self._check_prealloc(ecount, MAX_LIST_ITEMS, 76)
        elements = []
        for _ in range(ecount):
            tag_name = self.utf8_str()
            obs = self.str_list()
            form_role = self.choice("FormRole", 3)
            form_role_attributes = self.str_list()
            schema = self.u8()
            if schema > 9:
                raise IndependentWireError("InvalidTag", f"ControlStateSchema={schema}")
            elements.append({
                "tag_name": tag_name,
                "observed_attributes": obs,
                "form_role": form_role,
                "form_role_attributes": form_role_attributes,
                "control_state_schema": schema,
                "value_alias": self.utf8_str(),
                "value_attributes": self.str_list(),
                "presence_attributes": self.str_list(),
                "default_value": self.opt_str(),
                "value_is_secret": self.flag(),
                "sends_each_member": self.flag(),
                "min_attributes": self.str_list(),
                "max_attributes": self.str_list(),
                "step_attributes": self.str_list(),
                "default_min": self.opt_str(),
                "default_max": self.opt_str(),
                "state_attributes": self.state_attributes(),
                "link_attributes": self.str_list(),
                "link_opens": self.choice("LinkOpens", 2),
                "selection_start_attribute": self.utf8_str(),
                "selection_end_attribute": self.utf8_str(),
                "default_aria_role": self.utf8_str(),
                "template_slots": self.str_list(),
                "context_specific_modifiers": self.flag(),
                "js_properties": self.str_list(),
                "js_methods": self.str_list(),
                "dispatched_events": self.str_list(),
            })
        modifiers = self.str_list()
        attribute_references = self.str_list()
        prepared_modifiers = self.str_list()
        file_modifiers = self.str_list()
        native_functions = self.str_list()
        capability_ids = self.str_list()
        validation_messages = self.kv_list()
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
    "SubtreeNode": IndependentWireDecoder.subtree_node,
    "ControlState": IndependentWireDecoder.control_state,
    "RenderCommit": IndependentWireDecoder.render_commit,
    "InputEvent": IndependentWireDecoder.input_event,
    "NavigationEvent": IndependentWireDecoder.navigation_event,
    "DialogRequest": IndependentWireDecoder.dialog_request,
    "ConsoleMessage": IndependentWireDecoder.console_message,
    "NavigationFailure": IndependentWireDecoder.navigation_failure,
    "NavigationStarted": IndependentWireDecoder.navigation_started,
    "NavigationAborted": IndependentWireDecoder.navigation_aborted,
    "ConnectionState": IndependentWireDecoder.connection_state,
    "FontFacePayload": IndependentWireDecoder.font_face,
    "OpenURL": IndependentWireDecoder.open_url,
    "Call": IndependentWireDecoder.call,
    "Measure": IndependentWireDecoder.measure,
    "RequestCancelled": IndependentWireDecoder.request_cancelled,
    "Hover": IndependentWireDecoder.hover,
    "InvalidControls": IndependentWireDecoder.invalid_controls,
    "Dismiss": IndependentWireDecoder.dismiss,
    "BeforeUnload": IndependentWireDecoder.before_unload,
    "TabDestroyed": IndependentWireDecoder.tab_destroyed,
    "Activated": IndependentWireDecoder.activated,
    "Refreshed": IndependentWireDecoder.refreshed,
    "FileOffer": IndependentWireDecoder.file_offer,
    "FileProgress": IndependentWireDecoder.file_progress,
    "ResourceEvent": IndependentWireDecoder.resource_event,
    "ResourceRequest": IndependentWireDecoder.resource_request,
    "WebFrame": IndependentWireDecoder.web_frame,
    "ClientProfile": IndependentWireDecoder.client_profile,
    "DialectCapabilities": IndependentWireDecoder.dialect_capabilities,
    "CSSEnv": IndependentWireDecoder.css_env,
    "ReachabilityState": IndependentWireDecoder.reachability_state,
    "DialogResponse": IndependentWireDecoder.dialog_response,
    "CallResponse": IndependentWireDecoder.call_response,
    "FileResponse": IndependentWireDecoder.file_response,
    "DevToolsOptions": IndependentWireDecoder.devtools_options,
    "DevToolsInfo": IndependentWireDecoder.devtools_info,
    "DialectManifest": IndependentWireDecoder.dialect_manifest,
}


def decode_record(kind: str, raw: bytes) -> dict[str, Any]:
    decoder = IndependentWireDecoder(raw)
    record = RECORD_READERS[kind](decoder)
    decoder.finish()
    return record


def split_bundle(raw: bytes) -> list[bytes]:
    bundle = IndependentWireDecoder(raw)
    frames = [bundle.raw_bytes() for _ in range(bundle.u32())]
    bundle.finish()
    return frames


def load_json(*parts: str) -> dict[str, Any]:
    return json.loads(FIXTURES_DIR.joinpath(*parts).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Small models of a client, written from the spec, that check the JSON cases
# ---------------------------------------------------------------------------


class OperationRefused(Exception):
    pass


class ReferenceClient:
    """The commit rules of sections 4.2 and 4.4 for one tab."""

    PARENT_KINDS = {0, 1, 5, 6}  # document, element, document_fragment, template

    def __init__(self) -> None:
        self.nodes: dict[int, dict[str, Any]] = {}
        self.last_sequence = 0
        self.resync_requests = 0
        self.waited_ms: int | None = None  # Not None while a copy is on its way

    def receive(self, commit: dict[str, Any]) -> str:
        sequence, ops = commit["sequence"], commit["ops"]
        following = 1 if self.last_sequence == U64_MAX else self.last_sequence + 1
        if sequence == 0:
            return self.refuse()
        if sequence != following and sequence <= self.last_sequence:
            return "ignored"
        is_copy = bool(ops) and ops[0]["op"] == "reset_document"
        if not is_copy and (self.waited_ms is not None or sequence != following):
            return self.refuse()
        before = copy.deepcopy(self.nodes)
        try:
            for op in ops:
                self.apply(op, commit.get("style_table", []))
        except OperationRefused:
            self.nodes = before
            return self.refuse()
        self.last_sequence = sequence
        self.waited_ms = None
        return "applied"

    def refuse(self) -> str:
        if self.waited_ms is not None:
            return "dropped"
        self.waited_ms = 0
        self.resync_requests += 1
        return "refused"

    def wait(self, milliseconds: int) -> None:
        if self.waited_ms is None:
            return
        self.waited_ms += milliseconds
        if self.waited_ms >= 5000:
            self.waited_ms = 0
            self.resync_requests += 1

    def node(self, node_id: int) -> dict[str, Any]:
        if node_id not in self.nodes:
            raise OperationRefused(f"unknown node {node_id}")
        return self.nodes[node_id]

    def install(self, root: dict[str, Any], parent: int | None) -> None:
        pending = [(root, parent)]
        while pending:
            node, parent = pending.pop()
            if node["id"] == 0 or node["id"] in self.nodes:
                raise OperationRefused(f"node {node['id']} is 0 or already there")
            children = node.get("children", [])
            self.nodes[node["id"]] = {
                "kind": node["kind"],
                "tag_name": node.get("tag_name", ""),
                "parent": parent,
                "attributes": {kv["key"]: kv["value"] for kv in node.get("attributes", [])},
                "text": node.get("text_value", ""),
                "styles": node.get("resolved_style_statements"),
                "prepared_modifiers": node.get("prepared_modifiers", 0),
                "children": [child["id"] for child in children],
            }
            pending += [(child, node["id"]) for child in children]

    def apply(self, op: dict[str, Any], style_table: list[str]) -> None:
        name = op["op"]
        if name == "reset_document":
            self.nodes = {}
            self.install(op["root"], None)
        elif name == "insert_subtree":
            parent, previous = self.node(op["parent_id"]), op["previous_sibling_id"]
            if parent["kind"] not in self.PARENT_KINDS:
                raise OperationRefused("the parent cannot have children")
            if previous is not None and previous not in parent["children"]:
                raise OperationRefused("the previous sibling is not a child of the parent")
            index = 0 if previous is None else parent["children"].index(previous) + 1
            self.install(op["node"], op["parent_id"])
            parent["children"].insert(index, op["node"]["id"])
        elif name == "remove_node":
            parent = self.node(op["node_id"])["parent"]
            if parent is not None:
                self.nodes[parent]["children"].remove(op["node_id"])
            pending = [op["node_id"]]
            while pending:
                pending += self.nodes.pop(pending.pop())["children"]
        elif name == "set_focus":
            if op["node_id"] is not None:
                self.node(op["node_id"])
        else:
            node = self.node(op["node_id"])
            if name == "set_attribute":
                node["attributes"][op["name"]] = op["value"]
            elif name == "remove_attribute":
                node["attributes"].pop(op["name"], None)
            elif name == "set_text":
                node["text"] = op["text"]
            elif name == "set_resolved_styles":
                node["styles"] = op["statements"]
            elif name == "set_interned_styles":
                if any(index >= len(style_table) for index in op["indices"]):
                    raise OperationRefused("an index is outside of the style table")
                node["styles"] = [style_table[index] for index in op["indices"]]
            elif name == "set_prepared_modifiers":
                node["prepared_modifiers"] = op["prepared_modifiers"]

    def visible_nodes(self) -> dict[str, Any]:
        return {
            str(node_id): {key: node[key] for key in ("attributes", "text", "styles", "children")}
            for node_id, node in self.nodes.items()
        }


    def shown(self) -> list[str]:
        """The elements at the top of the page. The page is what is in its <body>."""
        page = next(node for node in self.nodes.values() if node["parent"] is None)
        return [self.nodes[child]["tag_name"] for child in page["children"] if self.nodes[child]["kind"] == 1]


class TextControlModel:
    """The rules for typing in client-spec 4.4, item 5."""

    def __init__(self, sends_unfinished_words: bool = False) -> None:
        self.sends_unfinished_words = sends_unfinished_words
        field = {"id": 4, "kind": 1}
        page = {"op": "reset_document", "root": {"id": 1, "kind": 1, "children": [field]}}
        self.client = ReferenceClient()
        self.client.receive({"sequence": 1, "ops": [page]})
        self.start(4, {"value": "", "selection_start": 0, "selection_end": 0})

    def start(self, node_id: int, state: dict[str, Any]) -> None:
        self.node_id = node_id
        self.revision = self.answered = 0
        self.waiting: dict[str, Any] | None = None
        self.before_word: str | None = None  # Not None while the user composes a word
        self.put(state)

    def put(self, state: dict[str, Any]) -> None:
        if state["selection_start"] is None:
            return self.put_at_end(state["value"])
        self.text = state["value"]
        self.selection = [state["selection_start"], state["selection_end"]]

    def edit(self, text: str) -> int:
        self.put_at_end(text)
        self.revision += 1
        return self.revision

    def put_at_end(self, text: str) -> None:
        cursor = len(text.encode("utf-16-le")) // 2
        self.put({"value": text, "selection_start": cursor, "selection_end": cursor})

    def receive(self, op: dict[str, Any]) -> None:
        if op["op"] == "set_attribute":
            return  # The value of a control only comes from its ControlState (4.2)
        if op["op"] == "reset_document":
            (node,) = op["root"]["children"]
            if node["id"] != self.node_id:
                self.start(node["id"], node["control_state"])
            elif self.answered == self.revision:
                self.show(node["control_state"])
            return
        acknowledged = op["acknowledged_edit_revision"]
        if 0 < acknowledged < self.revision:
            return
        self.revision = max(self.revision, acknowledged)
        self.answered = max(self.answered, acknowledged)
        if self.before_word is None:
            self.show(op["state"], is_from_page=acknowledged == 0)
        else:
            self.waiting = op

    def show(self, state: dict[str, Any], is_from_page: bool = False) -> None:
        selects = is_from_page and state["selection_start"] is not None
        if state["value"] != self.text or selects:
            self.put(state)

    def compose(self, phase: str, word: str) -> int | None:
        if phase == "start":
            self.before_word = self.sent_text = self.text
        text = self.before_word + word
        is_finished = phase in ("end", "cancel")
        if text != self.sent_text and (is_finished or self.sends_unfinished_words):
            sent = self.edit(text)
            self.sent_text = text
        else:
            sent = None
            self.put_at_end(text)
        if is_finished:
            self.before_word, waiting, self.waiting = None, self.waiting, None
            if waiting and waiting["acknowledged_edit_revision"] in (0, self.revision):
                self.show(waiting["state"], is_from_page=waiting["acknowledged_edit_revision"] == 0)
        return sent

    def run(self, step: dict[str, Any]) -> dict[str, Any]:
        sent = None
        if "user_types" in step:
            sent = self.edit(step["user_types"])
        elif "user_moves_cursor_to" in step:
            self.selection = [step["user_moves_cursor_to"]] * 2
        elif "ime" in step:
            sent = self.compose(step["ime"], step["text"])
        elif "receives" in step:
            self.receive(step["receives"])
        seen = {"text": self.text, "selection_utf16": self.selection, "sent_edit_revision": sent}
        if "receives_commit" not in step:
            return seen
        result = self.client.receive(step["receives_commit"])
        if result == "applied":
            for op in step["receives_commit"]["ops"]:
                self.receive(op)
        seen |= {"text": self.text, "selection_utf16": self.selection}
        return {**seen, "result": result, "resync_requests": self.client.resync_requests}


class StatementSkipped(Exception):
    pass


class StyleModel:
    """How `attr()` and modifiers become the list of an element (VSS 7.1, 8.3 and 11), for simple selectors."""

    NUMBER = r"[+-]?(\d+(\.\d+)?|\.\d+)([eE][+-]?\d+)?"
    TYPES = {
        "integer": r"[+-]?\d+",
        "color": r"#([0-9A-Fa-f]{3,4}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})|red|teal|rgb\([^()]*\)",
        "ident": r"[A-Za-z_][A-Za-z0-9_-]*",
    }
    ONLY_FOR = {
        "Text": {"bold", "italic"},
        "Image": {"resizable", "renderingMode"},
        "Circle": {"fill", "stroke", "trim"},
    }

    def __init__(self, case: dict[str, Any]) -> None:
        self.root = read_vml(case["vml"])
        self.parents = {child: element for element in self.root.iter() for child in element}
        device = MediaModel({"profile": {}, "window": None})
        self.vss = case["vss"] or ""
        self.dialect = case.get("dialect")
        self.fonts: list[dict[str, str]] = []
        self.has_warnings = False
        # Without a <link> of its own, the page has the stylesheet of the case at its start.
        sheets = [self.vss] if self.root.find(".//link") is None else []
        for element in self.root.iter():
            if element.tag not in ("link", "style"):
                continue
            if self.is_enabled(element) and device.matches(element.get("media") or "all"):
                sheets.append(self.load(element.get("href")) if element.tag == "link" else self.read_at_rules(element.text))
        self.rules = re.findall(r"([^{}]+)\{([^{}]*)\}", "".join(sheets))
        self.references = case.get("attribute_references", [])
        self.elements = {spec["tag_name"]: spec for spec in case.get("elements", [])}

    def is_refused(self, address: str) -> bool:
        """Nothing loads from an address with a user name (client-spec 5.3), and the console says why."""
        has_user_name = "@" in urlsplit(address).netloc
        self.has_warnings |= has_user_name
        return has_user_name

    def load(self, address: str) -> str:
        return "" if self.is_refused(address) else self.vss

    def read_at_rules(self, sheet: str) -> str:
        """Returns the other rules, with those of every @import."""
        for rule in re.findall(r"@font-face \{(.*?)\}", sheet):
            family, *_ = re.findall(r'font-family: "([^"]*)"', rule)
            sources = [address for address in re.findall(r'url\("([^"]*)"\)', rule) if not self.is_refused(address)]
            self.fonts += [{"family": family, "src_url": address} for address in sources[:1]]
        sheet = re.sub(r"@font-face \{.*?\}", "", sheet)
        return re.sub(r'@import "([^"]*)";', lambda found: self.load(found[1]), sheet)

    @staticmethod
    def is_enabled(element: ElementTree.Element) -> bool:
        return not read_boolean({"kind": "presence", "attribute": "disabled", "value": element.get("disabled")})[0]

    @staticmethod
    def split(source: str, separator: str) -> list[str]:
        """Split at separators outside of strings and parentheses."""
        parts, depth, quote, escaped = [""], 0, "", False
        for character in source:
            if quote:
                quote = "" if character == quote and not escaped else quote
                escaped = character == "\\" and not escaped
            elif character in "\"'":
                quote = character
            elif character in "()":
                depth += 1 if character == "(" else -1
            elif character == separator and depth == 0:
                parts.append("")
                continue
            parts[-1] += character
        return [part.strip() for part in parts if part.strip()]

    def value_names(self, tag: str) -> list[str]:
        """A form control has its value in its attribute and in the alias `value` (VML 6.2). Others name theirs."""
        return value_names(self.elements.get(tag, {}))

    def attribute(self, element: ElementTree.Element, name: str) -> str | None:
        spec = {"value_is_secret": False, **self.elements.get(element.tag, {})}
        is_hidden, _ = read_boolean({"kind": "presence", "attribute": "hidden", "value": element.get("hidden")})
        has_secret_value = spec["value_is_secret"] or is_hidden
        is_secret = (
            name == "nonce"
            or (element.tag, name) == ("meta", "content")
            or (has_secret_value and name in self.value_names(element.tag))
        )
        return None if is_secret else element.get(name)

    def has_state(self, element: ElementTree.Element, state: str) -> bool:
        """Whether an attribute says it, as the manifest describes it (client-spec 3.4)."""
        for item in self.elements.get(element.tag, {}).get("state_attributes", []):
            value = element.get(item["name"])
            if item["state_name"] != state or value is None:
                continue
            is_on, _ = read_boolean({"kind": "presence", "attribute": item["name"], "value": value})
            if item["value"] is not None:
                is_on = value.lower() == item["value"].lower()
            elif state == "placeholder":
                is_on = value != ""
            if is_on or (item["value"] is None and value == "True"):
                return True
        return False

    def is_on(self, element: ElementTree.Element) -> bool:
        """Whether the value of a control says it."""
        if element.tag not in self.elements:
            return False
        model = ControlModel(self.elements.values())
        model.load(element)
        return model.read() == {"kind": "checked", "value": True}

    def text(self, element: ElementTree.Element) -> str:
        names = self.value_names(element.tag)
        return next((element.get(name) for name in names if element.get(name)), "")

    def role(self, element: ElementTree.Element) -> str | None:
        spec = self.elements.get(element.tag, {})
        needed = spec.get("form_role_attributes", [])
        has_role = not needed or any(name in element.attrib for name in needed)
        return [None, "form", "control", "button"][spec.get("form_role", 0) if has_role else 0]

    def around(self, element: ElementTree.Element) -> list[ElementTree.Element]:
        parent = self.parents.get(element)
        return [] if parent is None else [parent, *self.around(parent)]

    def form(self, element: ElementTree.Element) -> ElementTree.Element | None:
        name = element.get("form")
        named = [other for other in self.root.iter() if other.get("id") == name][:1]
        return next((other for other in (self.around(element) if name is None else named) if self.role(other) == "form"), None)

    def is_disabled(self, element: ElementTree.Element) -> bool:
        """A control is also disabled inside a disabled element."""
        for other in [element, *(self.around(element) if self.role(element) in ("control", "button") else [])]:
            aria = {"kind": "explicit", "attribute": "aria-disabled", "value": other.get("aria-disabled"), "default": False}
            if not self.is_enabled(other) or read_boolean(aria)[0] or self.has_state(other, "disabled"):
                return True
        return False

    def is_set(self, element: ElementTree.Element, state: str, name: str) -> bool:
        """`required` and `readonly` mean the same for every control."""
        return self.has_state(element, state) or read_boolean({"kind": "presence", "attribute": name, "value": element.get(name)})[0]

    def is_required(self, element: ElementTree.Element) -> bool | None:
        """None for what always has a value."""
        can_be_empty = self.role(element) == "control" and self.elements[element.tag].get("control_state_schema") in (1, 2, 3)
        return self.is_set(element, "required", "required") if can_be_empty else None

    def is_right(self, element: ElementTree.Element) -> bool | None:
        """None for what is never checked."""
        role = self.role(element)
        if role == "form":
            controls = [other for other in self.root.iter() if self.role(other) in ("control", "button") and self.form(other) is element]
            return all(self.is_right(control) is not False for control in controls)
        is_hidden, _ = read_boolean({"kind": "presence", "attribute": "hidden", "value": element.get("hidden")})
        if role is None or is_hidden or self.is_disabled(element) or (role == "button" and element.get("type") != "submit"):
            return None
        if role == "control" and self.is_set(element, "read_only", "readonly"):
            return None
        has_email = element.get("type") != "email" or self.text(element) == "" or "@" in self.text(element)
        return has_email and not (self.is_required(element) and self.text(element) == "" and not self.is_on(element))

    def matches_pseudo_class(self, element: ElementTree.Element, name: str) -> bool:
        if name == "root":
            return element is self.root
        if name in ("disabled", "enabled"):
            return self.is_disabled(element) == (name == "disabled")
        if name == "checked":
            return self.is_on(element) or self.has_state(element, "checked") or self.has_state(element, "selected")
        if name == "placeholder-shown":
            return self.text(element) == "" and self.has_state(element, "placeholder")
        if name in ("required", "optional"):
            return self.is_required(element) is (name == "required")
        if name in ("valid", "invalid"):
            return self.is_right(element) is (name == "valid")
        spec = self.elements.get(element.tag, {})
        schema = spec.get("control_state_schema") if self.role(element) == "control" else None
        if name in ("read-only", "read-write"):
            is_hidden, _ = read_boolean({"kind": "presence", "attribute": "hidden", "value": element.get("hidden")})
            is_locked = is_hidden or self.is_set(element, "read_only", "readonly") or self.is_disabled(element)
            return (schema in (1, 5) and not is_locked) == (name == "read-write")
        if name in ("in-range", "out-of-range"):
            has_range = (element.get("type") == "number" or schema == 4) and not {"min", "max"}.isdisjoint(element.attrib)
            if not has_range or self.is_right(element) is None:
                return False
            least, most = float(element.get("min", "-inf")), float(element.get("max", "inf"))
            return (self.text(element) == "" or least <= float(self.text(element)) <= most) == (name == "in-range")
        if name == "default":
            form = self.form(element)
            buttons = [other for other in self.root.iter() if self.role(other) == "button" and other.get("type") == "submit"]
            first = next((button for button in buttons if self.form(button) is form), None)
            return self.is_on(element) if schema == 2 else form is not None and element is first
        assert name in ("user-valid", "user-invalid", "indeterminate", "autofill")
        return False

    def matches(self, element: ElementTree.Element, selector: str) -> bool:
        tag, conditions = re.fullmatch(r"([A-Za-z]*)(.*)", selector.strip()).groups()
        if tag and tag != element.tag:
            return False
        if re.match(r":(?!not\()", conditions):
            return self.matches_pseudo_class(element, conditions[1:])
        for css_class, negation, name, prefix in re.findall(
            r"""\.([\w-]+)|(:not\()?\[((?:[\w-]|\\.)+)(?:\^="([^"]*)")?\]\)?""", conditions
        ):
            if css_class:
                if css_class not in element.get("class", "").split():
                    return False
                continue
            value = self.attribute(element, re.sub(r"\\(.)", r"\1", name))
            if (value is not None and value.startswith(prefix)) == bool(negation):
                return False
        return True

    def convert(self, name: str, value: str, kind: str | None) -> str | None:
        """The tokens that `attr()` inserts, or None if the value does not fit the type."""
        number = self.write_number(value.removesuffix("px") if kind == "length" else value)
        if kind in ("number", "length") or (kind is None and number is not None):
            return number
        if kind is None and value in ("true", "false"):
            return value
        if kind in (None, "string"):
            return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
        if kind == "boolean":
            is_known = value in ("", "true", "1", name, "false", "0")
            return ("false" if value in ("false", "0") else "true") if is_known else None
        if kind == "angle":
            # A number alone is one of degrees.
            degrees = self.write_number(value.removesuffix("deg"))
            return None if degrees is None else f"{degrees}deg"
        if kind not in self.TYPES or not re.fullmatch(self.TYPES[kind], value):
            return None
        return f".{value}" if (kind, self.dialect) == ("ident", "swiftui") else value

    def write_number(self, value: str) -> str | None:
        """A number without an exponent and with a digit before the point, or None."""
        if not re.fullmatch(self.NUMBER, value) or math.isinf(float(value)):
            return None
        if "e" in value.lower():
            return format(Decimal(value), "f")
        return re.sub(r"^([+-]?)\.", r"\g<1>0.", value)

    def substitute(
        self, source: str, element: ElementTree.Element, variables: dict[str, str | None], functions: str = "attr|var"
    ) -> str:
        """What comes from `attr()` stands between two marks then."""
        while call := re.search(rf"\b({functions})\(", source):
            depth, end = 1, call.end()
            while depth:
                depth += {"(": 1, ")": -1}.get(source[end], 0)
                end += 1
            head, *fallback = self.split(source[call.end() : end - 1], ",")
            if call[1] == "var":
                result = variables.get(head)
            else:
                name, kind = re.fullmatch(r"([\w-]+)(?:\s+type\(<?([a-z*]+)>?\))?", head).groups()
                value = self.attribute(element, name)
                result = None if value is None else self.convert(name, value, kind)
            if result is None:
                if not fallback:
                    raise StatementSkipped
                result = ", ".join(fallback)
            if call[1] == "attr":
                result = f"\ue000{result}\ue001"
            source = source[: call.start()] + result + source[end:]
        return source

    def own_tokens(self, element: ElementTree.Element) -> dict[str, str]:
        """The design tokens that the rules set on this element, as they are written"""
        rules = [body for selectors, body in self.rules if any(self.matches(element, one) for one in self.split(selectors, ","))]
        tokens = (s.split(":", 1) for body in rules for s in self.split(body, ";") if s.startswith("--"))
        return {name.strip(): value.strip() for name, value in tokens}

    def tokens(self, element: ElementTree.Element) -> dict[str, str | None]:
        """All tokens that an element has (7.1, phase 1). It inherits those of the element around it. In its own ones, `var()` and
        `attr()` are replaced here. None: the token has no value, because it is not valid or in a circle."""
        around, own = self.parents.get(element), self.own_tokens(element)
        tokens = {**({} if around is None else self.tokens(around)), **dict.fromkeys(own)}
        # What each one needs, also by way of others
        needs = {name: set(re.findall(r"var\(\s*(--[\w-]+)", value)) & own.keys() for name, value in own.items()}
        for other, name in itertools.product(own, repeat=2):
            needs[name] |= needs[other] if other in needs[name] else set()
        for name in sorted(own, key=lambda name: len(needs[name])):
            with contextlib.suppress(StatementSkipped):
                tokens[name] = None if name in needs[name] else self.substitute(own[name], element, tokens)
        return tokens

    def resolve(self, statement: str, element: ElementTree.Element, variables: dict[str, str | None]) -> str:
        modifier, arguments = re.fullmatch(r"\.?(\w+)\((.*)\)", statement, re.DOTALL).groups()
        resolved = []
        for index, argument in enumerate(self.split(arguments, ",")):
            label = re.match(r"(\w+):", argument)
            takes_a_name = f"{modifier}.{label[1] if label else index}" in self.references
            if takes_a_name:  # Here, a token of the element itself still counts as it is written.
                resolved.append(self.substitute(argument, element, {**variables, **self.own_tokens(element)}, "var"))
            else:
                resolved.append(self.substitute(argument, element, variables))
        text = f"{modifier}({', '.join(resolved)})"
        if re.search(r"\b(url|src)\([^()]*\ue000", text):
            raise StatementSkipped
        return re.sub("[\ue000\ue001]", "", text)

    def styles(self, element: ElementTree.Element) -> list[str]:
        rules = [body for selectors, body in self.rules if any(self.matches(element, one) for one in self.split(selectors, ","))]
        statements = [s for body in rules for s in self.split(body, ";") if not s.startswith("--")]
        variables = self.tokens(element)
        for chain in self.split(element.get("style", ""), ";"):
            statements += self.split(chain, ".")
        styles = []
        for statement in statements:
            try:
                styles.append(self.resolve(statement, element, variables))
            except StatementSkipped:
                self.has_warnings = True
        return styles

    def applied(self, element: ElementTree.Element) -> list[str]:
        own = self.ONLY_FOR.get(element.tag, set())
        others = set().union(*self.ONLY_FOR.values()) - own
        names = [(style.split("(")[0], style) for style in self.styles(element)]
        return [s for name, s in names if name in own] + [s for name, s in names if name not in own | others]


class MediaModel:
    """Media queries over the client profile (VSS 9.2 and 14, VML 4.2)."""

    GAMUTS = ["srgb", "p3", "rec2020"]
    PARAMETERS = """target os input spatial orientation h-size v-size scale gamut color-scheme contrast
        reduced-motion reduced-transparency bold-text dynamic-type locale dir tz calendar measure hour-cycle
        compositor theme tiling cols rows color-depth unicode mouse""".split()
    CSS_FEATURES = """prefers-color-scheme prefers-reduced-motion prefers-reduced-transparency prefers-contrast
        color-gamut hover pointer width height orientation""".split()

    def __init__(self, device: dict[str, Any]) -> None:
        self.profile = device["profile"]
        self.window = device["window"]

    def value(self, feature: str) -> str | None:
        profile = self.profile
        if feature in ("width", "height"):
            return str(self.window[feature]) if self.window else None
        if feature == "orientation" and self.window:
            return "portrait" if self.window["height"] >= self.window["width"] else "landscape"
        if feature == "prefers-color-scheme":
            return profile.get("color-scheme")
        if feature in ("prefers-reduced-motion", "prefers-reduced-transparency"):
            return {"true": "reduce", "false": "no-preference"}.get(profile.get(feature.removeprefix("prefers-")))
        if feature == "prefers-contrast":
            return {"increased": "more", "standard": "no-preference"}.get(profile.get("contrast"))
        if feature == "hover":
            return "hover" if profile["input"] in ("pointer", "gaze") else "none"
        if feature == "pointer":
            coarse = dict.fromkeys(("touch", "gaze", "crown"), "coarse")
            return {"pointer": "fine", **coarse}.get(profile["input"], "none")
        if feature == "spatial":
            return profile.get("spatial", "none")
        return profile.get(feature)

    def matches(self, query: str) -> bool:
        return any(self.condition(part) is True for part in StyleModel.split(query, ","))

    def condition(self, query: str) -> bool | None:
        """None is the "unknown" of CSS: a name that is no media feature, also after `not`."""
        if with_type := re.fullmatch(r"(?:(not|only)\s+)?(all|screen|print)(?:\s+and\s+(.*))?", query):
            prefix, media_type, rest = with_type.groups()
            result = media_type != "print" and (self.condition(rest) if rest else True)
            return not result if prefix == "not" and result is not None else result
        if query.startswith("not "):
            result = self.condition(query.removeprefix("not ").strip())
            return None if result is None else not result
        for word, decisive in (("and", False), ("or", True)):
            parts = re.split(rf"(?<=\))\s+{word}\s+(?=\()", query)
            if len(parts) > 1 and all(part.count("(") == part.count(")") for part in parts):
                results = [self.condition(part) for part in parts]
                return decisive if decisive in results else None if None in results else not decisive
        inner = query[1:-1].strip()
        return self.condition(inner) if inner.startswith(("(", "not ")) else self.feature(inner)

    def feature(self, source: str) -> bool | None:
        parts = re.split(r"\s*(<=|>=|<|>|=|:)\s*", source)
        if len(parts) == 5:
            low, first, name, second, high = parts
            mirrored = {"<=": ">=", "<": ">", ">=": "<=", ">": "<"}[first]
            return self.compare(name, mirrored, low) and self.compare(name, second, high)
        name, operator, value = parts
        if name[0].isdigit():
            name, operator, value = value, {"<=": ">=", "<": ">", ">=": "<=", ">": "<", "=": "="}[operator], name
        value = value.strip('"')
        if re.sub("^(min|max)-", "", name) not in self.PARAMETERS + self.CSS_FEATURES:
            return None
        for prefix, comparison in (("min-", ">="), ("max-", "<=")):
            if name.startswith(prefix):
                return self.compare(name.removeprefix(prefix), comparison, value)
        if name == "color-gamut":
            gamut = self.profile.get("gamut")
            return value in self.GAMUTS and gamut is not None and self.GAMUTS.index(value) <= self.GAMUTS.index(gamut)
        return self.compare(name, operator, value)

    def compare(self, name: str, operator: str, value: str) -> bool:
        actual = self.value(name)
        if actual is None:
            return False
        if operator == ":" and not re.fullmatch(r"[\d.]+(px)?", value):
            return actual == value
        value = value.removesuffix("px")
        left, right = (
            [[int(number) for number in version.split(".")] for version in (actual, value)]
            if name == "os"
            else (float(actual), float(value))
        )
        return {
            "<=": left <= right,
            ">=": left >= right,
            "<": left < right,
            ">": left > right,
            "=": left == right,
            ":": left == right,
        }[operator]


def read_boolean(case: dict[str, Any]) -> tuple[bool, str | None]:
    """The two kinds of boolean attributes (VML 3.4)."""
    value = case["value"]
    is_presence = case["kind"] == "presence"
    fallback = False if is_presence else case["default"]
    if value is None:
        return fallback, None
    # Without a value, an attribute is an empty text. It says true, but an `aria-` attribute has its default then.
    if value == "" and case["attribute"].startswith("aria-"):
        return fallback, None
    if value in ("", "true", "1") or (is_presence and value == case["attribute"]):
        return True, None
    if value in ("false", "0"):
        return False, None
    return fallback, "FYRE-ATTR-001"


NAME = r"[A-Za-z_:][\w:.-]*"
BLANK = r"[ \t\r\n]"
VALUE = """(?:"[^"<]*"|'[^'<]*')"""
# The name of an attribute has every character except those that end it (VML 9).
ATTRIBUTE_NAME = """[^ \\t\\r\\n"'<>/=\\x00-\\x1f\\x7f-\\x9f]+"""
ATTRIBUTE = re.compile(rf"({ATTRIBUTE_NAME})(?:{BLANK}*={BLANK}*({VALUE}))?")
START_TAG = re.compile(rf"<({NAME})((?:{BLANK}+{ATTRIBUTE_NAME}(?:{BLANK}*={BLANK}*{VALUE})?)*){BLANK}*(/?)>")


def read_vml(vml: str) -> ElementTree.Element:
    """The elements of a document. Some things of VML are unknown to Python, so they are written anew first: an attribute
    can have no value (VML 9), which gets the empty one, a value keeps its line breaks and tabs (VML 3.3), which get the
    entity, and a name of an attribute can have signs such as `@`, so it is written with letters until Python has read it.
    In a `style`, line breaks and tabs are white space like any other (VML 11.1). Everything else that the grammar refuses
    stays as it is, and Python refuses it, too."""
    plain, prefix = re.compile(r"[A-Za-z_][\w.-]*"), "written-"

    def written_anew(name: str, value: str) -> str:
        lines = value.replace("\r\n", "\n").replace("\r", "\n")
        if name == "style":
            return lines.replace("\n", " ").replace("\t", " ")
        return lines.replace("\n", "&#10;").replace("\t", "&#9;")

    def with_values(tag: re.Match[str]) -> str:
        attributes = ""
        for name, value in ATTRIBUTE.findall(tag[2]):
            # The same name is written the same way, so Python still refuses a second one.
            known = name if plain.fullmatch(name) else prefix + name.encode().hex()
            attributes += f" {known}={written_anew(name, value) or repr('')}"
        return f"<{tag[1]}{attributes}{tag[3]}>"

    root = ElementTree.fromstring(START_TAG.sub(with_values, re.sub(r"^<!doctype [^>]*>", "", vml)))
    for element in root.iter():
        element.attrib = {
            bytes.fromhex(name.removeprefix(prefix)).decode() if name.startswith(prefix) else name: value
            for name, value in element.attrib.items()
        }
    return root


def read_document(vml: str) -> tuple[list[str], dict[str, str] | None]:
    """The names of the elements in the body of a document, and the first text directly in <vml> or <head> (VML 9)."""
    root = read_vml(vml)
    body = root.find("body")
    inside = [body] if body is not None else [child for child in root if child.tag != "head"]
    shown = [element.tag for top in inside for element in top.iter() if element is not body]
    texts = [("vml", root.text)]
    for child in root:
        if child.tag == "head":
            texts += [("head", child.text), *(("head", each.tail) for each in child)]
        texts.append(("vml", child.tail))
    found = ({"in": where, "text": " ".join(text.split())} for where, text in texts if text and text.strip())
    return shown, next(found, None)


def read_part(part: str) -> list[str] | None:
    """The names of the elements in a part of a page, or None if it is refused: it can have several, and no text
    beside them (VML 9)."""
    try:
        around = read_vml(f"<body>{part}</body>")
    except ElementTree.ParseError:
        return None
    has_text = any((text or "").strip() for text in (around.text, *(child.tail for child in around)))
    if has_text or not len(around):
        return None
    return [element.tag for element in around.iter()][1:]


def read_text_list(text: str) -> list[str] | None:
    """The items of a JSON list of texts, or None if this is something else."""
    try:
        items = json.loads(text)
    except ValueError:
        return None
    return items if isinstance(items, list) and all(isinstance(item, str) for item in items) else None


def value_names(spec: dict[str, Any]) -> list[str]:
    """The attributes that hold the value, the first of them counts."""
    if spec.get("form_role") == 2:
        return [*filter(None, [spec.get("value_alias")]), "value"]
    return spec.get("value_attributes", [])


def is_refused_element(spec: dict[str, Any]) -> bool:
    """Whether an engine refuses this element of a manifest (client-spec 3.4)."""
    is_control = spec.get("form_role") == 2
    if spec.get("sends_each_member") and not (is_control and spec.get("control_state_schema") == 9):
        return True
    if is_control:
        return bool(spec.get("value_attributes")) or spec.get("value_alias") == "value"
    return bool(spec.get("value_alias"))


class JsonNumber(str):
    """A number of JSON, as it is written."""


def json_text(text: str) -> str | None:
    """As the engine writes the JSON of a value: without spaces, with its members in their order and its numbers as they are
    written. Empty for no value, which is an empty text or `null`. None if the text is no JSON."""

    def written(value: Any) -> str:
        if isinstance(value, JsonNumber):
            return str(value)
        if isinstance(value, list):
            return f"[{','.join(map(written, value))}]"
        if isinstance(value, dict):
            return "{" + ",".join(f"{written(name)}:{written(member)}" for name, member in value.items()) + "}"
        return json.dumps(value, ensure_ascii=False)

    def refuse(constant: str) -> None:
        raise ValueError(f"{constant} is no JSON")

    if not text.strip():
        return ""
    try:
        value = json.loads(text, parse_int=JsonNumber, parse_float=JsonNumber, parse_constant=refuse)
    except ValueError:
        return None
    return "" if value is None else written(value)


class ControlModel:
    """What the engine reads as the value of a control, and what it says about one that it cannot read (3.4)."""

    KINDS = ["none", "text", "checked", "selection", "numeric", "date", "multi_date", "color", "files", "json"]
    DAY, TIME = r"(\d{4})-(\d\d)-(\d\d)", r"([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d)(?:\.\d+)?)?"
    ZONE = r"z|[+-](?:[01]\d|2[0-3]):?[0-5]\d"
    COLOR_NAMES = {"red": "ff0000", "rebeccapurple": "663399"}

    def __init__(self, elements: list[dict[str, Any]], tz: str = "UTC", now: str = "") -> None:
        self.elements = {spec["tag_name"]: spec for spec in elements}
        self.zone, self.now = zoneinfo.ZoneInfo(tz), now

    def load(self, element: ElementTree.Element) -> None:
        self.spec, self.first_attributes = self.elements[element.tag], element.attrib
        self.kind = self.KINDS[self.spec.get("control_state_schema", 0)]
        self.attributes, self.reported = dict(self.first_attributes), []
        self.changed: Any = None
        self.typed: Any = None  # What the user has changed last, also if the page has repeated it
        self.is_set_by_page = False  # Since the page has come
        self.has_empty_tag = any(inside.get("tag") == "" for inside in element.iter() if inside is not element)

    def attribute(self, field: str) -> tuple[str, str] | None:
        """The first one that the element has."""
        wanted = value_names(self.spec) if field == "value_attributes" else self.spec.get(field, [])
        names = [name for name in wanted if name in self.attributes]
        return (names[0], self.attributes[names[0]]) if names else None

    def is_there(self, name: str) -> bool:
        return read_boolean({"kind": "presence", "attribute": name, "value": self.attributes.get(name)})[0]

    def is_in_state(self, name: str) -> bool:
        """For the states that need a certain value of their attribute."""
        states = [state for state in self.spec.get("state_attributes", []) if state["state_name"] == name and state["value"] is not None]
        # An attribute without a value says true, except for one of WAI-ARIA.
        return any(
            self.attributes.get(state["name"], "").lower() == state["value"].lower()
            or (self.attributes.get(state["name"]) == "" and state["value"].lower() in ("true", "1") and not state["name"].startswith("aria-"))
            for state in states
        )

    def number(self, text: str) -> float | None:
        is_number = re.fullmatch(r"[+-]?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?", text.strip(), re.IGNORECASE)
        return float(text) if is_number and math.isfinite(float(text)) else None

    def date(self, text: str) -> str | None:
        """As the control shows it, in the time zone of the user. A day alone begins at midnight."""
        match = re.fullmatch(f"(?:{self.DAY})?[t ]?(?:{self.TIME}({self.ZONE})?)?", text.strip(), re.IGNORECASE)
        if match is None or (match[1] is None and (match[4] is None or not self.is_in_state("time_only"))):
            return None
        year, month, day, hour, minute, second, zone = match.groups()
        try:
            moment = datetime.datetime(int(year or 1970), int(month or 1), int(day or 1), int(hour or 0), int(minute or 0), int(second or 0))
        except ValueError:
            return None
        if zone:
            offset = zone.upper().replace("Z", "+00:00")
            moment = datetime.datetime.fromisoformat(f"{moment.isoformat()}{offset}").astimezone(self.zone)
        if self.is_in_state("day_only") or self.kind == "multi_date":
            return moment.strftime("%Y-%m-%d")
        if self.is_in_state("time_only"):
            return moment.strftime("%H:%M:%S" if self.is_in_state("seconds") else "%H:%M")
        return moment.strftime("%Y-%m-%dT%H:%M")

    def color(self, text: str) -> str | None:
        text = text.strip().lower()
        text = f"#{self.COLOR_NAMES[text]}" if text in self.COLOR_NAMES else text
        if match := re.fullmatch(r"#([0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})", text):
            digits = match[1] if len(match[1]) > 4 else "".join(digit * 2 for digit in match[1])
            parts = [int(digits[index : index + 2], 16) for index in range(0, len(digits), 2)]
        elif match := re.fullmatch(r"rgb\((\d+) (\d+) (\d+)(?: / (\d+)%)?\)", text):
            parts = [int(part) for part in match.groups()[:3]] + [math.floor(int(match[4] or 100) * 2.55 + 0.5)]
        else:
            return None
        red, green, blue, alpha = (f"{part / 255:.6f}".rstrip("0").rstrip(".") for part in (*parts, 255)[:4])
        if alpha == "1" or self.is_in_state("opaque"):
            return "#" + "".join(f"{part:02x}" for part in parts[:3])
        return f"color(srgb {red} {green} {blue} / {alpha})"

    def boolean(self, name: str, text: str) -> bool | None:
        kind = "presence" if name in self.spec.get("presence_attributes", []) else "explicit"
        value = {"True": "true", "False": "false"}.get(text, text)
        result, diagnostic = read_boolean({"kind": kind, "attribute": name, "value": value, "default": False})
        return None if diagnostic else result

    def items(self, text: str) -> list[str]:
        items = read_text_list(text)
        return items if items is not None else [item.strip() for item in text.split(",") if item.strip()]

    def limits(self) -> dict[str, tuple[tuple[str, str] | None, Any]]:
        """The attribute for each end of the range, and what it says."""
        found = {}
        for limit in ("min", "max"):
            attribute = self.attribute(f"{limit}_attributes")
            text = attribute[1] if attribute else ""
            found[limit] = attribute, self.number(text) if self.kind == "numeric" else self.date(text)
        return found

    def ends_as_written(self) -> list[Any]:
        """The lowest and the highest value, or what the manifest says instead."""
        defaults = (self.spec.get("default_min"), self.spec.get("default_max"))
        written = [value for _, value in self.limits().values()]
        return [self.number(default) if value is None and default else value for value, default in zip(written, defaults, strict=True)]

    def ends(self) -> list[Any]:
        """The same, the right way round."""
        ends = self.ends_as_written()
        return ends[::-1] if None not in ends and ends[0] > ends[1] else ends

    def within(self, value: Any) -> Any:
        low, high = self.ends()
        if low is not None and value < low:
            return low
        return high if high is not None and value > high else value

    def parse(self, name: str, text: str) -> Any:
        """What an attribute says, or None if it says nothing or cannot be read."""
        match self.kind:
            case "text":
                return text
            case "checked":
                return self.boolean(name, text)
            case "selection":
                is_list = self.is_in_state("multiple") or read_text_list(text) is not None
                return self.items(text) if is_list else [text] if text else []
            case "numeric":
                return self.number(text)
            case "date":
                return self.date(self.now if text == "now" else text)
            case "multi_date":
                return sorted(day for day in map(self.date, self.items(text)) if day)
            case "color":
                return self.color(text)
            case "json":
                return json_text(text)

    def read(self) -> dict[str, Any]:
        found, value = self.attribute("value_attributes"), self.changed
        if value is None and found is not None and found[1] != "now":
            value = self.parse(*found)
            if self.kind == "json" and value == "" and "default_value" in self.spec:
                value = None  # As for a date, an empty value of the page stands for the default.
        if value is None and "default_value" in self.spec:
            value = self.parse(value_names(self.spec)[0], self.spec["default_value"])
        if self.kind == "multi_date":
            return {"kind": self.kind, "values": [day for day in value or [] if self.within(day) == day]}
        if self.kind == "selection":
            return {"kind": self.kind, "values": value or ([""] if self.has_empty_tag else [])}
        if self.kind == "numeric":
            (low, high), step = self.ends(), self.attribute("step_attributes")
            value = self.within((low or 0.0) if value is None else value)
            return {"kind": self.kind, "value": value, "min": low, "max": high, "step": step and self.number(step[1])}
        if self.kind == "date" and value is not None:
            value = self.within(self.date(value))
        state = {"kind": self.kind, "value": value or (False if self.kind == "checked" else "")}
        return {**state, "selection_start": None, "selection_end": None} if self.kind == "text" else state

    def warnings(self) -> list[dict[str, Any]]:
        """One for each attribute that cannot be read, but only once for each value."""
        value, wrong = self.attribute("value_attributes"), []
        if value is not None and (value[1].strip() or self.kind == "checked"):
            result = self.parse(*value)
            if result is None or (self.kind == "multi_date" and len(result) < len(self.items(value[1]))):
                wrong.append(value)
        ends = list(self.limits().values())
        if self.kind == "numeric":
            step = self.attribute("step_attributes")
            ends.append((step, step and self.number(step[1])))
        wrong += [attribute for attribute, number in ends if attribute and attribute[1].strip() and number is None]
        new = [attribute for attribute in dict.fromkeys(wrong) if attribute not in self.reported]
        self.reported += new

        is_secret = self.is_there("hidden") or self.spec.get("value_is_secret", False)
        element = [self.spec["tag_name"], self.attributes.get("id")]
        messages = []
        for name, text in new:
            contains = [*element, name, None if is_secret else text, self.instead() if (name, text) == value else None]
            hides = [text] if is_secret else []
            messages.append({"contains": [part for part in contains if part is not None], "hides": hides})
        low, high = self.ends_as_written()
        round_the_wrong_way = [attribute for attribute, _ in ends[:2] if attribute]
        if None not in (low, high) and low > high and round_the_wrong_way not in self.reported:
            self.reported.append(round_the_wrong_way)
            messages.append({"contains": [element[0], *itertools.chain(*round_the_wrong_way)], "hides": []})
        return messages

    def instead(self) -> str | None:
        """What counts instead of a wrong value, if a message can name it."""
        value = self.read().get("value")
        if self.kind == "checked":
            return json.dumps(value)
        return f"{value:g}" if self.kind == "numeric" else None

    def run(self, step: dict[str, Any]) -> dict[str, Any]:
        (action, change), *_ = step.items()
        events = {"user_changes": ["input"], "client_keeps": []}.get(action)
        if action == "client_keeps" and not self.is_set_by_page:
            self.changed = self.typed = change["values"]
        if action == "loads":
            self.load(read_vml(change))
        elif action in ("reloads", "comes_back_later"):
            state = self.read()
            has_repeated = self.typed is not None and self.typed == state.get("values", state.get("value"))
            kept = self.typed if self.changed is None and has_repeated else self.changed
            self.load(ElementTree.Element(self.spec["tag_name"], self.first_attributes))
            # The elements that are on or off are sections here. They start as the page says.
            if action == "comes_back_later" and self.kind != "checked":
                self.changed = self.typed = kept
        elif action in ("user_changes", "script_changes"):
            self.changed = change["values"] if "values" in change else change["value"]
            self.changed = self.color(self.changed) if self.kind == "color" else self.changed
            self.changed = json_text(self.changed) if self.kind == "json" else self.changed
            self.typed = self.changed if action == "user_changes" else None
            self.is_set_by_page |= action == "script_changes"
        elif action == "page_sets":
            self.attributes[change["name"]] = change["value"]
            if self.attribute("value_attributes") == (change["name"], change["value"]):
                self.changed, self.is_set_by_page = None, True
        elif action == "page_removes":
            self.attributes.pop(change, None)
        else:
            assert action in ("asks_for_a_copy", "client_keeps")
        state = self.read()
        if self.changed is not None and self.kind == "numeric":
            self.changed = state["value"]  # Once it has moved into the range, it stays there.
        return {"control_state": state, "warnings": self.warnings(), **({} if events is None else {"events": events})}


def read_head(markup: str) -> list[dict[str, str]] | None:
    """The children of a <head>, with raw text in <style> and <script> (VML 2.2), or None if one does not end."""
    children = []
    while start := re.match(r"\s*<([A-Za-z]+)[^<>]*?(/?)>", markup):
        name, markup = start[1], markup[start.end() :]
        content = ""
        if not start[2]:
            is_raw = name in ("style", "script")
            end = re.search(rf"</{name}\s*>", markup)
            if end is None:
                return None
            content, markup = markup[: end.start()], markup[end.end() :]
            if not is_raw:
                content = unescape(content)
            elif cdata := re.fullmatch(r"(\s*)<!\[CDATA\[(.*)\]\]>(\s*)", content, re.DOTALL):
                content = "".join(cdata.groups())
        children.append({"tag_name": name, "text": content})
    return children if not markup.strip() else None


def is_address_allowed(case: dict[str, Any], resolved: str | None) -> bool:
    """The table for addresses in client-spec 5.3, and the deep links in 4.4. `resolved` is what the parser returns."""
    if resolved is None:
        return False
    used_for, address = case["used_for"], urlsplit(resolved)
    page = urlsplit(case["page"] or "")
    if used_for == "deep_link" and re.search(r"[\x00-\x1f\x7f\\]|%00|%5c", case["address"], re.IGNORECASE):
        return False
    if "@" in address.netloc:
        return False  # A user name
    if used_for in ("navigation_link", "deep_link"):
        return is_own_site(resolved, case["sites"])
    if used_for in ("link", "share_link"):
        return address.scheme in {"link": ("https", "http", "mailto", "tel"), "share_link": ("https", "http")}[used_for]

    # An image or a font
    if address.scheme == "data":
        pattern = {"image": r"image/(png|jpeg|gif|webp)[;,]", "font": r"font/(ttf|otf|woff2)[;,]"}[used_for]
        return re.match(pattern, address.path, re.IGNORECASE) is not None
    is_page_local = page.scheme == "http" and page.hostname in ("localhost", "127.0.0.1", "::1")
    if address.scheme != "https" and not (address.scheme == "http" and is_page_local):
        return False
    if address.hostname == page.hostname:
        return True
    try:
        ip = ipaddress.ip_address(address.hostname)
    except ValueError:
        return address.hostname != "localhost"
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not (ip.is_private or ip.is_link_local or ip.is_loopback or ip.is_unspecified)


def own_site_origin(address: str) -> str | None:
    """The origin of an address that can be an own site (9.1), or None."""
    parts = urlsplit(address)
    host = parts.hostname
    local = host in ("localhost", "127.0.0.1", "::1")
    if not host or not (parts.scheme == "https" or (parts.scheme == "http" and local)):
        return None
    host = f"[{host}]" if ":" in host else host.encode("idna").decode()
    default_port = {"https": 443, "http": 80}[parts.scheme]
    port = "" if parts.port in (None, default_port) else f":{parts.port}"
    return f"{parts.scheme}://{host}{port}"


def is_own_site(address: str, sites: list[str]) -> bool:
    """The list of sites is read like the address, so both may have any form."""
    origin = own_site_origin(address)
    return origin is not None and origin in map(own_site_origin, sites)


def follow_address(case: dict[str, Any]) -> dict[str, Any]:
    """What happens to an address (the table in 9.1)."""
    via = case["via"]
    is_own = is_own_site(case["address"], case["sites"])
    outside = "open_outside" if case["system_has_browser"] else "show_address"
    result = {"engine_sends": None, "result": outside, "diagnostic": None, "error_screen": False}
    if via == "app" and not is_own:
        return result
    # The client does not see these addresses, so the engine makes the check of 5.3.
    has_user_name = "@" in urlsplit(case["address"]).netloc
    if has_user_name and via in ("link", "navigation_link", "form_get", "form_post"):
        return {**result, "result": "nothing"}
    if has_user_name and is_own and via in ("script", "redirect"):
        return {**result, "result": "fails" if via == "redirect" else "nothing"}
    if via == "form_post" and "answers" in case:
        # The engine sends the data itself. A page of another site is not shown, only a redirect leads on (4.5).
        *passed_on, last = case["answers"]
        assert all(answer["status"] in (307, 308) for answer in passed_on)
        if last["location"] is None:
            return {**result, "result": "nothing"}
        if last["status"] in (307, 308):  # The data goes on with it.
            assert "@" in urlsplit(last["location"]).netloc
            return {**result, "result": "fails"}
        return follow_address({**case, "via": "redirect", "address": last["location"]})
    if (is_own and via not in ("link", "window_open")) or case["address"] == "about:blank":
        return {**result, "result": "navigate_tab"}
    target = 1 if is_own and via == "window_open" else 0
    result["engine_sends"] = {
        "event_kind": 8,
        "url": case["address"],
        "target": target,
        "has_user_activation": case["has_user_activation"],
        "window_name": case["window_name"] if target == 1 else None,
        "window_features": case["window_features"],
    }
    result["error_screen"] = not case["tab_has_shown_a_document"]
    if not case["has_user_activation"]:
        return {**result, "result": "nothing", "diagnostic": "FYRE-NAV-004"}
    if has_user_name:
        return {**result, "result": "nothing", "diagnostic": "FYRE-ATTR-001"}
    in_a_window = "show_in_the_window" if case["window_name"] in case["open_windows"] else "open_window"
    return {**result, "result": in_a_window if target == 1 else outside}


def computed_type(headers: dict[str, str], body: bytes) -> str:
    """As much of the MIME Sniffing Standard as the cases need."""
    supplied = headers.get("Content-Type", "").split(";")[0].strip().lower()
    can_guess = headers.get("X-Content-Type-Options") != "nosniff"
    signs = {b"%PDF-": "application/pdf", b"\x89PNG\r\n\x1a\n": "image/png"}
    known = next((kind for start, kind in signs.items() if body.startswith(start)), None)
    default = "application/octet-stream" if re.search(rb"[\x00-\x08\x0b\x0e-\x1a\x1c-\x1f]", body) else "text/plain"
    if not re.fullmatch(r"[\w.+-]+/[\w.+-]+", supplied):
        is_html = can_guess and re.match(rb"\s*(<!doctype html|<html)[ >]", body, re.IGNORECASE)
        return "text/html" if is_html else known or default
    if can_guess and headers["Content-Type"] == "text/plain":
        return default
    return known if can_guess and known and supplied.startswith("image/") else supplied


def read_answer(case: dict[str, Any]) -> dict[str, Any]:
    """What an answer is: the first row that fits in the table of 9.6."""
    status, headers = case["status"], case["headers"]
    body = bytes.fromhex(case["body_hex"]) if "body_hex" in case else case["body"].encode()
    result: dict[str, Any] = {"result": "fails", "failure": None, "file": None}
    if status in (204, 205):
        return {**result, "result": "changes_nothing"}
    kind, disposition = computed_type(headers, body), headers.get("Content-Disposition", "")
    word = disposition.split(";")[0].strip().lower()
    is_attachment = re.fullmatch(r"[\w-]+", word) is not None and word != "inline"
    is_success = 200 <= status < 300
    if not (is_success and is_attachment):
        if kind in ("text/swiftui+vml", "application/swiftui+vml") and body:
            return {**result, "result": "shows_the_page"}
        is_nothing = not body and not headers.get("Content-Type")
        if not is_success or is_nothing or kind in ("text/html", "application/xhtml+xml") or kind.endswith("+vml"):
            return {**result, "failure": {"event_kind": 5, "status_code": status, "is_offline": False}}
    size = None if "Content-Encoding" in headers else headers.get("Content-Length")
    file = {"name": name_of_file(disposition, case["url"]), "type": kind, "size": size and int(size), "is_attachment": is_attachment}
    return {**result, "result": "is_a_file", "file": file}


def name_of_file(disposition: str | None, url: str) -> str:
    """The name that the user sees (9.6, Safety)."""
    parameters: dict[str, str] = {}
    for match in re.finditer(r';?\s*(?<![\w*])([\w*]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^;]*))', disposition or ""):
        quoted, plain = match[2], (match[3] or "").strip()
        parameters.setdefault(match[1].lower(), plain if quoted is None else re.sub(r"\\(.)", r"\1", quoted))
    given = str(make_header(decode_header(parameters.get("filename", ""))))  # With words as in an old mail (RFC 2047)
    # What an escape stands for only counts if the whole name is text then.
    names = [unquote(name) if "\ufffd" not in unquote(name) else name for name in (given, urlsplit(url).path.split("/")[-1])]
    extended = re.fullmatch(r"([\w-]+)'[\w-]*'(.*)", parameters.get("filename*", ""))
    if extended and extended[1].lower() in ("utf-8", "iso-8859-1"):
        with contextlib.suppress(UnicodeDecodeError):
            names.insert(0, unquote(extended[2], extended[1], "strict"))
    for name in names:
        name = re.split(r"[/\\]", name)[-1]
        # Signs that a system forbids, and all that nobody sees
        hidden = "\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\U000e0001-\U000e007f"
        name = re.sub(f'["*:<>?|{hidden}]', "_", name).strip(" .\u00a0")
        if name:
            stem, dot, ending = name.rpartition(".")
            if len(name.encode()) <= 200 or not dot:
                return name.encode()[:200].decode(errors="ignore")
            return stem.encode()[: 199 - len(ending.encode())].decode(errors="ignore") + dot + ending
    return ""


OUTSIDE = 2**31 - 1  # The `entry_index` of a page outside of the history that can ask


class PagesThatAsk:
    """A tab and its history: which page hears `beforeunload`, when the user is asked, and what the client gets (9.5)."""

    PATIENCE_MS, KEPT_PAGES = 1000, 8

    def __init__(self, scenario: dict[str, Any]) -> None:
        pages = [{**page, "has_cancelled": page["listener"] == "cancels", "is_left": False} for page in scenario["pages"]]
        self.entries = [(page["url"], page) for page in pages]
        self.outside: list[tuple[str, dict[str, Any]]] = []  # What only another stack still shows
        self.current = len(pages) - 1
        self.covered = pages[:-1]  # In the order in which that has happened
        self.is_script_closable = scenario["is_script_closable"]
        self.log: list[dict[str, Any]] = []
        self.failed: Any = None  # Repeats the last navigation that has failed
        self.departure: dict[str, Any] | None = None  # What waits for a page or for the user
        self.told = self.entry_that_can_ask()

    @property
    def url(self) -> str:
        return self.entries[self.current][0]

    @property
    def front(self) -> dict[str, Any]:
        return self.entries[self.current][1]

    def first_entry(self, page: dict[str, Any]) -> int:
        return next(index for index, (_, other) in enumerate(self.entries) if other is page)

    def entry_that_can_ask(self) -> int:
        if self.front["listener"] and self.front["is_touched"]:
            return self.first_entry(self.front)
        covered = {self.first_entry(page) for _, page in self.entries if page is not self.front and self.would_be_missed(page)}
        covered |= {OUTSIDE for _, page in self.outside if self.would_be_missed(page)}
        below = [entry for entry in covered if entry < self.current]
        return max(below) if below else min(covered, default=-1)

    def would_be_missed(self, page: dict[str, Any]) -> bool:
        return page["has_cancelled"] and page["is_touched"] and not page["is_left"]

    # --- What comes out of a step

    def client_gets(self, event_kind: int, **fields: Any) -> None:
        self.log.append({"client_gets": {"event_kind": event_kind, **fields}})

    def server_gets(self, url: str, method: str = "GET") -> None:
        self.log.append({"server_gets": {"method": method, "url": url}})

    def navigates(self, kind: int, hint: int = 0, is_restored: bool = False) -> None:
        where = {"url": self.url, "entry_index": self.current}
        self.client_gets(2, kind=kind, **where, presentation_hint=hint, is_restored=is_restored)

    def run(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        self.log = []
        if "time_passes_ms" in step:
            self.wait(step["time_passes_ms"])
        else:
            self.act(next(step[who] for who in ("user", "script", "app") if who in step), step)
        entry = self.entry_that_can_ask()
        if entry != self.told and self.log[-1:] != [{"client_gets": {"event_kind": 16}}]:
            self.told = entry
            self.client_gets(15, entry_index=entry)
        return self.log

    def act(self, action: str, step: dict[str, Any]) -> None:
        everything = [page for _, page in self.entries + self.outside]
        self.is_from_page = "script" in step
        # A step that waits for the script of the page. The next one takes its place, and counts from there.
        waiting = self.departure if self.departure and self.departure["target"] is not None and not self.departure["is_asked"] else None
        if action == "types":
            self.touch()
        elif action == "addEventListener":
            self.front.update(listener=step["listener"], answers_after_ms=step["answers_after_ms"])
        elif action == "removeEventListener":
            self.front["listener"] = None
        elif action == "answers":
            departure, self.departure = self.departure, None
            self.front["has_refused"] = not step["accepted"]
            departure["goes_on" if step["accepted"] else "stays"]()
        elif action == "closes_the_window" and "app" in step:
            if self.departure:
                self.client_gets(11, kind=0)
            for page in everything:
                if page is not self.front and page["has_cancelled"] and not page["is_left"]:
                    self.client_gets(4, level=3)
            self.client_gets(16)
        elif self.departure and not (waiting and "by" in step and not self.is_from_page):
            if "by" in step:  # The user has to answer first. The client can have gone back already.
                self.navigates(3)
        elif action == "goes_to_another_stack":
            self.leave([], lambda: self.go_to_stack(step["url"]))
        elif action == "window.close" and not self.is_script_closable:
            self.client_gets(4)
        elif action in ("closes_the_window", "window.close"):
            self.leave(everything, lambda: self.client_gets(16))
        elif action == "retries" and self.failed:
            self.failed(can_ask=False)
        elif action in ("reloads", "location.reload", "retries"):
            self.leave([self.front], lambda: self.load_again(step), can_ask="app" not in step)
        elif action in ("goes_back", "history.back", "goes_through_the_history", "history.go"):
            start = waiting["target"] if waiting else self.current
            wanted = start + (step["by"] if action in ("goes_through_the_history", "history.go") else -step["by"])
            target = min(max(wanted, 0), len(self.entries) - 1)
            if (self.is_from_page and target != wanted) or (waiting and target == start):
                return
            if self.entries[target][1] is self.front:
                self.current = target
                self.navigates(3)
                return
            over = [page for _, page in self.entries if target < self.first_entry(page) <= self.current]
            if waiting:
                waiting.update(lost=over, goes_on=lambda: self.go_back(target, over), target=target)
                return
            self.leave(over, lambda: self.go_back(target, over), stays=lambda: self.navigates(3), target=target)
        elif action in ("history.pushState", "history.replaceState"):
            self.change_address(step["url"], is_new_entry=action == "history.pushState")
        else:
            self.open(action, step)
            if script := step.get("while_it_loads"):
                self.leave([self.front], lambda: (self.server_gets(script["url"], "POST"), self.show(script["url"], 2)))

    def open(self, action: str, step: dict[str, Any]) -> None:
        url, is_form = step["url"], action in ("sends_the_form", "form.submit")
        if action in ("sends_the_form", "follows_a_link"):  # Whoever taps on something has touched the page.
            self.touch()
        site = "/".join(self.url.split("/")[:3])
        if not url.startswith(site + "/"):
            self.client_gets(8, url=url, target=0, has_user_activation=self.front["is_touched"], window_name=None, window_features="")
            return
        if "#" in url and url.split("#")[0] == self.url.split("#")[0]:
            self.change_address(url, is_new_entry=True)
            return
        is_replaced = action == "location.replace" or (url == self.url and not is_form)
        hint = 2 if is_replaced else step.get("presentation_hint", 0)

        def ask_and_load(answers: list[dict[str, Any]], can_ask: bool = True) -> None:
            self.leave(self.lost_with(hint), lambda: self.load(url, "POST" if is_form else "GET", hint, answers), can_ask=can_ask)

        self.failed = lambda can_ask: ask_and_load([], can_ask)
        ask_and_load(step["answers"])

    def load(self, url: str, method: str, hint: int, answers: list[dict[str, Any]]) -> None:
        self.server_gets(url, method)
        answer = answers[0] if answers else None
        if answer is None:
            self.failed = None
            self.show(url, hint)
        elif "Content-Type" in answer["headers"]:
            file = {"name": url.split("/")[-1], "type": answer["headers"]["Content-Type"], "size": None, "is_attachment": False}
            self.client_gets(17, url=url, **file, has_user_activation=True)
        elif answer["status"] >= 400:
            self.client_gets(5, url=url, status_code=answer["status"], is_offline=False)

    def lost_with(self, hint: int) -> list[dict[str, Any]]:
        """The pages that make room for the new one. What it drops from the history stays outside of it."""
        if hint == 5:
            return [page for _, page in self.entries + self.outside]
        others = [page for index, (_, page) in enumerate(self.entries) if index != self.current]
        has_another_entry = hint == 2 and any(page is self.front for page in others)
        return [self.front] if hint in (0, 2) and not has_another_entry else []

    # --- Who has to agree

    def leave(
        self, lost: list[dict[str, Any]], goes_on: Any, stays: Any = lambda: None, can_ask: bool = True, target: int | None = None
    ) -> None:
        """`target` is the entry to which a step leads."""
        self.log.append({"page_hears": "beforeunload"})
        self.front["has_cancelled"] = False
        self.departure = {"lost": lost, "goes_on": goes_on, "stays": stays, "can_ask": can_ask, "waited_ms": 0, "is_asked": False, "target": target}
        self.wait(0)

    def touch(self) -> None:
        self.front.update(is_touched=True, has_refused=False)

    def wait(self, milliseconds: int) -> None:
        departure, page = self.departure, self.front
        if departure is None or departure["is_asked"]:
            return
        departure["waited_ms"] += milliseconds
        needed_ms = math.inf if page["listener"] == "hangs" else page["answers_after_ms"]
        is_waiting = departure["waited_ms"] < min(needed_ms, self.PATIENCE_MS)
        if is_waiting and not any(self.would_be_missed(lost) for lost in departure["lost"]):
            return  # Nobody has to be asked about a covered page anyway.
        is_late = needed_ms > self.PATIENCE_MS
        page["has_cancelled"] = page["listener"] == "cancels" and not is_late
        if any(self.would_be_missed(lost) for lost in departure["lost"]):
            if self.is_from_page and page.get("has_refused"):
                self.client_gets(4)
                self.departure = None
                departure["stays"]()
            elif departure["can_ask"]:
                departure["is_asked"] = True
                site = "/".join(self.url.split("/")[:3])
                self.client_gets(3, kind=3, origin=site, message="", default_text="")
            else:
                self.departure = None
            return
        for lost in departure["lost"]:
            if (lost["has_cancelled"] and not lost["is_left"]) or (lost is page and is_late):
                self.client_gets(4, level=3)
        self.departure = None
        departure["goes_on"]()

    # --- What happens when everybody agrees

    def new_page(self, url: str) -> tuple[str, dict[str, Any]]:
        page = {"listener": None, "answers_after_ms": 0, "is_touched": False, "has_cancelled": False, "is_left": False}
        return url, page

    def show(self, url: str, hint: int) -> None:
        self.covered.append(self.front)
        if hint == 0:  # The user has left the page before it.
            self.front["has_cancelled"] = False
        if hint == 5:
            self.entries, self.outside, self.current = [], [], 0
        elif hint == 2:
            del self.entries[self.current]
        else:
            self.drop_later_entries()
        self.entries.insert(self.current, self.new_page(url))
        self.navigates(0, hint)

    def drop_later_entries(self) -> None:
        self.current += 1
        self.outside += [entry for entry in self.entries[self.current :] if not entry[1]["is_left"]]
        del self.entries[self.current :]

    def go_to_stack(self, url: str) -> None:
        """Nothing is left. An entry from outside comes to the end of the history."""
        for entry in [entry for entry in self.outside if entry[0] == url]:
            self.outside.remove(entry)
            self.drop_later_entries()
            self.entries.append(entry)
        self.go_back([entry_url for entry_url, _ in self.entries].index(url), [])

    def load_again(self, step: dict[str, Any]) -> None:
        url = self.url
        self.server_gets(url)
        for answer in step["answers"]:
            if "Location" not in answer["headers"]:
                self.client_gets(5, url=url, status_code=answer["status"], is_offline=False)
                return
            url = answer["headers"]["Location"]
            self.server_gets(url)
        self.entries[self.current] = self.new_page(url)
        self.navigates(0)

    def go_back(self, target: int, lost: list[dict[str, Any]]) -> None:
        for page in lost:
            page["is_left"] = True
        kept, before = self.covered[-self.KEPT_PAGES :], self.front
        self.current = target
        self.front["is_left"] = False
        self.covered = [page for page in self.covered if page is not self.front] + [before]
        self.navigates(0, is_restored=any(page is self.front for page in kept))

    def change_address(self, url: str, is_new_entry: bool) -> None:
        page = self.front
        if is_new_entry:
            self.drop_later_entries()
            self.entries.append((url, page))
        else:
            self.entries[self.current] = (url, page)
        self.navigates(1 if is_new_entry else 2)


class SeveralStacks:
    """A client with a stack in each tab, and an engine with one history for all of them (9.1 and 9.5; VML 7.1). An entry is known
    by its address. No page takes longer than the engine waits."""

    LIFE_MS, KEPT_PAGES = 600_000, 8

    def __init__(self) -> None:
        self.stacks: dict[str, list[str]] = {"inbox": [], "settings": [], "help": []}
        self.tab = "inbox"
        first = "https://app.example/"
        self.documents = {first: self.new_document()}  # By the entries. One document can have several.
        self.homes: dict[str, tuple[str, list[str]]] = {}  # In which stack each entry was, and what was below it
        self.before: dict[str, list[str]] = {}  # The entries before this one that have the same native page, the last one first
        self.history, self.index = [first], 0
        self.left: set[str] = set()  # The user has gone back from these.
        self.outside: list[str] = []
        self.now_ms, self.told = 0, -1
        self.question: Any = None

    def new_document(self, method: str = "GET", has_tabs: bool = True) -> dict[str, Any]:
        state = {"texts": {}, "asks": False, "is_touched": False, "covered_at_ms": None, "is_kept": True, "has_source": True}
        return {"method": method, "has_tabs": has_tabs, **state}

    @property
    def front(self) -> str:
        return self.history[self.index]

    @property
    def document(self) -> dict[str, Any]:
        return self.documents[self.front]

    def shows(self, entry: str) -> bool:
        """Whether a native page in one of the stacks stands for this entry"""
        return any(entry in (top, *self.before.get(top, [])) for stack in self.stacks.values() for top in stack)

    def can_ask(self, document: dict[str, Any]) -> bool:
        return document["asks"] and document["is_touched"] and document["is_kept"]

    def entries_of(self, document: dict[str, Any]) -> list[str]:
        """Without those that the user has left"""
        return [entry for entry in self.history + self.outside if self.documents[entry] is document and entry not in self.left]

    def lost_with(self, entries: list[str]) -> list[dict[str, Any]]:
        """The documents to which the user can come back now, but not without these entries"""
        documents = {id(self.documents[entry]): self.documents[entry] for entry in entries if entry not in self.left}
        return [document for document in documents.values() if all(entry in entries for entry in self.entries_of(document))]

    # --- A step

    def run(self, step: dict[str, Any]) -> dict[str, Any]:
        self.calls: list[dict[str, Any]] = []
        self.log: list[dict[str, Any]] = []
        action = next(step[who] for who in ("user", "script", "app", "system", "time_passes_ms") if who in step)
        getattr(self, f"on_{action}".replace(".", "_") if isinstance(action, str) else "on_time")(step)
        self.tell_who_can_ask()
        # Nobody needs an entry that is neither in the history nor in a stack.
        for entry in [entry for entry in self.outside if not self.shows(entry)]:
            self.calls.append({"call": "forgetEntry", "url": entry})
            document = self.documents[entry]
            self.outside.remove(entry)
            if self.can_ask(document) and not self.entries_of(document):
                self.client_gets(4, level=3)
            self.tell_who_can_ask()
        seen = (self.stacks[self.tab] or [self.front])[-1]
        return {
            "client_calls": self.calls,
            "expected": self.log,
            "history": {"urls": self.history, "index": self.index},
            "stacks": self.stacks,
            "tab": self.tab,
            "text": self.documents[seen]["texts"].get(self.tab, ""),
        }

    def client_gets(self, event_kind: int, **fields: Any) -> None:
        self.log.append({"client_gets": {"event_kind": event_kind, **fields}})

    def server_gets(self, url: str, method: str = "GET") -> None:
        self.log.append({"server_gets": {"method": method, "url": url}})

    def hears(self, event: str) -> None:
        self.log.append({"page_hears": event})

    def navigates(self, kind: int, hint: int = 0, is_restored: bool = False) -> None:
        where = {"url": self.front, "entry_index": self.index}
        self.client_gets(2, kind=kind, **where, presentation_hint=hint, is_restored=is_restored)

    def tell_who_can_ask(self) -> None:
        def place(document: dict[str, Any]) -> int:
            return min((self.history.index(entry) for entry in self.entries_of(document) if entry in self.history), default=OUTSIDE)

        found = {place(document) for document in self.documents.values() if self.can_ask(document) and self.entries_of(document)}
        below = [index for index in found if index <= self.index]
        nearest = place(self.document) if self.can_ask(self.document) else max(below) if below else min(found, default=-1)
        if nearest != self.told and self.question is None:
            self.told = nearest
            self.client_gets(15, entry_index=nearest)

    def ask(self, lost: list[dict[str, Any]], goes_on: Any, stays: Any = lambda: None) -> None:
        if not any(self.can_ask(document) for document in lost):
            goes_on()
            return
        self.question = (goes_on, stays)
        self.client_gets(3, kind=3, origin="https://app.example", message="", default_text="")

    # --- What somebody does

    def on_time(self, step: dict[str, Any]) -> None:
        self.now_ms += step["time_passes_ms"]
        for document in self.documents.values():
            waits_ms = 0 if document["covered_at_ms"] is None else self.now_ms - document["covered_at_ms"]
            if waits_ms > self.LIFE_MS and not self.can_ask(document):
                document["is_kept"] = False

    def on_says_that_memory_is_critical(self, _: dict[str, Any]) -> None:
        for document in self.documents.values():
            document["is_kept"] = document is self.document

    def on_restarts_the_app(self, _: dict[str, Any]) -> None:
        """The new engine has all entries, but no page and no source."""
        for document in self.documents.values():
            document.update(is_kept=False, has_source=False)
        self.calls.append({"call": "restoreTab", "url": self.front, "result": "ok"})
        self.arrive(kind=0)

    def on_types(self, step: dict[str, Any]) -> None:
        self.document["texts"][self.tab] = step["text"]
        self.document["is_touched"] = True

    def on_addEventListener(self, _: dict[str, Any]) -> None:
        self.document["asks"] = True

    def on_answers(self, step: dict[str, Any]) -> None:
        (goes_on, stays), self.question = self.question, None
        (goes_on if step["accepted"] else stays)()

    def on_closes_the_window(self, _: dict[str, Any]) -> None:
        self.hears("beforeunload")
        self.ask(self.lost_with(self.history + self.outside), lambda: self.client_gets(16))

    def on_opens(self, step: dict[str, Any]) -> None:
        url, hint = step["url"], step["presentation_hint"]
        if step.get("by_a_router"):
            self.add_entry(url, self.document, kind=1, hint=hint)
            return
        if url.partition("#")[0] == self.front:  # A place on the page
            self.add_entry(url, self.document, kind=1, hint=0)
            self.hears("popstate")
            return
        self.hears("beforeunload")

        def goes_on() -> None:
            self.server_gets(url)
            if hint == 5:
                self.start_anew(url)
            else:
                self.add_entry(url, self.new_document(), kind=0, hint=hint)

        self.ask(self.lost_with(self.history + self.outside) if hint == 5 else [self.document] if hint == 0 else [], goes_on)

    def on_sends_the_form(self, step: dict[str, Any]) -> None:
        self.hears("beforeunload")
        self.document["is_touched"] = True

        def goes_on() -> None:
            self.server_gets(step["url"], "POST")
            self.add_entry(step["url"], self.new_document("POST"), kind=0, hint=0)

        self.ask([self.document], goes_on)

    def on_chooses_a_tab(self, step: dict[str, Any]) -> None:
        self.tab = step["tab"]
        stack = self.stacks[self.tab]
        if stack and stack[-1] != self.front:
            self.go_to(stack[-1], [])

    def on_goes_back(self, step: dict[str, Any]) -> None:
        before = copy.deepcopy(self.stacks)
        stack = self.stacks[self.tab]
        popped = [stack.pop() for _ in range(step["by"])]
        target = stack[-1]
        self.forget_short_stacks()
        # A native page can stand for several entries, and the user leaves all of them.
        left = [other for entry in popped if not self.shows(entry) for other in (entry, *self.before.get(entry, []))]
        self.go_to(target, left, before)

    def on_location_replace(self, step: dict[str, Any]) -> None:
        """The new page has no tabs, so all stacks are gone."""
        self.hears("beforeunload")
        self.server_gets(step["url"])
        self.documents[step["url"]] = self.new_document(has_tabs=False)
        self.history[self.index] = step["url"]
        self.stacks = {tab: [] for tab in self.stacks}
        self.navigates(0, hint=2)

    def on_history_back(self, _: dict[str, Any]) -> None:
        self.go_by(-1)

    def on_history_go(self, step: dict[str, Any]) -> None:
        self.go_by(step["by"])

    def go_by(self, steps: int) -> None:
        """A script leaves the pages that the step goes back over, so they go off their stacks. So do those in front of the page to which it
        leads. All others stay there."""
        self.hears("beforeunload")
        self.cover()
        gone = self.history[self.index + steps + 1 : self.index + 1]
        self.left |= set(gone)
        self.index += steps
        for tab, stack in self.stacks.items():
            first = [self.front if entry in gone else entry for entry in stack[:1]]
            stack = first + [entry for entry in stack[1:] if entry not in gone]
            self.stacks[tab] = stack[: stack.index(self.front) + 1] if self.front in stack[1:] else stack
        self.forget_short_stacks()
        if not self.shows(self.front) and self.front in self.homes:
            self.stacks[self.homes[self.front][0]] = []  # It comes back there, with what was below it.
        self.arrive(kind=0)
        # The user stays in the tab, unless its stack shows another page.
        if self.stacks[self.tab] and self.stacks[self.tab][-1] != self.front:
            self.tab = next(tab for tab, stack in self.stacks.items() if stack and stack[-1] == self.front)

    # --- The history

    def cover(self) -> None:
        self.document["covered_at_ms"] = self.now_ms

    def put(self, entry: str, place: int) -> None:
        self.outside += [old for old in self.history[place:] if old not in self.left]
        self.history = [*self.history[:place], entry]
        self.index = place

    def add_entry(self, url: str, document: dict[str, Any], kind: int, hint: int) -> None:
        if self.document["has_tabs"]:  # Otherwise, the page covers everything.
            stack = self.stacks[self.tab] or [self.front]
            if hint == 0:  # The native page on top of the stack also stands for the new entry.
                self.before[url] = [self.front, *self.before.get(self.front, [])]
                stack = stack[:-1]
            self.homes[url] = (self.tab, list(stack))
            self.stacks[self.tab] = [*stack, url]
        if document is not self.document:
            self.cover()
            if hint == 0:  # The user has left the page before it.
                self.document["asks"] = False
        self.documents[url] = document
        self.put(url, self.index + 1)
        self.navigates(kind, hint)

    def start_anew(self, url: str) -> None:
        self.stacks = {tab: [] for tab in self.stacks}
        self.documents = {url: self.new_document()}
        self.history, self.index, self.outside = [url], 0, []
        self.navigates(0, hint=5)

    def go_to(self, entry: str, left: list[str], before: dict[str, list[str]] | None = None) -> None:
        self.calls.append({"call": "returnToEntry", "url": entry, "left": left})
        after, document = self.stacks, self.documents[entry]
        if document is not self.document:
            self.hears("beforeunload")
        self.stacks = before or after  # Until the engine agrees

        def goes_on() -> None:
            self.stacks = after
            if document["method"] == "POST" and not document["is_kept"]:
                self.question = (lambda: self.finish(entry, left, sends_again=True), None)
                self.client_gets(3, kind=4, origin="https://app.example", message="", default_text="")
            else:
                self.finish(entry, left)

        lost = [lost for lost in self.lost_with(left) if lost is not document]
        self.ask(lost, goes_on, stays=lambda: self.navigates(3))

    def finish(self, entry: str, left: list[str], sends_again: bool = False) -> None:
        self.left |= set(left)
        is_same_document = self.documents[entry] is self.document
        if not is_same_document:
            self.cover()
        self.outside = [other for other in self.outside if other not in left]
        is_new_there = entry not in self.history
        if is_new_there:
            self.outside.remove(entry)
            place = next(index for index in range(self.index, -1, -1) if self.history[index] not in self.left) + 1
            self.put(entry, place)
        self.index = self.history.index(entry)
        if sends_again:
            self.server_gets(entry, "POST")
        self.arrive(kind=0 if not is_same_document else 1 if is_new_there else 3)
        if is_same_document:
            self.hears("popstate")

    def arrive(self, kind: int) -> None:
        self.left -= set(self.history[: self.index + 1])
        document = self.document
        if not document["has_source"]:
            self.server_gets(self.front)
            document["has_source"] = True
        self.navigates(kind, is_restored=kind == 0 and document["is_kept"])
        if not document["is_kept"]:
            document.update(asks=False, is_touched=False, is_kept=True)
            if document["method"] == "POST":  # The answer to a form that is sent again starts anew.
                document["texts"] = {}
        document["covered_at_ms"] = None
        # It is again in the stack in which it was, if the user has left that.
        tab, below = self.homes.get(self.front, (self.tab, []))
        if below and not self.stacks[tab]:
            known = [entry for entry in below if entry in self.history[: self.index]]
            self.stacks[tab] = [*known, self.front] if known else []

    def forget_short_stacks(self) -> None:
        self.stacks = {tab: stack if len(stack) > 1 else [] for tab, stack in self.stacks.items()}


class WithinAPage:
    """A tab whose pages can have several entries in the history, and places to which a link can lead (9.1 and 10.4): what their
    scripts hear, where they are, what has the focus, and what `:target` finds."""

    HEIGHT = 2000

    def __init__(self, url: str, vml: str) -> None:
        page = ElementTree.fromstring(vml)
        # A text field is alone in a box.
        self.stack = [(view.get("id"), view.tag) for box in page.find(".//VStack") for view in box.iter() if view.get("id")]
        self.first_field = next((view.get("id") for view in page.iter("TextField") if view.get("autofocus")), None)
        # `native` is the native page of the client that stands for the entry.
        self.entries: list[dict[str, Any]] = [{"url": url, "page": 0, "native": 0, "y": 0, "scrolls_by_itself": False}]
        self.index = 0
        self.last_page = self.last_native = 0
        self.shown = {0: self.entry}  # The entry at which each native page was last
        # The focus and the target of each page that is still there, and at which entry it was when another one has covered it
        self.pages: dict[int, dict[str, Any]] = {0: {"focus": None, "target": None}}
        self.goes_to_place()
        self.autofocuses()

    @property
    def entry(self) -> dict[str, Any]:
        return self.entries[self.index]

    @property
    def page(self) -> dict[str, Any]:
        return self.pages[self.entry["page"]]

    def says(self, kind: int, hint: int = 0, is_restored: bool = False) -> dict[str, Any]:
        event = {"event_kind": 2, "kind": kind, "url": self.entry["url"], "entry_index": self.index}
        return {"client_gets": {**event, "presentation_hint": hint, "is_restored": is_restored}}

    @staticmethod
    def commands(*commands: dict[str, Any]) -> list[dict[str, Any]]:
        return [{"client_gets": {"event_kind": 1, "commands": list(commands)}}]

    def place(self) -> int | None:
        """The number of the element that the address names, -1 for the top of the page, or None."""
        _, has_fragment, fragment = self.entry["url"].partition("#")
        names = [name for name, _ in self.stack]
        for name in (fragment, unquote(fragment, errors="replace")):
            if name and name in names:
                return names.index(name)
        return -1 if has_fragment and unquote(fragment).lower() in ("", "top") else None

    def finds_target(self) -> None:
        place = self.place()
        self.page["target"] = None if place in (None, -1) else self.stack[place][0]

    def goes_to_place(self) -> list[dict[str, Any]]:
        self.finds_target()
        place = self.place()
        if place is None:
            return []
        self.entry["y"] = max(place, 0) * self.HEIGHT
        if place == -1:
            return self.commands({"op": "scroll_to", "id": "body", "y": 0})
        name, kind = self.stack[place]
        self.page["focus"] = name if kind == "TextField" else None
        return self.commands({"op": "scroll_into_view", "id": name, "anchor": 0}, {"op": "set_focus", "id": name})

    def autofocuses(self) -> list[dict[str, Any]]:
        """On a new page. A place in the address counts more."""
        if self.first_field is None or self.page["target"]:
            return []
        self.page["focus"] = self.first_field
        top = self.HEIGHT * [name for name, _ in self.stack].index(self.first_field)
        if top != self.entry["y"]:
            self.entry["y"] = top if top < self.entry["y"] else None
        return self.commands({"op": "scroll_into_view", "id": self.first_field, "anchor": 5}, {"op": "set_focus", "id": self.first_field})

    def goes_back_to(self, y: int) -> list[dict[str, Any]]:
        self.finds_target()
        if self.entry["scrolls_by_itself"]:
            return []
        self.entry["y"] = y
        return self.commands({"op": "scroll_to", "id": "main", "y": y})

    @staticmethod
    def hears(old_url: str, new_url: str, commands: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """First the scripts hear of it, then the page scrolls."""
        is_other_place = old_url.partition("#")[1:] != new_url.partition("#")[1:]
        return [{"page_hears": "popstate"}, *commands, *([{"page_hears": "hashchange"}] if is_other_place else [])]

    def add_entry(self, url: str, page: int, hint: int = 0) -> None:
        old = self.entry if page == self.entry["page"] else {"y": 0, "scrolls_by_itself": False}
        self.last_native += 1
        native = self.last_native if hint == 1 else self.entry["native"]
        self.entries[self.index + (hint != 2) :] = [{**old, "url": url, "page": page, "native": native}]
        self.index = len(self.entries) - 1

    def native_stack(self) -> list[str]:
        """The address that each native page shows, from the bottom to the top"""
        self.shown[self.entry["native"]] = self.entry
        natives = dict.fromkeys(entry["native"] for entry in self.entries[: self.index + 1])
        return [self.shown[native]["url"] for native in natives]

    def visit(self, url: str, hint: int) -> list[dict[str, Any]]:
        self.page["was_at"] = self.entry
        self.last_page += 1
        self.pages[self.last_page] = {"focus": None, "target": None}
        self.add_entry(url, self.last_page, hint)
        asks = [{"page_hears": "beforeunload"}, {"server_gets": {"method": "GET", "url": url.partition("#")[0]}}]
        return [*asks, self.says(0, hint), *self.goes_to_place(), *self.autofocuses()]

    def follow(self, url: str, replaces: bool = False, hint: int = 0) -> list[dict[str, Any]]:
        old = self.entry["url"]
        if "#" not in url or url.partition("#")[0] != old.partition("#")[0]:
            return self.visit(url, 2 if replaces else hint)
        is_new = url != old and not replaces
        self.add_entry(url, self.entry["page"], 0 if is_new else 2)
        return [self.says(1 if is_new else 2), *self.hears(old, url, self.goes_to_place())]

    def reload(self) -> list[dict[str, Any]]:
        y = self.entry["y"]
        self.entry["y"] = 0
        self.pages[self.entry["page"]] = {"focus": None, "target": None}
        asks = [{"page_hears": "beforeunload"}, {"server_gets": {"method": "GET", "url": self.entry["url"].partition("#")[0]}}]
        return [*asks, *self.goes_back_to(y), self.says(0), *self.autofocuses()]

    def go(self, by: int) -> list[dict[str, Any]]:
        old = self.entry
        self.index += by
        new, y = self.entry, self.entry["y"]
        if old["page"] == new["page"]:
            new["y"] = old["y"]
            return [self.says(3), *self.hears(old["url"], new["url"], self.goes_back_to(y))]
        self.pages[old["page"]]["was_at"] = old
        page = self.pages.setdefault(new["page"], {"focus": None, "target": None})
        was_at = page.pop("was_at", None)
        shown = self.says(0, is_restored=was_at is not None)
        commands = self.goes_back_to(y)
        follows = [*commands, shown] if was_at in (None, new) else [shown, *self.hears(was_at["url"], new["url"], commands)]
        return [{"page_hears": "beforeunload"}, *follows, *([] if was_at else self.autofocuses())]

    def run(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        if "by" in step:
            return self.go(-step["by"] if step.get("user") == "goes_back" else step["by"])
        match step.get("user") or step.get("script") or step["client"]:
            case "scrolls":
                self.entry["y"] = step["to"]
            case "says_that_memory_is_critical":
                self.pages = {self.entry["page"]: self.page}
            case "history.pushState":
                self.add_entry(step["url"], self.entry["page"])
                return [self.says(1)]
            case "history.scrollRestoration":
                self.entry["scrolls_by_itself"] = step["value"] == "manual"
            case "location.hash":
                old, _, place = self.entry["url"].partition("#")
                next_place = step["value"].removeprefix("#")
                return self.follow(f"{old}#{next_place}") if next_place != place else []
            case "follows_a_link" | "location.replace" as way:
                return self.follow(step["url"], replaces=way == "location.replace", hint=step.get("presentation_hint", 0))
            case "reloads":
                return self.reload()
        return []


class Links:
    """A tab in which somebody follows links (9.1): what the page hears, what the server is asked for, and what the client gets."""

    SITE = "https://app.example"

    def __init__(self, url: str, vml: str, elements: list[dict[str, Any]]) -> None:
        self.elements = {spec["tag_name"]: spec for spec in elements}
        self.views = {view.get("id"): view for view in ElementTree.fromstring(vml).iter() if view.get("id")}
        # The address of each entry, the number of its page, and the hint of the sheet or the cover in which it is. A page can have several
        # entries.
        self.entries = [(url, 0, 0)]
        self.index = self.last_page = 0
        self.has_tapped = False
        # The transitions that still have their hint, and whether a script has just made the entry in front in place
        self.transitions: list[dict[str, Any]] = []
        self.is_fresh = False
        # The link that waits for the next entry of a script: its ID, its address, and whether only this address still counts
        self.waits: tuple[str, str | None, bool] | None = None

    @property
    def url(self) -> str:
        return self.entries[self.index][0]

    def says(self, kind: int, hint: int = 0, source: str | None = None, is_restored: bool = False) -> dict[str, Any]:
        event = {"event_kind": 2, "kind": kind, "url": self.url, "entry_index": self.index}
        return {"client_gets": {**event, "presentation_hint": hint, "is_restored": is_restored, "source": source}}

    def touches(self) -> None:
        self.has_tapped = True
        if self.waits:
            self.waits = (*self.waits[:2], True)
        self.leaves_the_front_alone()

    def leaves_the_front_alone(self) -> None:
        """The entry in front stays as it came."""
        self.is_fresh = False
        for transition in self.transitions:
            transition["is_for_the_front"] = False

    def takes_hint(self, fits: Any = lambda transition: True) -> int:
        """What the last transition says for which this is true. It only says it once."""
        names = {"push": 1, "sheet": 3, "fullScreenCover": 4, "popToRoot": 5}
        for transition in reversed(self.transitions):
            hint = next((names[name] for name in transition["types"] if name in names), 0)
            if hint and fits(transition):
                self.transitions.remove(transition)
                return hint
        return 0

    def opens_the_front(self, fits: Any) -> list[dict[str, Any]]:
        """A script says only now how the entry in front opens."""
        hint = self.takes_hint(lambda transition: transition["is_for_the_front"] and fits(transition))
        if hint == 5:
            self.entries, self.index = [self.entries[self.index]], 0
        elif hint in (3, 4):
            self.entries[self.index] = (*self.entries[self.index][:2], hint)
        return [self.says(2, hint)] if hint else []

    def is_on_the_page(self, url: str) -> bool:
        """Whether the address only has another fragment than the page, or the same one"""
        return "#" in url and url.partition("#")[0] == self.url.partition("#")[0]

    def names_a_place(self, url: str) -> bool:
        fragment = unquote(url.partition("#")[2])
        return self.is_on_the_page(url) and (fragment in self.views or fragment.lower() in ("", "top"))

    def shown_for_a_script(self, url: str) -> tuple[int, str | None]:
        """The hint and the source of a new entry. It only gets them once."""
        name, address, only_its_address = self.waits or (None, None, True)
        if name is None or (only_its_address and address != url):
            return 0, None
        self.waits = None
        return 1, name

    def adds(self, url: str, page: int, replaces: bool = False, hint: int = 0) -> None:
        if hint == 5:
            self.entries, self.index = [(url, page, 0)], 0
            return
        sheet = hint if hint in (3, 4) else self.entries[self.index][2]
        self.entries[self.index + (not replaces) : self.index + 1 if replaces else None] = [(url, page, sheet)]
        self.index += not replaces

    def opens(self, url: str, hint: int, source: str | None, method: str = "GET", is_from_page: bool = True) -> list[dict[str, Any]]:
        if self.is_on_the_page(url) and method == "GET":
            is_new = url != self.url and hint != 2
            hint = self.takes_hint() or hint if is_new and is_from_page else hint
            hint = 0 if self.names_a_place(url) or not is_new else hint
            self.adds(url, self.entries[self.index][1], replaces=not is_new, hint=hint)
            moved = [{"page_hears": "hashchange"}] if is_new else []
            return [self.says(1 if is_new else 2, hint, source), {"page_hears": "popstate"}, *moved]
        if url == self.url:
            hint = 2
        elif is_from_page:
            hint = self.takes_hint() or hint
        self.waits = None
        self.transitions, self.is_fresh = [], False
        self.last_page += 1
        self.adds(url, self.last_page, replaces=hint == 2, hint=hint)
        asks = [{"page_hears": "beforeunload"}, {"server_gets": {"method": method, "url": url.partition("#")[0]}}]
        return [*asks, self.says(0, hint, source)]

    def clicks(self, name: str, is_stopped: bool) -> list[dict[str, Any]]:
        view = self.views[name]
        if view.get("disabled") is not None:
            return []
        spec = self.elements[view.tag]
        written = next((view.get(name) for name in spec.get("link_attributes", []) if (view.get(name) or "").strip()), None)
        way = spec.get("link_opens", 0)
        is_link = way > 0 or "link_attributes" in spec
        url = None if written is None else urljoin(self.url, written.strip())
        if is_link:
            self.waits = (name, url, False) if way == 1 else None
        hears = {"page_hears": "click", "id": name}
        if is_stopped or (is_link and url is None):
            return [hears]
        if not is_link:
            form = next((form for form in self.views.values() if view in list(form) and form.tag == "WebForm"), None)
            if form is None:
                return [hears]
            self.waits = None
            return [hears, *self.opens(urljoin(self.url, form.get("action")), 0, name, form.get("method", "get").upper())]
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http", "mailto", "tel") or re.search(r"[@ ]", parts.netloc):
            return [hears, {"client_gets": {"event_kind": 4}}]
        self.waits = None
        if way == 2 or f"{parts.scheme}://{parts.netloc}" != self.SITE:
            event = {"event_kind": 8, "url": url, "target": 0, "has_user_activation": self.has_tapped, "window_name": None, "window_features": ""}
            self.has_tapped = False  # The browser uses it up.
            return [hears, {"client_gets": event}]
        return [hears, *self.opens(url, way, name)]

    def goes(self, by: int) -> list[dict[str, Any]]:
        old_url, old_page, _ = self.entries[self.index]
        self.index += by
        self.waits = None
        self.leaves_the_front_alone()
        _, page, sheet = self.entries[self.index]
        if page != old_page:
            return [{"page_hears": "beforeunload"}, self.says(0, sheet, is_restored=True)]
        is_other_place = old_url.partition("#")[1:] != self.url.partition("#")[1:]
        return [self.says(3, sheet), {"page_hears": "popstate"}, *([{"page_hears": "hashchange"}] if is_other_place else [])]

    def runs_all(self, calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """What a script does in one go. An address only opens at the end, but what it is counts from the start."""
        events, planned = [], None
        for call in calls:
            if call["script"] == "location.assign":
                planned = (call["url"], self.takes_hint())
            else:
                events += self.run(call)
        return events if planned is None else [*events, *self.opens(*planned, None, is_from_page=False)]

    def run(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        if "time_passes_ms" in step:
            self.has_tapped = self.has_tapped and step["time_passes_ms"] <= 5000
            return []
        match step.get("user") or step.get("script") or step["app"]:
            case "taps":
                if self.views[step["id"]].get("disabled") is None:
                    self.touches()
                return [*self.clicks(step["id"], step.get("stopped", False)), *self.runs_all(step.get("calls", []))]
            case "click":
                return self.clicks(step["id"], step.get("stopped", False))
            case "submit":
                form = self.views[step["id"]]
                return self.opens(urljoin(self.url, form.get("action")), 0, None, form.get("method", "get").upper())
            case "types":
                self.touches()
            case "goes_back":
                return self.goes(-step["by"])
            case "goes_through_the_history":
                return self.goes(step["by"])
            case "history.replaceState":
                self.adds(step["url"], self.entries[self.index][1], replaces=True)
                return [self.says(2)]
            case "history.pushState":
                hint, source = self.shown_for_a_script(step["url"])
                hint = self.takes_hint() or hint
                is_place = self.names_a_place(step["url"])
                hint = 0 if is_place else hint
                self.adds(step["url"], self.entries[self.index][1], hint=hint)
                self.is_fresh = not hint and not is_place
                return [self.says(1, hint, source)]
            case "location.assign":
                return self.opens(step["url"], *self.shown_for_a_script(step["url"]))
            case "opens":
                return self.opens(step["url"], step["presentation_hint"], None, is_from_page=False)
            case "document.startViewTransition":
                self.transitions.append({"name": step["transition"], "types": step["types"], "is_for_the_front": self.is_fresh})
                self.is_fresh = False
            case "transition.types":
                next(one for one in self.transitions if one["name"] == step["transition"])["types"] = step["types"]
            case "transition.updateCallbackDone":
                events = self.opens_the_front(lambda one: one["name"] == step["transition"])
                self.transitions = [one for one in self.transitions if one["name"] != step["transition"]]
                return events
            case "setAttribute":
                events = self.opens_the_front(lambda one: True)
                for one in self.transitions:
                    one["is_for_the_front"] = False
                return [*events, {"client_gets": {"event_kind": 1, "changes": step["id"]}}]
        return []


class Restart:
    """A tab that has its whole history again after a restart (4.4 and 9.1): what the engine and the client do, and what is on the screen."""

    HOME = "https://app.example/"

    def __init__(self, doc: dict[str, Any]) -> None:
        secret = {spec["tag_name"] for spec in doc["elements"] if spec.get("value_is_secret")}
        views = [view for view in ElementTree.fromstring(doc["vml"]).iter() if view.get("id")]
        private = re.compile(r"(cc-.*|one-time-code|(current|new)-password|off)")
        self.secrets = {view.get("id") for view in views if view.tag in secret or any(map(private.fullmatch, view.get("autocomplete", "").split()))}
        self.sites, self.calls = doc["sites"], []
        self.starts()

    def starts(self) -> None:
        self.entries, self.index, self.last_native = [self.new_entry(self.HOME, native=0)], 0, 0
        self.storage: dict[str, str] = {}

    @staticmethod
    def new_entry(url: str, native: int, hint: int = 0, document: dict[str, Any] | None = None, state: str | None = None) -> dict[str, Any]:
        return {"url": url, "native": native, "hint": hint, "document": document or {"typed": {}, "is_there": True}, "state": state, "y": 0}

    @property
    def front(self) -> dict[str, Any]:
        return self.entries[self.index]

    def run(self, step: dict[str, Any]) -> dict[str, Any]:
        self.calls = []
        action = next(step[who] for who in ("user", "script", "app", "system") if who in step)
        expected = getattr(self, f"on_{action}".replace(".", "_"))(step) or []
        # A native page that stands for several entries shows the last one. A page on the stack closes every sheet.
        stack: dict[int, str] = {}
        sheets: list[str] = []
        for entry in self.entries[: self.index + 1]:
            if entry["hint"] == 3:
                sheets.append(entry["url"])
            else:
                stack[entry["native"]], sheets = entry["url"], []
        front = self.front if self.front["document"]["is_there"] else self.new_entry("", 0)
        return {
            "client_calls": self.calls,
            "expected": expected,
            "history": {"urls": [entry["url"] for entry in self.entries], "index": self.index},
            "stack": list(stack.values()),
            "sheets": sheets,
            "state": front["state"],
            "typed": front["document"]["typed"],
            "scrolled_to": front["y"],
            "session_storage": self.storage,
        }

    # --- What happens

    @property
    def place(self) -> dict[str, Any]:
        """Where the engine leads the scroll view after a step through the history"""
        return {"client_gets": {"event_kind": 1, "commands": [{"op": "scroll_to", "id": "main", "y": self.front["y"]}]}}

    def says(self, kind: int, is_restored: bool = False, source: str | None = None) -> dict[str, Any]:
        event = {"kind": kind, "url": self.front["url"], "entry_index": self.index, "presentation_hint": self.front["hint"]}
        return {"client_gets": {"event_kind": 2, **event, "is_restored": is_restored, "source": source}}

    @staticmethod
    def begins(url: str, entry: int | None, hint: int, source: str | None = None, method: str = "GET") -> list[dict[str, Any]]:
        event = {"event_kind": 19, "url": url, "entry_index": entry, "presentation_hint": hint, "source": source}
        return [{"client_gets": event}, {"server_gets": {"method": method, "url": url}}]

    def loads(self, status: int = 200) -> list[dict[str, Any]]:
        """The page of an entry that is already in the history"""
        begins = self.begins(self.front["url"], self.index, self.front["hint"])
        if status >= 400:
            failure = {"event_kind": 5, "url": self.front["url"], "status_code": status, "is_offline": False}
            return [*begins, {"client_gets": failure}, {"client_gets": {"event_kind": 20, "reason": 4}}]
        self.front["document"]["is_there"] = True
        return [*begins, self.place, self.says(0)]

    def goes(self, by: int) -> list[dict[str, Any]]:
        document = self.front["document"]
        self.index += by
        if self.front["document"] is document:
            return [self.says(3), {"page_hears": "popstate"}, self.place]
        comes_again = [self.place, self.says(0, is_restored=True)]
        return [{"page_hears": "beforeunload"}, *(comes_again if self.front["document"]["is_there"] else self.loads())]

    def adds(self, url: str, hint: int, **more: Any) -> None:
        self.last_native += hint != 0
        native = self.last_native if hint else self.front["native"]
        self.entries[self.index + 1 :] = [self.new_entry(url, native, hint=3 if hint == 3 else 0, **more)]
        self.index += 1

    # --- What somebody does

    def on_opens(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        url, hint = step["url"], step["presentation_hint"]
        self.adds(url, hint)
        shows = self.says(0)
        shows["client_gets"]["presentation_hint"] = hint
        return [{"page_hears": "beforeunload"}, *self.begins(url, None, hint), shows]

    def on_taps(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        self.adds("https://app.example/thanks", 0)
        self.front["is_by_post"] = True
        return [{"page_hears": "beforeunload"}, *self.begins(self.front["url"], None, 0, step["id"], "POST"), self.says(0, source=step["id"])]

    def on_types(self, step: dict[str, Any]) -> None:
        self.front["document"]["typed"][step["id"]] = step["text"]

    def on_switches_on(self, step: dict[str, Any]) -> None:
        self.front["document"]["typed"][step["id"]] = True

    def on_scrolls(self, step: dict[str, Any]) -> None:
        self.front["y"] = step["to"]

    def on_sessionStorage_setItem(self, step: dict[str, Any]) -> None:
        self.storage[step["key"]] = step["value"]

    def on_history_pushState(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        self.adds(step["url"], 0, document=self.front["document"], state=step["value"])
        return [self.says(1)]

    def on_goes_back(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        return self.goes(-step["by"])

    def on_goes_through_the_history(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        return self.goes(step["by"])

    def on_retries(self, _: dict[str, Any]) -> list[dict[str, Any]]:
        return self.loads()

    def on_restarts_the_app(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        status = step.get("answers", [{"status": 200}])[0]["status"]
        self.sites = step.get("sites", self.sites)
        # What is below all sheets loads first, and after that each sheet, one after the other.
        last = self.index
        first = max(index for index, entry in enumerate(self.entries[: last + 1]) if entry["hint"] != 3)
        result = "ok"
        if step.get("is_damaged"):
            result = "parse_failed"
        elif not any(self.front["url"].startswith(site) for site in self.sites):
            result = "invalid_argument"
        url = self.entries[first]["url"]
        self.calls = [{"call": "restoreTab", "url": url, "result": result}]
        if result != "ok":
            self.starts()
            if result == "invalid_argument":
                return []
            self.calls.append({"call": "navigate", "url": url})
            return self.on_opens({"url": url, "presentation_hint": 0})

        def fits(value: Any) -> bool:
            return len(json.dumps(value)) < step["max_bytes"]

        for entry in self.entries:
            entry["document"]["is_there"] = False
            typed = {name: value for name, value in entry["document"]["typed"].items() if name not in self.secrets}
            entry["document"]["typed"] = typed if fits(typed) and not entry.pop("is_by_post", False) else {}
        self.storage = self.storage if fits(self.storage) else {}
        self.index = first
        events = self.loads(status)
        for entry in self.entries[first + 1 : last + 1]:
            self.calls.append({"call": "returnToEntry", "url": entry["url"], "left": []})
            events += self.goes(1)
        return events


class Taps(Links):
    """The same if the server takes its time, and also when a click of the user is over (4.2)."""

    def __init__(self, url: str, vml: str, elements: list[dict[str, Any]]) -> None:
        super().__init__(url, vml, elements)
        self.gone: set[str] = set()
        # What the server is asked for, and what still happens before that if the user agrees
        self.next_page: tuple[Any, ...] = ()
        self.asks_first: list[dict[str, Any]] | None = None
        self.listens = self.can_ask = self.is_closed = False
        # Whether a script waits for an answer, and the taps that are not over until then
        self.has_dialog = False
        self.waiting: list[str] = []

    def opens_dialog(self, kind: int, message: str) -> dict[str, Any]:
        return {"client_gets": {"event_kind": 3, "kind": kind, "origin": self.SITE, "message": message, "default_text": ""}}

    def opens(self, url: str, hint: int, source: str | None, method: str = "GET", is_from_page: bool = True) -> list[dict[str, Any]]:
        if self.is_on_the_page(url) and method == "GET":
            return super().opens(url, hint, source, method, is_from_page)
        self.next_page = (url, hint, source, method, is_from_page)
        begins = {"event_kind": 19, "url": url, "entry_index": None, "presentation_hint": hint, "source": source}
        asks = [{"client_gets": begins}, {"server_gets": {"method": method, "url": url}}]
        if self.can_ask:
            self.asks_first, asks = asks, [self.opens_dialog(3, "")]
        return [{"page_hears": "beforeunload"}, *asks]

    def ends(self) -> list[dict[str, Any]]:
        """The clicks that are over, if no script waits for an answer"""
        if self.is_closed or self.has_dialog:
            return []
        names, self.waiting = self.waiting, []
        return [{"client_gets": {"event_kind": 22, "id": name}} for name in names]

    def server_answers(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        if "answer" in step:
            return [{"client_gets": {"event_kind": 20, "reason": 2}}] if step["answer"]["status"] == 204 else []
        cancelled = [{"client_gets": {"event_kind": 11, "kind": 0}}] if self.has_dialog else []
        nobody_asks = [{"client_gets": {"event_kind": 15, "entry_index": -1}}] if self.can_ask else []
        self.has_dialog = self.listens = self.can_ask = False
        # The page has agreed already, and the server has the request.
        return [*cancelled, *super().opens(*self.next_page)[2:], *self.ends(), *nobody_asks]

    def user_answers(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        if self.asks_first is not None:
            asks, self.asks_first = self.asks_first, None
            return asks if step["accepted"] else []
        self.has_dialog = False
        return [*self.runs_all(step.get("calls", [])), *self.ends()]

    def run(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        if "server" in step:
            return self.server_answers(step)
        match step.get("user") or step.get("script"):
            case "taps":
                events = [] if step["id"] in self.gone else super().run(step)
                self.waiting.append(step["id"])
                return [*events, *self.ends()]
            case "types" if self.listens:
                self.can_ask = True
                return [{"client_gets": {"event_kind": 15, "entry_index": self.index}}]
            case "answers":
                return self.user_answers(step)
            case "confirm":
                self.has_dialog = True
                return [self.opens_dialog(1, "Really?")]
            case "window.close":
                self.is_closed = True
                return [{"page_hears": "beforeunload"}, {"client_gets": {"event_kind": 16}}]
            case "remove":
                self.gone.add(step["id"])
                return []
            case "addEventListener":
                self.listens = True
                return []
        return super().run(step)


def origin_of(address: str) -> tuple[str, str | None, int | None]:
    parts = urlsplit(address)
    return parts.scheme, parts.hostname, parts.port or {"https": 443, "http": 80}.get(parts.scheme)


def fits_source(source: str, page: str, address: str, has_redirect: bool) -> bool:
    """Whether an address fits to one part of a policy, such as `'self'` or `https://*.example/images/`"""
    url, scheme_of_page = urlsplit(address), urlsplit(page).scheme

    def fits_scheme(scheme: str) -> bool:
        return url.scheme == scheme or (scheme, url.scheme) == ("http", "https")

    if source == "*":
        return url.scheme in ("http", "https")
    if source.lower() == "'self'":
        return origin_of(address)[1:] == origin_of(page)[1:] and fits_scheme(scheme_of_page)
    if re.fullmatch(r"[a-z][a-z0-9+.-]*:", source, re.IGNORECASE):
        return fits_scheme(source[:-1].lower())
    parts = re.fullmatch(r"(?:([a-z]+)://)?((?:\*\.)?[\w.-]+)(?::(\d+|\*))?(/.*)?", source, re.IGNORECASE)
    if not parts or not url.hostname or not fits_scheme(parts[1] or scheme_of_page):
        return False
    has_name = url.hostname.endswith(parts[2][1:]) if parts[2].startswith("*") else url.hostname == parts[2]
    has_port = parts[3] == "*" or origin_of(address)[2] == int(parts[3] or origin_of(address)[2] if url.port is None else parts[3] or 0)
    path = parts[4] or "/"
    has_path = has_redirect or path == "/" or url.path == path or (path.endswith("/") and url.path.startswith(path))
    return has_name and has_port and has_path


def directives_of(policies: list[str]) -> list[dict[str, list[str]]]:
    """Each policy by itself. If one has a directive twice, the first one counts."""
    return [
        {words[0].lower(): words[1:] for words in map(str.split, reversed(policy.split(";"))) if words}
        for policy in ",".join(policies).split(",")
    ]


def allows_file(policies: list[str], kind: str, page: str, address: str, has_redirect: bool) -> bool:
    """What `Content-Security-Policy` says about a file. Every policy has to allow it."""
    own = {"image": "img-src", "font": "font-src", "video": "media-src", "part": "media-src", "model": "connect-src"}[kind]
    lists = [directives.get(own, directives.get("default-src")) for directives in directives_of(policies)]
    return all(found is None or any(fits_source(source, page, address, has_redirect) for source in found) for found in lists)


def web_frame(headers: list[list[str]], page: str, address: str) -> dict[str, str] | None:
    """What a client gets for a website inside of a page (8.2), or None if the page may not show it"""
    policies = directives_of([value for name, value in headers if name == "Content-Security-Policy"])
    try:
        url = urljoin(page, address)
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme == "http" and any("upgrade-insecure-requests" in policy for policy in policies):
        url = url.replace("http:", "https:", 1)
    if parts.scheme not in ("http", "https") or not is_address_allowed({"used_for": "image", "page": page}, url):
        return None
    told = []
    for policy in policies:
        sources = next((policy[name] for name in ("frame-src", "child-src", "default-src") if name in policy), None)
        lines = []
        if sources is not None:
            if not any(fits_source(source, page, url, False) for source in sources):
                return None
            lines.append(["frame-src", *([source for source in sources if source[0] != "'" or source == "'self'"] or ["'none'"])])
        lines += [[name, *policy[name]] for name in ("sandbox", "upgrade-insecure-requests") if name in policy]
        if lines:
            told.append("; ".join(map(" ".join, lines)))
    known = "no-referrer no-referrer-when-downgrade same-origin origin strict-origin origin-when-cross-origin strict-origin-when-cross-origin unsafe-url".split()
    words = [word.strip().lower() for name, value in headers if name == "Referrer-Policy" for word in value.split(",")]
    return {"url": url, "policy": ", ".join(told), "referrer_policy": next((word for word in reversed(words) if word in known), "")}


def styles_that_count(policies: list[str], markup: str, page: str) -> tuple[list[str], int]:
    """The styles of a page that its server allows (VSS 2.3), and how many lines there are in the console for the others"""
    parsed = [
        {words[0].lower(): words[1:] for words in map(str.split, reversed(policy.split(";"))) if words}
        for policy in ",".join(policies).split(",")
    ]

    def allows(names: tuple[str, ...], fits: Any) -> bool:
        lists = (next((policy[name] for name in names if name in policy), None) for policy in parsed)
        return all(sources is None or fits(sources) for sources in lists)

    def allows_address(address: str, nonce: str | None) -> bool:
        def fits(sources: list[str]) -> bool:
            return f"'nonce-{nonce}'" in sources or any(fits_source(source, page, urljoin(page, address), False) for source in sources)

        return allows(("style-src-elem", "style-src", "default-src"), fits)

    def allows_text(text: str, nonce: str | None = None) -> bool:
        is_attribute = nonce is None
        digest = base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()

        def fits(sources: list[str]) -> bool:
            if f"'nonce-{nonce}'" in sources or (f"'sha256-{digest}'" in sources and (not is_attribute or "'unsafe-hashes'" in sources)):
                return True
            return "'unsafe-inline'" in sources and not any(source.startswith(("'nonce-", "'sha256-")) for source in sources)

        return allows(("style-src-attr" if is_attribute else "style-src-elem", "style-src"), fits)

    counts, messages = [], 0
    document = ElementTree.fromstring(markup)
    for link in document.iter("link"):
        if allows_address(link.attrib["href"], link.get("nonce")):
            counts.append(Path(link.attrib["href"]).stem)
        else:
            messages += 1
    (style,) = document.iter("style")
    if allows_text(style.text or "", style.attrib["nonce"]):
        imported = re.findall(r'@import "(.*?)";', style.text or "")
        allowed = [address for address in imported if allows_address(address, None)]
        counts += [*(Path(address).stem for address in allowed), "written"]
        messages += len(imported) - len(allowed)
    else:
        messages += 1
    (text,) = document.iter("Text")
    if allows_text(text.attrib["style"]):
        counts.append("attribute")
    else:
        messages += 1
    return counts, messages


NEEDED_TABLES = {"OS/2", "cmap", "head", "hhea", "hmtx", "maxp", "name", "post"}
OTHER_TABLES = {"BASE", "CBDT", "CBLC", "CFF ", "CFF2", "COLR", "CPAL", "GDEF", "GPOS", "GSUB", "HVAR", "MVAR", "STAT", "VVAR", "avar", "cvar",
                "cvt ", "fpgm", "fvar", "gasp", "glyf", "gvar", "kern", "loca", "prep", "sbix", "vhea", "vmtx"}  # fmt: skip


def numbers_in(data: bytes, at: int, count: int, size: int = 2) -> list[int]:
    if at + count * size > len(data):
        raise ValueError("the table ends too early")
    return [int.from_bytes(data[at + size * i :][:size], "big") for i in range(count)]


def tables_that_go_on(file: bytes) -> list[str]:
    """What a client finds in a font after the check of the engine (10.1). Raises an error if the font is broken."""
    is_packed, is_known = file[:4] == b"wOFF", file[:4] in (b"wOFF", b"\0\1\0\0", b"OTTO")
    if not is_known:
        raise ValueError("this is no font")
    first, width = (44, 20) if is_packed else (12, 16)
    (count,) = numbers_in(file, 12 if is_packed else 4, 1)
    tables, places = {}, []
    for i in range(count):
        at = first + width * i
        length, *more = numbers_in(file, at + 8 if is_packed else at + 12, 2 if is_packed else 1, 4)
        (place,) = numbers_in(file, at + (4 if is_packed else 8), 1, 4)
        places.append((place, place + length))
        data = file[place : place + length]
        tables[file[at : at + 4].decode()] = zlib.decompress(data) if more and more[0] != length else data
    free = first + width * count
    for start, end in sorted(places):
        if start < free or end > len(file):
            raise ValueError("a table is in the wrong place")
        free = end

    names = {name for name in tables if name in NEEDED_TABLES | OTHER_TABLES}
    if not names >= NEEDED_TABLES or not (names >= {"glyf", "loca"} or "CFF " in names):
        raise ValueError("a table is missing")
    (glyph_count,) = numbers_in(tables["maxp"], 4, 1)
    letters = tables["cmap"][numbers_in(tables["cmap"], 8, 1, 4)[0] :]
    segments = numbers_in(letters, 6, 1)[0] // 2
    lasts, firsts, steps = (numbers_in(letters, at, segments) for at in (14, 16 + 2 * segments, 16 + 4 * segments))
    if any((letter + step) % 0x10000 >= glyph_count for last, start, step in zip(lasts, firsts, steps) for letter in range(start, last + 1)):
        raise ValueError("a letter has no glyph")
    if "glyf" in names:
        glyphs = [2 * place for place in numbers_in(tables["loca"], 0, glyph_count + 1)]

        def go_into(glyph: int, around: tuple[int, ...]) -> None:
            data = tables["glyf"][glyphs[glyph] : glyphs[glyph + 1]]
            if glyph in around:
                raise ValueError("a glyph is in itself")
            at, has_more = 10, data[:2] == b"\xff\xff"
            while has_more:
                flags, part = numbers_in(data, at, 2)
                go_into(part, (*around, glyph))
                at, has_more = at + (8 if flags & 1 else 6), flags & 0x20 > 0

        for glyph in range(glyph_count):
            go_into(glyph, ())
    else:
        # The offset of the programs is the first number of the dictionary, which has five bytes.
        cff = tables["CFF "]
        (programs_at,) = numbers_in(cff, cff.index(b"\x1d") + 1, 1, 4)
        ends = numbers_in(cff, programs_at + 3, glyph_count + 1)
        data = programs_at + 3 + 2 * len(ends) - 1
        if any(cff[data + end - 1] != 14 for end in ends[1:]):
            raise ValueError("a program has no end")
    return sorted(names, key=str.encode)


def read_data(url: str) -> tuple[str, bytes] | None:
    """The type and the bytes in a `data:` address, or None if nobody can read it"""
    about, _, text = url.partition(":")[2].partition(",")
    content = unquote_to_bytes(text)
    if about.endswith(";base64"):
        try:
            content = base64.b64decode(content, validate=True)
        except binascii.Error:
            return None
    return about.split(";")[0].lower() or "text/plain", content


class PageFiles:
    """The images, fonts, 3D models and videos of a page (8.2): what the servers are asked for, and what the client hears."""

    MAX_REDIRECTS = 20
    MAX_REFUSALS = 100

    def __init__(self, doc: dict[str, Any], headers: list[list[str]]) -> None:
        self.cached, self.is_offline = doc["cached"], False
        self.fonts = {name: base64.b64decode(data) for name, data in doc["fonts"].items()}
        # Each page with its policies, and with what its console knows. The one in front is the last one. None if it is gone.
        self.pages: list[tuple[str, list[str], set[Any]] | None] = [self.page(doc["url"], headers)]
        self.headers = {doc["url"]: headers}
        self.answers: list[bool] = []
        self.web_frame: dict[str, str] | None = None
        self.loads: dict[int, dict[str, Any]] = {}
        self.version: tuple[str, str, str] | None = None
        self.last: dict[str, Any] = {}
        self.log: list[dict[str, Any]] = []
        self.result = "closed"

    @staticmethod
    def page(url: str, headers: list[list[str]]) -> tuple[str, list[str], set[Any]]:
        return url, [value for name, value in headers if name == "Content-Security-Policy"], set()

    # What the client hears

    def tell(self, load: dict[str, Any], part: int, **fields: Any) -> None:
        if load.get("is_cancelled"):
            return
        self.log.append({"client_gets": {"event_kind": 21, "id": load["id"], "part": part, **fields}})
        if part == load["step"].get("cancels_after_part"):
            load["is_cancelled"] = True
            self.loads.pop(load["id"])

    def finish(self, load: dict[str, Any], reason: int | None = None) -> None:
        self.tell(load, 2) if reason is None else self.tell(load, 3, reason=reason)
        self.loads.pop(load["id"], None)

    def refuse(self, load: dict[str, Any], reason: int = 1) -> None:
        self.log.append({"client_gets": {"event_kind": 4}})
        self.finish(load, reason)

    # What somebody does

    def run(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        self.log = []
        match step.get("client") or step["server"]:
            case "wants":
                self.want(step)
            case "asks":
                self.ask(step)
            case "shows":
                found = self.page_with(step["element"])
                self.web_frame = found and web_frame(self.headers[found[0]], found[0], step["url"])
                if found and not self.web_frame:
                    self.log.append({"client_gets": {"event_kind": 4}})
            case "cancels":
                self.loads.pop(step["id"], None)
            case "opens":
                self.headers[step["url"]] = step["headers"]
                if step["presentation_hint"] == 2:
                    self.pages[-1] = None
                self.pages.append(self.page(step["url"], step["headers"]))
            case "closes_the_tab":
                self.loads.clear()
            case "loses_the_network":
                self.is_offline = True
            case action:
                load = self.last
                is_there = self.loads.get(load["id"]) is load
                has_answer = load["is_answered"]
                if not is_there or (action == "answers" and has_answer):
                    self.result = "closed"
                elif action == "sends" and not has_answer:
                    self.result = "later"
                else:
                    self.result = "sent"
                    if action == "answers":
                        self.take(load, step["answer"])
                    elif "font" in step:
                        self.receive(load, self.fonts[step["font"]][step["from"] :], step["ending"])
                    else:
                        self.receive(load, step["body"], step["ending"])
        return self.log

    def want(self, step: dict[str, Any]) -> None:
        load = {"id": step["id"], "kind": step["kind"], "step": step, "redirects": 0, "asks_as": None, "received": 0}
        load["version"] = self.version if step.get("knows_it") else None
        load["answers"] = list(step["answers"])
        found = self.page_with(step["element"])
        if found is None:
            return self.finish(load, 1)
        load["page"], load["policies"], _ = found
        self.loads[load["id"]] = load
        self.go(load, step["url"], load["page"])

    def ask(self, step: dict[str, Any]) -> None:
        """Nothing goes out, and only the console hears something."""
        found = self.page_with(step["element"])
        if found is None:
            self.answers = [False] * len(step["urls"])
            return
        page, policies, known = found
        reasons = [self.why_not(step["kind"], page, policies, urljoin(page, step["base"]), address) for address in step["urls"]]
        self.answers = [reason is None for _, reason in reasons]
        for url, reason in reasons:
            website = url and origin_of(url)
            if reason and (website, reason) not in known and len(known) < self.MAX_REFUSALS:
                known.add((website, reason))
                self.log.append({"client_gets": {"event_kind": 4}})

    def page_with(self, element: str | None) -> tuple[str, list[str], set[Any]] | None:
        return None if element == "nobody" else self.pages[-2 if element == "image of the page before" else -1]

    # What the page may load

    @staticmethod
    def why_not(kind: str, page: str, policies: list[str], base: str, address: str, has_redirect: bool = False) -> tuple[str | None, str | None]:
        """The full address, and who does not allow it"""
        try:
            url = urljoin(base, address)
            is_data = urlsplit(url).scheme == "data"
        except ValueError:
            return None, "address"
        if is_data and kind == "part" and not has_redirect:
            # The playlist holds it itself, so no policy counts.
            return url, None if read_data(url) else "address"
        is_allowed = is_address_allowed({"used_for": "font" if kind == "font" else "image", "page": page, "address": url}, url)
        if not is_allowed or (is_data and (has_redirect or kind in ("model", "video"))):
            return url, "address"
        return url, None if allows_file(policies, kind, page, url, has_redirect) else "policy"

    def go(self, load: dict[str, Any], address: str, base: str) -> None:
        kind, page, has_redirect = load["kind"], load["page"], load["redirects"] > 0
        url, reason = self.why_not(kind, page, load["policies"], base, address, has_redirect)
        if url is None or reason:
            return self.refuse(load)
        if urlsplit(url).scheme == "data":
            return self.read(load, url)

        is_foreign = origin_of(url) != origin_of(page)
        if kind in ("font", "model"):
            is_same_as_before = not has_redirect or origin_of(url) == origin_of(base)
            if load["asks_as"] is not None and not is_same_as_before:
                load["asks_as"] = "null"
            elif load["asks_as"] is None and is_foreign:
                load["asks_as"] = "://".join(urlsplit(page)[:2])
        load["url"], load["is_answered"], self.last = url, False, load
        if urlsplit(url).hostname == "nowhere.example":
            return self.refuse(load, 0)
        if self.is_offline:
            return self.take(load, self.cached["answer"]) if url == self.cached["url"] else self.finish(load, 0)

        request = {"url": url} | ({"origin": load["asks_as"]} if load["asks_as"] else {})
        if load["step"].get("accept"):
            request["accept"] = load["step"]["accept"]
        if wanted := load["step"].get("range"):
            last = "" if wanted["length"] is None else wanted["offset"] + wanted["length"] - 1
            request["range"] = f"bytes={wanted['offset']}-{last}"
        elif load["version"] and load["version"][1] == url:
            request[load["version"][0]] = load["version"][2]
        self.log.append({"server_gets": request})
        if load["answers"]:
            self.take(load, load["answers"].pop(0))

    def read(self, load: dict[str, Any], url: str) -> None:
        found = read_data(url)
        if found is None:
            return self.refuse(load)
        media_type, content = found
        if load["kind"] == "font":
            load["answer"] = {"url": "", "status": 200, "offset": 0, "has_version": False, "can_be_kept": True}
            return self.check_font(load, content)
        self.tell(load, 0, url="", status=200, type=media_type, size=len(content), offset=0, has_version=False, can_be_kept=True)
        self.tell(load, 1, bytes=content.decode())
        self.finish(load)

    # What a server says

    def take(self, load: dict[str, Any], answer: dict[str, Any]) -> None:
        if answer.get("ending") == "nothing":
            return self.finish(load, 0)
        status, headers, url = answer["status"], answer["headers"], load["url"]
        if load["asks_as"] and headers.get("Access-Control-Allow-Origin") not in ("*", load["asks_as"]):
            return self.refuse(load)
        if status in (301, 302, 303, 307, 308) and "Location" in headers:
            if load["redirects"] == self.MAX_REDIRECTS:
                return self.refuse(load)
            load["redirects"] += 1
            return self.go(load, headers["Location"], url)

        body = self.fonts[answer["font"]] if "font" in answer else answer["body"] or "a" * answer.get("body_size", 0)
        part = re.fullmatch(r"bytes (?:(\d+)-\d+|\*)/(\d+)", headers.get("Content-Range", ""))
        offset, size = (int(part[1] or 0), int(part[2])) if part else (0, None)
        if status == 206 and (not part or offset != load["step"]["range"]["offset"]):
            return self.refuse(load, 0)
        load["expected"] = int(headers["Content-Length"]) if "Content-Length" in headers else None
        size = load["expected"] if size is None else size

        can_be_kept = "no-store" not in headers.get("Cache-Control", "")
        validator = None
        if "ETag" in headers:
            validator = ("if_none_match", url, headers["ETag"])
        elif "Last-Modified" in headers and headers.get("Vary") != "*":
            validator = ("if_modified_since", url, headers["Last-Modified"])
        self.version = load["version"] if status == 304 else validator if can_be_kept and status < 300 else None
        fields: dict[str, Any] = {"url": url, "status": status, "type": "" if status == 304 else self.type_of(headers, body)}
        fields |= {} if size is None else {"size": size}
        fields |= {"offset": offset, "has_version": self.version is not None, "can_be_kept": can_be_kept}
        if load["kind"] == "font" and 200 <= status < 300:
            load["answer"], load["font"] = fields, b""
        else:
            self.tell(load, 0, **fields)
        if status in (204, 304) or (load["kind"] == "font" and "font" not in load):
            return self.finish(load)
        if (load["expected"] or 0) > (load["step"].get("max_bytes") or math.inf):
            return self.finish(load, 2)
        load["is_answered"] = True
        self.receive(load, body, answer.get("ending", "complete"))

    def check_font(self, load: dict[str, Any], font: bytes) -> None:
        """The client hears nothing until all of a font is there."""
        try:
            tables = tables_that_go_on(font)
        except (ValueError, IndexError, zlib.error):
            return self.refuse(load, 3)
        fields = load["answer"]
        kind = "font/otf" if "CFF " in tables else "font/ttf"
        self.tell(load, 0, url=fields["url"], status=fields["status"], type=kind, **{name: fields[name] for name in ("offset", "has_version", "can_be_kept")})
        self.tell(load, 1, tables=tables)
        self.finish(load)

    @staticmethod
    def type_of(headers: dict[str, str], body: str | bytes) -> str:
        """The first bytes of an image say more than its server."""
        supplied = headers.get("Content-Type", "")
        is_gif = isinstance(body, str) and body.startswith(("GIF87a", "GIF89a")) and supplied.startswith(("image/", "")[not supplied :])
        return "image/gif" if is_gif else supplied or "text/plain"

    def receive(self, load: dict[str, Any], body: Any, ending: str) -> None:
        if load["kind"] == "font":
            load["font"] += body
            return self.check_font(load, load["font"]) if ending == "complete" else None
        expected = load["expected"]
        body = body if expected is None else body[: expected - load["received"]]
        load["received"] += len(body)
        if load["received"] > (load["step"].get("max_bytes") or math.inf):
            return self.finish(load, 2)
        if body:
            self.tell(load, 1, **({"bytes": body} if len(body) <= 100 else {"count": len(body)}))
        is_complete = ending == "complete" if expected is None else load["received"] == expected
        if is_complete or ending != "more_follows":
            self.finish(load, None if is_complete else 0)


class Loading:
    """A tab that loads one page at a time (3.1 and 4.2): what the client hears of it, and what the server is asked for."""

    SITE = "https://app.example"

    def __init__(self, vml: str, elements: list[dict[str, Any]]) -> None:
        self.elements = {spec["tag_name"]: spec for spec in elements}
        self.views = {view.get("id"): view for view in ElementTree.fromstring(vml).iter() if view.get("id")}
        # The address of each entry, and the number of its page
        self.entries: list[tuple[str, int]] = []
        self.index, self.last_page, self.taps = -1, 0, 0
        self.kept: set[int] = set()
        # The page that comes next, and the requests to which the server has not answered yet
        self.loads: dict[str, Any] | None = None
        self.requests: list[dict[str, Any]] = []
        self.failed: dict[str, Any] | None = None
        self.can_ask, self.wish = False, None
        self.held: dict[str, Any] | None = None

    # What everybody gets

    def client(self, event_kind: int, **fields: Any) -> dict[str, Any]:
        return {"client_gets": {"event_kind": event_kind, **fields}}

    def says(self, kind: int, hint: int = 0, source: str | None = None, is_restored: bool = False) -> dict[str, Any]:
        place = {"url": self.entries[self.index][0], "entry_index": self.index}
        return self.client(2, kind=kind, **place, presentation_hint=hint, is_restored=is_restored, source=source)

    # What begins and ends

    def goal(self, url: str, by: str, hint: int = 0, **more: Any) -> dict[str, Any]:
        """`by` says who wants the page: the user on the page, a script or the client. `entry` is there for a step and a reload."""
        goal = {"url": url, "by": by, "hint": hint, "source": None, "method": "GET", "entry": None, **more}
        return {**goal, "is_step": goal["entry"] not in (None, self.index)}

    def is_step(self, goal: dict[str, Any] | None) -> bool:
        return goal is not None and goal["is_step"]

    def ends(self, reason: int, newer: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        old, self.loads = self.loads, None
        if old is None:
            return []
        if not self.entries:
            self.failed = old
        # The client can have gone back already. Another step or a failure tells it where it is.
        stays = [self.says(3)] if self.is_step(old) and reason != 4 and not self.is_step(newer) else []
        return [*stays, self.client(20, reason=reason)]

    def can_end(self, by: str) -> bool:
        """A script does not end by itself what the client has begun."""
        return by != "script" or self.loads is None or self.loads["by"] != "client" or self.loads["taps"] != self.taps

    def wants(self, goal: dict[str, Any]) -> list[dict[str, Any]]:
        if not self.can_end(goal["by"]):
            return [] if goal["entry"] is not None else [self.client(4)]
        if goal["entry"] is not None and not self.is_step(goal) and self.is_step(self.loads):
            return []  # A reload waits for the step.
        events = [{"page_hears": "beforeunload"}] if self.entries else []
        if self.can_ask and goal["hint"] in (0, 2):
            # What the tab loads goes on until the user has agreed.
            self.wish = goal
            return [*events, self.client(3, kind=3, origin=self.SITE, message="", default_text="")]
        return events + self.begins(goal)

    def begins(self, goal: dict[str, Any]) -> list[dict[str, Any]]:
        events = self.ends(0, goal)
        self.held = self.failed = None
        if goal["entry"] is not None and self.entries[goal["entry"]][1] in self.kept:
            return events + self.comes(goal, is_restored=True)
        self.loads = {**goal, "taps": self.taps}
        told = {key: goal[key] for key in ("url", "source")} | {"entry_index": goal["entry"], "presentation_hint": goal["hint"]}
        return [*events, self.client(19, **told), *self.asks(goal["url"], goal["method"])]

    def asks(self, url: str, method: str) -> list[dict[str, Any]]:
        self.requests.append({"url": url, "for": self.loads})
        return [{"server_gets": {"method": method, "url": url}}]

    def comes(self, goal: dict[str, Any], is_restored: bool = False) -> list[dict[str, Any]]:
        front = self.entries[self.index][1] if self.entries else None
        if goal["entry"] is None:
            self.last_page += 1
            if goal["hint"] != 2:
                self.kept.add(front)
                self.index += 1
            self.entries[self.index :] = [(goal["url"], self.last_page)]
        elif self.is_step(goal):
            self.kept.add(front)
            self.index = goal["entry"]
            self.entries[self.index] = (goal["url"], self.entries[self.index][1])
            self.kept.discard(self.entries[self.index][1])
        else:  # A script can have given the page another entry since.
            self.entries[self.index] = (goal["url"], front)
        could_ask, self.can_ask = self.can_ask, False
        nobody_asks = [self.client(15, entry_index=-1)] if could_ask else []
        return [self.says(0, goal["hint"], goal["source"], is_restored), *nobody_asks]

    def answers(self, url: str, answer: dict[str, Any] | None) -> list[dict[str, Any]]:
        request = next(request for request in self.requests if request["url"] == url)
        self.requests.remove(request)
        goal = request["for"]
        if goal is not self.loads:
            return []
        if answer is None:
            if self.wish:
                self.held = goal
                return []
            self.loads = None
            return self.comes(goal)
        if answer["status"] == 204:
            return self.ends(2)
        if answer["status"] == 302:
            address = answer["headers"]["Location"]
            if not address.startswith(self.SITE):
                has_tapped = self.taps > 0 or goal.get("is_retry_of_user", False)
                return [self.client(8, url=address, target=0, has_user_activation=has_tapped, window_name=None, window_features=""), *self.ends(5)]
            self.loads = {**goal, "url": address, "method": "GET"}
            return self.asks(address, "GET")
        if answer["status"] == 200:
            file = {"url": url, "name": "report.pdf", "type": "application/pdf", "size": None, "is_attachment": False}
            return [self.client(17, **file, has_user_activation=goal["by"] != "script" or self.taps > 0), *self.ends(3)]
        self.failed = goal
        return [self.client(5, url=url, status_code=answer["status"], is_offline=False), *self.ends(4)]

    # What somebody does

    def opens(self, url: str, by: str, hint: int = 0, source: str | None = None, method: str = "GET") -> list[dict[str, Any]]:
        here = self.entries[self.index][0] if self.entries else ""
        if "#" in url and url.partition("#")[0] == here.partition("#")[0]:
            self.adds(url)
            return [self.says(1, source=source)]
        if not url.startswith(self.SITE):
            events = self.ends(0) if self.can_end(by) else []
            return [*events, self.client(8, url=url, target=0, has_user_activation=self.taps > 0, window_name=None, window_features="")]
        return self.wants(self.goal(url, by, 2 if url == here and method == "GET" else hint, source=source, method=method))

    def adds(self, url: str) -> None:
        self.entries[self.index + 1 :] = [(url, self.entries[self.index][1])]
        self.index += 1

    def goes(self, by: int, who: str) -> list[dict[str, Any]]:
        start = self.loads["entry"] if self.is_step(self.loads) else self.index
        to = start + by
        if self.entries[to][1] != self.entries[self.index][1]:
            return self.wants(self.goal(self.entries[to][0], who, entry=to))
        events = self.ends(0, self.goal("", who, entry=to)) if who == "client" else []
        self.index = to
        return [*events, self.says(3)]

    def clicks(self, name: str, by: str) -> list[dict[str, Any]]:
        view = self.views[name]
        spec = self.elements[view.tag]
        for attribute in spec.get("link_attributes", []):
            if view.get(attribute):
                return self.opens(urljoin(self.entries[self.index][0], view.get(attribute)), by, spec["link_opens"], name)
        form = next((form for form in self.views.values() if form.tag == "WebForm" and view in list(form)), None)
        return [] if form is None else self.sends(form, by, name)

    def sends(self, form: ElementTree.Element, by: str, source: str | None) -> list[dict[str, Any]]:
        url, method = urljoin(self.SITE, form.get("action")), form.get("method", "get").upper()
        fields = [f"{field.get('name')}={field.get('value')}" for field in form if field.get("name")]
        if method == "GET":
            url += "?" + "&".join(fields)
        if form.get("target"):
            return [self.client(8, url=url, target=1, has_user_activation=self.taps > 0, window_name=None, window_features="")]
        return self.opens(url, by, 0, source, method)

    def run_script(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        match step["script"]:
            case "click":
                return self.clicks(step["id"], "script")
            case "submit":
                return self.sends(self.views[step["id"]], "script", None)
            case "location.assign":
                return self.opens(step["url"], "script")
            case "location.replace":
                return self.opens(step["url"], "script", 2)
            case "location.reload":
                return self.wants(self.goal(self.entries[self.index][0], "script", entry=self.index))
            case "location.hash":
                return self.opens(self.entries[self.index][0].partition("#")[0] + "#" + step["value"], "script")
            case "history.go":
                return self.goes(step["by"], "script")
            case "history.pushState":
                self.adds(step["url"])
                return [self.says(1)]
            case "history.replaceState":
                self.entries[self.index] = (step["url"], self.entries[self.index][1])
                return [self.says(2)]
            case "addEventListener":
                self.can_ask = self.taps > 0
                return [self.client(15, entry_index=self.index)] if self.can_ask else []
            case "window.stop":
                return self.ends(1) if self.can_end("script") else []
        raise AssertionError(step)

    def run(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        if "server" in step:
            return self.answers(step["url"], step.get("answer"))
        if "script" in step:
            return self.run_script(step)
        match step.get("user") or step.get("app") or step["client"]:
            case "taps":
                self.taps += 1
                calls = step.get("calls", [])
                if calls:  # Of what one script plans, `window.stop()` leaves only the steps.
                    planned = [call for call in calls if call["script"] == "history.go" or calls[-1]["script"] != "window.stop"]
                    return [event for call in planned for event in self.run_script(call)]
                return self.clicks(step["id"], "user")
            case "types":
                self.taps += 1
                return []
            case "opens":
                return self.opens(step["url"], "client", step["presentation_hint"])
            case "reloads":
                return self.wants(self.goal(self.entries[self.index][0], "client", entry=self.index))
            case "goes_back":
                return self.goes(-step["by"], "client")
            case "retries":
                return self.wants({**self.failed, "by": "client", "is_retry_of_user": "user" in step})
            case "stops":
                return self.ends(1)
            case "answers":
                wish, self.wish, held, self.held = self.wish, None, self.held, None
                if step["accepted"]:
                    return self.begins(wish)
                stays = [self.says(3)] if self.is_step(wish) else []
                if held is None:
                    return stays
                self.loads = None
                return [*stays, *self.comes(held)]
            case "says_that_memory_is_critical":
                self.kept.clear()
                return []
        raise AssertionError(step)


class SavedScreens:
    """The lifecycle screens that a client keeps (9.3, Tiers 1 and 2)."""

    def __init__(self, sites: list[str]) -> None:
        self.sites = sites
        self.saved: dict[tuple[str, str], tuple[str, int]] = {}  # (site, kind) to (text, day)

    def receive(self, document: dict[str, Any], day: int) -> None:
        site = own_site_origin(document["url"])
        if site not in self.sites or document["is_from_cache"]:
            return
        if document["clears_saved_templates"]:
            self.saved = {key: screen for key, screen in self.saved.items() if key[0] != site}
        self.saved |= {(site, kind): (screen, day) for kind, screen in document["templates"].items()}

    def counting_on(self, day: int) -> dict[str, dict[str, str]]:
        result: dict[str, dict[str, str]] = {}
        for (site, kind), (screen, sent) in self.saved.items():
            if day - sent <= 30:
                result.setdefault(site, {})[kind] = screen
        return result


class PageFonts:
    """The @font-face fonts of a page (4.2 and 10.1)."""

    def __init__(self) -> None:
        self.fonts: dict[tuple[Any, ...], dict[str, Any]] = {}
        self.results: dict[tuple[Any, ...], str] = {}

    def receive(self, event: dict[str, Any]) -> list[str]:
        assert event["node_id"] == 0
        font = {name: event[name] for name in ("family", "weight", "style", "display", "src_url")}
        if not (font["family"] and font["src_url"]):
            return []
        owner = (0, *font.values())
        if owner in self.fonts:
            # Rule came back: move to end so it counts last without reloading.
            self.fonts.pop(owner)
            self.fonts[owner] = font
            return []
        self.fonts[owner] = font
        self.results.pop(owner, None)
        return [font["src_url"]]

    def arrive(self, url: str, is_font: bool) -> None:
        for owner, font in self.fonts.items():
            if font["src_url"] == url and owner not in self.results:
                self.results[owner] = "load" if is_font else "error"

    def run(self, step: dict[str, Any]) -> dict[str, Any]:
        loads = [url for event in step["receives"] if event["event_kind"] == 7 for url in self.receive(event)]
        for answer in step["arrives"]:
            self.arrive(**answer)
        fonts = {font["family"]: font["src_url"] for owner, font in self.fonts.items() if self.results.get(owner) == "load"}
        return {"sends": [], "loads": loads, "fonts": fonts}


class History:
    """The views of a tab and what its text fields show, also after "back", "forward" and a reload (4.4, 9.1 and 10.4)."""

    SCROLL_VIEWS = {"ScrollView", "List"}

    def __init__(self, drops_covered_views: bool) -> None:
        self.drops_covered_views = drops_covered_views
        self.root: dict[str, Any] | None = None
        self.entry_key = ""
        # The first entry of the page that an entry belongs to
        self.page_of: dict[str, str] = {}
        self.fields: dict[int, TextControlModel] = {}
        self.fonts = PageFonts()
        self.covered: dict[str, tuple[dict[str, Any], dict[int, TextControlModel], PageFonts]] = {}

    @staticmethod
    def places(root: dict[str, Any]) -> dict[tuple[Any, ...], int]:
        """The node ID of each element by its place, its tag and its `id`."""
        places, pending = {}, [((), root)]
        while pending:
            place, node = pending.pop()
            for index, child in enumerate(node["children"]):
                explicit_id = next((kv["value"] for kv in child["attributes"] if kv["key"] == "id"), None)
                child_place = (*place, (index, child["kind"], child["tag_name"], explicit_id))
                places[child_place] = child["id"]
                pending.append((child_place, child))
        return places

    def nodes(self) -> list[dict[str, Any]]:
        nodes = [self.root]
        for node in nodes:
            nodes += node["children"]
        return nodes

    def scroll_view_of(self, command: dict[str, Any]) -> int:
        """The view that a command moves: the element itself, or the one around a row."""
        if command["op"] == "scroll_to":
            return command["node_id"]
        parents = {child["id"]: node for node in self.nodes() for child in node["children"]}
        around = parents[command["node_id"]]
        while around["tag_name"] not in self.SCROLL_VIEWS:
            around = parents[around["id"]]
        return around["id"]

    def change(self, commit: dict[str, Any]) -> dict[str, Any]:
        commands = []
        for op in commit["ops"]:
            if op["op"] == "insert_subtree":
                (parent,) = (node for node in self.nodes() if node["id"] == op["parent_id"])
                siblings = [child["id"] for child in parent["children"]]
                parent["children"].insert(siblings.index(op["previous_sibling_id"]) + 1, op["node"])
            elif op["op"] != "set_focus":
                self.scroll_view_of(op)
                commands.append(op)
        return {"carries_out": commands}

    def show(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        commit, *fonts, navigation = copy.deepcopy(events)
        reset, *others = commit["ops"]
        answers = [op for op in others if op["op"] == "set_control_state"]
        commands = [op for op in others if op["op"].startswith("scroll_")]
        if self.root is not None and not self.drops_covered_views:
            self.covered[self.page_of[self.entry_key]] = (self.root, self.fields, self.fonts)
        nothing = ({"children": []}, {}, PageFonts())
        self.root, self.entry_key = reset["root"], navigation["entry_key"]
        page = self.page_of.setdefault(self.entry_key, self.entry_key)
        old_root, old_fields, old_fonts = self.covered.pop(page, nothing)
        self.fonts = old_fonts if navigation["is_restored"] else PageFonts()
        old, new = self.places(old_root), self.places(self.root)
        if navigation["is_restored"]:
            assert not old or old == new

        self.fields = {}
        for node in self.nodes():
            if node["tag_name"] != "TextField":
                continue
            field = old_fields.get(node["id"])
            if field is None:
                field = TextControlModel()
                field.start(node["id"], node["control_state"])
            else:
                field.show(node["control_state"])
            self.fields[node["id"]] = field
        for op in answers:
            self.fields[op["node_id"]].receive(op)
        kept = {new[place] for place in old.keys() & new.keys()}
        # Every file is there at once.
        arrives = [{"url": font["src_url"], "is_font": True} for font in fonts]
        return {
            "texts": {str(node_id): field.text for node_id, field in self.fields.items()},
            "must_keep_their_view": sorted(kept),
            "carries_out": [command for command in commands if self.scroll_view_of(command) not in kept],
            "fonts": self.fonts.run({"receives": fonts, "arrives": arrives})["fonts"],
        }

    def come_back(self, events: list[dict[str, Any]], commit: dict[str, Any]) -> dict[str, Any]:
        """The page was at another entry, or it is new and opens at a place. So the commands come later."""
        shown = self.show(events)
        assert shown["carries_out"] == []
        return shown | self.change(commit)

    def move(self, navigation: dict[str, Any], *commits: dict[str, Any]) -> dict[str, Any]:
        """The user is at another entry of the same page. No command is in the page, so each one counts."""
        assert navigation["kind"] in (1, 3) and navigation["entry_key"] != self.entry_key
        self.page_of[navigation["entry_key"]] = self.page_of[self.entry_key]
        self.entry_key = navigation["entry_key"]
        _, *elements = (node["id"] for node in self.nodes())
        expected = {
            "texts": {str(node_id): field.text for node_id, field in self.fields.items()},
            "carries_out": [command for commit in commits for command in self.change(commit)["carries_out"]],
            "fonts": self.fonts.run({"receives": [], "arrives": []})["fonts"],
        }
        # A client can show a new entry with new views.
        kept = {} if navigation["kind"] == 1 else {"must_keep_their_view": [] if self.drops_covered_views else sorted(elements)}
        return expected | kept

    def scroll(self, node_id: int, offset_y: float, comes_to_rest_at_row: int | None) -> dict[str, Any]:
        (view,) = (node for node in self.nodes() if node["id"] == node_id)
        reports: list[Any] = [{"update_scroll": {"node_id": node_id, "offset_y": offset_y, "is_from_user": True}}]
        if view["tag_name"] != "ScrollView":
            assert comes_to_rest_at_row in [row["id"] for row in view["children"]]
            reports.append({"update_first_row": {"scroll_view": node_id, "row": comes_to_rest_at_row}})
        return {"reports": [*reports, "notify_layout_updated"]}

    def run(self, step: dict[str, Any]) -> dict[str, Any]:
        if "receives" in step:
            first, last = step["receives"][0], step["receives"][-1]
            if first["event_kind"] == 2:
                return self.move(*step["receives"])
            if last["event_kind"] == 2:
                return self.show(step["receives"])
            return self.come_back(step["receives"][:-1], last) if len(step["receives"]) > 1 else self.change(first)
        if "user_scrolls" in step:
            return self.scroll(**step["user_scrolls"])
        edit = step["user_types"]
        return {"sent_edit_revision": self.fields[edit["node_id"]].edit(edit["text"])}


def answer_call(app: dict[str, Any], needs_tap: set[tuple[str, str]], case: dict[str, Any]) -> dict[str, Any]:
    """Who may call, and which error the page gets (7.4, 8.2)."""

    def error(name: str, diagnostic: str | None = None, runs: bool = False) -> dict[str, Any]:
        return {"native_code_runs": runs, "response": {"tag": 1, "name": name}, "diagnostic": diagnostic}

    call = case["call"]
    target, method = call["target"], call["method"]
    if call["origin"] not in app["sites"]:
        return error("NotAllowedError", "FYRE-CALL-001")
    if (target, method) in needs_tap and not call["has_user_activation"]:
        return error("NotAllowedError", "FYRE-CALL-001")
    if method == "":
        if target not in app["native_functions"]:
            return error("NotFoundError")
    else:
        schemas = load_json("capabilities", "schemas.json")["capabilities"]
        if target not in app["capability_ids"] or method not in schemas[target]["methods"]:
            return error("NotFoundError")
        schema, argument = schemas[target]["methods"][method], json.loads(call["argument_json"]) or {}
        for field in schema.get("request_required", []):
            if field not in argument:
                return error("DataError")
        python_types = {"string": str, "number": (int, float)}
        for field, types in schema.get("request_types", {}).items():
            if field in argument and not isinstance(argument[field], tuple(python_types[name] for name in types)):
                return error("DataError")
        one_of = schema.get("request_exactly_one_of")
        if one_of and sum(field in argument for field in one_of) != 1:
            return error("DataError")
        for field, allowed in (("style", "allowed_styles"), ("source", "allowed_sources")):
            if field in argument and argument[field] not in schema[allowed]:
                return error("DataError")
        scheme = urlsplit(argument.get("url", "")).scheme
        if scheme in schemas[target].get("url_forbidden_schemes", []):
            return error("DataError", "FYRE-ATTR-001")
    outcome, value = next(iter(case["native_code"].items()))
    if outcome == "refuses":
        return error("NotAllowedError", runs=True)
    if outcome == "does_not_know_the_file":
        return error("NotFoundError", runs=True)
    if outcome == "has_no_value":
        return error("NotReadableError", runs=True)
    if outcome == "fails":
        return error("OperationError", runs=True)
    response = {"tag": 0, "value": value} if outcome == "returns" else {"tag": 2, "data_hex": value}
    return {"native_code_runs": True, "response": response, "diagnostic": None}


class OpenRequests:
    """The dialogs and calls of a tab that wait for an answer (7.4 and 9.2)."""

    def __init__(self) -> None:
        self.dialogs: list[int] = []  # The first one is on the screen
        self.calls: list[int] = []
        self.pickers: list[int] = []  # The calls that show a dialog of the system

    def answer(self, kind: str, waiting: list[int], request_id: int) -> dict[str, Any] | None:
        if request_id not in waiting:
            return None
        waiting.remove(request_id)
        return {"kind": kind, "id": request_id}

    def run(self, step: dict[str, Any]) -> dict[str, Any]:
        event, sends = step.get("receives", {}), None
        if event.get("event_kind") == 3:
            self.dialogs.append(event["id"])
        elif event.get("event_kind") == 9:
            self.calls.append(event["id"])
            if event["target"] == "fyre.filePicker":
                self.pickers.append(event["id"])
        elif event.get("event_kind") == 1 and not event["is_copy_of_the_same_page"]:
            # What the engine has not cancelled belongs to a page that is only covered. Nobody can use a picker any more.
            open_pickers = [call for call in self.pickers if call in self.calls]
            sends = self.answer("call", self.calls, open_pickers[0]) if open_pickers else None
        elif event.get("event_kind") == 11:
            self.answer(event["kind"], {"dialog": self.dialogs, "call": self.calls}[event["kind"]], event["id"])
        elif "user_answers_the_dialog" in step:
            sends = self.answer("dialog", self.dialogs, self.dialogs[0])
        elif "work_finishes_for_call" in step:
            sends = self.answer("call", self.calls, step["work_finishes_for_call"])
        return {"dialog_shown": self.dialogs[0] if self.dialogs else None, "open_calls": self.calls, "sends": sends}


class Refreshes:
    """How long a spinner stays after the user has pulled a view down (4.2, VML 6.2): what the engine says, and what a client makes of it."""

    PATIENCE_MS = 1500

    def __init__(self, url: str, vml: str) -> None:
        # Everything in each list
        self.inside = {view.get("id"): {one.get("id") for one in view.iter()} for view in ElementTree.fromstring(vml).iter("List")}
        self.url, self.now, self.has_dialog = url, 0, False
        # The events that are not over, with the promises that still run
        self.open: list[dict[str, Any]] = []
        # When the spinner has begun, whether the list has changed since, and whether the client decides by itself
        self.spinners: dict[str, dict[str, Any]] = {}

    def client_gets(self, event: dict[str, Any]) -> dict[str, Any]:
        if event["event_kind"] == 1:
            for name in self.spinners:
                self.spinners[name]["has_changed"] |= event["changes"] in self.inside[name]
        if event["event_kind"] == 23 and event["id"] in self.spinners:
            self.spinners[event["id"]]["is_over"] = event["has_waited"]
            self.spinners[event["id"]]["decides"] = not event["has_waited"]
        return {"client_gets": event}

    def looks(self) -> list[str]:
        """The spinners that are still there"""
        for name, one in list(self.spinners.items()):
            if one["is_over"] or (one["decides"] and (one["has_changed"] or self.now - one["since"] >= self.PATIENCE_MS)):
                del self.spinners[name]
        return list(self.spinners)

    def ends(self, is_page_gone: bool = False) -> list[dict[str, Any]]:
        """No script is busy any more."""
        over = [one for one in self.open if is_page_gone or (not self.has_dialog and not one["promises"])]
        self.open = [one for one in self.open if one not in over]
        return [self.client_gets({"event_kind": 23, "id": one["id"], "has_waited": one["has_waited"]}) for one in over]

    def calls(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        match step["script"]:
            case "event.waitUntil":
                event = next((one for one in reversed(self.open) if one["id"] == step["id"]), None)
                assert (step["throws"] == "InvalidStateError") == (event is None)
                if event:
                    event["promises"].add(step["promise"])
                    event["has_waited"] = True
            case "promise.settled":
                for one in self.open:
                    one["promises"].discard(step["promise"])
            case "setAttribute":
                return [self.client_gets({"event_kind": 1, "changes": step["id"]})]
            case "confirm":
                self.has_dialog = True
                dialog = {"kind": 1, "origin": "https://app.example", "message": "Really?", "default_text": ""}
                return [self.client_gets({"event_kind": 3, **dialog})]
        return []

    def shows(self, url: str, entry: int, is_restored: bool) -> dict[str, Any]:
        event = {"event_kind": 2, "kind": 0, "url": url, "entry_index": entry, "presentation_hint": 0}
        return self.client_gets({**event, "is_restored": is_restored, "source": None})

    def run(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        self.now += step.get("time_passes_ms", 0)
        events = self.calls(step) if "script" in step else []
        match step.get("user") or step.get("app") or step.get("client"):
            case "pulls":
                events = [{"page_hears": "refresh", "id": step["id"]}]
                self.open.append({"id": step["id"], "promises": set(), "has_waited": False})
                self.spinners[step["id"]] = {"since": self.now, "has_changed": False, "decides": False, "is_over": False}
            case "answers":
                self.has_dialog = False
            case "opens":
                asks = {"server_gets": {"method": "GET", "url": step["url"]}}
                return [asks, self.shows(step["url"], 1, is_restored=False), *self.ends(is_page_gone=True)]
            case "goes_back":
                return [self.shows(self.url, 0, is_restored=True)]
            case "closes_the_window":
                self.open, self.spinners = [], {}
                return [self.client_gets({"event_kind": 16})]
        for call in step.get("calls", []):
            events += self.calls(call)
        return [*events, *self.ends()]


class PreparedElements:
    """For which modifiers a client has prepared each element (3.4 and 4.2)."""

    def __init__(self, names: list[str]) -> None:
        self.names = names
        self.client = ReferenceClient()
        self.prepared: dict[int, list[str]] = {}

    def needed(self, node: dict[str, Any]) -> list[str]:
        styles = StyleModel.split(node["attributes"].get("style", ""), ";") if node["styles"] is None else node["styles"]
        applied = {style.split("(")[0] for style in styles}
        return [name for bit, name in enumerate(self.names) if node["prepared_modifiers"] >> bit & 1 or name in applied]

    def run(self, step: dict[str, Any]) -> dict[str, Any]:
        commit = {"sequence": self.client.last_sequence + 1, "ops": step["ops"], "style_table": step["style_table"]}
        assert self.client.receive(commit) == "applied"
        before = self.prepared
        elements = {node_id: node for node_id, node in self.client.nodes.items() if node["kind"] == 1 and node["parent"]}
        self.prepared = {node_id: self.needed(node) for node_id, node in elements.items()}
        is_copy = step["ops"][0]["op"] == "reset_document"
        unchanged = [node_id for node_id, names in sorted(self.prepared.items()) if before.get(node_id) == names]
        return {
            "prepared_for": {str(node_id): names for node_id, names in sorted(self.prepared.items())},
            "must_keep_their_view": [] if is_copy else unchanged,
        }


class PointerReports:
    """Which elements a client reports to the engine when the pointer moves (4.2)."""

    def __init__(self, always: list[int]) -> None:
        self.always = always
        self.is_wanted = False
        self.under_pointer: set[int] = set()

    def run(self, step: dict[str, Any]) -> list[dict[str, Any]]:
        event = step.get("receives", {})
        if event.get("event_kind") == 1:
            self.is_wanted = False
        elif event.get("event_kind") == 12:
            self.is_wanted = event["is_wanted"]
        before = self.under_pointer
        self.under_pointer = set(step.get("pointer_is_over", before))
        return [
            {"node_id": node_id, "is_hovering": node_id in self.under_pointer}
            for node_id in sorted(before ^ self.under_pointer)
            if self.is_wanted or node_id in self.always
        ]


def has_only_file_records(answer: dict[str, Any]) -> bool:
    """A page gets file records and never learns where a file is (client-spec 8.2)."""

    def is_file_record(record: dict[str, Any]) -> bool:
        return (
            record.keys() == {"id", "name", "type", "size"}
            and all(isinstance(record[key], str) for key in ("id", "name", "type"))
            and isinstance(record["size"], int)
            and record["size"] >= 0
            and record["id"] != ""
            and not re.search(r"[/\\]|^file:", record["id"])
            and not re.search(r"[/\\]|^file:", record["name"])
            and re.fullmatch(r"([\w.+-]+/[\w.+-]+)?", record["type"]) is not None
        )

    return all(is_file_record(record) for record in answer["files"])


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------


class TestWireGoldenFixtures(unittest.TestCase):
    def assert_fields(self, decoded: Any, expected: Any, where: str) -> None:
        """Every decoded field has the value in the JSON file, which may hold extra notes."""
        if isinstance(decoded, dict):
            for key, value in decoded.items():
                self.assertIn(key, expected, where)
                self.assert_fields(value, expected[key], f"{where}.{key}")
        elif isinstance(decoded, list):
            self.assertEqual(len(decoded), len(expected), where)
            for index, value in enumerate(decoded):
                self.assert_fields(value, expected[index], f"{where}[{index}]")
        else:
            self.assertEqual(decoded, expected, where)

    def load(self, name: str) -> tuple[bytes, dict[str, Any]]:
        return (WIRE_DIR / f"{name}.bin").read_bytes(), load_json("wire", f"{name}.json")

    def test_every_valid_fixture_matches_its_json(self) -> None:
        for entry in load_json("wire", "manifest.json")["valid"]:
            with self.subTest(entry["name"]):
                raw, expected = self.load(entry["name"])
                self.assertEqual(hashlib.sha256(raw).hexdigest(), entry["sha256"])
                kind = entry["record_kind"]
                if entry["name"] == "deep_tree_2000":
                    continue  # Its JSON only describes the tree; see the test below
                if not kind.endswith("Bundle"):
                    self.assert_fields(decode_record(kind, raw), expected, entry["name"])
                    continue
                frames = split_bundle(raw)
                self.assertEqual(len(frames), len(expected["records"]))
                for frame, record in zip(frames, expected["records"]):
                    self.assertEqual(frame.hex(), record["hex"])
                    self.assert_fields(
                        decode_record(kind.removesuffix("Bundle"), frame), record, entry["name"]
                    )

    def test_every_record_has_a_fixture(self) -> None:
        valid = load_json("wire", "manifest.json")["valid"]
        kinds = {entry["record_kind"].removesuffix("Bundle") for entry in valid}
        self.assertEqual(kinds, set(RECORD_READERS))
        event_kinds = {entry["event_kind"] for entry in valid if "event_kind" in entry}
        self.assertEqual(event_kinds, set(range(1, 24)))

    def test_the_root_of_every_page_is_its_body(self) -> None:
        def roots(value: Any) -> list[str]:
            if isinstance(value, list):
                return [root for item in value for root in roots(item)]
            if not isinstance(value, dict):
                return []
            own = [value["root"]["tag_name"]] if value.get("op") == "reset_document" else []
            return own + roots(list(value.values()))

        for path in FIXTURES_DIR.rglob("*.json"):
            with self.subTest(path.name):
                self.assertLessEqual(set(roots(json.loads(path.read_text(encoding="utf-8")))), {"body"})
        self.assertEqual(roots(load_json("wire", "render_commit_basic.json")), ["body"])

    def test_bundles_hold_every_tag(self) -> None:
        for name, tags in (
            ("input_events_all_8_tags", 8),
            ("control_states_all_10_tags", 10),
            ("host_event_connection_state", 5),
            ("call_responses_all_3_tags", 3),
        ):
            with self.subTest(name):
                raw, _ = self.load(name)
                self.assertEqual([frame[0] for frame in split_bundle(raw)], list(range(tags)))

    def test_render_commit_basic(self) -> None:
        raw, _ = self.load("render_commit_basic")
        self.assertEqual(raw[:4], MAGIC_BYTES_LE)
        decoded = decode_record("RenderCommit", raw)
        self.assertIsNone(decoded["animation"])
        self.assertEqual(decoded["ops"][2]["acknowledged_edit_revision"], 42)
        self.assertEqual(decoded["ops"][3]["acknowledged_edit_revision"], 0)

    def test_render_commit_animation(self) -> None:
        raw, _ = self.load("render_commit_animation")
        self.assertEqual(decode_record("RenderCommit", raw)["animation"], ".bouncy")

    def test_render_commit_all_14_ops(self) -> None:
        raw, _ = self.load("render_commit_all_14_ops")
        decoded = decode_record("RenderCommit", raw)
        self.assertEqual({op["tag"] for op in decoded["ops"]}, set(range(14)))
        client = ReferenceClient()
        self.assertEqual(client.receive(decoded), "applied")

    def test_render_commit_lifecycle_templates(self) -> None:
        raw, _ = self.load("render_commit_lifecycle_templates")
        reset = decode_record("RenderCommit", raw)["ops"][0]
        self.assertEqual(reset["url"], "https://app.example/orders")
        self.assertEqual(reset["title"], "Orders")
        self.assertTrue(reset["clears_saved_templates"])
        self.assertFalse(reset["is_from_cache"])
        raw, _ = self.load("render_commit_basic")
        self.assertTrue(decode_record("RenderCommit", raw)["ops"][0]["is_from_cache"])
        self.assertEqual([t["kind"] for t in reset["templates"]], [0, 1, 2, 3])
        self.assertEqual({t["presentation"] for t in reset["templates"]}, {0, 1, 2})
        for template in reset["templates"]:
            pending = [template["root"]]
            while pending:
                node = pending.pop()
                self.assertTrue(node["kind"] == 2 or node["resolved_style_statements"] is not None)
                pending += node["children"]

    def test_render_commit_u64_max(self) -> None:
        raw, expected = self.load("render_commit_u64_max")
        decoded = decode_record("RenderCommit", raw)
        self.assertEqual(decoded["tab_id"], U64_MAX)
        self.assertEqual(decoded["sequence"], U64_MAX)
        self.assertEqual(decoded["timestamp_ns"], U64_MAX)
        self.assertEqual(decoded["ops"][0]["root"]["children"][0]["id"], U64_MAX)
        self.assertEqual(decoded["ops"][1]["node_id"], U64_MAX)
        self.assertEqual(decoded["ops"][1]["acknowledged_edit_revision"], U64_MAX)
        self.assertEqual(str(decoded["sequence"]), expected["sequence_str"])

    def test_manifest_names_the_value(self) -> None:
        raw, _ = self.load("dialect_manifest_basic")
        elements = {spec["tag_name"]: spec for spec in decode_record("DialectManifest", raw)["elements"]}
        for spec in elements.values():
            is_control = spec["form_role"] == 2
            names_its_value = not is_control and spec["control_state_schema"] != 0
            self.assertEqual(names_its_value, len(spec["value_attributes"]) > 0, spec["tag_name"])
            if not is_control:
                self.assertEqual(spec["value_alias"], "", spec["tag_name"])
                self.assertFalse(spec["sends_each_member"], spec["tag_name"])
        self.assertEqual([name for name, spec in elements.items() if spec["control_state_schema"] == 8], ["PhotosPicker"])
        aliases = {name: spec["value_alias"] for name, spec in elements.items() if spec["value_alias"]}
        self.assertEqual(
            aliases,
            {
                "TextField": "text", "SecureField": "text", "TextEditor": "text", "Toggle": "isOn", "DatePicker": "selection",
                "ColorPicker": "selection", "List": "selection",
            },
        )  # fmt: skip
        self.assertEqual([name for name, spec in elements.items() if spec["sends_each_member"]], ["PriceRange"])
        ranges = {
            name: (spec["min_attributes"], spec["max_attributes"], spec["step_attributes"])
            for name, spec in elements.items()
            if spec["control_state_schema"] == 4
        }
        self.assertEqual(
            ranges,
            {
                "Slider": (["min", "Minimum"], ["max", "Maximum"], ["step"]),
                "RatingControl": ([], ["MaxRating"], []),
            },
        )
        self.assertEqual([name for name, spec in elements.items() if spec["value_is_secret"]], ["SecureField"])
        self.assertEqual([name for name, spec in elements.items() if spec["presence_attributes"]], [])
        defaults = {name: spec["default_value"] for name, spec in elements.items() if spec["default_value"] is not None}
        self.assertEqual(defaults, {"Section": "true", "DatePicker": "now", "ColorPicker": "#000000"})
        ends = {name: (spec["default_min"], spec["default_max"]) for name, spec in elements.items() if spec["default_min"] is not None}
        self.assertEqual(ends, {"Slider": ("0", "1")})

    def test_manifest_names_the_states(self) -> None:
        raw, _ = self.load("dialect_manifest_basic")
        elements = {spec["tag_name"]: spec for spec in decode_record("DialectManifest", raw)["elements"]}
        states = [item for spec in elements.values() for item in spec["state_attributes"]]
        self.assertEqual({item["state"] for item in states}, set(range(12)))
        # An empty name: the element is always like that.
        always = [name for name, spec in elements.items() if any(item["name"] == "" for item in spec["state_attributes"])]
        self.assertEqual(always, ["TextEditor"])
        self.assertEqual({item["value"] is None for item in states}, {True, False})
        selection = [(spec["selection_start_attribute"], spec["selection_end_attribute"]) for spec in elements.values()]
        self.assertEqual({names for names in selection if any(names)}, {("selectionStart", "selectionEnd")})

    def test_manifest_names_the_links(self) -> None:
        raw, _ = self.load("dialect_manifest_basic")
        elements = decode_record("DialectManifest", raw)["elements"]
        links = {spec["tag_name"]: (spec["link_attributes"], spec["link_opens"]) for spec in elements if spec["link_attributes"]}
        self.assertEqual(links, {"Link": (["destination"], 2), "NavigationLink": (["destination"], 1)})

    def test_navigation_event_names_the_link(self) -> None:
        sources = [decode_record("NavigationEvent", self.load(name)[0]) for name in ("host_event_navigation", "host_event_navigation_restored")]
        self.assertEqual([(event["presentation_hint"], event["source_node_id"]) for event in sources], [(1, 12), (0, None)])

    def test_manifest_names_the_modifiers_to_prepare_for(self) -> None:
        raw, _ = self.load("dialect_manifest_basic")
        manifest = decode_record("DialectManifest", raw)
        self.assertEqual(manifest["prepared_modifiers"], ["scaleEffect", "rotationEffect"])
        self.assertLessEqual(set(manifest["prepared_modifiers"]), set(manifest["modifiers"]))

    def test_manifest_says_what_belongs_to_a_form(self) -> None:
        raw, _ = self.load("dialect_manifest_basic")
        manifest = decode_record("DialectManifest", raw)
        roles: dict[int, list[str]] = {}
        for spec in manifest["elements"]:
            roles.setdefault(spec["form_role"], []).append(spec["tag_name"])
        self.assertEqual(roles[1], ["WebForm"])
        controls = ["TextField", "SecureField", "Slider", "Toggle", "PriceRange", "TextEditor", "DatePicker", "ColorPicker", "List", "PhotosPicker"]
        self.assertEqual(roles[2], controls)
        needed = {spec["tag_name"]: spec["form_role_attributes"] for spec in manifest["elements"] if spec["form_role_attributes"]}
        self.assertEqual(needed, {"List": ["value", "selection"]})
        self.assertEqual(roles[3], ["Button"])
        self.assertEqual(manifest["file_modifiers"], ["fileImporter", "photosPicker"])
        self.assertEqual([text["key"] for text in manifest["validation_messages"]], ["valueMissing", "tooShort"])

    def test_events_of_a_form(self) -> None:
        raw, _ = self.load("host_event_dialog_send_again")
        question = decode_record("DialogRequest", raw)
        self.assertEqual((question["kind"], question["message"], question["default_text"]), (4, "", ""))
        raw, _ = self.load("host_event_invalid_controls")
        counts = [len(decode_record("InvalidControls", frame)["controls"]) for frame in split_bundle(raw)]
        self.assertEqual(counts, [2, 0])
        raw, _ = self.load("host_event_dismiss")
        values = [decode_record("Dismiss", frame)["return_value"] for frame in split_bundle(raw)]
        self.assertEqual(values, ["delete", "", None])

    def test_input_events_text_editing(self) -> None:
        raw, _ = self.load("input_events_text_editing")
        events = [decode_record("InputEvent", frame) for frame in split_bundle(raw)]
        edits = [ev for ev in events if ev["kind"] == "edit_control"]
        self.assertEqual({ev["is_final"] for ev in edits}, {False, True})
        revisions = [ev["edit_revision"] for ev in edits]
        self.assertEqual(revisions, sorted(set(revisions)))
        self.assertEqual({ev["phase"] for ev in events if ev["kind"] == "ime"}, {0, 1, 2, 3})
        custom_events = [ev for ev in events if ev["kind"] == "custom_event"]
        self.assertEqual({ev["is_from_user"] for ev in custom_events}, {False, True})

    def test_font_face_binary_non_utf8(self) -> None:
        raw, _ = self.load("font_face_binary")
        font_bytes = bytes.fromhex(decode_record("FontFacePayload", raw)["font_bytes_hex"])
        with self.assertRaises(UnicodeDecodeError):
            font_bytes.decode("utf-8", errors="strict")

    def test_font_face_without_address(self) -> None:
        raw, _ = self.load("font_face_without_address")
        face = decode_record("FontFacePayload", raw)
        self.assertGreater(face["node_id"], 0)
        self.assertEqual((face["src_url"], face["font_bytes_hex"]), (None, None))

    def test_css_env_physical(self) -> None:
        raw, expected = self.load("css_env_physical")
        self.assertEqual(len(raw), 40)
        self.assertEqual(list(decode_record("CSSEnv", raw)), expected["field_order"])

    def test_deep_tree_2000_iterative_no_recursion(self) -> None:
        raw, expected = self.load("deep_tree_2000")
        # Lower Python recursion limit below 2,000 to prove decode is strictly iterative.
        prev_limit = sys.getrecursionlimit()
        sys.setrecursionlimit(250)
        try:
            decoded = decode_record("RenderCommit", raw)
        finally:
            sys.setrecursionlimit(prev_limit)

        cur = decoded["ops"][0]["root"]
        self.assertEqual(cur["id"], expected["root_id"])
        self.assertEqual(cur["tag_name"], expected["root_tag"])
        steps = 0
        while cur["children"]:
            cur = cur["children"][0]
            steps += 1
        self.assertEqual(steps, 2000)
        self.assertEqual(cur["id"], 2001)
        self.assertEqual(cur["text_value"], "deep-leaf-2000")


class TestWireNegativeFixtures(unittest.TestCase):
    EXPECTED = {
        "invalid_magic": "InvalidMagic",
        "invalid_magic_v1": "InvalidMagic",
        "invalid_input_tag_8_attribute_mutation": "InvalidTag",
        "invalid_open_url_target": "InvalidTag",
        "invalid_request_cancelled_kind": "InvalidTag",
        "invalid_file_state": "InvalidTag",
        "invalid_abort_reason": "InvalidTag",
        "invalid_resource_kind": "InvalidTag",
        "invalid_resource_part": "InvalidTag",
        "invalid_resource_failure": "InvalidTag",
        "invalid_element_state": "InvalidTag",
        "invalid_form_role": "InvalidTag",
        "invalid_control_state_schema": "InvalidTag",
        "invalid_link_opens": "InvalidTag",
        "invalid_call_response_tag_3": "InvalidTag",
        "invalid_utf8_in_string": "InvalidUtf8",
        "oom_prealloc_bomb_str_list": "LimitExceeded",
        "oom_prealloc_bomb_ops": "LimitExceeded",
        "oom_prealloc_bomb_children": "LimitExceeded",
        "oom_prealloc_bomb_templates": "LimitExceeded",
        "trailing_bytes": "TrailingBytes",
        "truncated_frame": "UnexpectedEof",
        "truncated_call": "UnexpectedEof",
    }

    def test_every_invalid_fixture_is_refused(self) -> None:
        entries = {entry["name"]: entry for entry in load_json("wire", "manifest.json")["invalid"]}
        self.assertEqual(set(entries), set(self.EXPECTED))
        for name, reason in self.EXPECTED.items():
            with self.subTest(name):
                raw = (WIRE_DIR / f"{name}.bin").read_bytes()
                with self.assertRaises(IndependentWireError) as ctx:
                    decode_record(entries[name]["record_kind"], raw)
                self.assertEqual(ctx.exception.reason, reason)
                self.assertIn(reason, entries[name]["expected_errors"])

    def test_only_the_named_fault_is_wrong(self) -> None:
        """With the fault repaired, the fixture decodes, so a client cannot refuse it for another reason."""
        v1 = (WIRE_DIR / "invalid_magic_v1.bin").read_bytes()
        self.assertEqual(v1[:4], b"\x01\x52\x59\x46")
        decode_record("RenderCommit", MAGIC_BYTES_LE + v1[4:])

        target = bytearray((WIRE_DIR / "invalid_open_url_target.bin").read_bytes())
        self.assertEqual(target[-7], 2)
        target[-7] = 1
        decode_record("OpenURL", bytes(target))

        cancelled = bytearray((WIRE_DIR / "invalid_request_cancelled_kind.bin").read_bytes())
        self.assertEqual(cancelled[8], 2)
        cancelled[8] = 1
        decode_record("RequestCancelled", bytes(cancelled))

        progress = bytearray((WIRE_DIR / "invalid_file_state.bin").read_bytes())
        self.assertEqual(progress[-1], 4)
        progress[-1] = 3
        decode_record("FileProgress", bytes(progress))

        aborted = bytearray((WIRE_DIR / "invalid_abort_reason.bin").read_bytes())
        self.assertEqual(aborted[-1], 6)
        aborted[-1] = 5
        decode_record("NavigationAborted", bytes(aborted))

        for name, kind, place, wrong, valid in (
            ("invalid_resource_kind", "ResourceRequest", 16, 5, 4),
            ("invalid_resource_part", "ResourceEvent", 16, 4, 2),
            ("invalid_resource_failure", "ResourceEvent", 17, 4, 3),
        ):
            raw = bytearray((WIRE_DIR / f"{name}.bin").read_bytes())
            self.assertEqual(raw[place], wrong)
            raw[place] = valid
            decode_record(kind, bytes(raw))

        whole = (WIRE_DIR / "host_event_call.bin").read_bytes()
        cut = (WIRE_DIR / "truncated_call.bin").read_bytes()
        self.assertEqual(whole[: len(cut)], cut)


class TestStoreScenarios(unittest.TestCase):
    def setUp(self) -> None:
        self.scenarios = {s["id"]: s for s in load_json("store", "sequence_and_atomicity.json")["scenarios"]}

    def test_scenarios_follow_the_rules(self) -> None:
        for name, scenario in self.scenarios.items():
            with self.subTest(name):
                client = ReferenceClient()
                for step in scenario["steps"]:
                    expected = step["expected"]
                    if "commit" in step:
                        self.assertEqual(step["commit"]["sequence_str"], str(step["commit"]["sequence"]))
                        self.assertEqual(client.receive(step["commit"]), expected["result"])
                    elif "undecodable_commit" in step:
                        with self.assertRaises(IndependentWireError):
                            decode_record("RenderCommit", (WIRE_DIR / step["undecodable_commit"]).read_bytes())
                        self.assertEqual(client.refuse(), expected["result"])
                    else:
                        client.wait(step["wait_ms"])
                    self.assertEqual(client.last_sequence, expected["last_applied_sequence"])
                    self.assertEqual(str(client.last_sequence), expected["last_applied_sequence_str"])
                    self.assertEqual(client.resync_requests, expected["resync_requests"])
                    self.assertEqual(client.visible_nodes(), expected["nodes"])

    def test_every_operation_that_names_a_node_is_covered(self) -> None:
        for op in (
            "remove_node",
            "set_attribute",
            "remove_attribute",
            "set_text",
            "set_control_state",
            "set_focus",
            "set_interaction_states",
            "scroll_to",
            "scroll_into_view",
            "set_resolved_styles",
            "set_interned_styles",
            "set_prepared_modifiers",
        ):
            self.assertIn(f"unknown_node_in_{op}", self.scenarios)

    def test_repair_and_all_or_nothing_are_covered(self) -> None:
        self.assertLessEqual(
            {
                "first_copy_may_have_any_number",
                "first_commit_must_be_a_copy",
                "copy_with_a_newer_number_is_accepted",
                "copy_with_an_old_number_is_ignored",
                "repeated_number_is_ignored",
                "one_gap_leads_to_one_request",
                "copy_after_a_gap_only_needs_a_newer_number",
                "copy_must_start_with_reset_document",
                "asks_again_after_5_seconds",
                "undecodable_commit_leads_to_one_request",
                "zero_after_u64_max_is_refused",
                "unknown_parent",
                "unknown_previous_sibling",
                "previous_sibling_of_another_parent",
                "parent_that_cannot_have_children",
                "index_outside_of_the_style_table",
                "node_removed_earlier_in_the_commit",
                "whole_commit_is_applied_in_order",
            },
            set(self.scenarios),
        )


class TestTyping(unittest.TestCase):
    def test_scenarios_follow_the_rules(self) -> None:
        scenarios = {s["id"]: s for s in load_json("store", "sequence_and_atomicity.json")["typing_scenarios"]}
        for name, scenario in scenarios.items():
            with self.subTest(name):
                model = TextControlModel(scenario.get("client") == "sends_unfinished_words")
                for step in scenario["steps"]:
                    self.assertEqual(model.run(step), step["expected"])
        self.assertLessEqual(
            {
                "correction_that_equals_an_older_text",
                "full_copy_does_not_replace_unanswered_text",
                "attribute_alone_changes_nothing",
                "lost_answer_comes_with_the_full_copy",
                "full_copy_without_the_lost_answer",
                "full_copy_with_an_older_answer",
                "number_of_an_element_that_comes_back",
            },
            set(scenarios),
        )
        for name, scenario in scenarios.items():
            composes = any("ime" in step for step in scenario["steps"])
            self.assertEqual("client" in scenario, composes, name)
        clients = {scenario["client"] for scenario in scenarios.values() if "client" in scenario}
        self.assertEqual(clients, {"sends_unfinished_words", "waits_for_the_word"})

    def test_the_older_case_follows_the_rules(self) -> None:
        cases = {c["id"]: c for c in load_json("store", "sequence_and_atomicity.json")["cases"]}
        case = cases["unidirectional_no_local_attr_mutation"]
        model = TextControlModel()
        for local in case["local_edits"]:
            self.assertEqual(model.edit(local["text"]), local["edit_revision"])
            self.assertEqual(model.selection, local["selection_utf16"])
        for step in case["reconciliation_steps"]:
            model.receive(step["incoming_op"])
            self.assertEqual(model.text, step["expected_displayed_text"])
            self.assertEqual(model.selection, step["expected_selection_utf16"])


class TestStyleEventNames(unittest.TestCase):
    NAMES = """click dblclick auxclick contextmenu input beforeinput textInput change submit reset invalid formdata focus
        blur focusin focusout DOMActivate DOMFocusIn DOMFocusOut select selectionchange copy cut paste drop scroll scrollend
        wheel gotpointercapture lostpointercapture load error abort toggle close cancel dismiss refresh success failure
        DOMContentLoaded readystatechange pageshow pagehide pagereveal pageswap visibilitychange beforeunload unload popstate
        hashchange message messageerror storage online offline resize languagechange beforeprint afterprint
        unhandledrejection rejectionhandled""".split()
    PREFIXES = "key mouse pointer touch drag composition".split()

    def setUp(self) -> None:
        self.doc = load_json("events", "style_event_names.json")

    def test_lists_match_the_spec(self) -> None:
        self.assertEqual(self.doc["refused_names"], self.NAMES)
        self.assertEqual(self.doc["refused_prefixes"], self.PREFIXES)

    def is_refused(self, name: str) -> bool:
        lower = name.encode().lower()  # bytes.lower() only changes ASCII letters
        names = {name.lower().encode() for name in self.NAMES}
        return lower in names or lower.startswith(tuple(prefix.encode() for prefix in self.PREFIXES))

    def test_cases_follow_the_rule(self) -> None:
        for case in self.doc["cases"]:
            with self.subTest(case["name"]):
                self.assertEqual(self.is_refused(case["name"]), case["refused"])

    def test_modifiers_follow_the_rule(self) -> None:
        for case in self.doc["modifier_cases"]:
            with self.subTest(case["style"]):
                name = re.search(r"(?:action|perform): (\w+)", case["style"])
                # Without a name, only `refreshable()` sends something: the event `refresh`, as a user would.
                refused = self.is_refused(name[1]) if name else case["style"] != "refreshable()"
                self.assertEqual(refused, case["refused"])
        self.assertEqual({case["refused"] for case in self.doc["modifier_cases"]}, {True, False})

    def test_every_name_is_covered(self) -> None:
        refused = [case["name"] for case in self.doc["cases"] if case["refused"]]
        self.assertLessEqual(set(self.NAMES), set(refused))
        # Also a name with capital letters in small ones, and the other way round
        self.assertLessEqual({"domcontentloaded", "textinput", "BeforeUnload"}, set(refused))
        for prefix in self.PREFIXES:
            self.assertTrue(any(name.startswith(prefix) for name in refused), prefix)
            self.assertTrue(any(name.startswith(prefix.upper()) for name in refused), prefix)
        self.assertTrue(any(not case["refused"] for case in self.doc["cases"]))


class TestPointer(unittest.TestCase):
    def test_scenarios_follow_the_rules(self) -> None:
        received, elements = set(), set()
        for scenario in load_json("events", "hover.json")["scenarios"]:
            with self.subTest(scenario["id"]):
                always = scenario["always_reports"]
                reports = PointerReports(always)
                for step in scenario["steps"]:
                    self.assertEqual(reports.run(step), step["expected_hover_events"])
                    event = step.get("receives", {})
                    received.add((event.get("event_kind"), event.get("is_wanted", event.get("is_copy_of_the_same_page"))))
                    elements.update((reports.is_wanted, node_id in always) for node_id in step.get("pointer_is_over", []))
        self.assertLessEqual(set(itertools.product((1, 12), (True, False))), received)
        self.assertEqual(elements, set(itertools.product((True, False), repeat=2)))


class TestFonts(unittest.TestCase):
    def test_scenarios_follow_the_rules(self) -> None:
        for scenario in load_json("events", "fonts.json")["scenarios"]:
            with self.subTest(scenario["id"]):
                client, fonts, sequence = ReferenceClient(), PageFonts(), 0
                for step in scenario["steps"]:
                    for event in step["receives"]:
                        if event["event_kind"] == 1:
                            sequence += 1
                            self.assertEqual(client.receive({"sequence": sequence, "ops": event["ops"]}), "applied")
                    self.assertEqual(fonts.run(step), step["expected"])

    def test_every_answer_is_covered(self) -> None:
        scenarios = load_json("events", "fonts.json")["scenarios"]
        steps = [step for scenario in scenarios for step in scenario["steps"]]
        events = [event for step in steps for event in step["receives"] if event["event_kind"] == 7]
        self.assertEqual({event["node_id"] for event in events}, {0})
        self.assertLessEqual({(True, True), (True, False), (False, True)}, {(bool(e["family"]), bool(e["src_url"])) for e in events})
        self.assertEqual([sent for step in steps for sent in step["expected"]["sends"]], [])
        self.assertEqual({bool(step["expected"]["loads"]) for step in steps}, {True, False})
        arrivals = {item["is_font"] for step in steps for item in step["arrives"]}
        self.assertEqual(arrivals, {True, False})
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(scenarios)} for the `@font-face` fonts of a page", readme)

    def test_malformed_font_events_are_ignored(self) -> None:
        scenarios = {scenario["id"]: scenario for scenario in load_json("events", "fonts.json")["scenarios"]}

        class LoadsNamelessFont(PageFonts):
            def receive(self, event: dict[str, Any]) -> list[str]:
                if not event["family"] and event["src_url"]:
                    font = {name: event[name] for name in ("family", "weight", "style", "display", "src_url")}
                    owner = (0, *font.values())
                    self.fonts[owner] = font
                    self.results.pop(owner, None)
                    return [font["src_url"]]
                return super().receive(event)

        class ClearsFontsWithoutAddress(PageFonts):
            def receive(self, event: dict[str, Any]) -> list[str]:
                if event["src_url"] is None:
                    self.fonts.clear()
                    self.results.clear()
                    return []
                return super().receive(event)

        class ClearsFamilyWithoutAddress(PageFonts):
            def receive(self, event: dict[str, Any]) -> list[str]:
                if event["src_url"] is None:
                    self.fonts = {owner: font for owner, font in self.fonts.items() if font["family"] != event["family"]}
                    return []
                return super().receive(event)

        class DropsPendingFontsWithoutAddress(PageFonts):
            def receive(self, event: dict[str, Any]) -> list[str]:
                if event["src_url"] is None:
                    self.fonts = {owner: font for owner, font in self.fonts.items() if owner in self.results}
                    return []
                return super().receive(event)

        class ClearsLoadedFontsWithoutAddress(PageFonts):
            def receive(self, event: dict[str, Any]) -> list[str]:
                if event["src_url"] is None:
                    self.fonts = {owner: font for owner, font in self.fonts.items() if owner not in self.results}
                    return []
                return super().receive(event)

        nameless = LoadsNamelessFont()
        no_name_steps = scenarios["no_name"]["steps"]
        self.assertTrue(all(step["expected"]["loads"] == [] for step in no_name_steps))
        self.assertTrue(any(nameless.run(step)["loads"] != step["expected"]["loads"] for step in no_name_steps))

        for broken in (
            ClearsFontsWithoutAddress,
            ClearsFamilyWithoutAddress,
            DropsPendingFontsWithoutAddress,
            ClearsLoadedFontsWithoutAddress,
        ):
            model = broken()
            self.assertTrue(any(model.run(step)["fonts"] != step["expected"]["fonts"] for step in scenarios["no_address"]["steps"]))


class TestRefreshes(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("events", "refresh.json")

    def test_scenarios_follow_the_rules(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = Refreshes(self.doc["url"], self.doc["vml"])
                for number, step in enumerate(scenario["steps"], 1):
                    self.assertEqual(model.run(step), step["expected"], f"step {number}")
                    self.assertEqual(model.looks(), step["spins"], f"step {number}")

    def test_every_pull_has_one_end(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                events = [entry["client_gets"] for step in scenario["steps"] for entry in step["expected"] if "client_gets" in entry]
                ends = [event["id"] for event in events if event["event_kind"] == 23]
                is_closed = events[-1]["event_kind"] == 16
                self.assertEqual(ends, [] if is_closed else [step["id"] for step in scenario["steps"] if step.get("user") == "pulls"])
                self.assertEqual(scenario["steps"][-1]["spins"], [])

    def test_the_readme_has_the_right_number(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['scenarios'])} for the end of a pull", readme)


class TestMarkup(unittest.TestCase):
    def test_booleans(self) -> None:
        doc = load_json("vml", "boolean_attributes.json")
        for case in doc["cases"]:
            with self.subTest(f"{case['attribute']}={case['value']!r}"):
                self.assertEqual(read_boolean(case), (case["expected"], case["diagnostic"]))
        for kind in ("presence", "explicit"):
            values = {case["value"] for case in doc["cases"] if case["kind"] == kind}
            self.assertLessEqual({None, "", "true", "1", "false", "0", "yes", "TRUE"}, values)
        explicit = [case for case in doc["cases"] if case["kind"] == "explicit"]
        self.assertEqual({case["default"] for case in explicit if case["diagnostic"]}, {True, False})
        aria = {case["attribute"] for case in doc["cases"] if case["attribute"].startswith("aria-")}
        self.assertEqual(aria, {"aria-hidden", "aria-disabled", "aria-selected", "aria-expanded"})

    def test_control_values(self) -> None:
        doc = load_json("vml", "control_values.json")
        kinds, changes = set(), set()
        for case in doc["cases"]:
            with self.subTest(case["vml"]):
                model = ControlModel(doc["elements"], doc["profile"]["tz"], doc["now"])
                self.assertEqual(model.run({"loads": case["vml"]}), case["expected"])
                value = model.attribute("value_attributes")
                kinds.add((model.kind, value is not None, bool(case["expected"]["warnings"])))
        for scenario in doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = ControlModel(doc["elements"], doc["profile"]["tz"], doc["now"])
                for step in scenario["steps"]:
                    self.assertEqual(model.run(step), step["expected"])
                    changes.add(next(iter(step)))
        # Each kind of value: missing, as it should be, and wrong. Every text and every selection can be read.
        value_kinds = [kind for kind in ControlModel.KINDS[1:] if kind != "files"]  # Files are in no attribute.
        every = set(itertools.product(value_kinds, (False,), (False,)))
        every |= set(itertools.product(value_kinds, (True,), (False, True)))
        self.assertEqual(kinds, every - {("text", True, True), ("selection", True, True)})
        every_change = {
            "loads", "reloads", "comes_back_later", "page_sets", "page_removes", "user_changes", "client_keeps", "script_changes", "asks_for_a_copy",
        }  # fmt: skip
        self.assertEqual(changes, every_change)
        warnings = [warning for case in doc["cases"] for warning in case["expected"]["warnings"]]
        self.assertEqual({bool(warning["hides"]) for warning in warnings}, {True, False})
        # Each form control has `value`, and it names its other word for it or none. Nothing else names one.
        for spec in doc["elements"]:
            self.assertFalse(is_refused_element(spec), spec["tag_name"])
        for case in doc["refused"]:
            with self.subTest(case["id"]):
                self.assertTrue(is_refused_element(case["element"]))

    def test_raw_text(self) -> None:
        for case in load_json("vml", "raw_text.json")["cases"]:
            with self.subTest(case["id"]):
                start, end = "<vml><head>", "</head><body><Text>After</Text></body></vml>"
                self.assertTrue(case["vml"].startswith(start) and case["vml"].endswith(end))
                head = read_head(case["vml"][len(start) : -len(end)])
                expected = case["expected"]
                self.assertEqual(head, expected.get("head"))
                self.assertEqual("error" in expected, head is None)


    def test_attributes(self) -> None:
        cases = load_json("vml", "attributes.json")["cases"]
        for case in cases:
            with self.subTest(case["id"]):
                expected = case["expected"]
                if "error" in expected:
                    self.assertRaises(ElementTree.ParseError, read_vml, case["vml"])
                    continue
                found = [{"tag_name": element.tag, "attributes": element.attrib} for element in read_vml(case["vml"]).iter()]
                self.assertEqual(found, expected["elements"])
        # Without a value and with one, once and twice, in a page and in a part of one
        self.assertEqual({"error" in case["expected"] for case in cases}, {False, True})
        self.assertEqual({case["vml"].startswith("<!doctype") for case in cases}, {False, True})

    def test_documents(self) -> None:
        doc = load_json("vml", "documents.json")
        for case in doc["documents"]:
            with self.subTest(case["id"]):
                body, not_shown = read_document(case["vml"])
                self.assertEqual({"body": body, "not_shown": not_shown}, case["expected"])
        for case in doc["parts"]:
            with self.subTest(case["id"]):
                expected = case["expected"]
                self.assertEqual(read_part(case["part"]), expected.get("elements"))
        # With such text and without, in <vml> and in <head>, and parts that are taken and refused
        said = [case["expected"]["not_shown"] for case in doc["documents"]]
        self.assertEqual({found and found["in"] for found in said}, {None, "vml", "head"})
        self.assertEqual({"error" in case["expected"] for case in doc["parts"]}, {False, True})

    def test_page_body(self) -> None:
        for case in load_json("vml", "page_body.json")["cases"]:
            with self.subTest(case["id"]):
                client = ReferenceClient()
                reset = {"op": "reset_document", "root": case["root"]}
                self.assertEqual(client.receive({"sequence": 1, "ops": [reset]}), "applied")
                self.assertEqual(client.receive({"sequence": 2, "ops": case["ops"]}), "applied")
                self.assertEqual(client.nodes[case["root"]["id"]]["tag_name"], "body")
                styles = client.nodes[case["root"]["id"]]["styles"] or []
                expected = {"shown": client.shown(), "styles_of_the_page": styles, "diagnostics": []}
                self.assertEqual(expected, case["expected"])


class TestForms(unittest.TestCase):
    """Real browsers say whether the results are right (scripts/compare-with-browsers.py). This checks the cases."""

    GROUPS = ("data", "requests", "events", "checks", "files", "answers", "scripts")
    SOMETIMES = ("profile", "headers", "event_names", "can_begin", "while_it_loads", "opens", "needs")
    MISTAKES = {
        "customError", "badInput", "valueMissing", "typeMismatch", "patternMismatch", "tooLong", "tooShort",
        "rangeUnderflow", "rangeOverflow", "stepMismatch",
    }  # fmt: skip
    # What a step of the user says, and what one of a script says apart from its `id`
    USER = {"edits": {"id", "control_state"}, "presses": {"id"}, "presses_return": {"id"}, "chooses_files": {"id", "files"}, "comes_back": set(), "comes_back_later": set()}
    SCRIPTS = {
        "submit": set(), "requestSubmit": {"submitter"}, "reset": set(), "click": set(), "remove": set(),
        "checkValidity": {"returns"}, "reportValidity": {"returns"}, "setCustomValidity": {"value"}, "setValue": {"value"},
        "value": {"returns"}, "validity": {"returns"}, "willValidate": {"returns"}, "validationMessage": {"returns"},
        "setAttribute": {"name", "value"}, "removeAttribute": {"name"}, "dispatchEvent": {"value", "interface"},
        "preventDefault": set(), "append": {"name", "value"}, "set": {"name", "value"}, "delete": {"name"},
        "matches": {"value", "returns"}, "appendChild": {"child"},
        "location.assign": {"url"}, "location.replace": {"url"}, "location.reload": set(), "history.pushState": {"url"},
        "history.back": set(), "history.forward": set(), "history.go": {"by"},
    }  # fmt: skip

    def setUp(self) -> None:
        self.documents = {group: load_json("forms", f"{group}.json") for group in self.GROUPS}
        self.groups = {group: document["cases"] for group, document in self.documents.items()}
        self.all_cases = [case for cases in self.groups.values() for case in cases]
        self.cases = [case for case in self.all_cases if case not in self.groups["scripts"]]

    def check_script(self, script: dict[str, Any], *more: str) -> None:
        name = script["script"]
        fields = set(script) - {"script", "throws", *more}
        optional = {"requestSubmit": {"submitter"}, "dispatchEvent": {"interface"}}.get(name, set())
        self.assertLessEqual(self.SCRIPTS[name] - optional, fields)
        event_only = {"preventDefault", "append", "set", "delete"}
        self.assertEqual(fields - self.SCRIPTS[name], set() if name in event_only or "." in name else {"id"})
        self.assertTrue("event" in script or name not in event_only, "only a listener has an event")

    def test_every_case_is_complete(self) -> None:
        names = [case["name"] for case in self.all_cases]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual([case["profile"] for case in self.cases if "profile" in case], [{"input": "focus"}] * 2)
        for case in self.cases:
            with self.subTest(case["name"]):
                results = ["request", "invalid_controls", "told", "dismiss"]
                if case in self.groups["answers"]:
                    results = ["answers", "requests", "history", "shows"]
                self.assertEqual(
                    [field for field in case if field not in self.SOMETIMES],
                    ["name", "standard", "description", "note", "url", "vml", "html", "listeners", "steps", "events"]
                    + [*results, "differs_in"],
                )
                self.assertRegex(case["name"], r"^[a-z0-9_]+$")
                self.assertRegex(case["standard"], r"^4\.(10\.\d+(\.\d+)*|16\.3)$")
                for text in (case["description"], case["note"], *case["differs_in"].values()):
                    self.assertTrue(text is None or re.search(r"[.?!`]$", text), text)
                self.assertTrue(case["description"])
                self.assertTrue(case["url"].startswith("https://app.example/"))
                # Without a page for a browser, a sentence says why the result is right.
                self.assertTrue(case["html"] or case["note"])
                self.assertLessEqual(set(case["differs_in"]), {"Chrome", "Firefox", "WebKit"} if case["html"] else set())

                # A page can do something by itself when it hears `load`.
                self.assertTrue(case["steps"] or [listener["event"] for listener in case["listeners"]] == ["load"])
                for step in case["steps"]:
                    if "view" in step:
                        self.assertEqual((step["view"], set(step)), ("set_validity", {"view", "id", "message"}))
                    elif "user" in step:
                        self.assertEqual(set(step) - {"is_final", "success"}, {"user"} | self.USER[step["user"]])
                    else:
                        self.check_script(step)
                for listener in case["listeners"]:
                    self.check_script(listener, "on", "event")

    def test_every_script_is_complete(self) -> None:
        for case in self.groups["scripts"]:
            with self.subTest(case["name"]):
                fields = ["name", "standard", "description", "note", "url", "vml", "html", "needs", "script", "returns", "differs_in"]
                self.assertEqual((list(case), case["needs"]), (fields, ["scripts"]))
                self.assertRegex(case["standard"], r"^\d+(\.\d+)+$")
                self.assertRegex(case["description"], r"[.!]$")
                self.assertRegex(case["script"], r"(?m)^return ")
                # The page is VML, so no script may count on an element of HTML.
                self.assertNotRegex(case["script"], r"HTMLFormElement|HTMLInputElement|innerHTML|tagName")
                ids = {element.get("id") for element in read_vml(f"<body>{case['vml']}</body>").iter()}
                self.assertLessEqual(set(re.findall(r'getElementById\("(\w+)"\)', case["script"])), ids)

    def test_the_results_fit_together(self) -> None:
        for case in self.cases:
            with self.subTest(case["name"]):
                names = case.get("event_names", ["click", "submit", "invalid", "formdata", "reset"])
                for event in case["events"]:
                    self.assertEqual(list(event), ["event", "id", "submitter"])
                    self.assertIn(event["event"], names)
                    self.assertTrue(event["submitter"] is None or event["event"] == "submit")
                if case in self.groups["answers"]:
                    continue
                wrong, request = case["invalid_controls"], case["request"]
                for control in wrong:
                    self.assertEqual(list(control), ["id", "mistake"])
                    self.assertIn(control["mistake"], self.MISTAKES)
                    self.assertIn({"event": "invalid", "id": control["id"], "submitter": None}, case["events"])
                self.assertIn(case["told"], [None, *wrong])
                if dismiss := case["dismiss"]:
                    self.assertEqual((list(dismiss), request, wrong), (["id", "return_value"], None, []))
                if opened := case.get("opens"):
                    self.assertEqual((list(opened), request, wrong), (["url", "target", "window_name"], None, []))
                if request is None:
                    continue
                last = [event["event"] for event in case["events"] if event["event"] not in ("input", "change")][-1]
                self.assertEqual((wrong, last), ([], "formdata"))
                self.assertEqual(list(request), ["method", "url", "content_type", "body"] + ["headers"] * (case.get("needs") == ["headers"]))
                self.assertRegex(request["url"], r"^https://app\.example/[!-~]*$")
                if request["method"] == "GET":
                    self.assertEqual((request["content_type"], request["body"]), (None, None))
                    continue
                self.assertEqual(request["method"], "POST")
                body = request["body"]
                match request["content_type"]:
                    case "application/x-www-form-urlencoded":
                        self.assertRegex(body, r"^[!-~]*$")
                    case "text/plain":
                        self.assertTrue(not body or body.endswith("\r\n"))
                    case "multipart/form-data; boundary=BOUNDARY":
                        self.assertTrue(body.startswith("--BOUNDARY") and body.endswith("--BOUNDARY--\r\n"))
                    case other:
                        self.fail(f"unknown content type {other}")

    def test_the_answers_lead_to_the_page_in_front(self) -> None:
        for case in self.groups["answers"]:
            with self.subTest(case["name"]):
                history, shows, requests = case["history"], case["shows"], case["requests"]
                self.assertEqual(history["urls"][0], "https://app.example/start")
                self.assertEqual(history["urls"][history["index"]], shows["url"])
                self.assertFalse([request for request in requests + case.get("can_begin", []) if "#" in request["url"]])
                if shows["is_the_same_page"]:
                    self.assertEqual(requests, [])
                elif not requests:
                    # Only a step back leads to another page without a request.
                    self.assertEqual(shows["url"], "https://app.example/start")
                else:
                    self.assertEqual(requests[-1]["url"], shows["url"].partition("#")[0])
                redirects = [answer["headers"]["Location"] for answer in case["answers"] if "Location" in answer["headers"]]
                if not redirects:
                    continue
                # Each redirect leads to the next request. The last fragment counts, and the first one comes from the page.
                first, *_ = requests
                written = re.search("#[a-z]+", case["vml"] + json.dumps(case["steps"]))
                address, fragment = first["url"], written[0] if written else ""
                asked = [first]
                for location in redirects:
                    address, sign, own = urljoin(address, location).partition("#")
                    fragment = sign + own or fragment
                    asked.append({"method": "GET", "url": address})
                address += fragment
                self.assertEqual((asked, address, False), (requests, shows["url"], shows["is_the_same_page"]))

    def test_every_name_is_in_the_page(self) -> None:
        for case in self.cases:
            scripts = [*case["steps"], *case["listeners"]]
            used = [entry[key] for key in ("id", "submitter", "on", "child") for entry in scripts if key in entry]
            new_ids = {entry["value"] for entry in scripts if entry.get("script") == "setAttribute" and entry["name"] == "id"}
            used += [event[key] for event in case["events"] for key in ("id", "submitter")]
            used += [control["id"] for control in case.get("invalid_controls", [])]
            used += [case["dismiss"]["id"]] if case.get("dismiss") else []
            pages = [ElementTree.fromstring(f"<body>{case[key]}</body>") for key in ("vml", "html") if case[key]]
            for page in pages:
                with self.subTest(case["name"]):
                    ids = [element.get("id") for element in page.iter() if element.get("id")]
                    self.assertLessEqual({name for name in used if name}, {*ids, *new_ids, "window"})
            if len(pages) == 2:
                with self.subTest(case["name"]):
                    vml, html = ([element.get("name") for element in page.iter() if element.get("name")] for page in pages)
                    self.assertEqual(vml, html, "both pages have the same controls in the same order")

    def test_the_manifest_has_every_element(self) -> None:
        manifests = [{key: document[key] for key in ("elements", "file_modifiers", "profile")} for document in self.documents.values()]
        self.assertTrue(all(manifest == manifests[0] for manifest in manifests))
        roles = {element["tag_name"]: element["form_role"] for element in manifests[0]["elements"]}
        self.assertEqual({name for name, role in roles.items() if role in (1, 3)}, {"WebForm", "Button"})
        used = set()
        for case in self.cases:
            with self.subTest(case["name"]):
                tags = {element.tag for element in ElementTree.fromstring(case["vml"].join(("<body>", "</body>"))).iter()} - {"body"}
                self.assertLessEqual(tags, set(roles))
                self.assertIn("WebForm", tags)
                used |= tags
        self.assertEqual(used, set(roles))

    def test_everything_is_covered(self) -> None:
        events = {event["event"] for case in self.cases for event in case["events"]}
        self.assertEqual(events, {"click", "submit", "invalid", "formdata", "reset", "input", "change", "popstate"})
        self.assertEqual({step["user"] for case in self.cases for step in case["steps"] if "user" in step}, set(self.USER))
        scripts = {entry["script"] for case in self.cases for entry in (*case["steps"], *case["listeners"]) if "script" in entry}
        self.assertEqual(scripts, set(self.SCRIPTS))
        self.assertEqual({control["mistake"] for case in self.cases for control in case.get("invalid_controls", [])}, self.MISTAKES)
        requests = [case["request"] for case in self.cases if case.get("request")]
        types = {request["content_type"] for request in requests}
        self.assertEqual(len(types), 4)
        needs = {word for case in self.all_cases for word in case.get("needs", [])}
        self.assertEqual(needs, {"scripts", "headers", "encodings", "patterns"})

    def test_the_readme_has_the_right_numbers(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        with_html = sum(case["html"] is not None for case in self.all_cases)
        numbers = [f"{len(self.all_cases)} cases for `<WebForm>`", f"{with_html} of them have the same page for a browser"]
        numbers += [f"(`{group}.json`) ({len(cases)})" for group, cases in self.groups.items()]
        for number in numbers:
            self.assertTrue(number in readme, f"the README does not say: {number}")


class TestStyles(unittest.TestCase):
    # Cases about :has(), <link>, @supports and the budgets of var(), which the model does not know
    NOT_MODELLED = {
        "pascal_case_link_and_title_styled",
        "var_cycle_and_bomb_cap",
        "supports_modifier_probe",
        "supports_modifier_with_dots_in_its_name",
        "content_of_a_meta_element_is_hidden",
    }

    def setUp(self) -> None:
        self.cases = {case["id"]: case for case in load_json("vss", "vss_conformance.json")["cases"]}

    def test_cases_follow_the_rules(self) -> None:
        for name in self.cases.keys() - self.NOT_MODELLED:
            with self.subTest(name):
                case = self.cases[name]
                model, expected = StyleModel(case), case["expected"]
                elements = {element.get("id"): element for element in model.root.iter() if element.get("id")}
                resolved = expected["resolved_styles_by_id"]
                self.assertEqual({key: model.styles(elements[key]) for key in resolved}, resolved)
                applied = expected.get("applied_styles_by_id", {})
                self.assertEqual({key: model.applied(elements[key]) for key in applied}, applied)
                self.assertEqual(expected.get("fonts", []), model.fonts)
                for key, value in expected.get("text_arguments_by_id", {}).items():
                    self.assertEqual(resolved[key], [f"navigationTitle({value})"])
                for key, value in expected.get("boolean_arguments_by_id", {}).items():
                    written = ("true", "1") if value else ("false", "0")
                    self.assertIn(resolved[key], [[f"disabled({word})"] for word in written])
                skips_modifiers = any(len(applied[key]) < len(resolved[key]) for key in applied)
                self.assertEqual(expected.get("diagnostic"), "FYRE-MOD-003" if skips_modifiers else None)
                self.assertEqual(expected.get("expects_diagnostic", False), model.has_warnings or skips_modifiers)

    def test_a_stylesheet_on_the_page_changes_nothing(self) -> None:
        without = self.cases["style_attribute_without_a_stylesheet"]
        with_one = self.cases["style_attribute_with_a_stylesheet"]
        self.assertIsNone(without["vss"])
        self.assertIsNotNone(with_one["vss"])
        self.assertEqual(without["vml"], with_one["vml"])
        self.assertEqual(without["expected"], with_one["expected"])

    def test_every_new_rule_is_covered(self) -> None:
        self.assertLessEqual(
            {
                "attr_without_a_type",
                "title_that_is_a_number",
                "attr_types",
                "attr_types_in_a_style_attribute",
                "attr_value_that_does_not_fit_the_type",
                "attr_boolean",
                "length_with_a_unit",
                "attr_numbers_are_written_out",
                "true_and_false_as_numbers",
                "missing_attribute",
                "arguments_that_take_a_name",
                "token_made_of_another_token",
                "token_made_of_one_with_its_name_further_out",
                "attr_in_a_token",
                "tokens_in_a_circle",
                "attr_in_an_address",
                "secrets_are_hidden",
                "secrets_of_any_dialect_are_hidden",
                "hidden_values_are_secrets",
                "aria_disabled_disables",
                "states_of_any_dialect",
                "selectors_of_forms",
                "selectors_of_locked_fields_and_ranges",
                "controls_in_a_disabled_element",
                "checked_follows_the_value",
                "media_of_a_style_element",
                "order_of_the_stylesheets",
                "disabled_stylesheets",
                "addresses_with_a_user_name",
                "context_modifiers_run_first",
                "modifier_for_another_element",
            },
            set(self.cases),
        )


class TestPreparedModifiers(unittest.TestCase):
    def test_scenarios_follow_the_rules(self) -> None:
        doc = load_json("vss", "prepared_modifiers.json")
        operations = set()
        for scenario in doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = PreparedElements(doc["prepared_modifiers"])
                for step in scenario["steps"]:
                    self.assertEqual(model.run(step), step["expected"])
                    operations.update(op["op"] for op in step["ops"])
                    # A client may always prepare an element that would lose something, such as a <TextField>.
                    tags = {node["tag_name"] for node in model.client.nodes.values()}
                    self.assertLessEqual(tags, {"body", "VStack", "Image", "Text"})
        self.assertLessEqual(
            {"reset_document", "insert_subtree", "set_attribute", "set_interned_styles", "set_prepared_modifiers"},
            operations,
        )


class TestMediaFeatures(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("vss", "media_features.json")

    def test_cases_follow_the_rules(self) -> None:
        for case in self.doc["cases"]:
            with self.subTest(f"{case['device']}: {case['query']}"):
                self.assertEqual(MediaModel(self.doc["devices"][case["device"]]).matches(case["query"]), case["matches"])

    def test_every_parameter_is_a_feature(self) -> None:
        sent = {name for device in self.doc["devices"].values() for name in device["profile"]}
        self.assertEqual(sent, set(MediaModel.PARAMETERS))
        inputs = {device["profile"]["input"] for device in self.doc["devices"].values()}
        self.assertEqual(inputs, {"touch", "pointer", "focus", "crown", "gaze", "keyboard"})
        queries = " ".join(case["query"] for case in self.doc["cases"] if case["matches"])
        for name in MediaModel.PARAMETERS:
            self.assertRegex(queries, rf"\((min-|max-)?{name}(:| [<>=])")

    def test_the_wire_fixture_has_known_parameters(self) -> None:
        params = {kv["key"]: kv["value"] for kv in load_json("wire", "client_profile.json")["params"]}
        self.assertLessEqual(set(params), set(MediaModel.PARAMETERS))
        self.assertEqual(params["color-scheme"], "dark")
        self.assertNotIn("theme", params)  # The theme of a desktop, which iOS does not have


class TestDebugServer(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("security", "debug_server.json")
        self.cases = self.doc["request_cases"]

    def test_only_this_computer_can_reach_the_server(self) -> None:
        for case in self.doc["host_cases"]:
            with self.subTest(case["id"]):
                known = {"": "127.0.0.1", "127.0.0.1": "127.0.0.1", "::1": "[::1]", "[::1]": "[::1]", "localhost": "localhost"}
                self.assertEqual(case["in_address"], known.get(case["host"]))
                if case["in_address"] not in (None, "localhost"):
                    self.assertTrue(ipaddress.ip_address(case["in_address"].strip("[]")).is_loopback)

    def status_of(self, case: dict[str, Any]) -> int:
        """What client-spec 11.3 says"""
        headers = case["headers"]
        host = re.sub(r":\d+$", "", headers["Host"]).lower()
        try:
            is_known = bool(ipaddress.ip_address(host.strip("[]")))
        except ValueError:
            is_known = host == "localhost" or host.endswith(".localhost")
        if case["server"] == "mcp":
            scheme, _, token = headers.get("Authorization", "").partition(" ")
            if not is_known or "Origin" in headers:
                return 403
            return 200 if scheme.lower() == "bearer" and token == self.doc["bearer_token"] else 401
        if not is_known:
            return 500
        if case["opens_a_web_socket"]:
            return 403 if "Origin" in headers else 101
        return 200

    def test_the_status_follows_the_rules(self) -> None:
        for case in self.cases:
            with self.subTest(case["id"]):
                self.assertEqual(case["status"], self.status_of(case))
                self.assertLessEqual(set(case["differs_in"]), {"Chrome"} if case["server"] == "devtools" else set())
        self.assertEqual(len({case["id"] for case in self.cases}), len(self.cases))
        found = {(case["server"], case["status"]) for case in self.cases}
        self.assertEqual(found, {("devtools", 200), ("devtools", 101), ("devtools", 403), ("devtools", 500), ("mcp", 200), ("mcp", 401), ("mcp", 403)})

    def test_the_readme_has_the_right_number(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.cases)} requests to the servers of a debug build (`debug_server.json`)", readme)
        self.assertIn(f"And {len(self.doc['host_cases'])} hosts for these servers", readme)


class TestAddresses(unittest.TestCase):
    USES = {"navigation_link", "deep_link", "link", "share_link", "image", "font"}

    def setUp(self) -> None:
        self.cases = load_json("security", "url_and_injection.json")["address_cases"]

    def test_cases_follow_the_table(self) -> None:
        self.assertEqual(len({case["id"] for case in self.cases}), len(self.cases))
        for case in self.cases:
            with self.subTest(case["id"]):
                # Every address before the last one must be allowed, or the client would not have come that far
                *before, last = case["expected"]["resolved"]
                self.assertEqual(len(before), len(case["redirects"]))
                for resolved in before:
                    self.assertTrue(is_address_allowed(case, resolved), resolved)
                allowed = is_address_allowed(case, last)
                self.assertEqual(allowed, case["expected"]["allowed"])
                refusal = "FYRE-NAV-003" if case["used_for"] == "deep_link" else "FYRE-ATTR-001"
                self.assertEqual(case["expected"]["diagnostic"], None if allowed else refusal)

    def test_addresses_resolve_as_the_whatwg_url_parser_says(self) -> None:
        """Python has no such parser, but Node.js does."""
        script = """
            const cases = JSON.parse(require("fs").readFileSync(0, "utf8"));
            const parse = (address, base) => { try { return new URL(address, base).href } catch { return null } };
            console.log(JSON.stringify(cases.map(({ page, address, redirects }) => {
              const resolved = [parse(address, page ?? undefined)];
              for (const location of redirects) resolved.push(parse(location, resolved.at(-1)));
              return resolved;
            })));
        """
        node = shutil.which("node")
        run = node and subprocess.run([node, "-e", script], input=json.dumps(self.cases), capture_output=True, text=True)
        if not run or run.returncode != 0:
            self.skipTest("Node.js is not available")
        for case, resolved in zip(self.cases, json.loads(run.stdout), strict=True):
            with self.subTest(case["id"]):
                self.assertEqual(case["expected"]["resolved"], resolved)

    def test_every_use_is_covered(self) -> None:
        covered = {(case["used_for"], case["expected"]["allowed"]) for case in self.cases}
        self.assertEqual(covered, {(use, allowed) for use in self.USES for allowed in (True, False)})
        redirected = {(case["used_for"], case["expected"]["allowed"]) for case in self.cases if case["redirects"]}
        self.assertEqual(redirected, {(use, allowed) for use in ("image", "font") for allowed in (True, False)})
        # No use allows a user name, also not after a redirect.
        named = [case for case in self.cases if "@" in urlsplit(case["expected"]["resolved"][-1] or "").netloc]
        self.assertEqual({case["used_for"] for case in named}, self.USES)
        self.assertEqual({case["used_for"] for case in named if case["redirects"]}, {"image", "font"})


class TestOwnSites(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("navigation", "own_sites.json")

    def test_origins(self) -> None:
        for entry in self.doc["origins"]:
            with self.subTest(entry["address"]):
                self.assertEqual(own_site_origin(entry["address"]), entry["origin"])

    def test_cases_follow_the_table(self) -> None:
        for case in self.doc["cases"]:
            with self.subTest(case["id"]):
                self.assertEqual(follow_address(case), case["expected"])

    def test_every_row_of_the_table_is_covered(self) -> None:
        covered = {
            (case["via"], is_own_site(case["address"], case["sites"]), case["has_user_activation"])
            for case in self.doc["cases"]
        }
        for is_own in (True, False):
            for via in ("link", "navigation_link", "script", "redirect", "window_open", "form_get", "form_post"):
                self.assertIn((via, is_own, True), covered)
                self.assertIn((via, is_own, False), covered)
            self.assertIn(("app", is_own, False), covered)
        with_user_name = [case for case in self.doc["cases"] if "@" in urlsplit(case["address"]).netloc]
        self.assertEqual({(case["expected"]["engine_sends"] or {}).get("target") for case in with_user_name}, {None, 0, 1})
        by_the_engine = {case["via"] for case in with_user_name if case["expected"]["engine_sends"] is None}
        self.assertEqual(by_the_engine, {"link", "navigation_link", "script", "redirect", "form_get", "form_post"})
        two_forms = {
            (case["sites"][0].isascii(), urlsplit(case["address"]).netloc.isascii())
            for case in self.doc["cases"]
            if "xn--" in own_site_origin(case["sites"][0]) and is_own_site(case["address"], case["sites"])
        }
        self.assertLessEqual({(True, False), (False, True)}, two_forms)
        slow = [case for case in self.doc["cases"] if any(answer["needs_ms"] > 5000 for answer in case.get("answers", []))]
        self.assertEqual({case["has_user_activation"] for case in slow}, {True, False})
        results = {case["expected"]["result"] for case in self.doc["cases"]}
        self.assertEqual(results, set(self.doc["results"]))
        self.assertEqual({case["via"] for case in self.doc["cases"]}, set(self.doc["via"]))

    def test_the_readme_has_the_right_number(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['cases'])} cases for what happens to an address", readme)


class TestLeaving(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("navigation", "leaving.json")

    def test_scenarios_follow_the_rules(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = PagesThatAsk(scenario)
                self.assertEqual(model.told, scenario["entry_that_can_ask"])
                for step in scenario["steps"]:
                    if "client_waits" in step:
                        # A step back goes over a page that can ask, or the window closes while there is one.
                        waits = model.current - step["by"] < model.told <= model.current if "by" in step else model.told != -1
                        self.assertEqual(waits, step["client_waits"], step)
                    self.assertEqual(model.run(step), step["expected"], step)

    def test_every_row_of_the_table_is_covered(self) -> None:
        """With a yes, a no, a page that does not answer, and one on which the user has done nothing."""
        ends: dict[str, set[str]] = {}
        for scenario in self.doc["scenarios"]:
            ends.setdefault(scenario["what_happens"], set()).add(scenario["how_it_ends"])
        self.assertEqual(set(ends), set(self.doc["what_happens"]))
        for name, row in self.doc["what_happens"].items():
            with self.subTest(name):
                self.assertIsInstance(row["the_page_hears_it"], bool)
                everything = {"asked": {"yes", "no", "hangs", "untouched"}, "heard": {"not_asked", "hangs"}, "silent": {"not_asked"}}
                kind = "asked" if row["the_user_can_be_asked"] else "heard" if row["the_page_hears_it"] else "silent"
                self.assertLessEqual(everything[kind], ends[name])

    def test_a_question_is_answered_or_the_window_is_gone(self) -> None:
        def names(step: dict[str, Any]) -> list[Any]:
            return [entry.get("page_hears") or entry.get("client_gets", {}).get("event_kind") for entry in step["expected"]]

        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                steps = scenario["steps"]
                asked = [index for index, step in enumerate(steps) if 3 in names(step)]
                ends = [index for index, step in enumerate(steps) if step.get("user") == "answers" or 16 in names(step)]
                self.assertEqual(len([index for index in asked if not any(end > index for end in ends)]), 0)

    def test_the_readme_has_the_right_numbers(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['scenarios'])} scenarios for leaving a page", readme)
        self.assertIn(f"{len(self.doc['browser_cases'])} cases for a browser", readme)

    def test_another_stack_is_left_by_nobody(self) -> None:
        """The table says it for each way out of a page, and the scenarios for a page in another stack."""
        ids = {scenario["id"] for scenario in self.doc["scenarios"]}
        self.assertLessEqual({"push_state_in_another_stack", "a_form_in_another_stack", "back_in_another_stack"}, ids)
        self.assertFalse(self.doc["what_happens"]["the_user_goes_to_another_stack"]["the_user_can_be_asked"])

    def test_browser_cases(self) -> None:
        cases = self.doc["browser_cases"]
        self.assertEqual(len({case["id"] for case in cases}), len(cases))
        for case in cases:
            with self.subTest(case["id"]):
                self.assertIn(case["the_page_hears_it"], ("before_the_request", "without_a_request", "no"))
                self.assertLessEqual(set(case["differs_in"]), {"Chrome", "Firefox", "WebKit"})
                if case["the_user_is_asked"]:
                    self.assertTrue(case["the_page_hears_it"] != "no" and case["is_touched"] and case["listener"])


class TestSeveralStacks(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("navigation", "stacks.json")

    def test_scenarios_follow_the_rules(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = SeveralStacks()
                for number, step in enumerate(scenario["steps"], 1):
                    history, told = list(model.history), model.told
                    found = model.run(step)
                    self.assertEqual(found, {key: step[key] for key in found}, f"step {number}")
                    if step.get("user") == "goes_back":
                        left = step["client_calls"][0]["left"]
                        waits = any(entry not in history for entry in left) if told == OUTSIDE else told != -1 and history[told] in left
                        self.assertEqual(waits, step["client_waits"], f"step {number}")

    def test_the_user_sees_the_page_that_the_engine_has(self) -> None:
        """Only while the engine asks whether to send a form again, the user can already look at its page."""
        for scenario in self.doc["scenarios"]:
            for number, step in enumerate(scenario["steps"], 1):
                with self.subTest(scenario["id"], step=number):
                    asks_again = any(entry.get("client_gets", {}).get("event_kind") == 3 and entry["client_gets"]["kind"] == 4 for entry in step["expected"])
                    seen = step["stacks"][step["tab"]][-1:] or [step["history"]["urls"][step["history"]["index"]]]
                    self.assertEqual(seen == [step["history"]["urls"][step["history"]["index"]]], not asks_again)

    def test_a_script_sees_the_history_of_a_browser(self) -> None:
        """Every step is a visit, a step through the history, or a step back and then a visit. Going back makes it no longer."""
        for scenario in self.doc["scenarios"]:
            before = {"urls": ["https://app.example/"], "index": 0}
            for step in scenario["steps"]:
                with self.subTest(scenario["id"], step=step):
                    after = step["history"]
                    if step.get("script") == "location.replace":
                        before = {**before, "urls": [step["url"] if url == before["urls"][before["index"]] else url for url in before["urls"]]}
                    is_new = after["index"] == len(after["urls"]) - 1 and after["urls"][:-1] == before["urls"][: after["index"]]
                    self.assertTrue(after["urls"] == before["urls"] or is_new)
                    leaves_front = any(before["urls"][before["index"]] in call.get("left", []) for call in step["client_calls"])
                    if leaves_front:
                        self.assertLessEqual(len(after["urls"]), len(before["urls"]))
                    before = after

    def test_everything_is_covered(self) -> None:
        steps = [step for scenario in self.doc["scenarios"] for step in scenario["steps"]]
        calls = [call for step in steps for call in step["client_calls"]]
        self.assertEqual({call["call"] for call in calls}, {"returnToEntry", "forgetEntry", "restoreTab"})
        self.assertEqual({len(call["left"]) for call in calls if "left" in call}, {0, 1, 2})
        messages = [entry["client_gets"] for step in steps for entry in step["expected"] if "client_gets" in entry]
        self.assertLessEqual({2, 3, 4, 15}, {message["event_kind"] for message in messages})
        pages = {(message["kind"], message["is_restored"]) for message in messages if message["event_kind"] == 2}
        self.assertEqual(pages, {(0, True), (0, False), (1, False), (3, False)})
        self.assertIn(OUTSIDE, {message["entry_index"] for message in messages if message["event_kind"] == 15})
        self.assertEqual({step["tab"] for step in steps if "tab" in step}, {"inbox", "settings", "help"})

    def test_the_readme_has_the_right_number(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['scenarios'])} scenarios for several stacks", readme)


class TestFiles(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("navigation", "files.json")

    def test_answers_follow_the_table(self) -> None:
        cases = self.doc["answer_cases"]
        for case in cases:
            with self.subTest(case["id"]):
                self.assertEqual(read_answer(case), case["expected"])
                self.assertIn(case["in_a_browser"], ("shows_it", "saves_it", "changes_nothing", None))
        found = {(case["status"], case["expected"]["result"]) for case in cases}
        self.assertEqual({result for _, result in found}, set(self.doc["results"]))
        # The status alone does not decide: 200 can fail, and 404 can be shown.
        self.assertLessEqual({(200, "fails"), (404, "shows_the_page"), (404, "fails"), (201, "is_a_file")}, found)

    def test_names_follow_the_rules(self) -> None:
        for case in self.doc["name_cases"]:
            with self.subTest(case["id"]):
                self.assertEqual(name_of_file(case["content_disposition"], case["url"]), case["name"])
                self.assertLessEqual(len(case["name"].encode()), 200)
                self.assertNotRegex(case["name"], '^[. ]|[. ]$|[/\\\\"*:<>?|\x00-\x1f\u202e]')

    def test_the_page_hears_it_before_the_request(self) -> None:
        for scenario in self.doc["scenarios"]:
            for step in scenario["steps"]:
                kinds = [next(iter(entry)) for entry in step["expected"]]
                opens = (step.get("user") or step.get("script")) in ("follows_a_link", "sends_the_form", "location.assign")
                self.assertEqual(kinds[:2] == ["page_hears", "server_gets"], opens, scenario["id"])

    def test_loading_follows_the_rules(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                now_ms, received, reports, states, is_wanted = 0, 0, [], [], True
                for step in scenario["steps"]:
                    now_ms += step.get("time_passes_ms", 0)
                    messages = [entry["client_gets"] for entry in step["expected"] if "client_gets" in entry]
                    progress = [message for message in messages if message["event_kind"] == 18]
                    if step.get("client") == "refuses_the_file":
                        is_wanted = False
                    self.assertFalse(progress and not is_wanted, "Nothing comes about a file that the client does not want.")
                    reports += [now_ms for message in progress if message["state"] == 0]
                    if any(message["event_kind"] == 17 for message in messages):
                        reports, is_wanted = [], True
                    states += [message["state"] for message in progress if message["state"] != 0]
                    received = progress[-1]["received"] if progress else received
                    is_open = not any(message["event_kind"] == 16 for message in messages)
                self.assertTrue(all(later - earlier >= 100 for earlier, later in itertools.pairwise(reports)))
                # What has come stays, also after a broken connection, but only as long as the client wants it.
                if states[-1:] == [1] or (states[-1:] == [2] and is_wanted and is_open):
                    self.assertEqual(len(scenario["on_the_disk"].encode()), received)
                elif not scenario["something_is_there"]:
                    self.assertIsNone(scenario["on_the_disk"])

    def test_the_readme_has_the_right_numbers(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for name, text in (("answer_cases", "answers of a server"), ("name_cases", "names of files"), ("scenarios", "scenarios for loading")):
            self.assertIn(f"{len(self.doc[name])} {text}", readme)

    def test_every_way_to_end_is_covered(self) -> None:
        messages = [
            entry["client_gets"]
            for scenario in self.doc["scenarios"]
            for step in scenario["steps"]
            for entry in step["expected"]
            if "client_gets" in entry
        ]
        self.assertEqual({message["state"] for message in messages if message["event_kind"] == 18}, {0, 1, 2, 3})
        self.assertEqual({message["has_user_activation"] for message in messages if message["event_kind"] == 17}, {True, False})
        # After a broken connection, the client tries it again, gives it up, or closes the tab.
        last = {scenario["id"]: scenario["steps"][-1] for scenario in self.doc["scenarios"]}
        self.assertEqual(last["the_client_gives_it_up"], {"user": "retries_the_file", "expected": []})
        self.assertIn("a_retry_goes_on_where_it_has_stopped", last)
        self.assertIn("a_retry_starts_again_without_a_mark", last)


class TestSavedScreens(unittest.TestCase):
    def test_scenarios_follow_the_rules(self) -> None:
        doc = load_json("navigation", "saved_screens.json")
        for scenario in doc["scenarios"]:
            with self.subTest(scenario["id"]):
                screens, days = SavedScreens(doc["sites"]), []
                for step in scenario["steps"]:
                    days.append(step["day"])
                    if "receives_document" in step:
                        screens.receive(step["receives_document"], step["day"])
                    self.assertEqual(screens.counting_on(step["day"]), step["expected"])
                self.assertEqual(days, sorted(days))
        received = [
            step["receives_document"] for s in doc["scenarios"] for step in s["steps"] if "receives_document" in step
        ]
        covered = {
            (document["is_from_cache"], document["clears_saved_templates"], bool(document["templates"]))
            for document in received
        }
        self.assertEqual(covered, set(itertools.product((True, False), repeat=3)))


class TestBackAndForward(unittest.TestCase):
    def test_scenarios_follow_the_rules(self) -> None:
        scenarios = load_json("navigation", "back_and_forward.json")["scenarios"]
        covered, commands, fonts, font_views = set(), set(), set(), set()
        for scenario in scenarios:
            with self.subTest(scenario["id"]):
                drops_views = scenario["client_drops_covered_views"]
                history = History(drops_views)
                for step in scenario["steps"]:
                    self.assertEqual(history.run(step), step["expected"])
                    *others, last = step.get("receives", [{}])
                    if last.get("event_kind") == 2:
                        covered.add((drops_views, last["is_restored"]))
                        font_events = [event for event in others if event["event_kind"] == 7]
                        if font_events:
                            self.assertEqual({event["node_id"] for event in font_events}, {0})
                            self.assertTrue(step["expected"]["fonts"])
                            fonts.add((drops_views, last["is_restored"]))
                            font_views.add((last["is_restored"], bool(step["expected"]["must_keep_their_view"])))
                    scrolls = [op["op"] for event in step.get("receives", []) for op in event.get("ops", [])]
                    commands |= {(drops_views, op) for op in scrolls if op.startswith("scroll_")}
        every = set(itertools.product((True, False), repeat=2))
        self.assertEqual(covered, every)
        self.assertEqual(commands, set(itertools.product((True, False), ("scroll_to", "scroll_into_view"))))
        self.assertEqual(fonts, every)
        self.assertEqual(font_views, every)
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f'{len(scenarios)} scenarios for "back" and "forward"', readme)

    def test_restored_fonts_cannot_be_ignored(self) -> None:
        class IgnoresRestoredFonts(History):
            def show(self, events: list[dict[str, Any]]) -> dict[str, Any]:
                if events[-1]["is_restored"]:
                    events = [event for event in events if event["event_kind"] != 7]
                return super().show(events)

        scenarios = load_json("navigation", "back_and_forward.json")["scenarios"]
        scenario = next(item for item in scenarios if item["id"] == "fonts_of_a_page_that_has_waited_without_its_views")
        history = IgnoresRestoredFonts(scenario["client_drops_covered_views"])
        mismatches = [step["expected"] for step in scenario["steps"] if history.run(step) != step["expected"]]
        self.assertEqual(len(mismatches), 1)
        self.assertTrue(mismatches[0]["fonts"])


class TestWithinAPage(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("navigation", "within_a_page.json")

    def test_scenarios_follow_the_rules(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = WithinAPage(scenario["url"], scenario["vml"])
                for number, step in enumerate(scenario["steps"], 1):
                    self.assertEqual(model.run(step), step["expected"], f"step {number}")
                    page = {"focus": model.page["focus"], "target": model.page["target"]}
                    found = {"scrolled_to": model.entry["y"], **page, "stack": model.native_stack()}
                    self.assertEqual(found, {name: step[name] for name in found}, f"step {number}")

    def test_the_other_page_shows_something_else(self) -> None:
        """Otherwise, a client is right not to scroll when it comes in place (9.1)."""

        def places_and_words(vml: str) -> tuple[list[str], list[str]]:
            views = list(ElementTree.fromstring(vml).iter())
            return [view.get("id") for view in views if view.get("id")], [view.text for view in views if view.tag == "Text"]

        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                goes_there = any(urlsplit(step.get("url", "")).path == "/other" for step in scenario["steps"])
                self.assertEqual(scenario["other"] is not None, goes_there)
                if goes_there:
                    places, words = places_and_words(scenario["vml"])
                    other_places, other_words = places_and_words(scenario["other"]["vml"])
                    self.assertEqual(places, other_places)
                    self.assertTrue(words)
                    self.assertFalse(set(words) & set(other_words))

    def test_the_readme_has_the_right_number(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['scenarios'])} scenarios within one page", readme)


class TestLinks(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("navigation", "links.json")

    def test_scenarios_follow_the_rules(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = Links(scenario["url"], scenario["vml"], self.doc["elements"])
                for number, step in enumerate(scenario["steps"], 1):
                    self.assertEqual(model.run(step), step["expected"], f"step {number}")

    def test_every_way_of_a_link_is_covered(self) -> None:
        steps = [step for scenario in self.doc["scenarios"] for step in scenario["steps"]]
        messages = [entry["client_gets"] for step in steps for entry in step["expected"] if "client_gets" in entry]
        entries = {(event["kind"], event["presentation_hint"], event["source"] is not None) for event in messages if event["event_kind"] == 2}
        self.assertLessEqual({(0, 0, True), (0, 1, True), (0, 1, False), (0, 2, True), (1, 0, True), (1, 0, False), (1, 1, True)}, entries)
        self.assertEqual({event["has_user_activation"] for event in messages if event["event_kind"] == 8}, {True, False})
        self.assertEqual({spec.get("link_opens") for spec in self.doc["elements"] if "link_attributes" in spec}, {0, 1, 2})
        self.assertTrue(any(step.get("stopped") for step in steps))

    def test_the_readme_has_the_right_number(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['scenarios'])} scenarios for links", readme)


class TestLoading(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("navigation", "loading.json")

    def test_scenarios_follow_the_rules(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = Loading(self.doc["vml"], self.doc["elements"])
                steps = [*([] if scenario["starts_empty"] else self.doc["first_steps"]), *scenario["steps"]]
                for number, step in enumerate(steps, 1):
                    self.assertEqual(model.run(step), step["expected"], f"step {number}")
                self.assertEqual(model.requests, [], "the server has answered to everybody")

    def test_every_beginning_has_one_end(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                steps = [*([] if scenario["starts_empty"] else self.doc["first_steps"]), *scenario["steps"]]
                is_loading = False
                for entry in (entry for step in steps for entry in step["expected"]):
                    event = entry.get("client_gets", {})
                    if event.get("event_kind") in (19, 20):
                        self.assertEqual(is_loading, event["event_kind"] == 20)
                        is_loading = not is_loading
                    elif event.get("event_kind") == 2 and event["kind"] == 0:
                        self.assertEqual(is_loading, not event["is_restored"])
                        is_loading = False
                self.assertFalse(is_loading)

    def test_every_way_is_covered(self) -> None:
        events = [
            entry["client_gets"]
            for scenario in self.doc["scenarios"]
            for step in scenario["steps"]
            for entry in step["expected"]
            if "client_gets" in entry
        ]
        self.assertEqual({event["reason"] for event in events if event["event_kind"] == 20}, set(range(6)))
        begun = {(event["presentation_hint"], event["source"] is None, event["entry_index"] is None) for event in events if event["event_kind"] == 19}
        self.assertLessEqual({(0, True, True), (0, False, True), (1, True, True), (1, False, True), (2, True, True), (3, True, True), (0, True, False)}, begun)

    def test_browser_cases(self) -> None:
        cases = self.doc["browser_cases"]
        self.assertEqual(len({case["id"] for case in cases}), len(cases))
        for case in cases:
            self.assertLessEqual(set(case["differs_in"]), {"Chrome", "Firefox", "WebKit"})

    def test_the_readme_has_the_right_number(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['scenarios'])} scenarios for pages that load, and {len(self.doc['browser_cases'])} cases for a browser", readme)


class TestTaps(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("navigation", "taps.json")

    def test_scenarios_follow_the_rules(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = Taps(self.doc["url"], self.doc["vml"], self.doc["elements"])
                for number, step in enumerate(scenario["steps"], 1):
                    self.assertEqual(model.run(step), step["expected"], f"step {number}")

    def test_every_tap_has_one_end(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                events = [entry["client_gets"] for step in scenario["steps"] for entry in step["expected"] if "client_gets" in entry]
                ends = [event["id"] for event in events if event["event_kind"] == 22]
                is_closed = events[-1]["event_kind"] == 16
                self.assertEqual(ends, [] if is_closed else [step["id"] for step in scenario["steps"] if step.get("user") == "taps"])

    def test_everything_is_covered(self) -> None:
        # What the client gets last before the end of a click
        before = set()
        for step in (step for scenario in self.doc["scenarios"] for step in scenario["steps"]):
            kinds = [entry["client_gets"]["event_kind"] for entry in step["expected"] if "client_gets" in entry]
            if 22 in kinds:
                before.add(None if kinds[0] == 22 else kinds[kinds.index(22) - 1])
        self.assertEqual(before, {None, 1, 2, 3, 4, 8, 19})
        names = {spec["tag_name"] for spec in self.doc["elements"]}
        self.assertEqual({view.tag for view in ElementTree.fromstring(self.doc["vml"]).iter() if view.tag in names}, names)

    def test_the_readme_has_the_right_number(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['scenarios'])} scenarios for the end of a click", readme)


class TestViewTransitions(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("navigation", "view_transitions.json")

    def test_scenarios_follow_the_rules(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = Links(self.doc["url"], self.doc["vml"], self.doc["elements"])
                for number, step in enumerate(scenario["steps"], 1):
                    self.assertEqual(model.run(step), step["expected"], f"step {number}")

    def test_every_hint_comes_with_a_new_entry_and_with_one_that_is_there(self) -> None:
        events = [entry["client_gets"] for scenario in self.doc["scenarios"] for step in scenario["steps"] for entry in step["expected"] if "client_gets" in entry]
        found = {(event["kind"], event["presentation_hint"]) for event in events if event["event_kind"] == 2}
        self.assertLessEqual({(1, 1), (1, 3), (1, 4), (1, 5), (0, 1), (0, 3), (2, 1), (2, 3), (2, 5), (3, 3), (3, 4)}, found)

    def test_the_readme_has_the_right_number(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['scenarios'])} scenarios for what a script says", readme)
        self.assertIn(f"and {len(self.doc['browser_cases'])} cases for a browser (`view_transitions.json`)", readme)


class TestRestart(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("navigation", "restart.json")

    def test_scenarios_follow_the_rules(self) -> None:
        for scenario in self.doc["scenarios"]:
            with self.subTest(scenario["id"]):
                model = Restart(self.doc)
                for number, step in enumerate(scenario["steps"], 1):
                    found = model.run(step)
                    self.assertEqual(found, {name: step[name] for name in found}, f"step {number}")

    def test_everything_is_covered(self) -> None:
        steps = [step for scenario in self.doc["scenarios"] for step in scenario["steps"]]
        restarts = [step for step in steps if "system" in step]
        self.assertEqual({call["result"] for step in restarts for call in step["client_calls"] if call["call"] == "restoreTab"},
                         {"ok", "parse_failed", "invalid_argument"})  # fmt: skip
        self.assertEqual({name for step in restarts for name in ("typed", "scrolled_to", "state", "session_storage", "sheets") if step[name]},
                         {"typed", "scrolled_to", "state", "session_storage", "sheets"})  # fmt: skip
        self.assertTrue(all(any("system" in step for step in scenario["steps"]) for scenario in self.doc["scenarios"]))

    def test_the_readme_has_the_right_number(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['scenarios'])} scenarios for a restart", readme)


class TestPageFiles(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("resources", "resources.json")
        self.scenarios = self.doc["scenarios"]

    def test_scenarios_follow_the_rules(self) -> None:
        self.assertEqual(len({scenario["id"] for scenario in self.scenarios}), len(self.scenarios))
        for scenario in self.scenarios:
            with self.subTest(scenario["id"]):
                model = PageFiles(self.doc, scenario["headers"])
                for number, step in enumerate(scenario["steps"], 1):
                    self.assertEqual(model.run(step), step["expected"], f"step {number}")
                    if "server" in step:
                        self.assertEqual(model.result, step["result"], f"step {number}")
                    if step.get("client") == "asks":
                        self.assertEqual(model.answers, step["allowed"], f"step {number}")
                        self.assertEqual({key for entry in step["expected"] for key in entry} - {"client_gets"}, set())
                    if step.get("client") == "shows":
                        self.assertEqual(model.web_frame, step["web_frame"], f"step {number}")

    def test_every_file_has_one_end(self) -> None:
        for scenario in self.scenarios:
            with self.subTest(scenario["id"]):
                loads: set[int] = set()
                for step in scenario["steps"]:
                    match step.get("client"):
                        case "wants":
                            self.assertNotIn(step["id"], loads)
                            loads.add(step["id"])
                        case "cancels":
                            loads.discard(step["id"])
                        case "closes_the_tab":
                            loads.clear()
                    for event in (entry["client_gets"] for entry in step["expected"] if "client_gets" in entry):
                        if event["event_kind"] == 21:
                            self.assertIn(event["id"], loads)
                        if event.get("part") in (2, 3, step.get("cancels_after_part", 3)):
                            loads.remove(event["id"])
                self.assertEqual(loads, set())

    def test_everything_is_covered(self) -> None:
        wanted = [(scenario, step) for scenario in self.scenarios for step in scenario["steps"] if step.get("client") == "wants"]
        ends = {(step["kind"], entry["client_gets"].get("reason")) for _, step in wanted for entry in step["expected"][-1:] if "client_gets" in entry}
        # Each kind loads and is refused. Nobody answers, and a file is too large.
        self.assertLessEqual({(kind, reason) for kind in ("image", "font", "model", "video", "part") for reason in (None, 1)}, ends)
        self.assertLessEqual({0, 2}, {reason for _, reason in ends})
        # Each kind has its own directive.
        named = {(step["kind"], word) for scenario, step in wanted for _, value in scenario["headers"] for word in value.split() if word.endswith("-src")}
        self.assertLessEqual({("image", "img-src"), ("font", "font-src"), ("video", "media-src"), ("part", "media-src"), ("model", "connect-src")}, named)
        self.assertNotIn("FontFace", self.doc["vml"])
        self.assertNotIn("font in the head", {step.get("element") for _, step in wanted})

    def test_a_web_view_hears_nothing_but_the_rules_for_websites(self) -> None:
        shown = [(scenario, step["web_frame"]) for scenario in self.scenarios for step in scenario["steps"] if step.get("client") == "shows"]
        found = [frame for _, frame in shown if frame]
        self.assertTrue(any(frame is None for _, frame in shown))
        words = {part.split()[0] for frame in found for policy in frame["policy"].split(", ") if policy for part in policy.split("; ")}
        self.assertEqual(words, {"frame-src", "sandbox", "upgrade-insecure-requests"})
        self.assertFalse(any("nonce" in frame["policy"] for frame in found))
        self.assertTrue(any("nonce" in value for scenario, _ in shown for _, value in scenario["headers"]))

    def test_a_browser_can_do_the_same(self) -> None:
        in_browsers = [scenario for scenario in self.scenarios if scenario["in_a_browser"]]
        for scenario in in_browsers:
            with self.subTest(scenario["id"]):
                (step,) = scenario["steps"]
                if step["client"] != "shows":
                    self.assertIn(step["kind"], ("part",) if step["client"] == "asks" else ("image", "font", "video"))
                self.assertEqual(step["element"], "image")
                # A website of a case is a port of this computer. So names and schemes cannot be compared.
                for _, value in scenario["headers"]:
                    self.assertIsNone(re.search(r"\*\.|https?:(?!//)|(?<![/.\w-])cdn\.", value))
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.scenarios)} scenarios", readme)
        self.assertIn(f"{len(in_browsers)} of them also run in a browser", readme)


class TestStylePolicies(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("vss", "policies.json")

    def test_cases_follow_the_rules(self) -> None:
        for case in self.doc["cases"]:
            with self.subTest(case["id"]):
                policies = [value for _, value in case["headers"]]
                expected = case["expected"]["styles"], case["expected"]["messages"]
                self.assertEqual(styles_that_count(policies, case["vml"], self.doc["url"]), expected)

    def test_a_browser_has_the_same_page(self) -> None:
        for case in self.doc["cases"]:
            with self.subTest(case["id"]):
                self.assertEqual(case["in_a_browser"] != case["expected"]["styles"], case["differs_in"] != {})
                self.assertEqual(case["html"].count("nonce="), case["vml"].count("nonce="))
        # The one difference is on purpose.
        differs = [case["id"] for case in self.doc["cases"] if case["differs_in"]]
        self.assertEqual(differs, ["default_src", "default_src_none"])
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.doc['cases'])} pages whose server says", readme)


class TestStyleAddresses(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("vss", "addresses.json")
        self.cases = {case["id"]: case for case in self.doc["cases"]}

    def model(self, case: dict[str, Any]) -> tuple[str, str | None]:
        """The statement that the client gets (VSS 6.2), and where its address leads"""
        root = ElementTree.fromstring(case["vml"])
        page = [root.findtext("head/style") or "", root.find("body/Text").get("style", "")]
        texts = [*((address, rules) for address, rules in case["stylesheets"].items()), *((None, text) for text in page)]
        properties = {name: value for _, text in texts for name, value in re.findall(r"(--[\w-]+): (.+?);", text)}
        stylesheet, statement = next((address, found[1]) for address, text in texts if (found := re.search(r"((?:navigationDocument|background)\(.+?\));", text)))
        while "var(" in statement:
            fallback = r"var\((--[\w-]+)(?:, ([^()]*\([^()]*\)))?\)"
            statement = re.sub(fallback, lambda call: properties.get(call[1], call[2]), statement)
        leads_to: list[str] = []

        def complete(found: re.Match[str]) -> str:
            if found[1] is None:
                return found[0]  # Only a text
            address = found[2]
            if address and not address.startswith("#"):
                whole = urljoin(stylesheet or self.doc["url"], address)
                leads_to.append(whole.replace(" ", "%20"))
                address = whole if stylesheet else address
            else:
                leads_to.append(address)
            return found[1] + address + found[3]

        statement = re.sub(r"""(\b(?:url|src)\((?:\w+: )?")([^"]*)("\))|"[^"]*"|'[^']*'""", complete, statement, flags=re.IGNORECASE)
        return statement, leads_to[0] if leads_to else None

    def test_cases_follow_the_rules(self) -> None:
        for case in self.cases.values():
            with self.subTest(case["id"]):
                self.assertEqual(self.model(case), (case["expected"]["statement"], case["expected"]["leads_to"]))

    def test_a_browser_has_the_same_page(self) -> None:
        for case in self.cases.values():
            with self.subTest(case["id"]):
                self.assertEqual(case["html"] is None, case["expected"]["leads_to"] is None)
                if case["html"] is not None:
                    self.assertEqual(case["css"].keys(), case["stylesheets"].keys())
                    # Nothing is asked from a website that is really there.
                    hosts = set(re.findall(r"//([\w.-]+)", json.dumps([case["html"], case["css"]])))
                    self.assertLessEqual(hosts, {"app.example", "cdn.example"})
        in_browsers = sum(case["html"] is not None for case in self.cases.values())
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(self.cases)} addresses in styles", readme)
        self.assertIn(f"{in_browsers} of them also run in a browser", readme.partition("addresses in styles")[2][:600])

    def test_every_rule_is_covered(self) -> None:
        self.assertLessEqual(
            {
                "another_server", "own_server", "import", "import_in_a_style", "style", "style_attribute", "whole_in_a_property",
                "part_in_a_property", "property_of_a_property", "property_of_the_element", "part_in_a_property_of_the_element",
                "property_in_a_style", "property_in_a_style_attribute", "fallback", "place", "empty", "whole_address", "data",
                "text_alone", "text_with_a_label", "address_in_a_text", "two_arguments",
            },
            self.cases.keys(),
        )  # fmt: skip


class TestPageCalls(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = load_json("calls", "page_calls.json")
        self.needs_tap = {(c["target"], c["method"]) for c in self.doc["capability_calls"] if c["needs_tap"]}

    def test_cancelled_requests(self) -> None:
        received = set()
        for scenario in load_json("calls", "cancelled_requests.json")["scenarios"]:
            with self.subTest(scenario["id"]):
                requests = OpenRequests()
                for step in scenario["steps"]:
                    self.assertEqual(requests.run(step), step["expected"])
                    event = step.get("receives", {})
                    received.add((event.get("event_kind"), event.get("kind"), event.get("is_copy_of_the_same_page")))
        self.assertLessEqual(
            {(11, "dialog", None), (11, "call", None), (1, None, True), (1, None, False)}, received
        )
        # A call of a covered page goes on, and only its picker closes.
        covered = load_json("calls", "cancelled_requests.json")["scenarios"][-1]["steps"]
        self.assertIn({"dialog_shown": None, "open_calls": [13], "sends": {"kind": "call", "id": 12}}, [step["expected"] for step in covered])

    def test_the_table_names_every_capability_call(self) -> None:
        schemas = load_json("capabilities", "schemas.json")["capabilities"]
        self.assertEqual(
            {(c["target"], c["method"]) for c in self.doc["capability_calls"]},
            {(target, method) for target in schemas for method in schemas[target]["methods"]},
        )
        self.assertEqual(
            self.needs_tap,
            {
                ("fyre.clipboard", "read"),
                ("fyre.clipboard", "write"),
                ("fyre.filePicker", "pick"),
                ("fyre.files", "save"),
                ("fyre.share", "share"),
                ("fyre.notifications", "requestPermission"),
            },
        )

    def test_cases_follow_the_rules(self) -> None:
        for case in self.doc["cases"]:
            with self.subTest(case["id"]):
                self.assertEqual(answer_call(self.doc["app"], self.needs_tap, case), case["expected"])

    def test_every_call_and_every_error_is_covered(self) -> None:
        without_tap = {
            (case["call"]["target"], case["call"]["method"])
            for case in self.doc["cases"]
            if not case["call"]["has_user_activation"]
        }
        self.assertLessEqual({(c["target"], c["method"]) for c in self.doc["capability_calls"]}, without_tap)
        names = {case["expected"]["response"].get("name") for case in self.doc["cases"]} - {None}
        self.assertEqual(
            names, {"NotFoundError", "NotAllowedError", "DataError", "NotReadableError", "OperationError"}
        )
        self.assertEqual(names, set(self.doc["error_names"]))

    def test_a_page_may_pass_nothing(self) -> None:
        calls = [case["call"] for case in self.doc["cases"] if case["call"]["argument_json"] == "null"]
        self.assertTrue(any(call["method"] for call in calls), "a capability")
        self.assertTrue(any(not call["method"] for call in calls), "a native function")

    def test_file_answers(self) -> None:
        schemas = load_json("capabilities", "schemas.json")
        for case in schemas["file_answers"]:
            with self.subTest(case["id"]):
                self.assertEqual(has_only_file_records(case["answer"]), case["valid"])
                self.assertIn(case["from"], ("fyre.filePicker", "custom_event"))
        for case in self.doc["cases"]:
            if case["call"]["target"] == "fyre.filePicker" and case["expected"]["response"]["tag"] == 0:
                self.assertTrue(has_only_file_records(case["expected"]["response"]["value"]))

    def test_a_path_is_cut_from_the_name_of_a_saved_file(self) -> None:
        self.assertTrue(any(case["name"] != case["used_name"] for case in self.doc["saved_names"]))
        for case in self.doc["saved_names"]:
            self.assertEqual(re.split(r"[/\\]", case["name"])[-1], case["used_name"])
        ids = {case["id"] for case in self.doc["cases"]}
        self.assertLessEqual({"save_with_text_and_base64", "save_without_content"}, ids)

    def test_file_reads(self) -> None:
        limit = load_json("capabilities", "schemas.json")["capabilities"]["fyre.files"]["methods"]["read"]["max_bytes"]
        self.assertEqual(limit, 1024 * 1024)
        for case in self.doc["file_reads"]:
            with self.subTest(case):
                left = case["size"] - case["offset"]
                self.assertEqual(case["returned_bytes"], min(case["length"], left, limit))
        self.assertTrue(any(case["returned_bytes"] == limit for case in self.doc["file_reads"]))

    def test_sensors_never_answer_with_an_error_object(self) -> None:
        schemas = load_json("capabilities", "schemas.json")["capabilities"]
        for target in ("fyre.geolocation", "fyre.motion"):
            (method,) = schemas[target]["methods"].values()
            self.assertEqual(method["rejection_names"], ["NotAllowedError", "NotReadableError"])
            self.assertNotIn("response_error_allowed", method)
            names = {
                case["expected"]["response"].get("name")
                for case in self.doc["cases"]
                if case["call"]["target"] == target
            }
            self.assertLessEqual(set(method["rejection_names"]), names)


class TestSuitesAndRunner(unittest.TestCase):
    def test_generator_determinism_twice(self) -> None:
        gen = REPO_ROOT / "generator" / "generate_fixtures.py"
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            out1, out2 = Path(d1) / "fixtures", Path(d2) / "fixtures"
            subprocess.run([sys.executable, str(gen), "--out-dir", str(out1)], check=True, capture_output=True)
            subprocess.run([sys.executable, str(gen), "--out-dir", str(out2)], check=True, capture_output=True)

            def tree_map(root: Path) -> dict[str, str]:
                return {
                    p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in sorted(root.rglob("*"))
                    if p.is_file()
                }

            h_committed = tree_map(FIXTURES_DIR)
            h_run1 = tree_map(out1)
            h_run2 = tree_map(out2)
            self.assertEqual(h_run1, h_run2)
            self.assertEqual(h_committed, h_run1)

    def test_declarative_suites_completeness(self) -> None:
        store = json.loads((FIXTURES_DIR / "store" / "sequence_and_atomicity.json").read_text(encoding="utf-8"))
        store_ids = {c["id"] for c in store["cases"]}
        self.assertEqual(
            store_ids,
            {
                "seq_zero_rejected",
                "seq_duplicate_ignored",
                "seq_gap_rejected_no_mutation",
                "seq_u64_max_wraps_to_1",
                "atomic_batch_rollback_duplicate_id",
                "atomic_batch_rollback_cycle",
                "unidirectional_no_local_attr_mutation",
            },
        )

        caps = json.loads((FIXTURES_DIR / "capabilities" / "schemas.json").read_text(encoding="utf-8"))
        self.assertEqual(len(caps["canonical_ids"]), 8)
        self.assertIn("list", caps["capabilities"]["fyre.filePicker"]["forbidden_methods"])
        self.assertIn("fyre.location", caps["forbidden_alias_ids"])

        banned = json.loads((FIXTURES_DIR / "unidirectional" / "banned_patterns.json").read_text(encoding="utf-8"))
        compiled = [re.compile(r["pattern"]) for r in banned["rules"]]
        for sample in (
            "case AttributeMutation:",
            "func mutateBoundAttribute()",
            "setOptimisticAttribute(node, k, v)",
            "sheet(isPresented: $showSheet)",
            "searchable(text: $query)",
            "input_event_tag = 8",
        ):
            self.assertTrue(any(rx.search(sample) for rx in compiled), f"Banned sample not matched: {sample}")

    def test_no_function_takes_the_place_of_another_one(self) -> None:
        """If two have the same name, the first one is gone, and Python says nothing."""
        for script in (*REPO_ROOT.glob("scripts/*.py"), *REPO_ROOT.glob("generator/*.py"), Path(__file__)):
            with self.subTest(script.name):
                for scope in ast.walk(ast.parse(script.read_text(encoding="utf-8"))):
                    if isinstance(scope, (ast.Module, ast.ClassDef)):
                        names = [node.name for node in scope.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))]
                        self.assertEqual(len(names), len(set(names)), sorted(name for name in names if names.count(name) > 1))

    def test_the_comparison_with_browsers_starts(self) -> None:
        script = REPO_ROOT / "scripts" / "compare-with-browsers.py"
        proc = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for browser in ("chrome", "firefox", "webkit"):
            self.assertIn(browser, proc.stdout)

    def test_a_known_difference_of_a_browser_hides_no_other_one(self) -> None:
        name = "compare_with_browsers"
        spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "scripts" / "compare-with-browsers.py")
        sys.modules[name] = script = importlib.util.module_from_spec(spec)
        self.addCleanup(sys.modules.pop, name)
        spec.loader.exec_module(script)

        class NoBrowser(script.Browser):
            name = "None"

            def launch(self) -> None:
                pass

        asks, loads = "asks ['app/a.ttf'], and [] in the case", "loads it, but not in the case"
        nobody, nobody_and_loads = "This one asks nobody.", "This one asks nobody, and loads the font."
        cases: dict[str, Any] = {}
        for name, text, lines in (
            ("fine: the same", None, []),
            ("new", None, [asks]),
            ("fine: other requests", nobody, [asks]),
            ("not there any more", nobody, []),
            ("other requests, and it loads", nobody, [asks, loads]),
            ("other requests, and it does not load", nobody, [asks, "does not load it, but in the case it does"]),
            ("no answer", nobody, ["the file: nothing after 90 seconds"]),
            ("fine: both", nobody_and_loads, [asks, loads]),
            ("only one of both", nobody_and_loads, [asks]),
            ("fine: it loads", "This one loads the font.", [loads]),
            ("fine: no streams", "This one plays no streams.", ["plays no streams"]),
            ("streams, but from everywhere", "This one plays no streams.", ["loads https://other.example/1.ts"]),
        ):
            case = script.resource_case({"id": name, "differs_in": {"None": text} if text else {}, "steps": [{"client": "wants"}]}, {})
            cases[name] = case._replace(differences=lambda *_, lines=lines: lines)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertFalse(script.compare(NoBrowser, list(cases.values())))
        problems = output.getvalue().partition("NOT as the case says")[2]
        self.assertEqual([name for name in cases if f"  {name}" in problems], [name for name in cases if not name.startswith("fine")])

    def test_runner_cli_self_test_and_synthetic_clients(self) -> None:
        runner = REPO_ROOT / "scripts" / "run-tck.py"
        proc = subprocess.run(
            [sys.executable, str(runner), "--self-test", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        data = json.loads(proc.stdout)
        self.assertEqual(data["overall"], "PASS")
        self.assertEqual(data["checks"]["determinism"]["status"], "PASS")
        self.assertEqual(data["checks"]["python_wire_decoder"]["status"], "PASS")

        # Synthetic passing client + failing client (banned pattern) + skipping client
        with tempfile.TemporaryDirectory() as tmp:
            fyre_root = Path(tmp)

            # Passing client
            good = fyre_root / "fyre-good"
            (good / "scripts").mkdir(parents=True)
            (good / "LICENSE").write_text("MIT License\n\nCopyright (c) 2026 Brian Cardarella\n", encoding="utf-8")
            (good / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            adapter = good / "scripts" / "run-tck-adapter.sh"
            adapter.write_text("#!/usr/bin/env bash\nset -e\ntest -f \"$FYRE_TCK_DIR/fixtures/wire/manifest.json\"\n", encoding="utf-8")
            adapter.chmod(0o755)

            p_good = subprocess.run(
                [sys.executable, str(runner), "--fyre-root", str(fyre_root), "--client", "fyre-good", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_good.returncode, 0, p_good.stdout)
            self.assertEqual(json.loads(p_good.stdout)["clients"]["fyre-good"]["status"], "PASS")

            # Failing client (banned two-way identifier)
            bad = fyre_root / "fyre-bad"
            (bad / "scripts").mkdir(parents=True)
            (bad / "LICENSE").write_text("MIT License\n\nCopyright (c) 2026 Brian Cardarella\n", encoding="utf-8")
            (bad / "bad.swift").write_text("enum InputEvent { case AttributeMutation }\n", encoding="utf-8")
            bad_adapter = bad / "scripts" / "run-tck-adapter.sh"
            bad_adapter.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            bad_adapter.chmod(0o755)

            p_bad = subprocess.run(
                [sys.executable, str(runner), "--fyre-root", str(fyre_root), "--client", "fyre-bad", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_bad.returncode, 0)
            bad_res = json.loads(p_bad.stdout)["clients"]["fyre-bad"]
            self.assertEqual(bad_res["status"], "FAIL")
            self.assertGreaterEqual(len(bad_res["static_audit"]["violations"]), 1)

            # Skipping client (no adapter script -> SKIP -> non-zero exit code)
            skip_c = fyre_root / "fyre-skip"
            skip_c.mkdir(parents=True)
            (skip_c / "LICENSE").write_text("MIT License\n\nCopyright (c) 2026 Brian Cardarella\n", encoding="utf-8")
            p_skip = subprocess.run(
                [sys.executable, str(runner), "--fyre-root", str(fyre_root), "--client", "fyre-skip", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_skip.returncode, 0)
            self.assertEqual(json.loads(p_skip.stdout)["clients"]["fyre-skip"]["status"], "SKIP")


if __name__ == "__main__":
    unittest.main()
