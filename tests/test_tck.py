#!/usr/bin/env python3
"""Self-tests for the Fyre Technology Compatibility Kit (fyre-tck).

Run via:
  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"
WIRE_DIR = FIXTURES_DIR / "wire"

MAGIC_BYTES_LE = b"\x01\x52\x59\x46"  # 0x46595201 little-endian
MAX_TREE_NODES = 500_000
MAX_COMMIT_OPS = 100_000
MAX_LIST_ITEMS = 500_000
MAX_STRING_BYTES = 32 * 1024 * 1024
MIN_NODE_BYTES = 31


# ---------------------------------------------------------------------------
# Independent FYRE_WIRE_V1 Decoder (zero shared code with generator/)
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

    def render_op(self) -> dict[str, Any]:
        tag = self.u8()
        if tag == 0:
            return {"op": "reset_document", "tag": 0, "root": self.subtree_node()}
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
            anchor = self.u8()
            if anchor > 5:
                raise IndependentWireError("InvalidTag", f"ScrollAnchor={anchor}")
            return {"op": "scroll_into_view", "tag": 10, "node_id": nid, "anchor": anchor, "animated": self.flag()}
        if tag == 11:
            return {"op": "set_resolved_styles", "tag": 11, "node_id": self.u64(), "statements": self.opt_str_list()}
        if tag == 12:
            nid = self.u64()
            cnt = self.u32()
            self._check_prealloc(cnt, MAX_LIST_ITEMS, 4)
            return {"op": "set_interned_styles", "tag": 12, "node_id": nid, "indices": [self.u32() for _ in range(cnt)]}
        raise IndependentWireError("InvalidTag", f"RenderOp tag={tag}")

    def finish(self) -> None:
        if self._rem() != 0:
            raise IndependentWireError("TrailingBytes", f"{self._rem()} trailing bytes")

    def decode_render_commit(self) -> dict[str, Any]:
        magic = self._take(4)
        if magic != MAGIC_BYTES_LE:
            raise IndependentWireError("InvalidMagic", magic.hex())
        tab_id = self.u64()
        sequence = self.u64()
        timestamp_ns = self.u64()
        style_table = self.str_list()
        op_count = self.u32()
        if op_count > MAX_COMMIT_OPS:
            raise IndependentWireError("LimitExceeded", f"op_count={op_count}")
        self._check_prealloc(op_count, MAX_COMMIT_OPS, 2)
        ops = [self.render_op() for _ in range(op_count)]
        self.finish()
        return {
            "tab_id": tab_id,
            "sequence": sequence,
            "timestamp_ns": timestamp_ns,
            "style_table": style_table,
            "ops": ops,
        }

    def decode_input_event(self) -> dict[str, Any]:
        tag = self.u8()
        if tag == 0:
            res = {"tag": 0, "kind": "activate", "node_id": self.u64()}
        elif tag == 1:
            res = {
                "tag": 1,
                "kind": "edit_control",
                "node_id": self.u64(),
                "state": self.control_state(),
                "edit_revision": self.u64(),
            }
        elif tag == 2:
            res = {
                "tag": 2,
                "kind": "key",
                "node_id": self.opt_u64(),
                "key": self.utf8_str(),
                "code": self.utf8_str(),
                "is_down": self.flag(),
                "modifiers": self.u32(),
            }
        elif tag == 3:
            nid = self.u64()
            phase = self.u8()
            if phase > 2:
                raise IndependentWireError("InvalidTag", f"IMEPhase={phase}")
            res = {"tag": 3, "kind": "ime", "node_id": nid, "phase": phase, "text": self.utf8_str()}
        elif tag == 4:
            res = {"tag": 4, "kind": "focus", "node_id": self.opt_u64()}
        elif tag == 5:
            res = {"tag": 5, "kind": "hover", "node_id": self.u64(), "is_hovering": self.flag()}
        elif tag == 6:
            res = {
                "tag": 6,
                "kind": "custom_event",
                "node_id": self.u64(),
                "name": self.utf8_str(),
                "detail_json": self.opt_str(),
            }
        else:
            raise IndependentWireError("InvalidTag", f"InputEvent tag={tag}")
        self.finish()
        return res

    def decode_font_face(self) -> dict[str, Any]:
        node_id = self.u64()
        family = self.utf8_str()
        weight = self.u16()
        style = self.u8()
        display = self.u8()
        if style > 2 or display > 4:
            raise IndependentWireError("InvalidTag", f"style={style} display={display}")
        src_url = self.opt_str()
        font_bytes = self.opt_bytes()
        self.finish()
        return {
            "node_id": node_id,
            "family": family,
            "weight": weight,
            "style": style,
            "display": display,
            "src_url": src_url,
            "font_bytes": font_bytes,
        }

    def decode_css_env(self) -> dict[str, float]:
        out = {
            "safe_area_top": self.f64(),
            "safe_area_right": self.f64(),
            "safe_area_bottom": self.f64(),
            "safe_area_left": self.f64(),
            "keyboard_height": self.f64(),
        }
        self.finish()
        return out

    def decode_dialect_manifest(self) -> dict[str, Any]:
        magic = self._take(4)
        if magic != MAGIC_BYTES_LE:
            raise IndependentWireError("InvalidMagic", magic.hex())
        dialect = self.utf8_str()
        content_type = self.utf8_str()
        vss_media_type = self.utf8_str()
        ecount = self.u32()
        self._check_prealloc(ecount, MAX_LIST_ITEMS, 31)
        elements = []
        for _ in range(ecount):
            tag_name = self.utf8_str()
            obs = self.str_list()
            fa = self.flag()
            schema = self.u8()
            if schema > 7:
                raise IndependentWireError("InvalidTag", f"ControlStateSchema={schema}")
            elements.append({
                "tag_name": tag_name,
                "observed_attributes": obs,
                "form_associated": fa,
                "control_state_schema": schema,
                "default_aria_role": self.utf8_str(),
                "template_slots": self.str_list(),
                "context_specific_modifiers": self.flag(),
                "js_properties": self.str_list(),
                "js_methods": self.str_list(),
                "dispatched_events": self.str_list(),
            })
        modifiers = self.str_list()
        native_functions = self.str_list()
        capability_ids = self.str_list()
        self.finish()
        return {
            "dialect": dialect,
            "content_type": content_type,
            "vss_media_type": vss_media_type,
            "elements": elements,
            "modifiers": modifiers,
            "native_functions": native_functions,
            "capability_ids": capability_ids,
        }


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------


class TestWireGoldenFixtures(unittest.TestCase):
    def test_render_commit_basic(self) -> None:
        raw = (WIRE_DIR / "render_commit_basic.bin").read_bytes()
        expected = json.loads((WIRE_DIR / "render_commit_basic.json").read_text(encoding="utf-8"))
        self.assertEqual(raw[:4], MAGIC_BYTES_LE)
        decoded = IndependentWireDecoder(raw).decode_render_commit()
        self.assertEqual(decoded["tab_id"], expected["tab_id"])
        self.assertEqual(decoded["sequence"], expected["sequence"])
        self.assertEqual(decoded["timestamp_ns"], expected["timestamp_ns"])
        self.assertEqual(decoded["style_table"], expected["style_table"])
        self.assertEqual(decoded["ops"], expected["ops"])
        self.assertEqual(decoded["ops"][2]["acknowledged_edit_revision"], 42)
        self.assertEqual(decoded["ops"][3]["acknowledged_edit_revision"], 0)

    def test_render_commit_u64_max(self) -> None:
        raw = (WIRE_DIR / "render_commit_u64_max.bin").read_bytes()
        expected = json.loads((WIRE_DIR / "render_commit_u64_max.json").read_text(encoding="utf-8"))
        u64_max = (1 << 64) - 1
        decoded = IndependentWireDecoder(raw).decode_render_commit()
        self.assertEqual(decoded["tab_id"], u64_max)
        self.assertEqual(decoded["sequence"], u64_max)
        self.assertEqual(decoded["timestamp_ns"], u64_max)
        self.assertEqual(decoded["ops"][0]["root"]["id"], u64_max)
        self.assertEqual(decoded["ops"][1]["node_id"], u64_max)
        self.assertEqual(decoded["ops"][1]["acknowledged_edit_revision"], u64_max)
        self.assertEqual(str(decoded["sequence"]), expected["sequence_str"])

    def test_input_events_all_7_tags(self) -> None:
        raw = (WIRE_DIR / "input_events_all_7_tags.bin").read_bytes()
        expected = json.loads((WIRE_DIR / "input_events_all_7_tags.json").read_text(encoding="utf-8"))
        bundle = IndependentWireDecoder(raw)
        count = bundle.u32()
        self.assertEqual(count, 7)
        for idx in range(count):
            frame = bundle.raw_bytes()
            ev = IndependentWireDecoder(frame).decode_input_event()
            exp = expected["events"][idx]
            self.assertEqual(frame.hex(), exp["hex"])
            self.assertEqual(ev["tag"], idx)
            self.assertEqual(ev["kind"], exp["kind"])
            if idx == 1:
                self.assertEqual(ev["edit_revision"], 7)
                self.assertEqual(ev["state"]["value"], "hello")
            elif idx == 2:
                self.assertEqual(ev["node_id"], 4)
                self.assertEqual(ev["modifiers"], 9)
            elif idx == 4:
                self.assertIsNone(ev["node_id"])
            elif idx == 6:
                self.assertEqual(ev["name"], "dismiss")
                self.assertEqual(ev["detail_json"], '{"reason":"escape"}')
        bundle.finish()

    def test_font_face_binary_non_utf8(self) -> None:
        raw = (WIRE_DIR / "font_face_binary.bin").read_bytes()
        expected = json.loads((WIRE_DIR / "font_face_binary.json").read_text(encoding="utf-8"))
        decoded = IndependentWireDecoder(raw).decode_font_face()
        self.assertEqual(decoded["node_id"], expected["node_id"])
        self.assertEqual(decoded["family"], expected["family"])
        self.assertEqual(decoded["weight"], expected["weight"])
        self.assertEqual(decoded["style"], expected["style"])
        self.assertEqual(decoded["display"], expected["display"])
        self.assertEqual(decoded["src_url"], expected["src_url"])
        font_bytes = decoded["font_bytes"]
        self.assertIsNotNone(font_bytes)
        self.assertEqual(font_bytes, bytes.fromhex(expected["font_bytes_hex"]))
        with self.assertRaises(UnicodeDecodeError):
            font_bytes.decode("utf-8", errors="strict")

    def test_css_env_physical(self) -> None:
        raw = (WIRE_DIR / "css_env_physical.bin").read_bytes()
        self.assertEqual(len(raw), 40)
        expected = json.loads((WIRE_DIR / "css_env_physical.json").read_text(encoding="utf-8"))
        decoded = IndependentWireDecoder(raw).decode_css_env()
        for field in expected["field_order"]:
            self.assertEqual(decoded[field], expected[field])

    def test_deep_tree_2000_iterative_no_recursion(self) -> None:
        raw = (WIRE_DIR / "deep_tree_2000.bin").read_bytes()
        expected = json.loads((WIRE_DIR / "deep_tree_2000.json").read_text(encoding="utf-8"))
        # Lower Python recursion limit below 2,000 to prove decode is strictly iterative.
        prev_limit = sys.getrecursionlimit()
        sys.setrecursionlimit(250)
        try:
            decoded = IndependentWireDecoder(raw).decode_render_commit()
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

    def test_dialect_manifest_basic(self) -> None:
        raw = (WIRE_DIR / "dialect_manifest_basic.bin").read_bytes()
        expected = json.loads((WIRE_DIR / "dialect_manifest_basic.json").read_text(encoding="utf-8"))
        decoded = IndependentWireDecoder(raw).decode_dialect_manifest()
        self.assertEqual(decoded["dialect"], expected["dialect"])
        self.assertEqual(decoded["content_type"], expected["content_type"])
        self.assertEqual(decoded["vss_media_type"], expected["vss_media_type"])
        self.assertEqual(decoded["elements"], expected["elements"])
        self.assertEqual(decoded["modifiers"], expected["modifiers"])
        self.assertEqual(decoded["native_functions"], expected["native_functions"])
        self.assertEqual(decoded["capability_ids"], expected["capability_ids"])


class TestWireNegativeFixtures(unittest.TestCase):
    def _expect_render_commit_error(self, filename: str, expected_reason: str) -> None:
        raw = (WIRE_DIR / filename).read_bytes()
        with self.assertRaises(IndependentWireError) as ctx:
            IndependentWireDecoder(raw).decode_render_commit()
        self.assertEqual(ctx.exception.reason, expected_reason, f"{filename}: got {ctx.exception}")

    def test_invalid_magic(self) -> None:
        self._expect_render_commit_error("invalid_magic.bin", "InvalidMagic")

    def test_invalid_input_tag_7_attribute_mutation(self) -> None:
        raw = (WIRE_DIR / "invalid_input_tag_7_attribute_mutation.bin").read_bytes()
        with self.assertRaises(IndependentWireError) as ctx:
            IndependentWireDecoder(raw).decode_input_event()
        self.assertEqual(ctx.exception.reason, "InvalidTag")

    def test_invalid_utf8_in_string(self) -> None:
        self._expect_render_commit_error("invalid_utf8_in_string.bin", "InvalidUtf8")

    def test_oom_prealloc_bomb_str_list(self) -> None:
        raw = (WIRE_DIR / "oom_prealloc_bomb_str_list.bin").read_bytes()
        self.assertEqual(len(raw), 32)
        self._expect_render_commit_error("oom_prealloc_bomb_str_list.bin", "LimitExceeded")

    def test_oom_prealloc_bomb_ops(self) -> None:
        self._expect_render_commit_error("oom_prealloc_bomb_ops.bin", "LimitExceeded")

    def test_oom_prealloc_bomb_children(self) -> None:
        self._expect_render_commit_error("oom_prealloc_bomb_children.bin", "LimitExceeded")

    def test_trailing_bytes(self) -> None:
        self._expect_render_commit_error("trailing_bytes.bin", "TrailingBytes")

    def test_truncated_frame(self) -> None:
        self._expect_render_commit_error("truncated_frame.bin", "UnexpectedEof")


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

        vss = json.loads((FIXTURES_DIR / "vss" / "vss_conformance.json").read_text(encoding="utf-8"))
        vss_ids = {c["id"] for c in vss["cases"]}
        self.assertEqual(
            vss_ids,
            {
                "pascal_case_link_and_title_styled",
                "boolean_attr_false_and_zero",
                "attr_one_way_read_and_fallback",
                "var_cycle_and_bomb_cap",
                "supports_modifier_probe",
            },
        )

        sec = json.loads((FIXTURES_DIR / "security" / "url_and_injection.json").read_text(encoding="utf-8"))
        urls = {v["url"]: v for v in sec["url_vectors"]}
        for must_deny in (
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            ":javascript:alert(1)",
            "  javascript:alert(1)",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
            "intent://scan/#Intent;end",
            "content://settings/secure",
            "data:text/html,<script>alert(1)</script>",
            "https://example.com/\r\nX-Injected: 1",
            "https://example.com/\u0000evil",
            "fyre://showcase/../../etc/passwd",
            "fyre://showcase/%2e%2e/admin",
        ):
            self.assertIn(must_deny, urls)
            self.assertEqual(urls[must_deny]["allowed_contexts"], [])
        self.assertEqual(sec["font_extension_allowlist"]["allowed"], ["ttf", "otf", "woff2", "ttc"])

        caps = json.loads((FIXTURES_DIR / "capabilities" / "schemas.json").read_text(encoding="utf-8"))
        self.assertEqual(len(caps["canonical_ids"]), 7)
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
            "input_event_tag = 7",
        ):
            self.assertTrue(any(rx.search(sample) for rx in compiled), f"Banned sample not matched: {sample}")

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
