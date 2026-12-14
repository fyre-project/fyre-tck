# Fyre Technology Compatibility Kit (`fyre-tck`)

Executable conformance test vectors, golden binary wire fixtures, and static-audit tooling for all **Fyre** native UI clients, Layer-1 bridges (`fyre-bridge-rs`, `fyre-bridge-cpp`, Swift, Kotlin/JNI, Go/cgo), and `crane-mock` engines.

**Protocol Alignment:** `FYRE_WIRE_V1` (`0x46595201`, little-endian on-wire bytes `01 52 59 46`) · `crane-mock v0.3.0` · `client-spec v1.2.0` · `VML 2.1.0` · `VSS 1.1.0`

---

## Core Architectural Invariants Enforced

- **Strict Unidirectional Data Flow (ZERO two-way bindings):** `InputEvent` permits tags `0..6` **only** (`0=activate`, `1=edit_control` with trailing `u64 edit_revision`, `2=key` with `opt_u64 node_id`, `3=ime`, `4=focus`, `5=hover`, `6=custom_event`). Legacy tag `7` (`AttributeMutation`) **MUST** be rejected with `InvalidTag`.
- **Reconciliation Acknowledgement:** `RenderOp.SetControlState` (tag `6`) carries trailing `u64 acknowledged_edit_revision` (`0` = authoritative server override).
- **Binary Font Payloads:** `CRANE_EVENT_FONT_FACE` (kind `7`) encodes `node_id: u64`, `family: str`, `weight: u16`, `style: u8`, `display: u8`, `src_url: opt_str`, `font_bytes: opt_bytes` (raw binary SFNT bytes — **not** UTF-8 `str`).
- **Physical `CSSEnv` Order:** Encodes 5 little-endian IEEE-754 `f64` values in CSS Env Level 1 clockwise order: `safe_area_top`, `safe_area_right`, `safe_area_bottom`, `safe_area_left`, `keyboard_height`.
- **Defensive Wire Decoding:** Pre-allocation bounds checking against remaining bytes and `MAX_LIST_ITEMS`, strict UTF-8 validation on `str`, iterative 2,000+-depth decoding without call-stack recursion, and exact-consumption trailing-byte rejection.

---

## The Six Conformance Suites

| # | Suite Directory | Files | Purpose |
|---|---|---|---|
| 1 | `fixtures/wire/` | `manifest.json`, 7 valid `.bin`+`.json` pairs, 8 invalid `.bin` files | Golden `FYRE_WIRE_V1` records (`RenderCommit`, `u64::MAX`, all 7 `InputEvent` tags, binary `FontFacePayload`, physical `CSSEnv`, 2,000-deep `SubtreeNode`, `DialectManifest`) plus 8 adversarial rejection vectors (bad magic, tag 7, invalid UTF-8, 3 OOM pre-allocation bombs, trailing byte, truncated frame). |
| 2 | `fixtures/store/` | `sequence_and_atomicity.json` | 7 declarative `FyreNodeStore` vectors: sequence `0` rejection, duplicate idempotency, gap rejection with zero mutation, `u64::MAX -> 1` wraparound, atomic rollback on duplicate ID and cycles, and `edit_revision`/`acknowledged_edit_revision` reconciliation without client DOM attribute writeback. |
| 3 | `fixtures/vss/` | `vss_conformance.json` | 5 VSS 1.1 vectors: PascalCase `<Link>`/`<Title>` preservation & styling, `disabled="false"`/`"0"` vs `:disabled`, one-way `attr(accent type(<color>), #007AFF)`, `var()` cycle & billion-laughs bomb caps, and `@supports` modifier probing. |
| 4 | `fixtures/security/` | `url_and_injection.json` | 26-vector canonical URL allow/deny matrix across 6 contexts (`navigation`, `link`, `share`, `image`, `font`, `deep_link`) plus font extension allowlist (`ttf`, `otf`, `woff2`, `ttc`). |
| 5 | `fixtures/capabilities/` | `schemas.json` | Machine-checkable contracts for all 7 canonical capability IDs (`fyre.clipboard`, `fyre.filePicker`, `fyre.share`, `fyre.haptics`, `fyre.geolocation`, `fyre.motion`, `fyre.notifications`), forbidden aliases, forbidden `fyre.filePicker.list`, forbidden fake coordinates, and strict finite-float checks. |
| 6 | `fixtures/unidirectional/` | `banned_patterns.json` | Static-audit regex rules enforcing zero forbidden two-way binding identifiers across specs, `crane-mock`, bridges, and client repositories. |

---

## Directory Layout

```text
fyre-tck/
├── LICENSE
├── README.md
├── generator/
│   └── generate_fixtures.py      # Deterministic stdlib-only Python 3 generator
├── fixtures/
│   ├── wire/                     # manifest.json + 7 valid (.bin/.json) + 8 invalid (.bin)
│   ├── store/sequence_and_atomicity.json
│   ├── vss/vss_conformance.json
│   ├── security/url_and_injection.json
│   ├── capabilities/schemas.json
│   └── unidirectional/banned_patterns.json
├── scripts/
│   └── run-tck.py                # Conformance runner & static auditor (stdlib-only)
└── tests/
    └── test_tck.py               # Independent Python decoder & self-test suite
```

---

## Running `fyre-tck`

All tooling uses **Python 3 standard library only** (zero `pip` dependencies).

### Self-Test (Determinism + Independent Decoder + Live Zig `crane-mock` Verification)

```bash
# Regenerate fixtures deterministically
python3 generator/generate_fixtures.py

# Run full TCK self-test (validates JSON suites, byte-identical regeneration,
# independent Python wire decoder, and live Zig crane-mock/src/wire.zig cross-check)
./scripts/run-tck.py --self-test

# Machine-readable JSON summary
./scripts/run-tck.py --self-test --json

# Run unittest suite
python3 -m unittest discover -s tests -v
```

### Auditing & Testing Clients

```bash
# Audit & run adapter for one client
./scripts/run-tck.py --client fyre-swiftui

# Audit specs, crane-mock, and all clients under ../fyre-*
./scripts/run-tck.py --all

# JSON output for CI pipelines
./scripts/run-tck.py --all --json
```

Exit code is `0` **only** when every targeted static audit and client adapter reports `PASS` (any `FAIL` or `SKIP` exits non-zero).

---

## Client Adapter Protocol (`scripts/run-tck-adapter.sh`)

Every conformant Fyre client repository MUST provide an executable hook at:

```text
<client-repo>/scripts/run-tck-adapter.sh
```

When `scripts/run-tck.py` invokes the hook:
- Working directory is the client repository root.
- Environment variable `FYRE_TCK_DIR` is set to the absolute path of `fyre-tck` (e.g., `/Users/bcardarella/projects/fyre/fyre-tck`).
- The adapter MUST execute the client's native conformance tests against `$FYRE_TCK_DIR/fixtures/` covering:
  1. Decoding every valid golden binary fixture in `$FYRE_TCK_DIR/fixtures/wire/` and asserting exact field equality against the companion `.json`.
  2. Rejecting every invalid binary fixture in `$FYRE_TCK_DIR/fixtures/wire/` cleanly with no panic, crash, leak, or OOM.
  3. Verifying `$FYRE_TCK_DIR/fixtures/store/sequence_and_atomicity.json`, `vss/vss_conformance.json`, `security/url_and_injection.json`, and `capabilities/schemas.json`.
- Exit code `0` signals `PASS`; any non-zero exit code signals `FAIL`.

---

## License

MIT License — Copyright (c) 2026 Brian Cardarella. See [LICENSE](LICENSE).
