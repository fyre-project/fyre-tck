# Fyre Technology Compatibility Kit (`fyre-tck`)

Executable conformance test vectors, golden binary wire fixtures, and static-audit tooling for all **Fyre** native UI clients, Layer-1 bridges (`fyre-bridge-rs`, `fyre-bridge-cpp`, Swift, Kotlin/JNI, Go/cgo), and `crane-mock` engines.

**Protocol Alignment:** `FYRE_WIRE_V2` (`0x46595202`, little-endian on-wire bytes `02 52 59 46`) · `client-spec` 2.0.0 · VML 2.2.0 · VSS 1.2.0. The kit and `crane-mock` have no versions: a client names the commits that it uses.

---

## Core Architectural Invariants Enforced

- **Strict Unidirectional Data Flow (ZERO two-way bindings):** `InputEvent` permits tags `0..7` **only** (`0=activate`, `1=edit_control` with trailing `u64 edit_revision`, `bool is_final` and `bool is_from_user`, `2=key` with `opt_u64 node_id`, `3=ime`, `4=focus`, `5=hover`, `6=custom_event`, `7=set_validity`). Every other tag **MUST** be rejected with `InvalidTag`, and no event changes an attribute.
- **Reconciliation Acknowledgement:** `RenderOp.SetControlState` (tag `6`) carries trailing `u64 acknowledged_edit_revision` (`0` = authoritative server override).
- **Binary Font Payloads:** `CRANE_EVENT_FONT_FACE` (kind `7`) encodes `tab_id: u64`, `node_id: u64`, `family: str`, `weight: u16`, `style: u8`, `display: u8`, `src_url: opt_str` (null without a valid address), `font_bytes: opt_bytes` (raw binary SFNT bytes — **not** UTF-8 `str`).
- **Physical `CSSEnv` Order:** Encodes 5 little-endian IEEE-754 `f64` values in CSS Env Level 1 clockwise order: `safe_area_top`, `safe_area_right`, `safe_area_bottom`, `safe_area_left`, `keyboard_height`.
- **One Way to Repair:** A client that misses a commit, or cannot decode or apply one, keeps its tree and calls `requestResync` once. It then drops everything until a full copy arrives (a commit that starts with `reset_document`), and accepts that copy with any newer number.
- **The Root Is the `<body>`:** The root of every page is its `<body>`. A client shows only what is in it.
- **All or Nothing:** An operation that names an unknown node, an unknown parent or an index outside of `style_table` undoes its whole commit.
- **Own Sites Only:** Only the app's own sites are shown in the app and can call native code.
- **Defensive Wire Decoding:** Pre-allocation bounds checking against remaining bytes and `MAX_LIST_ITEMS`, strict UTF-8 validation on `str`, iterative 2,000+-depth decoding without call-stack recursion, and exact-consumption trailing-byte rejection.

---

## The Twelve Conformance Suites

| # | Suite Directory | Files | Purpose |
|---|---|---|---|
| 1 | `fixtures/wire/` | `manifest.json`, 49 valid `.bin`+`.json` pairs, 23 invalid `.bin` files | One golden `FYRE_WIRE_V2` fixture for every record in sections 4.2 and 11.3 of the client spec, and 23 that a decoder must refuse. See [below](#wire-fixtures). |
| 2 | `fixtures/store/` | `sequence_and_atomicity.json` | `cases`: 7 `FyreNodeStore` vectors for sequence numbers, atomic rollback, and `edit_revision`/`acknowledged_edit_revision` reconciliation without client DOM attribute writeback. `scenarios`: 30 vectors in one common format for the repair after lost commits and for commits that are applied as a whole or not at all. `typing_scenarios`: 20 vectors for what a text field shows when answers of the page are late, and which part of it is selected. |
| 3 | `fixtures/vss/` | `vss_conformance.json`, `media_features.json`, `prepared_modifiers.json`, `policies.json`, `addresses.json` | 42 VSS vectors: PascalCase `<Link>`/`<Title>` preservation & styling, `disabled="false"`/`"0"` and `aria-disabled` vs `:disabled`, one-way `attr(accent type(<color>), #007AFF)`, `var()` cycle & billion-laughs bomb caps, tokens that are made of others or of an attribute, `@supports` modifier probing, also of names with dots, what `attr()` inserts with and without a type, missing attributes, arguments that take a name, `attr()` in an address, secrets of any dialect, the value of a hidden element, `media` of a `<style>`, stylesheets with `disabled`, their order, those and fonts at an address with a user name, the states of an element in any dialect, attributes with signs in their names, `:checked` and the value of a control, the selectors of forms such as `:invalid`, controls in a disabled element, and the order of modifiers that only fit one type of element. And 127 media queries on six devices, with every parameter of the client profile. And 7 scenarios for modifiers for which a client has to prepare an element. And 17 pages whose server says with `Content-Security-Policy` which stylesheets, `<style>` elements and `style` attributes count. And 26 addresses in styles, with the server that each of them means, and what the engine completes before the client gets the statement. 22 of them also run in a browser. |
| 4 | `fixtures/security/` | `url_and_injection.json`, `debug_server.json` | 190 addresses, each with its page, its use (`navigation_link`, `deep_link`, `link`, `share_link`, `image`, `font`) and its redirects. The client resolves each one with the WHATWG URL algorithm, which the engine offers as `crane_resolve_url`, and then allows or refuses it. For `navigation_link` and `link`, the engine does that itself, after the tap. And 34 requests to the servers of a debug build (`debug_server.json`), for a client that has such a server itself: which ones it answers, by their `Host`, their `Origin` and their token. Chrome 159 answers those for its DevTools in the same way, with one exception, which `differs_in` names. And 13 hosts for these servers, because only this computer may reach them. |
| 5 | `fixtures/capabilities/` | `schemas.json` | Machine-checkable contracts for all 8 canonical capability IDs (`fyre.clipboard`, `fyre.filePicker`, `fyre.files`, `fyre.share`, `fyre.haptics`, `fyre.geolocation`, `fyre.motion`, `fyre.notifications`), forbidden aliases, forbidden `fyre.filePicker.list`, forbidden fake coordinates, strict finite-float checks, and 17 answers with files, because a page gets a file record and never a path. |
| 6 | `fixtures/unidirectional/` | `banned_patterns.json` | Static-audit regex rules enforcing zero forbidden two-way binding identifiers across specs, `crane-mock`, bridges, and client repositories. |
| 7 | `fixtures/navigation/` | `own_sites.json`, `leaving.json`, `stacks.json`, `files.json`, `saved_screens.json`, `back_and_forward.json`, `within_a_page.json`, `links.json`, `loading.json`, `taps.json`, `view_transitions.json`, `restart.json` | Which addresses are the app's own sites, and 84 cases for what happens to an address: `via` says what leads to it, `sites` lists the own sites in either form of their names, `has_user_activation` is the tap, however long the server needs after it, and `expected` says what must happen. And 122 scenarios for leaving a page and 26 cases for a browser (`leaving.json`), 21 scenarios for several stacks that share one history (`stacks.json`), and 49 answers of a server, 41 names of files and 30 scenarios for loading them (`files.json`). See [below](#leaving-a-page-several-stacks-and-files). And 10 scenarios for the lifecycle screens that a client keeps for 30 days: a page from a cache changes nothing in them. And 24 scenarios for "back" and "forward", to a page that has waited in the engine, to one that was built again and to another entry of the same page, and for a reload: what was typed, which views stay, which fonts the client loads again, and how a scroll view, a list and a list that grows later get back to their places. And 30 scenarios within one page: steps between its entries in the history, links to a place such as `#prices`, `autofocus`, and which entries have a native page of their own (`within_a_page.json`). And 25 scenarios for links (`links.json`): what a tap on one leads to, and how the next page comes if a router stops the `click` and opens it by itself. And 185 scenarios for pages that load, and 23 cases for a browser (`loading.json`): what the client hears before a page is there, whatever has led to it, and everything that can end this. And 20 scenarios for the end of a click (`taps.json`): the client hears of it after each tap, whatever comes of that. And 35 scenarios for what a script says about its next page with `document.startViewTransition()`, and 13 cases for a browser (`view_transitions.json`): whether the page is a push, a sheet, a cover or the new start, and when `update` runs. And 12 scenarios for a restart (`restart.json`): the system has ended the app, and the tab has its whole history again. See [below](#leaving-a-page-several-stacks-and-files). |
| 8 | `fixtures/calls/` | `page_calls.json`, `cancelled_requests.json` | Which capability calls need a tap, and which of them use it up, the five error names, and 54 calls from a page with the one answer that each must get. `file_reads` and `saved_names` say how many bytes `fyre.files` returns, and which file name it offers. And 8 scenarios for calls and dialogs that nobody waits for any more, because their page is gone, and for those of a page that is only covered. |
| 9 | `fixtures/events/` | `style_event_names.json`, `hover.json`, `fonts.json`, `refresh.json` | Event names that a modifier in a style must refuse, in other letter cases too, and names that are fine. And 6 scenarios for the pointer: a client only reports it while the page needs it. And 8 for the `@font-face` fonts of a page: which files the client loads, which file a name stands for, and that no custom event is sent. And 15 for the end of a pull (`refresh.json`): how long a page needs after the user has pulled a list down, with and without `event.waitUntil()`. After each step, `spins` says where a client still shows a spinner. |
| 10 | `fixtures/vml/` | `boolean_attributes.json`, `raw_text.json`, `attributes.json`, `documents.json`, `page_body.json`, `control_values.json` | 85 values of boolean attributes, 15 documents with raw text in `<style>` and `<script>`, and 18 with attributes that have no value, that hold line breaks, that have signs in their names or that the grammar refuses, each with what the parser must return. And 7 documents and 8 parts of one: the names of their elements, several elements in a part, and text directly in `<vml>` or `<head>`, which is not shown. And 6 pages with what a client shows of them: the root is always the `<body>`, and only its content is shown. And 176 controls with the value that the engine reads from their attributes, also if it is missing, wrong, a list or outside of its range, and 20 scenarios for what a page, a script and the user change later, and what is still there after "back". The value of a form control is in `value` and in one other word for it, and `value` counts first. A date, a number, a color and JSON are always written in the same way, a date in the time zone of the user. They also say which values the engine warns about, that no warning contains a secret, and which declarations of a control the engine refuses. |
| 11 | `fixtures/forms/` | `data.json`, `requests.json`, `events.json`, `checks.json`, `files.json`, `answers.json`, `scripts.json` | 498 cases for `<WebForm>`, which works like a form in a browser: what it sends (`data.json`) (112), how it sends it (`requests.json`) (77), which events the page hears (`events.json`) (91), which values are wrong (`checks.json`) (127), files (`files.json`) (26), where the answer of the server leads (`answers.json`) (42), and what a script finds (`scripts.json`) (23). 448 of them have the same page for a browser, and Chrome 159, Firefox 161 and WebKit of macOS 27.3 have shown that the results are right. See [below](#forms). |
| 12 | `fixtures/resources/` | `resources.json` | 211 scenarios for the images, fonts, 3D models and videos of a page, which the engine loads for the client ([Section 8.2](https://github.com/fyre-project/client-spec/blob/main/SPEC.md)): what `Content-Security-Policy` allows, where a redirect may lead, what another website allows (CORS), which page counts, `data:` addresses, the parts of a video, a file that the client still has, answers that come later, cancelled files, and what the client gets of a font that is broken or packed. And whether a page may load the parts of a stream, if the player loads them itself, and which websites it may show inside of it. 90 of them also run in a browser. See [below](#files-of-a-page). |

### Wire Fixtures

`manifest.json` lists every file with its `record_kind`, and its `event_kind` if it is the payload of a host event. Each `.json` has the fields of the record. Keys that the record does not have, such as `phase_name` or `sequence_str`, are only there to help.

A `record_kind` that ends in `Bundle` stands for several records of one kind: `u32 count`, then for each record `u32 len` and `len` bytes. The bundle is only the format of the file. A client decodes each entry by itself and compares it with the same entry in `records`.

| Record | Fixtures |
|---|---|
| `SubtreeNode`, `ControlState` | `subtree_node`, `control_states_all_10_tags` |
| `RenderCommit` (host event 1) | `render_commit_basic`, `render_commit_animation`, `render_commit_all_14_ops`, `render_commit_lifecycle_templates`, `render_commit_u64_max`, `deep_tree_2000` |
| `InputEvent` | `input_events_all_8_tags`, `input_events_text_editing` |
| Host events 2 to 6 | `host_event_navigation`, `host_event_navigation_restored`, `host_event_dialog_request`, `host_event_dialog_beforeunload`, `host_event_dialog_send_again`, `host_event_console`, `host_event_navigation_failure`, `host_event_connection_state` |
| Host event 7 | `font_face_binary`, `font_face_without_address` |
| Host events 8 to 12 | `host_event_open_url`, `host_event_open_url_in_a_window`, `host_event_call`, `host_event_measure`, `host_event_request_cancelled`, `host_event_hover` |
| Host events 13 and 14 | `host_event_invalid_controls`, `host_event_dismiss` |
| Host events 15 to 18 | `host_event_beforeunload`, `host_event_tab_destroyed`, `host_event_file`, `host_event_file_progress` |
| Host events 19 to 23 | `host_event_navigation_started`, `host_event_navigation_aborted`, `host_event_resource`, `host_event_activated`, `host_event_refreshed` |
| What else a client sends | `client_profile`, `dialect_capabilities`, `css_env_physical`, `reachability_state`, `dialog_response`, `call_responses_all_3_tags`, `file_responses`, `resource_requests`, `web_frames`, `devtools_options`, `dialect_manifest_basic` |
| What the engine says about the servers of a debug build | `devtools_infos` |
| Must be refused | `invalid_magic`, `invalid_magic_v1`, `invalid_input_tag_8_attribute_mutation`, `invalid_open_url_target`, `invalid_request_cancelled_kind`, `invalid_file_state`, `invalid_abort_reason`, `invalid_resource_kind`, `invalid_resource_part`, `invalid_resource_failure`, `invalid_element_state`, `invalid_form_role`, `invalid_control_state_schema`, `invalid_link_opens`, `invalid_call_response_tag_3`, `invalid_utf8_in_string`, `oom_prealloc_bomb_str_list`, `oom_prealloc_bomb_ops`, `oom_prealloc_bomb_children`, `oom_prealloc_bomb_templates`, `trailing_bytes`, `truncated_frame`, `truncated_call` |

### Forms

A case is a page, what happens there, and what has to come out. Every case has these fields:

| Field | What it says |
|---|---|
| `name`, `standard`, `description`, `note` | What the case is about, and the section of the [HTML standard](https://html.spec.whatwg.org/multipage/forms.html) that says it |
| `url`, `vml` | The address of the page, and what is in its `<body>` |
| `listeners` | What scripts of the page do when they hear an event, such as `preventDefault` |
| `steps` | What the user or a script does, one after the other |
| `events` | Each `click` of a button, `submit`, `invalid`, `formdata` and `reset` that the page hears, in this order |
| `request` | The method, the whole address, the content type and the body, or null if nothing is sent |
| `invalid_controls`, `told` | The controls with a wrong value that the engine reports in the last step, and the one that the user sees a message about |
| `dismiss` | What the engine reports when the form closes the sheet around it (`method="dialog"`), or null |
| `html`, `differs_in` | The same page for a browser, and the browsers that do something else than the case, or sometimes do |
| `profile` | Only in cases about another device, such as a TV: what the window says about itself, in place of the `profile` at the top of the file |
| `headers` | Only in cases about what a server allows: the headers with which it sends the page, such as `Content-Security-Policy` |
| `event_names` | Only in cases about `input`, `change` and `popstate`: the events that count, in place of the five above |
| `needs` | Only in cases that not every engine can run. An engine leaves out what it cannot do, as `crane-mock` does with all of them: `scripts` (it runs the JavaScript of a page), `headers` (a test can see all headers of a request), `encodings` (it writes every encoding of the web), and `patterns` (it reads every regular expression of JavaScript) |
| `opens` | Only if the address does not go to the tab: what the client gets with `CRANE_EVENT_OPEN_URL`. In all other cases, it gets none |

In `answers.json`, it goes on after the form is sent. The user has come to the page from `/start`. In place of `request` and the fields below it, these cases have:

| Field | What it says |
|---|---|
| `answers` | What the server answers, one after the other. After the last one, it always answers with a page |
| `requests` | All requests that it gets, without the fragment of the address |
| `while_it_loads` | Only if the steps come before the page has loaded completely |
| `can_begin` | Only for a browser: what it may ask for, too, before a later plan counts, or because it does not have a page any more |
| `history` | The address of each entry, and which one is in front |
| `shows` | The address that the user sees at the end, and whether it is still the same page, with everything that was typed |

In `scripts.json`, `script` takes the place of the steps. It is the content of an `async` function that runs once the page is there, and `returns` is what it gives back, as JSON. In `requests.json`, a `request` can have `headers`: null means that the header must be missing.

For an engine, `elements`, `file_modifiers` and `profile` at the top of each file say what a client for SwiftUI has told it.

The boundary of a `multipart/form-data` body is a different one each time. Take it from the content type, where it comes after `boundary=`, and write `BOUNDARY` in its place, there and in the body. Then both are plain texts.

### Leaving a Page, Several Stacks, and Files

`leaving.json` plays each row of the table in [Section 9.5 of the client specification](https://github.com/fyre-project/client-spec/blob/main/SPEC.md#95-leaving-a-page): the user says yes, the user says no, the script of the page hangs, and the user has done nothing on the page. `files.json` has the table of [Section 9.6](https://github.com/fyre-project/client-spec/blob/main/SPEC.md#96-files-from-a-server), names that want to deceive the user, and how a file gets to the disk, also after a broken connection and after `retryFile`.

`stacks.json` is about an app with a back stack in each of its tabs ([Section 9.1](https://github.com/fyre-project/client-spec/blob/main/SPEC.md#91-navigationcoordinator-history--covered-pages)). After each step, it also has:

| Field | What it says |
|---|---|
| `client_calls` | What the client calls: `returnToEntry` with the entries that the user leaves, the last one first, and `forgetEntry`. A native page can stand for several entries, and then the user leaves all of them |
| `history` | What a script sees: all entries, and the one in front |
| `stacks` | What the stack in each tab shows, from the bottom to the top |
| `tab` | The tab that the user sees. A script can lead to a page in another one |
| `text` | What the text field in this tab shows, so that nothing is lost that the user has typed |

A scenario is a list of steps. Each one says what somebody does, and `expected` lists what happens then, in this order:

| Entry | Who gets it |
|---|---|
| `server_gets` | The server gets a request |
| `page_hears` | The page hears `beforeunload` |
| `client_gets` | The client gets a message of the engine, with its `event_kind` |

`within_a_page.json` has such scenarios for a page with several entries in the history, and for links to a place on a page. The server has `vml` at every address, but at `/other` it has the page in `other`, which shows something else. There, `page_hears` also stands for `popstate` and `hashchange`, and `client_gets` also for the commits with commands for scrolling and for the focus. After each step, it also has:

| Field | What it says |
|---|---|
| `scrolled_to` | How far the page has scrolled. Everything on it is 2,000 points high |
| `focus` | The text field that has the focus, or null |
| `target` | The element that `:target` finds, or null |
| `stack` | What a client with a native stack shows: the address of each native page, from the bottom to the top. Only a push (`presentation_hint` 1) has a native page of its own. Every other entry has the one of the entry before it |

Chrome 159, Firefox 161 and WebKit of macOS 27.3 have shown that they are right. `differs_in` names the browsers that do something else.

`links.json` has such scenarios for a tap on a link ([Section 9.1](https://github.com/fyre-project/client-spec/blob/main/SPEC.md#91-navigationcoordinator-history--covered-pages)). `elements` says what the client has told the engine about its links: which attributes have the address, and whether the next page comes in place, as a push or in the browser. `stopped` says that a script of the page calls `preventDefault()` during the `click`. In `page_hears`, `id` is the element that was clicked. In a navigation event, `source` is the `id` of the element that `source_node_id` names, or null.

`loading.json` has such scenarios for a page that a server has not sent yet ([Section 4.2](https://github.com/fyre-project/client-spec/blob/main/SPEC.md)). There, the server only answers when a step says so: `server` is `answers`, `url` is the request, and `answer` is what it sends, or the page if there is none. Before that, somebody else can do something. If two requests wait, the server always answers to the last one first. In the event that a page begins to load (`event_kind` 19), `entry_index` stands for the entry with this `entry_key`, and is null for a new page. `first_steps` come before the steps of each scenario, unless `starts_empty` is true. In `browser_cases`, `shows` is the address that a browser shows in the end.

`taps.json` has such scenarios for `CRANE_EVENT_ACTIVATED` (`event_kind` 22), which comes after each `activate` ([Section 4.2](https://github.com/fyre-project/client-spec/blob/main/SPEC.md)). A client can show a row as pressed until then. `id` is the element that `node_id` names. There, too, the server only answers when a step says so, so the click is over before the next page comes. `calls` is what a script does during the `click`. With `confirm`, it opens a dialog, and then `calls` of the step in which the user `answers` is what it does after that. A browser has no such event, so there are no cases for one.

`view_transitions.json` has such scenarios for `document.startViewTransition({ types, update })`. `update` runs from the step that calls this function until `transition.updateCallbackDone` settles, and `transition` names the one that is meant. A new entry in between has the hint that `types` names. If a script has made the entry right before, the client hears of the hint later, with `kind` 2. That has to come before `changes`, which stands for a commit with a change of the page. The `browser_cases` say when an engine calls `update` and when the promises of a transition settle. Chrome 159, Firefox 161 and WebKit of macOS 27.3 do all of that.

`restart.json` has such scenarios for a tab that comes back after the system has ended the app ([Section 4.4](https://github.com/fyre-project/client-spec/blob/main/SPEC.md)). In the step `restarts_the_app`, the client calls `saveTab`, a new engine starts, and the client gives it the same bytes with `restoreTab`. Only the engine can read them, so the kit does not say what is in them. `is_damaged` means that only the first half of them is there. After each step, the scenario has all that should be the same as before:

| Field | What it says |
|---|---|
| `history` | What a script sees: all entries, and the one in front |
| `state`, `session_storage` | What the scripts keep: `history.state` as JSON, and what is in `sessionStorage` |
| `typed` | What the user has typed, by the `id` of each control |
| `scrolled_to` | How far the page has scrolled |
| `stack`, `sheets` | What a client with a native stack shows: the address of each native page, from the bottom to the top, and of each sheet in front of them, the first one first |

Browsers do not all do the same after a restart, so an engine does here what most of them do, or what Chrome does:

| After a restart | Chrome 159 | Firefox 161 | WebKit of macOS 27.3 | Here |
|---|---|---|---|---|
| All addresses, and where each page was scrolled to | yes | yes | yes | yes |
| Which pages load at once | the one in front | the one in front | the one in front | the one in front |
| `history.state` and `sessionStorage` | yes | yes | no | yes |
| What the user has typed | on every page | on the page in front | no | on every page |
| A password, and what has `autocomplete="off"` | no | no | no | no |
| A code (`one-time-code`) and the number of a card (`cc-number`) | yes | no | no | no |

Everything is about time that a test can move by itself, so no test has to wait for a real second. `client_waits` is for a client: it moves nothing by itself, but asks the engine first.

A browser does some of this in another way, because it has no covered pages. `browser_cases`, and `in_a_browser` in each case for files, say what it does.

### Files of a Page

In `resources.json`, `headers` are what the server has sent with the page. Each step is something that the client or the server does, and `expected` lists what happens then, in the same form as above. In `server_gets`, there are only the headers that count: `origin`, `accept`, `range`, `if_none_match` and `if_modified_since`. `client_gets` has the parts of `CRANE_EVENT_RESOURCE`, and `event_kind` 4 for the message in the console that says why a file does not load. The engine can divide the bytes of a file as it likes, up to 256 KB for each event. So the kit only compares all bytes that come one after the other.

In the steps with `asks`, the client loads nothing. It only wants to know from which `urls` the page may load, because the player loads the parts of a stream itself. They are relative to `base`, the address of the playlist. `allowed` has an answer for each of them. `expected` then only has the messages in the console, one for each website and each reason. The `kind` of everything that a playlist names is `part`: a part, its start, a key or another playlist. Only such a file can be in a `data:` address whatever its type is and whatever the policy says. Chrome and WebKit do the same.

In the steps with `shows`, the client wants to show a website inside of the page, in a web view of its system. `web_frame` is what it gets for that, or null if the page may not show the website. Its `policy` is the part of `Content-Security-Policy` that counts for websites: the web view checks the next addresses with it, after a redirect or a tap on a link. What a website may do in the web view is not in the kit, because only the web view decides that. [Section 8.2](https://github.com/fyre-project/client-spec/blob/main/SPEC.md) has the rules.

90 scenarios have `differs_in`, so they also run in a browser. Chrome 159, Firefox 161 and WebKit of macOS 27.3 have shown that they are right. Firefox plays no streams, and there are four other exceptions: Chrome also tells the own website for which page a font is, WebKit uses a font of another website without its permission, in WebKit, `img-src *` also stands for `data:`, and WebKit looks at less of a font before it uses it. In each of them, the engine does what the two others do.

The cases for an `image` and a `font` in `fixtures/security/` also count for the engine: it refuses the same addresses as the client.

---

## Directory Layout

```text
fyre-tck/
├── LICENSE
├── README.md
├── generator/
│   └── generate_fixtures.py      # Deterministic stdlib-only Python 3 generator
├── fixtures/
│   ├── wire/                     # manifest.json + 48 valid (.bin/.json) + 23 invalid (.bin)
│   ├── store/sequence_and_atomicity.json
│   ├── vss/                      # vss_conformance.json + media_features.json + prepared_modifiers.json + policies.json + addresses.json
│   ├── security/                 # url_and_injection.json + debug_server.json
│   ├── capabilities/schemas.json
│   ├── unidirectional/banned_patterns.json
│   ├── navigation/               # own_sites.json + leaving.json + stacks.json + files.json + saved_screens.json + back_and_forward.json + within_a_page.json + links.json + loading.json + taps.json + view_transitions.json + restart.json
│   ├── calls/                    # page_calls.json + cancelled_requests.json
│   ├── events/                   # style_event_names.json + hover.json + fonts.json + refresh.json
│   ├── vml/                      # boolean_attributes.json + raw_text.json + attributes.json + documents.json + page_body.json + control_values.json
│   ├── forms/                    # data.json + requests.json + events.json + checks.json + files.json + answers.json + scripts.json
│   └── resources/resources.json
├── scripts/
│   ├── run-tck.py                # Conformance runner & static auditor (stdlib-only)
│   ├── compare-with-browsers.py  # Runs cases in Chrome, Firefox and WebKit (macOS)
│   └── web-view.swift            # The WKWebView for it, which nobody sees
└── tests/
    └── test_tck.py               # Independent Python decoder & self-test suite
```

---

## Running `fyre-tck`

All tooling uses **Python 3 standard library only** (zero `pip` dependencies). If Node.js is installed, one unit test compares the resolved addresses with its WHATWG URL parser.

### Self-Test (Determinism + Independent Decoder + Live Zig `crane-mock` Verification)

```bash
# Regenerate fixtures deterministically
python3 generator/generate_fixtures.py

# Run full TCK self-test (validates JSON suites, byte-identical regeneration,
# independent Python wire decoder, and in crane-mock itself the wire format, the addresses, the servers of a debug build, the values of controls,
# the states that selectors find, leaving a page, several stacks, steps and jumps within a page, links, pages that load, what a script says about its next page, a restart, files from a server, files of a page, and all cases of forms)
./scripts/run-tck.py --self-test

# The same with a crane-mock that lies right next to fyre-tck
./scripts/run-tck.py --self-test --projects-root ..

# Machine-readable JSON summary
./scripts/run-tck.py --self-test --json

# Run unittest suite
python3 -m unittest discover -s tests -v
```

### Comparing With Browsers

```bash
# Runs every case for a browser in Chrome, Firefox and WebKit: for forms, for leaving a page, for steps and jumps within a page, for pages that load, and for files
./scripts/compare-with-browsers.py

# Only some of them
./scripts/compare-with-browsers.py --suite forms --browser firefox --case return_
```

It needs macOS, Google Chrome and Firefox in `/Applications`, and Xcode for the WKWebView. No window appears, nothing makes a sound, no file is saved, and each browser gets a new profile that is removed at the end. It says where a browser does something else than a case. Exit code `0` means that every such difference is in `differs_in`.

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
- Environment variable `FYRE_TCK_DIR` is set to the absolute path of `fyre-tck` (e.g., `/path/to/fyre-tck`).
- The adapter MUST execute the client's native conformance tests against `$FYRE_TCK_DIR/fixtures/` covering:
  1. Decoding every valid golden binary fixture in `$FYRE_TCK_DIR/fixtures/wire/` and asserting exact field equality against the companion `.json`.
  2. Rejecting every invalid binary fixture in `$FYRE_TCK_DIR/fixtures/wire/` cleanly with no panic, crash, leak, or OOM.
  3. Verifying `$FYRE_TCK_DIR/fixtures/store/sequence_and_atomicity.json`, `vss/vss_conformance.json`, `vss/media_features.json`, `vss/prepared_modifiers.json`, `vss/policies.json`, `vss/addresses.json`, `security/url_and_injection.json`, `security/debug_server.json`, `capabilities/schemas.json`, `navigation/own_sites.json`, `navigation/leaving.json`, `navigation/stacks.json`, `navigation/files.json`, `navigation/saved_screens.json`, `navigation/back_and_forward.json`, `navigation/within_a_page.json`, `navigation/links.json`, `navigation/loading.json`, `navigation/taps.json`, `navigation/view_transitions.json`, `navigation/restart.json`, `resources/resources.json`, `calls/page_calls.json`, `calls/cancelled_requests.json`, `events/style_event_names.json`, `events/hover.json`, `events/fonts.json`, `events/refresh.json`, `vml/boolean_attributes.json`, `vml/raw_text.json`, `vml/attributes.json`, `vml/documents.json`, `vml/page_body.json`, `vml/control_values.json`, `forms/data.json`, `forms/requests.json`, `forms/events.json`, `forms/checks.json`, `forms/files.json`, `forms/answers.json`, and `forms/scripts.json`.
- Exit code `0` signals `PASS`; any non-zero exit code signals `FAIL`.

---

## License

MIT License — Copyright (c) 2026 Brian Cardarella. See [LICENSE](LICENSE).
