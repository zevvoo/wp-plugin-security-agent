# WordPress Plugin Security Analysis Agent — Project Status & Handoff

Last updated: 2026-07-03. This is the self-contained status/roadmap doc. The
per-phase task log with detailed review notes is in [`tasks/todo.md`](tasks/todo.md).
Coverage summaries: [`VULNERABILITY_COVERAGE.md`](VULNERABILITY_COVERAGE.md)
(at-a-glance) and [`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md) (why misses
happen, how to fix, limitations). Full walkthrough + glossary (all workflows,
architecture, techniques, and every term explained simply):
[`AGENT_GUIDE.md`](AGENT_GUIDE.md).

---

## 1. What this is

An LLM-assisted security analysis agent for WordPress plugin source code. Flow:

```
ZIP/folder → ingest → metadata + file classify → static analysis
  (Semgrep taint + custom WP rules, PHPCS/WPCS corroboration)
  → WordPress context (entrypoints, guards) → normalize + dedup
  → LLM review (validate / reduce FP / explain / patch) + RAG grounding
  → Markdown / HTML report  (+ SQLite history & version diff)
```

Design principle held throughout: **the LLM reviews SAST evidence; it is not the
primary scanner.** Custom WordPress Semgrep rules are the core.

---

## 2. Current status — MVP complete + hardened + validated

All 6 design phases done, plus extras. **90 tests passing.**

**Latest (2026-07-02):** Two taint-mode upgrades, both measured net-positive:
1. REST request params (`$request->get_param(...)`) added as taint sources to
   SQLi/XSS, and **SSRF** converted from pattern-either to **taint mode**
   (superglobal + REST sources, URL-focused sinks) — closes the REST-sourced gap
   and catches variable-flow superglobal SSRF (+4 real on canto).
2. **Arbitrary Option Update** (`options.yml`) converted to **taint mode**
   (request-controlled option NAME / user-meta KEY → `update_option`/
   `update_user_meta`, name-focused sink, empty sanitizer list) — now catches both
   real Option-Update CVEs (wp-gdpr, wpc-upsell) at the **exact sink line**, zero FP
   inflation. See §6/§6.1/§8.

| Area | Status |
|------|--------|
| Phase 1 — core scanner (CLI, ingest, metadata, classify, Semgrep runner, schema, pipeline) | ✅ |
| Phase 2 — WordPress context (entrypoints, guards, linker, unauth+sink generator) | ✅ |
| Phase 3 — custom Semgrep rules (taint: SQLi/XSS/SSRF/options/command-inj/code-inj/open-redirect/XXE/deser/LFI; + AJAX, REST) | ✅ |
| Phase 4 — LLM review (Anthropic + OpenAI + Mock providers, triage, structured JSON) | ✅ **now validated live** (OpenAI gpt-4o, 2026-07-02 — see §6.4) |
| Phase 5 — RAG (offline hash + OpenAI embeddings, vector store, retriever, 7-doc corpus) | ✅ |
| Phase 6 — reports (Markdown + self-contained HTML: dark default, toggle, collapsible) | ✅ |
| Phase 1b — PHPCS/WPCS runner (corroborate mode) + cross-tool dedup | ✅ |
| Finding DB (SQLite): `--save`, `history`, `diff` (new/fixed/moved) | ✅ |
| Real-CVE validation on downloaded plugins | ✅ (8 CVEs, see §6) |

Not done (post-MVP): Plugin Check (wp-cli; needs a WP install), Psalm, Web UI,
PDF reports.

---

## 3. Architecture map

```
agent/
  cli.py              # entrypoint: scan / history / diff; loads .env; flags below
  config.py           # YAML config loader (config/default.yaml, config/tools.yaml)
  pipeline.py         # orchestrator (ingest→scan→context→dedup→LLM→result)
  ingestion/          # plugin_ingestor (zip-slip guard, root detect), metadata_parser, file_classifier
  analysis/           # tool_runner (base), semgrep_runner (taint), phpcs_runner (WPCS)
  wordpress/          # php_text (brace-accurate scanner), php_index (func index),
                      # security_model (source/sink/sanitizer/guard sets + analyze_body),
                      # entrypoint_extractor, linker (FP reduce + escalate), entrypoint_findings
  findings/           # schema (Finding/Severity/Category/…), deduplicator (exact + cross-tool)
  llm/                # provider (Anthropic/OpenAI/Mock + factory), anthropic_client, openai_client,
                      # code_slice (+ helper inclusion), review_agent, prompts/triage.md, schemas/
  rag/                # embeddings (Hash/OpenAI), store, retriever, documents, knowledge/*.md (7 docs)
  reports/            # markdown.py, html.py, knowledge.py (per-category remediation)
  storage/            # db.py (SQLite: scans/findings, save/list/get/diff)
rules/semgrep/        # wordpress-{sqli,xss,ajax,rest,files,ssrf,options,command-injection,
                      #            code-injection,open-redirect,xxe,variable-overwrite}.yml
tests/                # 76 tests + fixtures/{vulnerable,safe}-plugins + entrypoints-demo
```

Key implementation choices:
- SQLi & XSS use **Semgrep taint mode** (not fragile pattern rules): tracks
  request→sink flow, honors WP sanitizers/escapers.
- PHPCS runs in **corroborate mode** by default: its lint noise (100s of findings)
  is suppressed to only those that agree with our precise engines → cross-tool
  confidence boost without flooding.
- Cross-tool dedup merges same (file,line,category) from different tools →
  `raw_evidence.also_detected_by`.
- LLM prompt includes the finding + code slice + **referenced helper function
  bodies** (so custom escaper wrappers like `lz_htmlizer` don't cause FPs).

---

## 4. How to run

```bash
cd "WP Security Analysis Agent"

# static only (no key needed)
PYTHONPATH="$PWD" python3 -m agent.cli scan <plugin.zip|folder> --report --html

# full pipeline (LLM validation + RAG + phpcs corroboration); key from .env
PYTHONPATH="$PWD" python3 -m agent.cli scan <plugin.zip> --rag --llm-provider openai --html --save

# history & version diff
PYTHONPATH="$PWD" python3 -m agent.cli history
PYTHONPATH="$PWD" python3 -m agent.cli diff <old_scan_id> <new_scan_id>

# tests
PYTHONPATH="$PWD" python3 -m pytest -q
```

Flags: `--report [path]` (Markdown), `--html [path]` (HTML), `--llm`,
`--llm-provider anthropic|openai|mock`, `--rag`, `--save`, `--scan-id <id>`, `--json`.

Exit codes: 0 clean, 3 has HIGH/CRITICAL, 1/2 error.

Downloading a plugin version for testing:
```bash
curl -o samples/<name>.zip https://downloads.wordpress.org/plugin/<slug>.<version>.zip
# verify a vulnerable version is still downloadable BEFORE relying on it:
curl -s "https://api.wordpress.org/plugins/info/1.0/<slug>.json"   # "Plugin not found" = removed
```

---

## 5. Environment / setup notes (this machine)

- Python 3.12; `semgrep` 1.168 installed (pip).
- **php 8.5 + composer + WPCS 3.3** installed (Homebrew + `composer global`); phpcs
  resolves from `~/.composer/vendor/bin/phpcs` (runner auto-detects).
- `openai` SDK installed. **`anthropic` SDK NOT installed; no ANTHROPIC_API_KEY.**
  Anthropic path is wired but never run live.
- `OPENAI_API_KEY` lives in `.env` (gitignored; CLI auto-loads via `_load_dotenv`).
  ⚠️ The originally-shared key was exposed in chat and should be rotated; never
  paste keys in chat — put them in `.env` or `export`.
- `.gitignore` covers `.env`, `samples/`, `reports/`, `*.sqlite`, workspaces.
- `pip install semgrep` downgraded some conda packages — a dedicated venv is advised.

---

## 6. Real-CVE validation results (14 CVEs / 15 rows, 12 classes)

| CVE | class | plugin / ver | result | notes |
|-----|-------|--------------|--------|-------|
| CVE-2020-27615 | SQLi | loginizer 1.6.3 | ✅ exact | `$_POST`→`$wpdb` at init.php:781/755 (the CVE query) |
| CVE-2023-6063 | SQLi | wp-fastest-cache 1.2.1 | ✅ exact | `$_COOKIE`→`$wpdb` at cache.php:486 (is_user_admin) |
| CVE-2020-11738 | Path Traversal | duplicator 1.3.24 | ✅ exact | `$_GET['file']`→fopen/readfile at duplicator.php:177/186 |
| CVE-2024-6651 | Reflected XSS | wp-file-upload 4.24.7 | 🟡 class-match | detected reflected XSS; advisory withholds exact line |
| CVE-2025-1232 | Stored XSS | site-reviews 7.2.4 | ❌ miss | store→custom ORM→output |
| CVE-2020-35489 | File Upload | contact-form-7 5.3.1 | ❌ miss | filename-sanitization logic flaw (not a dataflow) |
| CVE-2025-8085 | SSRF | ditty 3.1.57 | ⚙️ now covered* | was ❌ (REST `$request->get_param` source); REST params added as taint sources 2026-07-02. *ditty removed from wordpress.org → re-verified on synthetic REST fixture, not the original plugin |
| CVE-2020-24063 | SSRF | canto 3.0.8 | ❌ miss | source is `get_option()` (stored / 2nd-order) |
| CVE-2018-19207 | Missing Authorization | wp-gdpr-compliance 1.4.2 | ✅ exact | flagged the unauth entry `wp_ajax_nopriv_wpgdprc_process_action` at wp-gdpr-compliance.php:96 — the exact registration that makes the CVE reachable by anyone |
| CVE-2018-19207 | Arbitrary Option Update | wp-gdpr-compliance 1.4.2 | ✅ exact* | the CVE sink `update_option($option,$value)` at Ajax.php:70. *was ❌ (variable flow `$_POST['data']`→json_decode→esc_html→var); fixed by options.yml→taint mode 2026-07-02 |
| CVE-2025-30772 | Arbitrary Option Update | wpc-smart-upsell-funnel 3.0.4 | ✅ exact* | the CVE sink `update_option($name,$rules)` at line 731. *was ❌ (variable flow `$_POST['name']`→sanitize_key→var); fixed by options.yml→taint mode. NB still authenticated — the missing *capability* check itself is not modeled |
| CVE-2026-0910 | Unsafe Deserialization (Object Injection) | wpforo 2.4.13 | ❌ miss | `unserialize()` operates on DB/stored values (`$group['cans']`, `$forum['permissions']`), not `$_POST` — stored/2nd-order source |
| CVE-2025-2563 | Broken Access Control (priv-esc) | user-registration 4.1.1 | ❌ miss | `$user->set_role($data['role'])` — logic flaw; `set_role` is not a modeled sink |
| CVE-2014-5465 | Arbitrary File Read / LFI | download-shortcode 0.2.3 | ✅ exact | `$_GET['file']`→`readfile($filename)` at force-download.php:48 (+ flow 18/47); caught by p/php taint as Path Traversal |
| CVE-2019-25224\* | Command Injection | wp-db-backup 2.3.3 | ❌ miss | `exec("gzip $diskfile")` at wp-db-backup.php:1047; taint flows through `$this->backup_file` (object property, interprocedural) — beyond intra-file taint even with the new command-injection rule (§6.6). *advisory id approximate |

**Verified matches also confirmed via version diff** (loginizer 1.6.3→1.6.4:
the SQLi shows as `fixed`, XSS as `moved`).

### The coverage boundary (the key insight)

Detection depends on the **SOURCE and flow directness, not the vulnerability class**:

- ✅ **Detected**: a request **superglobal** (`$_GET/$_POST/$_COOKIE/$_REQUEST`)
  **or a REST param** (`$request->get_param(...)`, since 2026-07-02) flows
  **in-request** (directly *or through intermediate variables*) to a recognized
  sink, with no sanitizer. (SQLi, path traversal, arbitrary file read, LFI, reflected
  XSS, SSRF incl. cURL, arbitrary option/meta update, OS command injection, PHP code
  injection (eval/assert/create_function), object injection, open redirect, XXE,
  arbitrary file write, PHP variable overwrite.) Plus **unauthenticated (`nopriv`)
  entrypoints** flagged directly (Missing Authorization). Detection is variable-flow
  aware (taint mode) for all of these.
- ❌ **Missed**, grouped by cause:
  - **Stored / DB / option-sourced** taint (`get_option`, DB round-trip): stored
    XSS (site-reviews), SSRF (canto CVE), object injection (wpforo — `unserialize`
    on stored `$group['cans']`). Same root cause.
  - **Logic / validation flaws** (not dataflow): file upload (CF7), role
    assignment (`$user->set_role($data['role'])`, user-registration).
  - ~~**Direct-pattern rules defeated by variable flow**~~: was the SSRF *and* both
    Arbitrary-Option-Update CVEs — all now fixed by taint-mode conversions (§6.1/§6.2).
  - **Sanitizer-wrapped** (`esc_sql` on an unquoted field): WP Statistics-style
    SQLi — intentionally skipped (esc_sql is in our sanitizer list).

### 6.1 — 1순위 class validation (Missing Auth / Option Update / Deserialization, 2026-07-02)

Validated the three top-priority classes (§8) against real CVEs. **The pattern
repeats the SSRF story**: detection is gated by rule *shape*, not class.

- ✅ **Missing Authorization works — for `nopriv` (unauthenticated) entrypoints.**
  wp-gdpr-compliance 1.4.2 (CVE-2018-19207): the agent flagged the exact
  `wp_ajax_nopriv_wpgdprc_process_action` registration (line 96) — the unauth door
  that makes the whole CVE reachable. This is a real ✅ exact match for the class.
  - **Refinement (2026-07-02): a nonce alone no longer suppresses an unauth
    finding.** `entrypoint_findings` used to treat *any* guard (incl. a bare nonce)
    as protection; but on a public endpoint a nonce cannot authorize (attacker
    fetches a fresh one — exactly the wp-gdpr CVE). Suppression now requires a real
    **capability/login** check (`GuardAnalysis.has_authorization`). This recovered a
    high-value TP: wp-gdpr's nopriv `processAction` reaches
    `unserialize(base64_decode($session))` at Ajax.php:181 — **unauthenticated PHP
    object injection**, now flagged. Measured zero noise on clean plugins (§6.3).
  - **Boundary still open:** *authenticated-but-under-privileged*. wpc-smart-upsell
    3.0.4 (CVE-2025-30772) is a logged-in subscriber with a nonce but no capability
    check — the option-update **taint rule** catches its sink, but a general
    "authenticated handler missing `current_user_can`" detector is not modeled
    (deferred — high FP risk, see §8 #1c).
- ⚙️ **Arbitrary Option Update — was missed on BOTH real CVEs, now FIXED
  (2026-07-02).** Same root cause as the old SSRF miss: `options.yml` was a
  **direct-pattern** rule, but real code is variable-flow
  (`$x = sanitize_key($_POST['name']); update_option($x, …)`). Converted to **taint
  mode** focusing the sink on the option **NAME** / user-meta **KEY**, empty
  sanitizer list (integrity bug — `esc_html`/`sanitize_key` don't neutralize).
  Result: both CVEs now caught at the **exact sink line** (wp-gdpr Ajax.php:70,
  wpc-upsell line 731); zero FP inflation on the corpus (see §6.2). Precision comes
  from the name-focus: a request VALUE saved into a FIXED option name (the common
  legit settings-save) is still not flagged.
- ❌ **Object injection missed** (wpforo CVE-2026-0910): every `unserialize()` is on
  a DB/stored value, not `$_POST` — the stored-source boundary again. Not cheaply
  fixable.

### 6.2 — options.yml → taint mode: corpus measurement (2026-07-02)

Baseline vs. after; keep only if net-positive. Result — **kept.**

| target | before | after | delta |
|--------|-------:|------:|-------|
| classic-editor (clean) | 0 | 0 | — (no FP) |
| loginizer / duplicator / cf7 / canto / site-reviews / wp-fastest-cache | = | = | unchanged |
| fixture: vuln-demo | 8 | 8 | — (fixed option name → correctly not flagged) |
| fixture: safe-demo | 0 | 0 | — |
| **wp-gdpr-compliance 1.4.2** | 1 | **2** | **+1 Arbitrary Option Update** @ Ajax.php:70 (CVE-2018-19207 sink, exact) |
| **wpc-smart-upsell-funnel 3.0.4** | 0 | **1** | **+1 Arbitrary Option Update** @ line 731 (CVE-2025-30772 sink, exact) |
| fixture: option-update-demo (new) | — | 2 | tainted option name + user-meta key |
| fixture: option-safe-demo (new) | — | 0 | fixed name/key + tainted value → clean |

Net: +2 exact real-CVE detections, **zero FP inflation**. Precision from focusing
the sink on the option NAME / meta KEY (not the value).

### 6.3 — nonce ≠ authorization on unauth entrypoints: measurement (2026-07-02)

Refined `entrypoint_findings` to require a real capability/login check (not a bare
nonce) before suppressing an unauth sensitive-sink finding. Constraint: **must not
increase noise.** Result — **kept.**

- **Clean/established corpus unchanged**: classic-editor 0, loginizer, duplicator,
  cf7, canto, site-reviews, wp-fastest-cache, all fixtures — identical counts.
- **+2 findings, both true positives on vulnerable plugins**:
  - wp-gdpr 1.4.2: +1 **Unsafe Deserialization** — nopriv `processAction` reaches
    `unserialize(base64_decode($session))` at Ajax.php:181 (real unauth object
    injection; the handler has a nonce but no capability check).
  - wpforo 2.4.13: +1 **Missing Authorization** — nopriv `fb_auth` calls
    `update_user_meta` with a nonce but no capability check.
- wpc-upsell / user-registration: **+0** from this change (authenticated, not
  public).

Honesty note (unrelated to this change): measuring §6.2's option-taint rule on
user-registration 4.1.1 (a vulnerable plugin) surfaced 7 Arbitrary-Option-Update
findings — 5 MEDIUM, 2 auto-downgraded to LOW by the linker (capability present).
A few are *partially*-controlled names (`'prefix_' . $req . '_suffix'`, constant
value) that are low real-world value. These are on a *vulnerable* plugin (not a
clean one); a future precision tweak could downgrade concatenated-name option
sinks. The two real CVEs use fully-tainted bare-variable names, so tightening would
not regress them.

### 6.4 — LLM review: first LIVE validation (OpenAI gpt-4o, 2026-07-02)

Phase 4 had only ever run against the offline mock. Ran it live (`--llm
--llm-provider openai`, gpt-4o, per-finding structured JSON review) on real
findings. **The layer delivers its designed value — with one concrete, fixable
limitation.**

**✅ Confirms real vulnerabilities (keeps true positives):**
- wp-gdpr 1.4.2: **3/3 valid, high/high** (Missing Auth, Arbitrary Option Update,
  Unsafe Deserialization). Notably the model reasoned *on its own* that
  `check_ajax_referer` "does not protect against privilege escalation" — the same
  nonce≠authorization insight as §6.3.
- loginizer 1.6.3: **all 4 SQLi valid/high** (incl. the CVE lines 755/781) + 2 real
  XSS valid.

**✅ Reduces noise correctly (clears false positives with sound reasoning):**
- loginizer: 2/6 XSS → *invalid*. Both correct — (a) source is
  `get_site_url()`/`ABSPATH` (WP core, not attacker input); (b) output goes through
  the plugin's **custom `lz_htmlizer()` escaper** — the flagship custom-escaper case,
  cleared via the helper-function context Semgrep structurally can't use.
- canto 3.0.8: **10/21 → invalid**, mostly 7 over-broad Path-Traversal findings from
  the p/php community rules. Real SSRF in get.php/download.php kept valid/high.

**⚠️ Limitation found — reviewer is blind past the code slice.** The prompt gives
the model a fixed ±8-line window **around the SINK only**. When the taint SOURCE is
farther away, the model can't see it and conservatively dismisses a REAL finding as
"insufficient context." On canto this introduced **2 false negatives**: detail.php
(`$_REQUEST['app_api']`@25 → sink@38) and tree.php SSRF were downgraded to info/low,
even though they are the identical request→URL pattern the model correctly kept in
get.php/download.php. Net effect: LLM review dropped canto SSRF recall 4 → 2.
- **✅ FIXED (2026-07-02).** Semgrep OSS does not emit `dataflow_trace` here
  (`--dataflow-traces` produced nothing) and these canto files are top-level scripts
  (no enclosing function to include), so instead the **code slice was widened
  asymmetrically**: ~25 lines *before* the sink (config `llm.code_slice_context_before`)
  + 8 after, since a taint source is an assignment that precedes the sink. Plus a
  per-finding prompt note for taint-mode rules: "the engine already traced a request
  source to this sink — follow the intermediate variables upward before dismissing."
  - **Result (re-run live):** canto SSRF recall **2 → 4/4 valid/high** (detail.php,
    tree.php recovered). **No FP-clearing regression:** loginizer still correctly
    marks both the `get_site_url()` core-source and the custom `lz_htmlizer()` escaper
    as false. Side effect: with fuller context the reviewer also validated 5
    copy-media.php path-traversal findings it had dismissed under the narrow slice —
    defensible (real `$_POST`-influenced file ops, indirect via attachment guid); it
    still kept 2 as false, so discrimination is intact.
  - Unit test: `test_code_slice_asymmetric_context_shows_source_above_sink`.

### 6.5 — Consolidation / regression pass (2026-07-03)

After the session's cumulative changes (REST+SSRF+options taint, nonce≠auth,
LLM-slice fix), re-ran the whole corpus static-only + the full LLM pipeline to
confirm nothing regressed. **All green.**

- **Corpus regression (static):** clean plugins & all safe fixtures still **0**
  (classic-editor, safe-demo, rest-safe, opt-safe); every known CVE detection intact
  — loginizer 8, duplicator 57, wp-fastest-cache 7, canto 21 (4 SSRF), wp-gdpr 3
  (Missing Auth + Option Update + Object Injection), wpc-upsell 1. **84 tests pass.**
- **End-to-end artifact:** ran the full pipeline (ingest → semgrep taint + WP context
  → dedup → LLM review + RAG → report) on wp-gdpr 1.4.2 with
  `--llm --llm-provider openai --rag --html`. All 3 CVE facets surface; each finding
  renders Description / Evidence / Data Flow / **LLM Review (valid, high, accurate
  reasoning)** / Impact / Exploitability / Recommendation / **Suggested Patch**.
  Artifacts: `reports/wp-gdpr-report.{md,html}`. Pipeline confirmed coherent.

### 6.6 — Broaden validation: LFI/file-read + command injection (2026-07-03)

Validated two previously-untested classes (immediate-plan #1), then closed the gap
they exposed (#2).

- ✅ **Arbitrary file read / LFI DETECTED** — download-shortcode 0.2.3 (CVE-2014-5465):
  `$_GET['file']` → `readfile($filename)` flagged at the exact sink (force-download.php:48).
  The p/php taint rules already cover `readfile` variable-flow (labelled Path Traversal).
- ❌ **Command injection was uncovered** — the agent had **zero** command-injection
  detection (exec/system/etc. only reachable via the unauth-entrypoint path).
  wp-db-backup 2.3.3 `exec("gzip $diskfile")` exposed it.
- **Fix (net-positive, kept):** new `wordpress-command-injection.yml` (taint mode;
  superglobal+REST sources; sinks exec/system/shell_exec/passthru/popen/proc_open/
  pcntl_exec focused on the command arg; `escapeshellarg` sanitizer — `escapeshellcmd`
  deliberately excluded). Added `Category.COMMAND_INJECTION`.
  - Measured: new fixture `command-injection-demo` → **2 Command Injection** (exec +
    shell_exec); `command-safe-demo` (escapeshellarg) → **0**; **every clean/corpus
    plugin unchanged — zero noise**. **86 tests pass.**
  - **wp-db-backup stays a miss on purpose:** its taint flows through
    `$this->backup_file` (object property, across methods) — interprocedural, beyond
    Semgrep OSS intra-file taint. So the new rule covers direct/variable-flow command
    injection; the object-property/interprocedural case remains the known boundary.

### 6.7 — Broad class sweep: probe + 5 zero-noise rules (2026-07-03)

Systematically probed untested classes with a 10-case fixture; only **2/10** were
detected before (direct `unserialize($_POST)`, `unlink` file-delete). Closed the
clear gaps — **every rule kept only after measuring zero corpus noise** (user
constraint). **89 tests pass.**

| Class | Change | Result |
|-------|--------|--------|
| **Open Redirect** | new `wordpress-open-redirect.yml` (taint; wp_redirect/Location sinks; `wp_validate_redirect` sanitizer; **`$_SERVER` excluded** to avoid Host-header FPs) | detects `$_GET`→redirect; 0 corpus noise (dropped 2 duplicator `$_SERVER` FPs by design) |
| **PHP Code Injection** | new `wordpress-code-injection.yml` (taint; eval/assert/create_function) | detects `eval($_POST)`; 0 noise |
| **Object Injection** | `unserialize` rule direct→**taint** (+ DB-read & `intval` sanitizers) | now catches variable-flow (`$b=$_POST;unserialize($b)`); 0 noise |
| **LFI** | `include` rule direct→**taint** (+ `sanitize_key`/DB-read sanitizers) | now catches concatenated `include $_GET.'x'`; 0 noise |
| **XXE** | new `wordpress-xxe.yml` (taint; simplexml/loadXML) | detects untrusted-XML parse (medium-confidence; modern PHP mitigates by default); 0 noise |

**Two FPs found during measurement and designed out** (kept the no-noise promise):
- wpforo Forums.php:1069 — `unserialize($wpdb->get_var(... intval($_GET['id']) ...))`
  is **DB-sourced**, not request→unserialize. Fixed by treating DB-read helpers
  (`$wpdb->get_var/row/col/results`, `get_option/*_meta`) as sanitizers.
- wpforo settings.php:69 — `include ... . $imp_exp` where
  `$imp_exp = sanitize_key($_GET[...])` **and** allowlisted via `in_array`. Fixed by
  treating `sanitize_key` (strips `/` and `.`) as an LFI sanitizer.

**Not added (deliberate):**
- **Header injection** (`header("X: ".$_GET)`) — PHP blocks newlines in `header()`
  since 5.1.2, so response-splitting is mitigated at the language level. Low value.
- **XXE LIBXML_NOENT gate** — the precise "only if entity expansion enabled" form was
  finicky in Semgrep OSS; shipped the broader medium-confidence rule instead (0 noise
  on the corpus; may over-flag XML-importer plugins not in the corpus).

### 6.8 — Second probe: exec vectors (2026-07-03)

A 7-case probe of file-write / cURL / callable / variable-overwrite vectors. Already
covered: arbitrary file write (`file_put_contents`/`fopen` → Path Traversal),
dynamic `$fn()` call (p/php tainted-callable). Closed the rest — **all zero corpus
noise. 90 tests pass.**

| Class | Change | Result |
|-------|--------|--------|
| **cURL SSRF** | extend `wordpress-ssrf.yml` with `curl_setopt(CURLOPT_URL,…)` / `curl_init($url)` sinks | detects request→curl URL; 0 noise — **kept** |
| **PHP Variable Overwrite** | new `wordpress-variable-overwrite.yml` (`extract($_POST)`, single-arg `parse_str($_GET)`) | detects both; 0 noise — **kept** |
| ~~Request-controlled callable~~ | tried `call_user_func[_array]($cb)` in code-injection | **REVERTED** — too FP-prone (see below) |

New category: VARIABLE_OVERWRITE. Fixture: exec-vectors-demo (+ test).

**Reverted (measured, net-worse):** the `call_user_func[_array]($cb)` sink added **2
FPs on wpforo** (settings.php:170/177): `call_user_func($config[$_GET['tab']])` — only
the array KEY is request-derived, the callback is trusted config and `is_callable()`-
guarded, but Semgrep propagates taint through the array index. The direct
`call_user_func($_POST['fn'])` case is rare in real code, and dynamic `$fn()` is still
surfaced by the p/php tainted-callable rule. eval/assert/create_function stay.

**Verdict:** the LLM layer is real and valuable (confirms CVEs, clears genuine FPs
incl. custom escapers), but its accuracy is **bounded by slice context** — long
source→sink flows need the dataflow trace in the prompt. Cost/scale: reviews
findings ≥ medium severity, cap 25/scan; ~11–25 gpt-4o calls per plugin here.

⚠️ **Surprise / caveat**: BOTH real SSRF CVEs were originally missed — not for lack
of an SSRF rule, but because real-world SSRF sources are options/REST, not
superglobals. As of 2026-07-02 the SSRF rule is **taint mode** with REST params as
sources, so **REST-sourced SSRF (ditty-class) is now covered**; only the
**option/stored-sourced** case (canto CVE-2020-24063, `get_option`) remains out of
scope by design (§7). Bonus finding while validating: canto 3.0.8 also has **4
request-sourced** SSRF flows (`$_REQUEST['app_api']` → URL host of
`wp_safe_remote_get`, via intermediate variables) that the old direct-pattern rule
could not reach — now detected by the taint rule.

### REST-source improvement — corpus measurement (2026-07-02)

Method mirrors the stored-XSS experiment (§7): baseline vs. after, keep only if
net-positive. Result — **kept.**

| target | before | after | delta |
|--------|-------:|------:|-------|
| classic-editor 1.7.0 (clean) | 0 | 0 | — (no FP) |
| loginizer 1.6.3 | 8 | 8 | — |
| duplicator 1.3.24 | 57 | 57 | — (a body-only FP avoided via `focus-metavariable` on the URL arg) |
| contact-form-7 5.3.1 | 2 | 2 | — |
| canto 3.0.8 | 17 | 21 | **+4 SSRF** (real request→URL variable-flow, TPs) |
| site-reviews 7.2.4 | 2 | 2 | — |
| wp-fastest-cache 1.2.1 | 7 | 7 | — (superglobal SSRF preserved) |
| fixture: vuln-demo | 8 | 8 | — |
| fixture: safe-demo | 0 | 0 | — |
| fixture: rest-sources-demo (new) | — | 5 | REST SQLi + SSRF + XSS all fire |
| fixture: rest-safe-demo (new) | — | 0 | sanitized REST params → clean |

Net: recall gain (REST-source class + 4 canto TPs) with **zero FP inflation** on
clean plugins; the one candidate FP (duplicator: tainted POST *body*, hardcoded
URL) was designed out by focusing the sink on the URL argument only.

⚠️ Recent CVEs often **withhold the exact vulnerable location** (WPScan/Patchstack
redact it), so "exact-line match" is only verifiable for older/well-documented CVEs.

---

## 7. Known limitations & fixable gaps

| Limitation | Fixable? | Cost |
|------------|----------|------|
| DB/option-sourced taint (`get_option`) not tracked | model reads as untrusted sources | HIGH noise (see §8 stored-XSS experiment) |
| ~~REST params (`$request->get_param`) not a source~~ | ✅ **DONE 2026-07-02** — added as taint sources to SQLi/XSS/SSRF; measured net-positive (§6) | — |
| ~~Arbitrary Option Update rule is direct-pattern → variable-flow misses~~ | ✅ **DONE 2026-07-02** — `options.yml`→taint mode; both real CVEs now exact, zero FP (§6.2) | — |
| ~~Unauth finding suppressed by a bare nonce (nonce≠authorization)~~ | ✅ **DONE 2026-07-02** — suppression now requires capability/login (`has_authorization`); +2 TP, zero clean-plugin noise (§6.3) | — |
| Authenticated-but-no-capability-check handlers not modeled (§6.1) | flag AJAX/REST handlers lacking `current_user_can` | MED — FP risk, still deferred |
| ~~LLM reviewer blind past the ±8-line sink slice → dismisses TPs with distant sources (§6.4)~~ | ✅ **DONE 2026-07-02** — asymmetric slice (~25 before/8 after) + taint-tracing prompt note; canto SSRF recall 2→4, no FP-clearing regression | — |
| ~~No command-injection detection at all~~ | ✅ **DONE 2026-07-03** — `wordpress-command-injection.yml` (taint); direct/variable-flow covered, zero corpus noise (§6.6) | — |
| Command injection / taint through object properties across methods (wp-db-backup) | interprocedural — Semgrep OSS is intra-file | see Psalm row |
| Cross-request / stored flows (store→DB→output) | needs persistence modeling; Psalm also can't cross the DB boundary | not worth it |
| Logic/validation flaws (filename bypass) | needs semantic understanding | out of scope for SAST |
| Interprocedural in-request taint (deep call chains) | Psalm taint (with WP stubs) | HIGH setup, bounded payoff |

Decided against:
- **Interprocedural command-injection heuristic** (flag any `exec/system/...` whose
  command arg contains a variable, no source proof) — **built, measured, reverted
  (2026-07-03)**. Net-worse: added **9 false positives on duplicator alone** (a
  backup plugin legitimately shelling out `mysqldump`/`zip` with internal server
  paths) AND still **missed the target** wp-db-backup (its `@exec(...)` uses the `@`
  error-suppression operator the pattern can't match through, and the taint is
  interprocedural via `$this->backup_file` regardless). The precise
  `wordpress-command-injection.yml` taint rule (§6.6) stays; object-property /
  interprocedural command injection remains a documented boundary (Psalm territory).
- **CodeQL** — does not support PHP at all (confirmed). Off the table.
- **Stored-XSS output rule** (treat `get_option`/meta reads as untrusted, flag
  unescaped output) — **built, measured, reverted**: flooded noise (loginizer
  8→25) AND still missed the real stored-XSS CVE (custom ORM). LLM triage can't
  create detections the rule never produced. Net worse.

---

## 8. Next steps / roadmap

### Immediate plan (user-directed)
1. **Run more diverse real-CVE comparisons** — broaden the validation matrix across
   classes and source types. Workflow: find CVE → verify version still downloadable
   via wordpress.org API → get official location (prefer older CVEs with public
   locations) → scan → compare exact/class/miss. Prefer still-active, popular
   plugins (they retain old versions; many vulnerable plugins get removed).
2. **Improve based on findings** where cost/benefit is positive.

### Prioritized candidate improvements
1. ~~**Add REST request params as taint sources**~~ ✅ **DONE 2026-07-02.** Added
   `$request->get_param(...)` + 6 sibling methods to SQLi/XSS/SSRF; converted SSRF
   to taint mode with a URL-focused sink. Net-positive on the corpus (§6). Proven
   on a synthetic REST fixture (ditty was removed from wordpress.org). Not done:
   `$request['x']` ArrayAccess form (would over-match any array access without type
   info — skipped intentionally).
1b. ~~**Convert `wordpress-options.yml` to taint mode**~~ ✅ **DONE 2026-07-02.**
   Taint mode with the sink focused on the option NAME / user-meta KEY, empty
   sanitizer list. Both real Option-Update CVEs (wp-gdpr CVE-2018-19207, wpc-upsell
   CVE-2025-30772) now caught at the exact sink line; zero FP inflation (§6.2).
1c. **Partly done (2026-07-02): nonce ≠ authorization on unauth entrypoints.**
   `entrypoint_findings` now requires a capability/login check (not a bare nonce) to
   suppress an unauth sensitive-sink finding — recovered a real unauth object
   injection (wp-gdpr Ajax.php:181), zero clean-plugin noise (§6.3). **Still open:**
   the fully *authenticated*-but-no-capability case (subscriber priv-esc) — flagging
   any authenticated handler lacking `current_user_can` is high-FP and remains
   deferred until a high-precision signal is found.
2. ~~**Widen the LLM slice so the taint source is visible**~~ ✅ **DONE 2026-07-02**
   (§6.4): asymmetric slice (~25 lines before the sink) + taint-tracing prompt note.
   Recovered canto SSRF recall 2→4 with no FP-clearing regression. Semgrep OSS
   `--dataflow-traces` emits nothing here, so the slice-widening approach was used
   instead of a machine-readable source location. Still open (optional): populate
   `finding.source` explicitly for report polish once a reliable source signal exists.
3. Consider `wp_safe_remote_*`-returns-status-only blind-SSRF nuance (low priority).
4. (Heavy, optional) Psalm taint runner for interprocedural in-request flows —
   only if a deterministic cross-function signal is specifically wanted; will NOT
   fix stored/option/REST-source misses.

### Validation method reminder (keep doing this)
- Every rule/logic change: re-run the corpus (loginizer, wp-fastest-cache,
  duplicator, site-reviews, cf7, canto, classic-editor + fixtures incl.
  rest-sources-demo / rest-safe-demo) and compare finding counts. (ditty removed
  from wordpress.org — use the synthetic REST fixture for REST-source regressions.)
  A reusable measurement helper lives in the scratchpad (`measure.py`). Keep
  changes only if net-positive
  (recall gain > precision cost, clean plugins stay clean).
- A "miss" is a valid result — it maps the coverage boundary honestly.

---

## 9. One-paragraph summary

The agent reliably finds and reports **in-request source→sink vulnerabilities**
(SQLi, path traversal, reflected XSS, SSRF) whose source is a request
**superglobal** or a **REST param** (`$request->get_param`, added 2026-07-02),
flowing directly or through intermediate variables — matching real CVEs to the
exact code location, and tracking fixes across versions. It **misses**
stored/DB/option-sourced flows, logic/validation flaws, and sanitizer-wrapped
cases — a boundary defined by input **source**, not vulnerability class. The
LLM+RAG layer adds validation, false-positive reduction (including custom-escaper
awareness), and grounded remediation. Next: broaden real-CVE validation further,
and consider populating `finding.source` from the Semgrep dataflow trace (§8 #2).
