# WP Plugin Security Analysis Agent — Implementation Plan

## MVP Scope (clarified)

Input: WordPress plugin **ZIP or local folder** (GitHub URL deferred).
Output: normalized findings now; **Markdown security report** by end of MVP.
Core engine: **custom WordPress Semgrep rules**. LLM = reviewer of SAST evidence,
not primary scanner. CodeQL / Psalm / VIP-CS = post-MVP.

## Task Breakdown

### Phase 1 — Core Local Scanner  ✅ (this increment)
- [x] Repo structure + `pyproject.toml` + config (`default.yaml`, `tools.yaml`)
- [x] CLI `scan` command (text + JSON output, CI exit codes)
- [x] PluginIngestor (ZIP/folder, plugin-root detection, zip-slip guard)
- [x] PluginMetadataParser (WordPress header block)
- [x] FileClassifier (type buckets + secret-file isolation)
- [x] Normalized `Finding` schema + deduplication
- [x] ToolRunner base (graceful degradation) + SemgrepRunner
- [x] Custom WordPress Semgrep rule pack (SQLi/XSS/AJAX/REST/files/SSRF/options)
- [x] Scan pipeline wiring
- [x] Tests + vulnerable/safe fixtures (16 passing; safe plugin = 0 findings)

### Phase 1b — Additional tool runners  ✅ (PHPCS/WPCS)
- [x] PHPCS runner (`phpcs_runner.py`) with WordPress security sniffs
      (EscapeOutput / NonceVerification / PreparedSQL); resolves the composer
      global bin; graceful skip if phpcs/WPCS absent
- [x] Cross-tool dedup: findings at the same (file,line,category) from different
      tools merge, recording `also_detected_by` (corroboration)
- [x] **corroborate mode (default)**: phpcs's lint noise (501/921 raw findings)
      is suppressed to only those that agree with our precise engines, so the
      total count stays clean while real findings gain cross-tool confidence.
      `independent` mode keeps all phpcs findings for those who want raw coverage.
- [x] Report shows "Corroborated by" for cross-tool agreement
- [x] Env: installed php 8.5 + composer + WPCS 3.3; validated on 3 real plugins
- [ ] PHPCS Security Audit standard (optional add-on) — not installed
- [ ] WordPress Plugin Check runner (wp-cli) — needs a WP install; deferred

### Phase 2 — WordPress Context Extraction  ✅
- [x] Brace-accurate PHP text scanner (`php_text.py`) + function index (`php_index.py`)
- [x] EntrypointExtractor: AJAX actions, REST routes, shortcodes, admin pages
- [x] Callback resolution (string / [$this,'m'] / closure / __return_*)
- [x] Guard detection: current_user_can / check_ajax_referer / wp_verify_nonce / permission_callback
- [x] Link findings ↔ entrypoints; mark authenticated vs nopriv attack surface
- [x] Linker FP reduction (nonce/cap present → downgrade) + escalation (public+unguarded → HIGH)
- [x] Tests + entrypoints-demo fixture (37 total passing)

### Phase 3 — Rule pack hardening
- [ ] Expand rules to full section-9 category coverage
- [ ] Tune against real vulnerable plugins to reduce FP/FN
- [ ] Add sanitizer/escaper-aware `pattern-not` guards

### Phase 4 — LLM Review  ✅
- [x] Provider abstraction (`llm/provider.py`): `LLMProvider` + `MockProvider` + factory
- [x] Anthropic client (`llm/anthropic_client.py`): official SDK, `claude-opus-4-8`,
      adaptive thinking, structured JSON via `output_config.format`, graceful auth degradation
- [x] Code-slice extractor (± N lines; secrets never reach the LLM)
- [x] `schemas/finding_review.schema.json` structured output + `prompts/triage.md`
- [x] LLMReviewAgent: severity/min-severity selection + cap, validate → adopt/downgrade,
      enrich impact/exploitability/recommendation/patch
- [x] Pipeline step 7 (opt-in via `--llm`) + report integration (LLM text overrides static KB)
- [x] Tests with offline mock provider (53 total); validated end-to-end on loginizer

### Phase 5 — RAG Knowledge Base  ✅
- [x] Knowledge corpus: 7 trusted Markdown docs (SQLi/XSS/CSRF/authz/SSRF/traversal/deserialization)
      with trust/category/CWE frontmatter (`agent/rag/knowledge/`)
- [x] Loader + chunker (`documents.py`)
- [x] Embedding abstraction: offline `HashEmbeddings` + `OpenAIEmbeddings` (`embeddings.py`)
- [x] Dependency-free in-memory vector store + cosine (`store.py`)
- [x] Retriever with trust-weighted re-ranking (`retriever.py`)
- [x] RAG context injected into the LLM review prompt (`--rag`)
- [x] Tests + validated: hash end-to-end w/ real OpenAI LLM; OpenAI embeddings semantic retrieval

### Finding DB (SQLite persistence)  ✅
- [x] `agent/storage/db.py` — stdlib sqlite3, scans + findings tables, full-fidelity JSON
- [x] `save_scan` (idempotent), `list_scans`, `get_findings`, `scan_exists`
- [x] Version diff (`new`/`fixed`/`moved`/`unchanged`); `moved` uses a
      line-insensitive signature so line shifts aren't mistaken for new/fixed
- [x] CLI: `scan --save`, `history`, `diff <old> <new>`
- [x] Tests + validated on a real CVE fix: diff loginizer 1.6.3 → 1.6.4 shows the
      SQL injection (CVE-2020-27615) as **fixed** and the XSS as **moved**.

### HTML report  ✅
- [x] Self-contained HTML generator (`agent/reports/html.py`): inline CSS/JS, no
      external deps, dark mode default + light/dark toggle (localStorage-persisted)
- [x] Collapsible findings via `<details>` (Critical/High open, rest collapsed) —
      keeps large-plugin reports (duplicator 57) scannable
- [x] Severity-coded cards, code excerpts (target line highlighted), LLM verdict
      callouts (valid / false-positive), cross-tool corroboration badges, RAG-backed
      remediation; HTML-escaped throughout
- [x] CLI `--html [path]`; tests + validated on loginizer with real OpenAI review
      (report surfaced 2 correctly-detected false positives)

### Phase 6 — Report  ✅ (Markdown)
- [x] Per-category security knowledge base (impact/recommendation/patch) — `reports/knowledge.py`
- [x] Markdown report generator: plugin summary, executive summary, attack-surface
      table, per-finding detail (evidence excerpt, data flow, impact, patch),
      tool appendix, limitations — `reports/markdown.py`
- [x] Detail capping per rule + appendix table for large plugins
- [x] CLI `--report [PATH]` flag
- [x] Tests + real-plugin validation (loginizer/duplicator/classic-editor)
- [ ] Finding DB (SQLite) persistence — still open
- [ ] HTML/PDF (post-MVP)

## Review (Phase 6)

- Markdown report generator produces the design section 11 structure end-to-end.
- Validated on all three plugins:
  - loginizer 1.6.3 → 7 findings; report shows the real CVE query (init.php:755)
    as a marked code excerpt with SQLi impact/patch guidance.
  - duplicator 1.3.24 → 60 findings; report stays readable (500 lines) via
    per-rule detail capping (max 5) + a compact appendix table.
  - classic-editor 1.7.0 → clean "No findings" report.
- Impact/recommendation/patch come from a static per-category knowledge base
  (`reports/knowledge.py`), which is the trusted seed the Phase 5 RAG corpus and
  Phase 4 LLM review will build on / override.
- Minor known artifacts: Semgrep (non-taint) findings leave `sink` empty so the
  data-flow line is generic; entrypoint extraction can misread a constant used as
  an admin-page parent slug. Non-blocking.

## Real-CVE validation matrix (8 CVEs, 6 classes)

| CVE | class | plugin/ver | result | why |
|-----|-------|-----------|--------|-----|
| 2020-27615 | SQLi | loginizer 1.6.3 | ✅ exact | $_POST→$wpdb, direct |
| 2023-6063 | SQLi | wp-fastest-cache 1.2.1 | ✅ exact | $_COOKIE→$wpdb, direct |
| 2020-11738 | Path Traversal | duplicator 1.3.24 | ✅ exact | $_GET→file ops, direct |
| 2024-6651 | Reflected XSS | wp-file-upload 4.24.7 | 🟡 class-match | detected reflected XSS; exact CVE line withheld by advisory |
| 2025-1232 | Stored XSS | site-reviews 7.2.4 | ❌ miss | store→custom ORM→output |
| 2020-35489 | File Upload | contact-form-7 5.3.1 | ❌ miss | filename-sanitization logic flaw |
| 2025-8085 | SSRF | ditty 3.1.57 | ❌ miss | source is REST `$request->get_param`, not a superglobal |
| 2020-24063 | SSRF | canto 3.0.8 | ❌ miss | source is `get_option()` (stored/2nd-order) |

**Refined coverage boundary — it's about SOURCE + directness, not the class label:**
- ✅ Detected: a request **superglobal** flows **in-request, directly** to a recognized sink, no sanitizer (SQLi, path traversal, reflected XSS).
- ❌ Missed by source type: stored/DB/option-sourced (`get_option`) — stored XSS + Canto SSRF; REST-param-sourced (`$request->get_param`) — Ditty SSRF; logic/validation flaws (CF7 upload); sanitizer-wrapped (`esc_sql`).
- Surprise: BOTH real SSRF CVEs were missed — not because we lack an SSRF rule, but because their sources weren't superglobals. "We cover SSRF" is only true for superglobal-sourced SSRF.
- Fixable gaps (with precision cost): model REST params + `get_option`/DB reads as taint sources. The stored-XSS experiment already showed that broadening sources floods noise → deferred.

## Rejected experiment — stored-XSS output rule (reverted)

Tried a low-confidence taint rule treating persistence reads (get_option/
get_post_meta/$wpdb->get_*) as untrusted sources echoed without escaping, to gain
stored-XSS recall. **Reverted — overall performance was worse:**
- Missed the actual stored-XSS CVE (site-reviews CVE-2025-1232): the review
  Title/Description output goes through the plugin's custom ORM, not standard
  get_*/$wpdb calls, so the source patterns never matched it.
- Flooded real plugins with noise (loginizer 8→25, site-reviews +7, all admin/
  email option-echoes that aren't attacker-controlled) for zero real recall.
- LLM triage can't rescue it — it can only filter the noise back toward baseline,
  not create the detection the rule missed.
Conclusion: stored XSS via custom data layers is beyond generic pattern/taint
tools (and beyond Psalm's DB boundary; CodeQL doesn't support PHP at all). The
agent's scope — in-request source→sink flows — is the right, defensible boundary.

## Review (XSS taint-mode hardening)

- Rewrote XSS detection as Semgrep taint mode (`wordpress-xss.yml`): tracks
  request data through intermediate variables to output sinks and treats
  WordPress escapers/sanitizers as sanitizers, so `echo esc_html($x)` is not
  flagged. Supersedes the old direct-pattern rules and the community
  `echoed-request`/`printed-request` (now excluded via `analysis.semgrep.exclude_rules`).
- Validated on real plugins:
  - loginizer 1.6.3: newly catches a variable-flow XSS at init.php:1282 the old
    rule missed; total findings 11 → 8 (XSS de-duplicated).
  - duplicator 1.3.24: 100 → 57 findings (XSS 83 → 40, duplication removed) while
    Path Traversal ×15 (CVE-2020-11738) and SQLi/info-disclosure coverage is kept.
  - classic-editor: still 0 (clean baseline).
- 63 tests passing (added SemgrepRunner command-construction unit tests).

## Review (Phase 5 — RAG)

- RAG retrieves trusted WordPress/CWE/OWASP knowledge into the LLM review prompt
  so verdicts and remediation are grounded in a curated corpus, not just the
  model's priors. Opt-in via `--rag`.
- Two embedding backends mirror the LLM layer: offline `HashEmbeddings`
  (zero-dependency feature hashing) and real `OpenAIEmbeddings`. The vector store
  is dependency-free (pure-Python cosine) — Chroma/pgvector are optional future
  swaps behind the same retriever interface.
- Trust levels (design 7.2) re-rank results toward `trusted`/`verified` content.
- Validated: hash retrieval end-to-end with real gpt-4o on loginizer (grounded
  CWE-89 + prepare() guidance); OpenAI embeddings return semantically correct
  docs (unauth-AJAX query → Authorization + CSRF docs). 61 tests passing.

## Review (code-slice helper inclusion)

- The LLM review prompt now includes the bodies of plugin-defined helper
  functions called on/near the finding line (`_referenced_helpers`), bounded to
  3 helpers × 25 lines. Fixes false positives where mitigation happens through a
  custom wrapper the reviewer would otherwise not see.
- `.env` support: zero-dependency loader in the CLI (`_load_dotenv`) + `.env` in
  `.gitignore` + `.env.example`. Lets `--llm` pick up a key without ever putting
  the secret on the command line.
- Real-API validated (gpt-4o) on loginizer 1.6.3: init.php:4025
  (`echo lz_htmlizer($_POST[...])`) flipped VALID → **false positive** once the
  reviewer saw `lz_htmlizer` calls `htmlentities(..., ENT_QUOTES)`; the two
  genuinely-unescaped XSS sinks (4153, 4211) stayed VALID. 56 tests passing.

## Review (Phase 4)

- LLM is a reviewer of tool evidence, not a scanner: it receives one normalized
  finding + a small code slice + entrypoint metadata + tool evidence, and returns
  a structured verdict. It never sees the whole plugin or secret files.
- Provider abstraction lets the agent run with the real Anthropic API or an
  offline mock. Default model `claude-opus-4-8` (per Anthropic guidance);
  configurable to sonnet/haiku for cheaper high-volume triage.
- Graceful degradation: if the `anthropic` SDK or credentials are absent, review
  is skipped with a warning and the static knowledge base still fills the report.
- Verified end-to-end on loginizer 1.6.3 with the mock provider (no key in this
  env): all 7 findings received structured reviews and the report/JSON carry them.
  Real-API validation is pending a key — the wiring, schema, and prompt are done.
- Env note: `anthropic` SDK is NOT installed here and no ANTHROPIC_API_KEY is set,
  so real calls were not exercised. `pip install -e ".[llm]"` + a key to run live.

## Real-plugin validation (post-Phase 2)

Validated against real wordpress.org plugins — clean baseline + two known-CVE
versions. Each run manually verified by reading the flagged source.

Corpus:
- `classic-editor` 1.7.0 (WP team, clean) — false-positive baseline
- `loginizer` 1.6.3 (CVE-2020-27615, SQLi)
- `duplicator` 1.3.24 (CVE-2020-11738, path traversal)

Findings & fixes driven by validation:
1. **FP: broad Semgrep "missing nonce" rule** fired on a properly guarded handler
   (`classic-editor` save_user_settings has wp_verify_nonce). → Removed the
   fragile `pattern-not` rule; replaced with brace-accurate linker detection
   (`entrypoint_findings.py`). classic-editor now 0 findings.
2. **FP: SQLi rule flagged `$wpdb->prefix`-only queries** (every plugin's schema
   setup). Naive regex exclusion over-corrected and lost real findings. →
   Rewrote as **Semgrep taint mode**. Now catches loginizer's real CVE query
   (init.php:755, tainted username/url) and skips prefix-only/time-only queries.
3. **BUG: workspace pollution** — reused scan_id merged plugins into one dir
   (wrong metadata + mixed findings). → Ingestor now clears the extract dir.
4. **UX: community p/php findings all "Other"** → infer category from rule id.
   Duplicator now shows Path Traversal ×15 (the CVE-2020-11738 candidates that
   our direct-pattern file rules missed; taint-based p/php caught them).

Result: clean plugin = 0 findings; both vulnerable plugins surface their CVE
class with correct categories. Known recall gaps (stored/interprocedural flows,
e.g. loginizer L120) are deferred to Psalm/CodeQL per the design.

## Review (Second probe — exec vectors — 2026-07-03)

Probed 7 file-write/cURL/callable/variable-overwrite vectors. Already covered: file
write (file_put_contents/fopen → Path Traversal), dynamic `$fn()` (p/php). Closed the
rest, all zero corpus noise:
- **cURL SSRF** — extended ssrf.yml with `curl_setopt(CURLOPT_URL)`/`curl_init` sinks. Kept.
- **PHP Variable Overwrite** (new rule) — `extract($_POST)`, single-arg `parse_str($_GET)`. Kept.
- **Request callable** — tried `call_user_func` in code-injection, **REVERTED**: 2 FPs on
  wpforo (`call_user_func($config[$_GET['tab']])` — taint through array key into trusted
  config, is_callable-guarded). eval/assert/create_function stay.
- New category VARIABLE_OVERWRITE; fixture exec-vectors-demo + test. **90 tests pass.**

Detail: PROJECT_STATUS §6.8.

## Review (Broad class sweep — 5 zero-noise rules — 2026-07-03)

Probed 10 untested vuln classes with a fixture (only 2 detected before), then closed
the clear gaps — each kept ONLY after measuring zero corpus noise (user constraint).

Added / converted (all taint mode, all 0 corpus noise):
- **Open Redirect** (new) — wp_redirect/Location sinks; `$_SERVER` excluded to avoid
  Host-header FPs (dropped 2 duplicator FPs by design).
- **Code Injection** (new) — eval/assert/create_function.
- **Object Injection** — `unserialize` direct→taint (variable-flow) + DB-read sanitizers.
- **LFI** — `include` direct→taint (concatenation) + `sanitize_key`/DB-read sanitizers.
- **XXE** (new) — untrusted XML parse, medium confidence.
- New categories: CODE_INJECTION, OPEN_REDIRECT, XXE.

Two FPs surfaced during measurement and were designed out (kept the no-noise promise):
wpforo Forums.php:1069 (DB-sourced unserialize via `$wpdb->get_var`) and settings.php:69
(sanitize_key + in_array allowlisted include). Fixed with principled sanitizers →
wpforo back to 82. Not added: header injection (PHP mitigates newlines since 5.1.2).

Fixtures: open-redirect-demo/-safe, injection-classes-demo. Tests: test_new_classes.py.
**89 tests pass.** Detail: PROJECT_STATUS §6.7.

## Review (Interprocedural command-injection heuristic — built, measured, REVERTED — 2026-07-03)

User asked to explore catching the interprocedural wp-db-backup case, but revert if
too noisy. Did exactly that.

- Experimental rule: flag any `exec/system/shell_exec/...` whose command arg contains
  a variable (`metavariable-regex: \$`), no source proof — the broadest heuristic.
- **Measured → net-worse, reverted:**
  - Added **9 false positives on duplicator** (backup plugin shelling out with
    internal paths); would recur on other backup/media plugins.
  - **Still missed wp-db-backup** — `@exec(...)` `@`-operator not matched, and the
    flow is interprocedural via `$this->backup_file` anyway.
- Deleted the rule; corpus restored (duplicator 57, clean 0). Precise §6.6 taint rule
  unaffected. **86 tests pass.** Logged under §7 "Decided against".

## Review (Broaden validation: LFI/file-read + command injection — 2026-07-03)

Immediate-plan #1 (broaden) → #2 (improve on findings).

- **LFI / arbitrary file read ✅ detected**: download-shortcode 0.2.3 (CVE-2014-5465),
  `$_GET['file']`→`readfile` flagged at the exact sink force-download.php:48 (p/php
  taint, Path Traversal class).
- **Command injection gap found + closed**: agent had zero command-injection coverage.
  Added `wordpress-command-injection.yml` (taint; superglobal+REST sources;
  exec/system/shell_exec/passthru/popen/proc_open/pcntl_exec sinks focused on the
  command arg; escapeshellarg sanitizer, escapeshellcmd excluded) + `Category.COMMAND_INJECTION`.
  Fixtures `command-injection-demo` (2 CI) / `command-safe-demo` (0) + test.
  **Corpus noise = 0; 86 tests pass.**
- **wp-db-backup 2.3.3 stays a miss (documented)**: `exec("gzip $diskfile")` taints via
  `$this->backup_file` object property across methods — interprocedural, beyond
  intra-file taint even with the new rule.

Detail: PROJECT_STATUS §6.6.

## Review (Consolidation / regression pass — 2026-07-03)

Locked in the session's cumulative changes before adding more (per §8 "re-run the
corpus after every change").

- Full corpus static regression: clean plugins + safe fixtures still **0**; all known
  CVE detections intact (loginizer 8, duplicator 57, wpfc 7, canto 21, wp-gdpr 3,
  wpc-upsell 1). **84 tests pass.**
- End-to-end pipeline artifact generated on wp-gdpr 1.4.2
  (`--llm --llm-provider openai --rag --html`) → `reports/wp-gdpr-report.{md,html}`;
  all 3 CVE facets with LLM verdicts + patches. Pipeline coherent.

Detail: PROJECT_STATUS §6.5.

## Review (LLM slice-context fix — 2026-07-02)

Fixed the §6.4 weakness (reviewer blind past the sink slice → dismissed real TPs).

- Semgrep OSS emits no `dataflow_trace` here and canto lib files are top-level
  scripts (no enclosing fn), so the fix is a **wider asymmetric code slice**:
  `code_slice.extract_slice` gained `context_before`/`context_after`; the reviewer
  now shows ~25 lines BEFORE the sink (config `llm.code_slice_context_before`) + 8
  after — a taint source is an assignment preceding the sink. Plus a per-finding
  prompt NOTE for taint rules: "engine already traced a source to this sink; follow
  the intermediate variables upward before dismissing."
- Verified live: canto SSRF recall **2 → 4/4 valid**. No FP-clearing regression —
  loginizer still clears `get_site_url()` + `lz_htmlizer()`. Side effect: 5
  copy-media path-traversal findings flipped to valid with fuller context
  (defensible; 2 stayed false → discrimination intact).
- New unit test for the asymmetric slice. **84 tests passing** (was 83).

## Review (LLM review — first LIVE validation — 2026-07-02)

Ran Phase 4 live for the first time (`--llm --llm-provider openai`, gpt-4o) on real
findings. Full detail in PROJECT_STATUS §6.4.

- **Confirms TPs:** wp-gdpr 3/3 valid high; loginizer all 4 SQLi valid high (incl.
  CVE lines). The model independently reasoned nonce ≠ authorization.
- **Clears FPs correctly:** loginizer 2 XSS cleared (core-value source; custom
  `lz_htmlizer()` escaper — the flagship helper-context case). canto 10/21 cleared,
  mostly over-broad path-traversal.
- **Limitation found (actionable):** reviewer only sees ±8 lines around the SINK.
  When the source is farther (canto detail.php `$_REQUEST`@25 → sink@38), it
  dismisses REAL findings as "insufficient context" → 2 false negatives; canto SSRF
  recall 4→2 under LLM review.
- **Fix = top LLM candidate (§8 #2):** feed Semgrep dataflow source location /
  bounded enclosing-fn body into the prompt.

Verdict: layer works and adds real value, but accuracy is bounded by slice context.
No code changed this round — validation + roadmap update only.

## Review (nonce ≠ authorization on unauth entrypoints — 2026-07-02)

Constraint from user: improve **without increasing noise**. Delivered exactly that.

- `GuardAnalysis.has_authorization` added (capability OR login — **excludes nonce**).
  `entrypoint_findings` now suppresses an unauth sensitive-sink finding only on a
  real authorization guard, not a bare nonce. Rationale: on a public endpoint a
  nonce cannot authorize (attacker fetches a fresh one — CVE-2018-19207).
  `linker` escalation + REST-public detection keep `is_guarded` (unchanged, conservative).
- 3 new tests (nonce≠auth unit + nopriv-nonce-only flagged + capability suppresses).
  **83 tests passing** (was 80).

Noise measurement (keep-if-no-noise):
- **Clean/established corpus: identical counts** (classic-editor 0, loginizer,
  duplicator, cf7, canto, site-reviews, wp-fastest-cache, all fixtures).
- +2 findings total, **both TP on vulnerable plugins**:
  - wp-gdpr 1.4.2: unauth **object injection** `unserialize(base64_decode($session))`
    @ Ajax.php:181 (nopriv processAction, nonce-only) — high value, previously hidden.
  - wpforo 2.4.13: unauth `update_user_meta` @ nopriv fb_auth (nonce-only).
- wpc-upsell / user-reg: +0 (authenticated, not public).

Honesty note: measuring the §6.2 option rule on user-registration 4.1.1 (vulnerable)
showed 7 Arbitrary-Option-Update findings (5 MED, 2 linker-downgraded LOW); a few
are partial-name (`'prefix_'.$req` + const value) low-value hits — on a *vulnerable*
plugin, not clean. Logged as a future precision tweak (downgrade concatenated-name
option sinks); the 2 real CVEs use bare-variable names so it won't regress them.

## Review (options.yml → taint mode — 2026-07-02)

Acted on the §6.1 finding: converted `wordpress-options.yml` from direct-pattern to
**taint mode** (same fix that worked for SSRF).

- Sources: superglobals + REST params. Sinks: `update_option`/`update_site_option`/
  `add_option` **focused on the NAME arg**, and `update_user_meta` focused on the
  **KEY arg**. Sanitizer list intentionally **empty** (integrity bug —
  `sanitize_key`/`esc_html` don't neutralize choosing `default_role`).
- New fixtures `option-update-demo` (vuln) + `option-safe-demo` (fixed name/key,
  tainted value → clean) and `tests/test_option_update.py`. **80 tests passing.**

Measurement (baseline vs. after) — **net-positive, kept:**
- wp-gdpr-compliance 1.4.2: 1 → 2 (**+1 Arbitrary Option Update @ Ajax.php:70**,
  the exact CVE-2018-19207 sink).
- wpc-smart-upsell-funnel 3.0.4: 0 → 1 (**+1 @ line 731**, exact CVE-2025-30772 sink).
- All clean/corpus plugins unchanged (classic-editor 0, vuln-demo 8, …) — **zero FP
  inflation**. Precision from name/key focus: request VALUE into a FIXED option name
  stays unflagged.

Both previously-missed Option-Update CVEs (§6.1) now match at the exact sink line.

## Review (1순위 class CVE validation — 2026-07-02)

Validated the three top-priority classes (Missing Auth / Arbitrary Option Update /
Unsafe Deserialization) against real CVEs, reading the actual vulnerable code as
ground truth before scanning. Downloadable vulnerable versions confirmed via the
wordpress.org API first.

| CVE | class | plugin/ver | result |
|-----|-------|-----------|--------|
| CVE-2018-19207 | Missing Authorization | wp-gdpr-compliance 1.4.2 | ✅ exact (nopriv AJAX reg, line 96) |
| CVE-2018-19207 | Arbitrary Option Update | wp-gdpr-compliance 1.4.2 | ❌ miss (variable-flow to update_option) |
| CVE-2025-30772 | Arbitrary Option Update | wpc-smart-upsell-funnel 3.0.4 | ❌ miss (variable-flow + authenticated) |
| CVE-2026-0910 | Object Injection | wpforo 2.4.13 | ❌ miss (unserialize on stored/DB values) |
| CVE-2025-2563 | Broken Access Control (priv-esc) | user-registration 4.1.1 | ❌ miss (set_role logic flaw) |

Key takeaways (detail in PROJECT_STATUS §6/§6.1):
- **Missing Authorization detection works** for unauthenticated (`nopriv`)
  entrypoints — exact match on the wp-gdpr CVE's unauth door.
- **Boundary:** only *unauth* handlers flagged; authenticated-but-no-capability
  (wpc-upsell) is not modeled yet.
- **Both Option-Update CVEs missed for the SAME reason as the old SSRF miss**:
  `options.yml` is direct-pattern, real code is variable-flow. → New top improvement
  candidate: convert options.yml to taint mode (§8 #1b), with a near-empty sanitizer
  list (integrity bug — esc_html/sanitize_key don't neutralize).
- Object-injection + priv-esc misses are consistent with the known
  stored-source / logic-flaw boundary.

## Review (REST-source improvement — 2026-07-02)

Implemented PROJECT_STATUS §8 top candidate: **REST request params as taint
sources**.

- Added `$request->get_param(...)` + 6 sibling methods (`get_params`,
  `get_json_params`, `get_body_params`, `get_query_params`, `get_url_params`,
  `get_body`) to `pattern-sources` in `wordpress-sqli.yml` and `wordpress-xss.yml`.
- Converted `wordpress-ssrf.yml` from a narrow `pattern-either` (direct
  `wp_remote_get($_GET[...])` only) to **taint mode**: superglobal + REST sources,
  `wp_http_validate_url` sanitizer, sinks = `wp_remote_*`/`wp_safe_remote_*` with
  **`focus-metavariable: $URL`** so only taint reaching the *URL argument* fires.
- New fixtures: `vulnerable-plugins/rest-sources-demo` (REST SQLi+SSRF+XSS) and
  `safe-plugins/rest-safe-demo` (same sources, sanitized → 0). New test
  `tests/test_rest_sources.py`. **78 tests passing** (was 76).

Validation (baseline vs. after, keep-if-net-positive per the stored-XSS method):
- Clean plugins (classic-editor) and both safe fixtures stayed at **0** — no FP.
- **duplicator**: initial +1 SSRF was a FP (tainted POST *body*, hardcoded URL);
  designed out with `focus-metavariable` on the URL arg → back to 57.
- **canto 3.0.8**: **+4 real SSRF** — `$_REQUEST['app_api']` flows (via variables)
  into the URL host of `wp_safe_remote_get`; the old direct-pattern rule couldn't
  reach these. True positives.
- All other corpus counts unchanged; existing CVE detections preserved.

Caveat: ditty (the original REST-SSRF CVE-2025-8085 target) was removed from
wordpress.org, so REST-SSRF detection is proven on the synthetic fixture, not the
original plugin. Skipped the `$request['x']` ArrayAccess source form (would
over-match any array access without type info).

## Review (Phase 2)

- Pure-Python (no external deps) WordPress context layer added under `agent/wordpress/`.
- Extractor verified on a dedicated fixture: 8 entrypoints (AJAX ×3, REST ×2,
  shortcode, admin ×2) with correct public/auth classification, guard detection,
  and capability parsing.
- Linker proven both directions:
  - **Escalation:** a CSRF finding in an unauthenticated, unguarded AJAX handler
    → confidence bumped to HIGH with a reachability reason.
  - **FP reduction:** a CSRF/authorization finding in a handler that actually
    calls `check_ajax_referer` / `current_user_can` → confidence downgraded to LOW.
- REST permission_callback closures analyzed (a `current_user_can` closure marks
  the route non-public), matching the safe fixture.
- Key implementation choice: brace-accurate scanner (strings/comments/heredoc
  aware) instead of plain regex, so function bodies and nested arrays parse
  reliably. Known limitation: no full PHP AST — deeply dynamic callbacks
  (variable function names) resolve to "unknown".
- 37 tests passing (was 16).

## Review (Phase 1)

- Full pipeline verified end-to-end on fixtures.
- Vulnerable fixture → 9 custom findings across 6 categories; safe fixture → **0** (no FP).
- Fixed 3 Semgrep rule bugs found during verification:
  1. `$_GET[...]` inside a double-quoted string is invalid PHP → broke the entire
     XSS rule parse; removed the in-string patterns.
  2. Same issue in the file-inclusion rule.
  3. `add_action("wp_ajax_nopriv_...", ...)` string-prefix ellipsis didn't match;
     switched to `metavariable-regex` on the hook name.
- Runners degrade gracefully when `semgrep`/`php` binaries are absent.

## Notes / Risks
- Primary risk remains **false positives**; mitigated later by WP context + LLM review.
- Installing `semgrep` via pip downgraded some conda-managed packages (protobuf,
  boltons). Consider a dedicated venv for this project.
