# 에이전트 완전 해설 — 워크플로우 · 아키텍처 · 기법

Last updated: 2026-07-03. 이 문서 하나로 에이전트의 **전체 구조와 동작, 사용된 모든
기법**을 이해할 수 있게 정리했다. 관련 문서:
[`PROJECT_STATUS.md`](PROJECT_STATUS.md)(상태·로드맵),
[`VULNERABILITY_COVERAGE.md`](VULNERABILITY_COVERAGE.md)(커버리지 한눈에),
[`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md)(왜 놓치나 분석).

---

## Part 0. 30초 설명 — 이게 뭔가

**워드프레스 플러그인(확장 프로그램)의 소스 코드를 읽어서 보안 취약점을 찾아주는
자동 분석 도구**다. 사람이 코드를 한 줄씩 안 봐도, ZIP 파일이나 폴더를 넣으면:

1. 코드를 정적 분석(실행하지 않고 코드만 읽는 분석)해서 위험한 흐름을 찾고,
2. AI(LLM)가 그 결과를 검토해 진짜 취약점인지 가려내고 설명·패치를 달아,
3. 사람이 읽기 좋은 **보안 리포트(Markdown/HTML)** 로 내놓는다.

**핵심 철학:** "AI가 스캐너가 아니라 **리뷰어**다." 실제 탐지는 정밀한 규칙(Semgrep
룰)이 하고, AI는 그 증거를 검토(진짜인지 판단, 오탐 제거, 설명·패치 작성)만 한다.

---

## Part 1. 전체 워크플로우 (파이프라인)

플러그인 하나를 넣으면 아래 순서로 흐른다. (`agent/pipeline.py`가 이 전체를 지휘한다.)

```
ZIP/폴더 입력
  │
  ▼
① 압축 해제 & 루트 탐지        (ingestion/plugin_ingestor)
  │   - 악성 압축(zip-slip) 방어, 진짜 플러그인 폴더 찾기
  ▼
② 메타데이터 파싱             (ingestion/metadata_parser)
  │   - 플러그인 이름/버전/작성자 등 헤더 정보 추출
  ▼
③ 파일 분류                  (ingestion/file_classifier)
  │   - PHP/JS/CSS 등 분류, 분석 대상만 추림, 비밀파일 제외
  ▼
④ 정적 분석 (핵심)           (analysis/semgrep_runner, phpcs_runner)
  │   - Semgrep 커스텀 룰(taint)로 source→sink 흐름 탐지
  │   - PHPCS/WPCS로 교차 확인(corroborate)
  ▼
⑤ 워드프레스 문맥 분석        (wordpress/*)
  │   - 진입점(AJAX/REST/shortcode) 추출, 가드(nonce/권한) 검사
  │   - 미인증 위험 핸들러를 별도 finding으로 생성
  │   - linker: 문맥으로 finding 신뢰도 올리거나(escalate) 내림(de-escalate)
  ▼
⑥ 정규화 & 중복 제거          (findings/deduplicator)
  │   - 같은 취약점을 도구별로 합침(cross-tool dedup)
  ▼
⑦ LLM 리뷰 + RAG             (llm/review_agent, rag/*)
  │   - 각 finding에 코드 조각 + 참조 함수 + 신뢰 지식(RAG)을 붙여
  │     AI에게 "진짜냐? 오탐이냐? 영향/익스플로잇/패치는?" 질문
  │   - 오탐이면 신뢰도 강등, 진짜면 영향·패치 채움
  ▼
⑧ 리포트 생성                (reports/markdown, html)
  │   - 요약 + 공격 표면 + finding별 상세(증거/흐름/LLM판정/패치)
  ▼
⑨ 이력 저장 & 버전 비교(선택)  (storage/db)
      - SQLite에 저장(--save), 이전 스캔과 diff(new/fixed/moved)
```

각 단계 상세:

**① 압축 해제 & 루트 탐지** — ZIP을 임시 작업폴더에 푼다. 이때 `zip-slip`(압축파일이
`../../etc/passwd` 같은 경로로 시스템 파일을 덮어쓰는 공격)을 막는다. 또 ZIP 안에
폴더가 여러 겹이어도 진짜 플러그인 루트(메인 PHP 파일이 있는 곳)를 찾는다. 재사용
시 작업폴더를 비워 이전 스캔과 섞이지 않게 한다.

**② 메타데이터 파싱** — 플러그인 메인 파일 상단의 주석 헤더(`Plugin Name:`,
`Version:`, `Author:` 등)를 읽어 리포트에 표기한다.

**③ 파일 분류** — 확장자로 PHP/JS/CSS/이미지 등을 나누고, 분석은 PHP에 집중한다.
비밀이 담길 수 있는 파일은 분석·프롬프트에서 제외해 LLM에 유출되지 않게 한다.

**④ 정적 분석 (핵심 엔진)** — 두 도구를 돌린다:
- **Semgrep + 커스텀 워드프레스 룰**: 요청 데이터(source)가 위험 함수(sink)에
  닿는 흐름을 **taint 분석**으로 추적. 이게 탐지의 심장.
- **PHPCS/WPCS**: 워드프레스 코딩 표준 린터. 단독으로 쓰면 잔소리(수백 건)가
  많아, **corroborate(교차확인) 모드**로 우리 정밀 엔진과 겹치는 것만 남겨
  신뢰도를 보강한다.

**⑤ 워드프레스 문맥 분석** — 순수 패턴 매칭이 약한 부분을 보완한다:
- **진입점 추출**: 이 플러그인이 외부에서 호출될 수 있는 통로(AJAX 핸들러, REST
  라우트, shortcode, 관리자 메뉴)를 찾는다.
- **가드 검사**: 각 진입점 핸들러가 nonce(위조 방지 토큰)·capability(권한 검사)·
  로그인 검사를 하는지 **중괄호 정확 스캐너**로 함수 본문을 정확히 읽어 판단.
- **미인증 위험 핸들러 finding 생성**: "누구나 부를 수 있는(`nopriv`) 핸들러가
  위험 동작(옵션 쓰기·역직렬화·파일·명령·HTTP)을 하는데 진짜 권한 검사가 없다"면
  Missing Authorization으로 보고. *(중요: nonce만 있고 권한 검사가 없으면
  '가드됨'으로 안 친다 — nonce는 인증이 아니라 CSRF 방어이기 때문. §6.3 참고.)*
- **linker(연결기)**: Semgrep이 찾은 finding을 진입점 문맥과 연결해 신뢰도를
  조정. 예) 미인증·무가드 AJAX에서 온 CSRF → HIGH로 올림(escalate). 반대로 실제
  권한 검사가 있는 핸들러의 authorization finding → LOW로 내림(de-escalate).

**⑥ 정규화 & 중복 제거** — 여러 도구가 같은 (파일,줄,종류)를 각자 보고하면 하나로
합치고(`raw_evidence.also_detected_by`에 "누가 또 봤는지" 기록) 신뢰도를 높인다.

**⑦ LLM 리뷰 + RAG** — medium 이상 심각도 finding(최대 25건)에 대해:
- 코드 조각(sink 주변, **소스가 보이게 앞쪽을 넓게** 자름)과, 그 조각이 부르는
  플러그인 내부 함수 본문(커스텀 escaper 같은 것)을 함께 프롬프트에 넣는다.
- **RAG**로 신뢰 지식(SQLi/XSS/SSRF 등 워드프레스 보안 가이드 7편)에서 관련
  대목을 검색해 근거로 첨부한다.
- AI가 구조화된 JSON으로 답한다: `is_valid_finding`(진짜냐), severity/confidence,
  영향, 익스플로잇 조건, 권고, 패치 예시. 오탐이면 LOW/LOW로 강등한다.

**⑧ 리포트 생성** — Markdown과 자체완결 HTML(다크모드 기본, 토글, 접기)을 만든다.
finding별로 설명·증거 코드·데이터 흐름·LLM 판정·영향·권고·패치를 담는다.

**⑨ 이력 저장 & 버전 비교** — `--save`로 SQLite에 저장. `history`로 과거 스캔 목록,
`diff`로 두 스캔 비교(어떤 게 new/fixed/moved). 예) loginizer 1.6.3→1.6.4 비교 시
SQLi가 `fixed`로 뜨는 걸로 실제 패치를 확인했다.

---

## Part 2. 아키텍처 — 디렉토리·파일별 역할

```
agent/
  cli.py              진입점. scan/history/diff 명령, .env 로딩, 플래그 처리, 종료코드
  config.py           YAML 설정 로더 (config/default.yaml, tools.yaml)
  pipeline.py         오케스트레이터 — 위 ①~⑨ 전체를 순서대로 실행

  ingestion/          입력 처리
    plugin_ingestor.py    ZIP/폴더 풀기, zip-slip 방어, 루트 탐지
    metadata_parser.py    플러그인 헤더(이름/버전/작성자) 파싱
    file_classifier.py    파일 종류 분류, 분석 대상 선별

  analysis/           정적 분석 도구 실행기
    tool_runner.py        도구 실행 공통 베이스(없으면 우아하게 skip)
    semgrep_runner.py     Semgrep 실행 + 결과를 Finding 객체로 변환
    phpcs_runner.py       PHPCS/WPCS 실행(corroborate 모드)

  wordpress/          워드프레스 문맥 분석층(순수 파이썬, 외부 의존성 없음)
    php_text.py           중괄호 정확 스캐너(문자열/주석/heredoc 인식)
    php_index.py          함수 인덱스(이름→본문/줄 매핑)
    security_model.py     source/sink/sanitizer/guard 집합 + 함수본문 분석
    entrypoint_extractor.py  AJAX/REST/shortcode/admin 진입점 추출
    entrypoint_findings.py   미인증 위험 핸들러 finding 생성
    linker.py             finding↔진입점 연결, 신뢰도 escalate/de-escalate

  findings/           finding 데이터 구조 & 정리
    schema.py             Finding/Severity/Category/Confidence 등 타입 정의
    deduplicator.py       완전중복 제거 + 교차도구(cross-tool) 병합

  llm/                LLM 리뷰층
    provider.py           Anthropic/OpenAI/Mock 추상화 + 팩토리
    anthropic_client.py   Anthropic 구현(claude-opus-4-8) — 아직 라이브 미실행
    openai_client.py      OpenAI 구현(gpt-4o) — 라이브 검증 완료
    code_slice.py         finding 주변 코드 조각 추출(비대칭: 앞쪽 넓게)
    review_agent.py       프롬프트 조립 + 결과를 finding에 반영
    prompts/triage.md     리뷰 시스템 프롬프트(워드프레스 보안 모델 지시)
    schemas/              LLM 응답 JSON 스키마

  rag/                신뢰 지식 검색(RAG)
    documents.py          지식 문서 로딩/청킹
    embeddings.py         임베딩(오프라인 해시 or OpenAI)
    store.py              벡터 저장소
    retriever.py          질의→관련 청크 검색
    knowledge/*.md        7편 보안 가이드(sqli, xss, ssrf, lfi, auth, csrf, deser)

  reports/            리포트 렌더링
    markdown.py           Markdown 리포트
    html.py               자체완결 HTML(다크모드, 토글, 접기)
    knowledge.py          카테고리별 교정(remediation) 안내

  storage/
    db.py                 SQLite: 스캔/finding 저장, history, diff(new/fixed/moved)

rules/semgrep/        커스텀 워드프레스 룰(탐지의 핵심) — 12개 파일
  wordpress-sqli.yml            SQL 인젝션(taint)
  wordpress-xss.yml             반사형 XSS(taint)
  wordpress-ssrf.yml            SSRF(taint, wp_remote_* + cURL)
  wordpress-options.yml         임의 옵션/메타 변경(taint, 이름/키 focus)
  wordpress-command-injection.yml  OS 명령 인젝션(taint)
  wordpress-code-injection.yml     PHP 코드 인젝션(taint, eval/assert)
  wordpress-open-redirect.yml      오픈 리다이렉트(taint)
  wordpress-xxe.yml                XXE(taint)
  wordpress-variable-overwrite.yml 변수 덮어쓰기(extract/parse_str)
  wordpress-files.yml           역직렬화 + LFI + 경로조작(taint)
  wordpress-ajax.yml            미인증 AJAX 등록 탐지
  wordpress-rest.yml            REST permission_callback 문제 탐지

tests/                90개 테스트 + fixtures(vulnerable/safe 플러그인) + entrypoints-demo
```

---

## Part 3. 사용된 핵심 기법 (어려운 개념을 쉽게)

### 1) Taint 분석(오염 분석) — 탐지의 심장
"오염된 데이터가 위험한 곳에 닿는가"를 추적하는 기법. 세 요소로 생각한다:
- **Source(소스, 오염원):** 공격자가 조종할 수 있는 입력. 예) `$_GET`, `$_POST`,
  `$request->get_param()`.
- **Sink(싱크, 위험지점):** 오염된 값이 닿으면 사고가 나는 함수. 예) `$wpdb->query`
  (→SQLi), `echo`(→XSS), `exec`(→명령실행), `unserialize`(→객체 인젝션).
- **Sanitizer(새니타이저, 무해화):** 중간에서 값을 안전하게 만드는 함수. 예)
  `$wpdb->prepare`, `esc_html`, `escapeshellarg`. 이게 있으면 흐름이 끊겨 안전.

**단순 패턴 매칭과 다른 점:** `echo $_GET['x']` 같은 직접 형태만 잡는 게 아니라,
`$a = $_GET['x']; ... echo $a;`처럼 **중간 변수를 거쳐도** 따라간다(variable-flow).
그래서 실제 CVE를 정확한 줄까지 잡는다.

### 2) focus-metavariable — 정밀도의 비결
Semgrep에서 "sink 호출의 **특정 인자에** 오염이 닿을 때만" 플래그하는 기능. 예)
`wp_remote_post(URL, body)`에서 오염이 **URL**에 닿아야 SSRF지, body(전송 데이터)에
닿는 건 SSRF가 아니다. 이걸로 duplicator의 오탐(하드코딩 URL + 오염된 body)을
설계로 제거했다.

### 3) 중괄호 정확 스캐너(brace-accurate scanner)
`php_text.py`. 단순 정규식은 문자열·주석·heredoc 안의 `{`, `}`를 코드로 착각한다.
이 스캐너는 그것들을 구분해 **함수 본문의 진짜 시작·끝**을 정확히 잡는다. 그래서
"이 핸들러 안에 nonce 검사가 있나?"를 신뢰성 있게 판단한다. (완전한 PHP 문법
트리(AST)는 아니라서, 가변 함수명 같은 아주 동적인 건 "unknown"으로 남긴다.)

### 4) 진입점 & 가드 분석
탐지가 "이 취약점이 **외부에서 실제로 도달 가능한가**"를 알아야 심각도를 맞춘다.
진입점(AJAX/REST/shortcode)을 찾고, 각 핸들러의 가드(nonce/capability/login)를 읽어
- 미인증·무가드면 위험도 **상향**,
- 진짜 권한 검사가 있으면 **하향**.
**핵심 통찰:** 공개(`nopriv`) 엔드포인트에서 nonce는 인증이 아니다(공격자가 새
nonce를 받아올 수 있음). 그래서 억제 판단은 nonce가 아니라 **capability/login**으로
한다.

### 5) 교차도구 확인(cross-tool corroborate) & 중복 제거
서로 다른 도구(Semgrep, PHPCS)가 같은 지점을 지목하면 신뢰도가 올라간다. PHPCS는
단독으론 노이즈가 많아, 우리 정밀 엔진과 **겹치는 것만** 남긴다.

### 6) LLM 리뷰 — "스캐너가 아니라 리뷰어"
AI는 새 취약점을 발명하지 않는다. 룰이 만든 후보를 받아 **진짜/오탐 판정 + 심각도
조정 + 영향/익스플로잇/권고/패치 작성**만 한다. 라이브 검증에서 gpt-4o가 실제 CVE를
확정하고, 커스텀 escaper(`lz_htmlizer`)로 무해화된 오탐을 정확히 걸러냈다. 단, AI는
**보여준 코드 조각 안에서만** 판단하므로, 소스가 멀면 놓칠 수 있어 조각을 앞쪽으로
넓혔다(§6.4).

### 7) RAG(검색 증강 생성)
AI에게 "우리가 신뢰하는 보안 지식 문서"에서 관련 대목을 찾아 프롬프트에 넣어주는
기법. 환각(잘못된 상식)을 줄이고 판단을 근거 있게 만든다. 임베딩은 키 없이도
동작하는 오프라인 해시 방식과 OpenAI 임베딩 둘 다 지원.

### 8) 이력 & 버전 diff
SQLite에 스캔을 저장하고, 두 버전을 비교해 취약점이 new/fixed/moved 중 무엇인지
보여준다. 실제 패치 여부를 코드로 증명하는 장치.

### 9) 종료 코드(exit code) — CI 연동
0=깨끗, 3=HIGH/CRITICAL 있음, 1/2=오류. CI 파이프라인에서 자동 차단에 쓴다.

### 10) "노이즈 0" 규율 (측정 기반)
모든 룰 변경 후 **코퍼스(대표 플러그인 모음) 재측정** → 깨끗한 플러그인이 계속 0건인
경우에만 채택. 아니면 되돌린다. stored-XSS 룰, interprocedural 휴리스틱,
call_user_func sink이 이렇게 측정 후 폐기됐다.

---

## Part 4. 사용법 (명령어)

```bash
cd "WP Security Analysis Agent"

# 정적 분석만 (키 불필요)
PYTHONPATH="$PWD" python3 -m agent.cli scan <plugin.zip|폴더> --report --html

# 전체 파이프라인 (LLM 검증 + RAG + phpcs 교차확인); 키는 .env에서
PYTHONPATH="$PWD" python3 -m agent.cli scan <plugin.zip> --rag --llm-provider openai --html --save

# 이력 & 버전 비교
PYTHONPATH="$PWD" python3 -m agent.cli history
PYTHONPATH="$PWD" python3 -m agent.cli diff <old_scan_id> <new_scan_id>

# 테스트
PYTHONPATH="$PWD" python3 -m pytest -q
```

플래그: `--report [경로]`(Markdown), `--html [경로]`(HTML), `--llm`,
`--llm-provider anthropic|openai|mock`, `--rag`, `--save`, `--scan-id <id>`, `--json`.

---

## 부록 — 개발 규율(왜 이렇게 만들었나)

1. **측정 없이 채택 없음.** 룰을 바꾸면 항상 코퍼스 재측정 → 깨끗한 플러그인 0 유지
   시에만 유지. 아니면 되돌림.
2. **정밀도 우선.** 실사용에서 오탐 홍수가 미탐보다 치명적 → recall보다 precision.
3. **miss도 유효한 결과.** 못 잡은 건 숨기지 않고 "왜 못 잡나"를 경계로 문서화.
4. **AI는 리뷰어.** 룰이 못 만든 탐지를 AI가 창조하지 않는다(증거 기반).
5. **정직한 경계.** 모든 한계는 [`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md)에
   원인·해결법·비용까지 적어둔다.
