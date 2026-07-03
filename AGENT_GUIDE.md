# 에이전트 완전 해설 — 워크플로우 · 아키텍처 · 기법 · 용어사전

Last updated: 2026-07-03. 이 문서 하나로 에이전트의 **전체 구조와 동작, 사용된 모든
기법, 등장하는 모든 용어**를 이해할 수 있게 정리했다. 관련 문서:
[`PROJECT_STATUS.md`](PROJECT_STATUS.md)(상태·로드맵),
[`VULNERABILITY_COVERAGE.md`](VULNERABILITY_COVERAGE.md)(커버리지 한눈에),
[`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md)(왜 놓치나 분석).

> **용어가 낯설면?** 문서 맨 아래 **[Part 5. 용어 사전](#part-5-용어-사전-쉬운-설명)** 을 먼저 보라.
> sanitizer, taint, sink, loginizer, duplicator 등 등장하는 모든 용어를 쉬운 말로 풀었다.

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

## Part 5. 용어 사전 (쉬운 설명)

### 보안·분석 일반 용어

- **SAST (정적 분석 보안 테스트):** 프로그램을 **실행하지 않고** 소스 코드만 읽어
  취약점을 찾는 방식. (반대는 DAST — 실제로 돌려보며 찾기.)
- **취약점(vulnerability):** 공격자가 악용할 수 있는 코드의 허점.
- **CVE:** 공개된 취약점에 붙는 세계 공통 일련번호(예: CVE-2020-27615). 어떤
  프로그램의 어떤 버그인지 특정한다.
- **CWE:** 취약점의 "유형" 분류 번호(예: CWE-89=SQL 인젝션, CWE-79=XSS).
- **OWASP Top 10:** 웹 보안에서 가장 흔하고 위험한 10대 취약점 목록(업계 표준).
- **source(소스/오염원):** 공격자가 조종 가능한 입력 지점.
- **sink(싱크/위험지점):** 오염된 값이 닿으면 사고가 나는 위험 함수.
- **sanitizer(새니타이저):** 입력을 **깨끗하게 정리**하는 함수(예: 숫자만 남기기).
  "오염 제거기"라 생각하면 된다.
- **escaping(이스케이핑):** 출력을 **안전하게 인코딩**하는 것(예: `<`를 `&lt;`로).
  sanitizer는 입력을 씻고, escaping은 출력을 무해하게 표시한다.
- **taint(오염) 분석:** 소스→sink 흐름을 추적하는 기법. (Part 3-1 참고)
- **variable-flow(변수 경유 흐름):** 값이 중간 변수를 거쳐 흐르는 것.
- **false positive(FP, 오탐):** 취약점이 아닌데 취약점이라고 잘못 보고한 것.
- **false negative(FN, 미탐/miss):** 진짜 취약점을 놓친 것.
- **noise(노이즈):** 쓸모없는 오탐이 많아 리포트가 지저분해지는 것.
- **recall(재현율):** 실제 취약점 중 얼마나 잡았나. **precision(정밀도):** 잡은 것 중
  얼마나 진짜였나. 이 둘은 보통 상충한다(이 도구는 정밀도를 우선).
- **corpus(코퍼스):** 성능을 재는 대표 플러그인 모음(정상 + 취약).
- **fixture(픽스처):** 테스트용으로 일부러 만든 작은 예제 플러그인(vulnerable/safe).
- **regression(회귀):** 바꾼 뒤 예전 기능이 망가지는 것. "회귀 테스트"로 확인.
- **second-order(2차 오염):** 공격자가 먼저 데이터를 저장해두고, 나중에 그게
  위험지점에 닿는 것(예: stored XSS). 현재 도구의 대표적 경계.
- **interprocedural(함수 간):** 오염이 여러 함수/메서드를 넘나드는 흐름. Semgrep
  무료판은 함수 내부만 봐서 이건 놓친다.
- **RCE(원격 코드 실행):** 공격자가 서버에서 임의 코드를 실행하는 최악급 취약점.

### 취약점 종류

- **SQL Injection(SQLi):** 사용자 입력이 DB 질의문에 섞여 DB를 조작당하는 것.
- **XSS(크로스 사이트 스크립팅):** 입력이 웹페이지에 그대로 출력돼 악성
  스크립트가 실행되는 것. reflected(반사형: 즉시 되돌려줌) / stored(저장형: DB에
  저장됐다 나옴).
- **SSRF(서버측 요청 위조):** 서버가 공격자가 지정한 URL로 대신 요청하게 만드는 것
  (내부망·클라우드 메타데이터 접근 등).
- **Path Traversal(경로 조작):** `../../`로 허용 밖 파일에 접근.
- **LFI(로컬 파일 인클루전):** 공격자가 지정한 파일을 서버가 include/실행.
- **Command Injection(명령 인젝션):** 입력이 OS 명령에 섞여 서버 명령을 실행.
- **Code Injection(코드 인젝션):** `eval` 등으로 입력을 PHP 코드로 실행.
- **Object Injection / Unsafe Deserialization(역직렬화):** `unserialize`가 신뢰 못 할
  데이터를 객체로 복원 → magic method 악용해 RCE 가능.
- **Open Redirect(오픈 리다이렉트):** 신뢰 사이트가 공격자 URL로 사용자를 넘김
  (피싱에 악용).
- **XXE:** 신뢰 못 할 XML을 파싱할 때 외부 개체(entity)로 파일 읽기/SSRF.
- **Missing Authorization / Broken Access Control:** 권한 검사 없이 특권 동작 허용.
- **CSRF(사이트 간 요청 위조):** 로그인된 사용자가 모르게 요청을 보내게 하는 것.
  방어책이 **nonce**.
- **Arbitrary Option Update(임의 옵션 변경):** 공격자가 워드프레스 설정을 임의로
  바꿈(예: 신규 가입 역할을 관리자로 → 계정 탈취).
- **Variable Overwrite(변수 덮어쓰기):** `extract($_POST)` 등으로 지역 변수를
  공격자가 임의 설정.

### 워드프레스 용어

- **플러그인(plugin):** 워드프레스 기능을 확장하는 설치형 프로그램.
- **hook / add_action:** 워드프레스가 특정 시점에 내 함수를 부르게 등록하는 장치.
- **AJAX 핸들러(`wp_ajax_`, `wp_ajax_nopriv_`):** 자바스크립트가 서버 함수를 부르는
  통로. `nopriv`가 붙으면 **로그인 안 한 사람도** 호출 가능(= 공개, 위험).
- **REST 라우트 / permission_callback:** REST API 엔드포인트와 그 접근 권한 검사
  함수. `__return_true`면 누구나 접근(위험).
- **shortcode:** 글에 `[foo]`처럼 써서 기능을 삽입하는 장치.
- **nonce:** "number used once". 요청이 진짜 우리 폼에서 왔는지 확인하는 1회용 토큰.
  **CSRF 방어용**이지 인증(권한)용이 아니다 — 이 구분이 이 프로젝트의 핵심 통찰.
- **capability / `current_user_can`:** "이 사용자가 이 동작을 할 권한이 있나" 검사.
- **superglobal:** PHP에서 어디서든 접근되는 요청 변수(`$_GET/$_POST/$_REQUEST/`
  `$_COOKIE/$_SERVER`). 대표적 오염원.
- **`$wpdb`:** 워드프레스 DB 접근 객체. `$wpdb->query/get_var/...`가 SQLi sink.
- **`$wpdb->prepare()`:** 안전하게 질의를 조립하는 함수(placeholder 사용) = SQLi
  sanitizer.
- **`update_option`/`get_option`:** 워드프레스 설정을 쓰고 읽는 함수. get_option은
  "저장된 값"이라 우리 도구는 오염원으로 안 본다(그래서 2차 오염은 경계).
- **`wp_remote_get/post`:** 워드프레스식 HTTP 요청 함수(SSRF sink).
- **`esc_html/esc_attr/esc_url/wp_kses`:** 출력 이스케이핑 함수(XSS sanitizer/escaper).
- **`sanitize_text_field/sanitize_key`:** 입력 정리 함수. 단 `sanitize_text_field`는
  SSRF/무결성 공격은 못 막는다(맥락 중요).
- **`unserialize` / magic method:** 직렬화 문자열을 객체로 복원. `__wakeup`,
  `__destruct` 같은 자동 호출 메서드(magic method)를 악용하면 RCE로 이어짐.

### 도구·기술 용어

- **Semgrep:** 코드에서 패턴/데이터 흐름을 찾는 오픈소스 정적 분석기. 이 도구의
  탐지 엔진. **taint mode**(오염 추적)를 지원.
- **YAML:** 룰을 적는 사람이 읽기 쉬운 설정 파일 형식(`.yml`).
- **PHPCS / WPCS:** PHP CodeSniffer / WordPress Coding Standards. 코딩 표준 린터.
  교차확인용.
- **Psalm:** PHP 정적 분석기. **함수 간(interprocedural) taint**가 가능(무겁지만).
  현재 경계를 넘으려면 필요한 후보.
- **CodeQL:** 깃허브의 정적 분석 엔진 — **PHP 미지원**이라 이 프로젝트에선 제외.
- **Plugin Check:** 워드프레스 공식 플러그인 점검 도구(wp-cli 필요, post-MVP).
- **LLM(대규모 언어 모델):** GPT 같은 AI. 여기선 **리뷰어**로만 사용.
- **gpt-4o / claude-opus-4-8:** 각각 OpenAI/Anthropic의 모델명. OpenAI 경로는 라이브
  검증 완료, Anthropic 경로는 배선만 돼 있고 미실행.
- **embedding(임베딩):** 텍스트를 숫자 벡터로 바꾼 것. 의미가 비슷하면 벡터도
  가깝다 → 검색(RAG)에 사용.
- **vector store(벡터 저장소):** 임베딩을 담아 유사도로 검색하는 저장소.
- **RAG(검색 증강 생성):** AI가 답하기 전에 신뢰 문서를 검색해 근거로 넣는 기법.
- **prompt(프롬프트):** AI에게 주는 지시문/입력.
- **zip-slip:** 악성 ZIP이 압축 해제 시 바깥 경로에 파일을 심는 공격. 인제스터가 방어.
- **heredoc:** PHP의 여러 줄 문자열 문법(`<<<EOT ... EOT`). 스캐너가 구분해야 함.
- **AST(추상 구문 트리):** 코드의 문법 구조 트리. 완전한 AST가 없어 동적 콜백은
  일부 놓친다(한계).
- **CI(지속적 통합):** 코드 푸시 시 자동 검사·빌드하는 파이프라인. 종료코드로 연동.

### 등장한 실제 플러그인(테스트 대상) — 이름과 역할

*이들은 모두 wordpress.org의 실제 플러그인이며, 알려진 CVE로 탐지력을 검증하는 데
썼다. "취약 버전"을 골라 스캔했다.*

- **loginizer** 1.6.3 — 로그인 보안 플러그인. CVE-2020-27615 **SQLi**(정탐).
- **duplicator** 1.3.24 — 사이트 백업/이전 플러그인. CVE-2020-11738 **경로조작**(정탐).
  백업이라 정상적으로 shell out을 많이 해서 명령-인젝션 오탐 실험의 시금석이 됨.
- **wp-fastest-cache** 1.2.1 — 캐시 플러그인. CVE-2023-6063 **SQLi**(정탐).
- **canto** 3.0.8 — 디지털 자산(미디어) 연동. CVE-2020-24063 **SSRF**(옵션 소스라
  miss). 검증 중 `$_REQUEST` 소스의 실제 SSRF 4건을 추가 발견.
- **wpforo** 2.4.13 — 포럼 플러그인. CVE-2026-0910 **객체 인젝션**(DB 소스라 miss).
  덩치가 커서(82 findings) 오탐 실험의 좋은 표본.
- **wp-gdpr-compliance** 1.4.2 — GDPR 동의 플러그인. CVE-2018-19207 **미인증 +
  임의 옵션 변경**(둘 다 정탐). 미인증 객체 인젝션도 추가 발견.
- **wpc-smart-upsell-funnel** 3.0.4 — 우커머스 업셀. CVE-2025-30772 **임의 옵션
  변경**(정탐, 옵션 룰 taint 전환 후).
- **download-shortcode** 0.2.3 — 다운로드 버튼 shortcode. CVE-2014-5465 **임의 파일
  읽기/LFI**(정탐, `readfile` 라인까지).
- **wp-db-backup** 2.3.3 — DB 백업. **명령 인젝션**(`exec`가 객체 속성 경유
  interprocedural이라 miss — 경계 사례).
- **contact-form-7** 5.3.1 — 대표적 문의 폼 플러그인. CVE-2020-35489 **파일 업로드**
  (파일명 검증 로직 결함이라 miss).
- **site-reviews** 7.2.4 — 리뷰 플러그인. CVE-2025-1232 **저장형 XSS**(DB 소스 miss).
- **user-registration** 4.1.1 — 회원가입 플러그인. CVE-2025-2563 **권한상승**
  (`set_role` 로직 결함 miss).
- **classic-editor** 1.7.0 — 워드프레스 팀의 클래식 편집기. **깨끗한 기준선**(0
  findings이어야 함 — 오탐 여부 판단용).
- **ditty** 3.1.57 — 뉴스티커. CVE-2025-8085 **REST 소스 SSRF**(플러그인이
  wordpress.org에서 삭제돼 합성 fixture로 검증).
- **wp-file-upload** 4.24.7 — 파일 업로드. CVE-2024-6651 **반사형 XSS**(class 매칭).

---

## 부록 — 개발 규율(왜 이렇게 만들었나)

1. **측정 없이 채택 없음.** 룰을 바꾸면 항상 코퍼스 재측정 → 깨끗한 플러그인 0 유지
   시에만 유지. 아니면 되돌림.
2. **정밀도 우선.** 실사용에서 오탐 홍수가 미탐보다 치명적 → recall보다 precision.
3. **miss도 유효한 결과.** 못 잡은 건 숨기지 않고 "왜 못 잡나"를 경계로 문서화.
4. **AI는 리뷰어.** 룰이 못 만든 탐지를 AI가 창조하지 않는다(증거 기반).
5. **정직한 경계.** 모든 한계는 [`DETECTION_ANALYSIS.md`](DETECTION_ANALYSIS.md)에
   원인·해결법·비용까지 적어둔다.
