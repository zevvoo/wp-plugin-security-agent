# Detection Analysis — 무엇을 잡고, 무엇을 왜 놓치며, 어떻게 해결하고, 한계는 무엇인가

Last updated: 2026-07-03. Companion to [`VULNERABILITY_COVERAGE.md`](VULNERABILITY_COVERAGE.md)
(one-glance summary) and [`PROJECT_STATUS.md`](PROJECT_STATUS.md) (full status).
This document is the **reasoned analysis** behind the coverage numbers: the root
cause of each miss, whether it is fixable, how, and at what cost.

모든 판단은 **실제 코퍼스에서 측정한 결과**에 근거합니다 (추측 아님).

---

## 0. 한 줄 요지

> **탐지 여부는 취약점의 "종류"가 아니라 입력의 "소스"와 "흐름의 직접성"으로 결정된다.**

같은 SSRF라도 `$_GET`에서 오면 잡고 `get_option()`에서 오면 놓친다. 같은 객체
인젝션이라도 `$_POST`에서 오면 잡고 DB 컬럼에서 오면 놓친다. 이 한 문장이 15개
클래스·15개 CVE 검증에서 예외 없이 재현됐다.

---

## 1. 잘 잡는 것 — 그리고 왜 잘 잡는가

**조건: 요청 소스 → (sanitizer 없음) → 인식된 sink, 같은 요청·같은 파일 안에서.**

- **소스가 명시적이다.** superglobal(`$_GET/$_POST/$_COOKIE/$_REQUEST`)과 REST
  param(`$request->get_param`)은 문법적으로 식별 가능 → Semgrep taint의 출발점으로
  삼기 쉽다.
- **흐름이 in-request다.** 값이 요청에서 sink까지 같은 실행 경로로 흐른다. 중간
  변수를 거쳐도(`$x = $_POST['a']; sink($x);`) taint mode가 따라간다.
- **sink이 열거 가능하다.** `$wpdb->query`, `echo`, `wp_remote_get`, `update_option`,
  `exec`, `unserialize`, `include`, `wp_redirect` … 위험 함수는 유한하고 명확하다.
- **sanitizer가 모델링돼 있다.** `esc_html`, `$wpdb->prepare`, `sanitize_key`,
  `wp_validate_redirect`, `escapeshellarg` 등을 알고 있어 정탐과 오탐을 가른다.

→ 이 3박자(명시적 소스 · 직접 흐름 · 열거 가능 sink)가 맞으면 **exact-line**으로
잡는다. 실제 CVE 8건이 정확한 라인까지 매칭됐다.

---

## 2. 놓치는 것 — 근본 원인별 분류

각 항목: **예시 → 왜 놓치는가 → 어떻게 해결하나 → 실제 한계(측정 결과 포함).**

### 2-A. 저장 / DB / 옵션 소스 (2차 오염, second-order)

- **예시:** stored XSS(site-reviews) · SSRF(canto, `get_option('fbc_flight_domain')`)
  · 객체 인젝션(wpforo, `unserialize($wpdb->get_var(...))`).
- **왜 놓치나:** 오염의 출발점이 "현재 요청"이 아니라 **이전에 저장된 데이터**다.
  공격자가 1차 요청으로 DB/옵션에 심고, 2차 요청에서 그 값이 sink에 도달한다.
  Semgrep taint는 in-request superglobal/REST만 소스로 본다 → DB 읽기(`get_option`,
  `$wpdb->get_var`, `get_post_meta`)의 반환값은 "깨끗"하다고 간주.
- **어떻게 해결하나:** DB/옵션 읽기 함수를 **untrusted source로 모델링**하고,
  이스케이프 없는 출력/sink을 플래그.
- **실제 한계 (측정됨):** 이 "해결책"을 **실제로 만들어서 측정 후 되돌렸다.**
  `get_option`/meta 읽기를 오염 소스로 취급하는 stored-XSS 출력 룰 → loginizer가
  8→25로 **노이즈 폭증**, 게다가 실제 stored-XSS CVE는 **여전히 miss**(커스텀 ORM
  경유라 룰이 애초에 생성 못 함). **net-worse → 폐기.** 제대로 하려면 값별 출처
  추적(provenance)이나 플러그인별 저장 모델이 필요한데, SAST 범위를 넘는다.

### 2-B. Interprocedural / 객체 속성 경유 흐름

- **예시:** command injection(wp-db-backup, `exec("gzip $diskfile")` where
  `$diskfile = $this->backup_dir . $filename`, `$filename`은 다른 메서드에서
  `$this->backup_file`로 전달).
- **왜 놓치나:** Semgrep OSS taint는 **함수 내부(intra-file/intra-procedural)**만
  추적한다. 오염이 함수 경계를 넘거나 객체 속성(`$this->x`)에 저장됐다 나오면
  흐름이 끊긴다.
- **어떻게 해결하나:** **Psalm taint 분석 + WordPress stub**(함수 간 추적 가능), 또는
  Semgrep Pro(interfile taint).
- **실제 한계 (측정됨):** 경량 우회(소스 추적 없이 "명령에 변수가 있으면 플래그")를
  **만들어 측정 → duplicator에 오탐 +9**(백업 플러그인이 내부 경로로 정상 shell out),
  **게다가 타깃 wp-db-backup도 못 잡음**(`@exec`의 `@` 연산자). net-worse → 폐기.
  결국 **무거운 Psalm 경로만** 유효하다: 셋업 비용 높고, stored/option-source miss는
  이걸로도 못 고친다(페이오프 제한적).

### 2-C. 로직 / 검증 결함 (데이터플로우가 아님)

- **예시:** 파일 업로드(CF7, 파일명 검증 로직 우회) · 권한상승(user-registration,
  `$user->set_role($data['role'])` — 등록 폼에서 역할을 지정).
- **왜 놓치나:** 오염된 소스→sink 흐름 자체가 없다. 버그는 **검사 로직이
  불충분하다**는 데 있다(잘못된 정규식, 빠진 권한 판단). 정적 데이터플로우는 "이
  검사가 부족하다"를 이해하지 못한다.
- **어떻게 해결하나:** (1) 알려진 위험 패턴을 타깃 룰로(`set_role`에 요청 역할이
  닿으면 등) — 두더지잡기식. (2) **LLM 의미 분석**으로 검증 로직의 허점을 리뷰 —
  코드 맥락이 프롬프트에 있으면 일부 잡을 수 있다.
- **실제 한계:** 데이터플로우 SAST의 근본 범위 밖. 타깃 룰은 커버리지가 얇고, LLM은
  "스캐너가 아니라 리뷰어" 원칙상 룰이 만들지 못한 탐지를 창조하진 못한다(증거가
  없으면 리뷰할 것도 없다).

### 2-D. 인증됐지만 capability 검사 누락 (under-privileged)

- **예시:** wpc-upsell(구독자 권한으로 `update_option`, nonce는 있고
  `current_user_can`은 없음). *참고: 이 CVE의 sink 자체는 option-taint 룰이 이미 잡음
  — 여기서 말하는 건 일반적 "인증-capability 갭" 탐지.*
- **왜 놓치나:** 우리는 **미인증(`nopriv`) 표면만** 구조적으로 플래그한다. 인증된
  핸들러가 특권 동작을 하는지 판단하려면 "이 동작이 특권인가"를 알아야 한다.
- **어떻게 해결하나:** 인증 AJAX/REST 핸들러가 상태 변경 sink에 `current_user_can`
  없이 도달하면 플래그.
- **실제 한계:** **높은 FP 위험.** 로그인 사용자가 자기 데이터를 수정하는 핸들러는
  nonce만으로 정당하다(capability 불필요). 무차별로 플래그하면 노이즈 폭증 →
  고정밀 신호를 찾기 전까지 보류(§8 #1c).

### 2-E. 언어/런타임이 이미 완화한 클래스

- **예시:** header injection(`header("X: ".$_GET)`).
- **왜 놓치나 / 해결:** PHP 5.1.2+가 `header()`의 개행을 차단 → 현대 PHP에서
  익스플로잇 불가. **탐지 가치 자체가 낮다** → 의도적으로 추가 안 함.
- **한계:** 없음(비이슈). 단, 아주 오래된 PHP 타깃이면 재고.

### 2-F. sanitizer로 감싼 경우 (의도적 skip)

- **예시:** `esc_sql`을 따옴표 없는 숫자 필드에 쓴 WP Statistics류 SQLi.
- **왜 놓치나:** `esc_sql`이 sanitizer 목록에 있어 taint가 멈춘다. 하지만 unquoted
  컨텍스트에선 `esc_sql`이 불충분하다.
- **어떻게 해결하나:** **컨텍스트 인식 sanitizer 모델링**(따옴표 안 vs 밖 구분).
- **실제 한계:** 드물고 모델링이 복잡. 현재는 의도적으로 esc_sql을 신뢰(정탐률보다
  오탐 억제를 우선).

---

## 3. 전반적 한계 (정직한 경계)

정적 데이터플로우 분석이 **구조적으로 추론하지 못하는 것**들:

1. **지속성(persistence).** 요청 간 상태, DB 왕복, 저장→재사용. → 2-A.
2. **함수/파일 경계.** Semgrep OSS는 intra-file. → 2-B.
3. **의미적 정합성.** "이 검사가 충분한가", "이 역할 지정이 허용되나". → 2-C.
4. **권한의 문맥.** "이 동작이 특권인가"는 코드 형태만으론 모른다. → 2-D.
5. **완전한 PHP AST 부재(WP context 층).** 동적 콜백(가변 함수명)은 "unknown"으로
   해석 — brace 정확 스캐너는 함수 본문/가드는 읽지만 실행 그래프는 못 만든다.
6. **LLM 리뷰는 코드 슬라이스에 종속.** 소스가 sink에서 멀면 못 본다(§6.4에서 발견,
   슬라이스 비대칭 확장으로 완화했으나 근본적으로 유한).
7. **설계상 정밀도 우선(false-negative 편향).** "노이즈 0" 제약을 위해 recall보다
   precision을 택한다 — miss는 유효한 결과로 간주하고 경계를 정직히 매핑한다.

---

## 4. 갭 해소 로드맵 (비용/효과 순)

| 우선 | 조치 | 닫는 갭 | 비용 / 리스크 |
|------|------|---------|----------------|
| 1 | `finding.source`를 dataflow에서 채우기 + LLM 슬라이스에 소스 포함 | LLM recall(먼 소스) | 낮음 — 일부 완료(§6.4) |
| 2 | **Psalm taint 러너 + WP stub** | 2-B interprocedural | 높음(셋업), 페이오프 제한 |
| 3 | LLM **의미 리뷰 패스**(검증 로직 허점) | 2-C 일부 | 중 — 프롬프트에 함수 맥락 필요 |
| 4 | **고정밀** capability-갭 휴리스틱 | 2-D | 중 — FP 통제가 관건 |
| 5 | provenance 기반 저장-소스 모델 | 2-A | 연구 과제 — FP 통제 없이는 net-worse(측정됨) |

**결정적으로 제외:** CodeQL(PHP 미지원, 확인됨).

---

## 5. 이 경계가 "약점"이 아니라 "정직한 설계"인 이유

- 모든 miss는 **무작위가 아니라 위 5개 근본 원인 중 하나**에 정확히 대응된다 →
  사용자는 도구가 **무엇을 보장하고 무엇을 보장하지 않는지** 정확히 안다.
- 여러 "해결책"을 실제로 만들어 **측정 후 되돌렸다**(stored-XSS 룰, cmd-inj 휴리스틱,
  call_user_func sink). 즉 경계는 게으름이 아니라 **비용/효과 측정의 결론**이다.
- 무노이즈 원칙: 깨끗한 플러그인은 항상 0 findings를 유지한다 → 실사용 신뢰성이
  recall보다 우선한다는 명시적 선택.

**요약:** 이 도구는 *in-request, 요청-소스, 직접/변수-경유 source→sink* 취약점을
**노이즈 없이 정확히** 잡는다. 그 밖(저장 소스 · 함수 간 · 로직 결함)은 정적
데이터플로우의 근본 한계이며, 각각의 해결 경로와 비용을 위에 명시했다.
