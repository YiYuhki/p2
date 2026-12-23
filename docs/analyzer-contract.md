# 분석 엔진 연동 규격 (Analyzer Contract)

secmail은 정적 분석을 직접 수행하지 않습니다. 첨부파일을 격리 저장한 뒤 **분석 작업(Job)** 을
큐에 넣고, 외부 분석 프로젝트가 **판정(Verdict)** 을 돌려주면 그 결과에 따라 다운로드를 허용/차단합니다.

```
secmail ──LPUSH job──▶ Redis  secmail:jobs:high / secmail:jobs:normal
                                   │ BRPOP (high 우선)
                                   ▼
                          [외부 분석 엔진]
                   파일 획득: ① internal API content_url  또는  ② S3/MinIO 직접 읽기
                   판정 회신: ① POST verdict_url           또는  ② LPUSH secmail:results
```

## 1. 작업 수신

| 키 | 용도 |
|---|---|
| `secmail:jobs:high` | 신규 메일 첨부파일 (사용자가 기다리는 중 → 최우선) |
| `secmail:jobs:normal` | 타임아웃 후 재시도 |

`BRPOP secmail:jobs:high secmail:jobs:normal 0` 으로 소비하면 Redis가 high를 먼저 비웁니다.
작업 유실을 막으려면 `BLMOVE ... secmail:jobs:processing` 패턴을 권장합니다
(유실되더라도 secmail의 janitor가 `analysis.timeout` 후 재큐잉하고, `max_attempts` 초과 시 `ERROR`로 막습니다).
큐 자체에 넣지 못한 경우(Redis 장애)에는 시도 횟수를 소모하지 않고 다음 janitor 주기에 다시 넣으므로, 장애가 길어져도 한 번도 큐에 들어가지 못한 채 `ERROR`가 되지는 않습니다.

- 타임아웃은 `queued_at` 과 **`picked_at`** 중 늦은 시각부터 잽니다. `picked_at` 은 분석기가
  `GET /internal/v1/attachments/{id}/content` 로 내용을 받아갈 때 기록되므로(하트비트), 이 API로
  내용을 받는 분석기는 처리 중인 작업이 재큐잉되지 않습니다. 오래 걸리는 분석이면 같은 요청을 다시 보내
  하트비트를 갱신할 수 있습니다.
- 재큐잉된 작업은 `attempt` 가 증가합니다. 같은 첨부에 대한 중복 작업은 최대 `max_attempts` 개로
  제한되며, 어느 attempt 의 판정이든 먼저 도착한 것이 반영되고 나머지는 409/무시됩니다. 이미 판정된
  첨부의 작업은 content API가 409를 돌려주므로 분석 전에 건너뛸 수 있습니다(§2).
- 타임아웃으로 `ERROR` 가 된 첨부(threat `analysis timeout`)에 나중에 `CLEAN`/`MALICIOUS` 판정이
  도착하면 **그대로 반영**됩니다(백로그 때문에 정상 첨부가 영구 차단되지 않도록).

### Job JSON

```json
{
  "version": 1,
  "attachment_id": "5673abe9-4132-44c3-bd9d-c563e4aacad5",
  "message_id": "360317b9-b316-4682-af24-3eb39d4d34ee",
  "filename": "견적서.pdf",
  "content_type": "application/pdf",
  "size": 22,
  "sha256": "9f2c...e1",
  "storage": { "type": "s3", "bucket": "secmail-attachments", "key": "attachments/2026/09/29/5673abe9-..." },
  "content_url": "http://secmail-internal:8081/internal/v1/attachments/5673abe9-.../content",
  "verdict_url": "http://secmail-internal:8081/internal/v1/attachments/5673abe9-.../verdict",
  "attempt": 1,
  "enqueued_at": "2026-09-29T23:55:52Z"
}
```

- `filename`/`content_type` 은 **발신자가 주장한 값**입니다. 신뢰하지 말고 파일 매직으로 재판별하세요.
- `content_url`/`verdict_url` 은 `internal_api.advertise_url` 이 설정된 경우에만 채워집니다.
- 동일 SHA-256 파일이 `analysis.verdict_reuse_window` 안에 이미 판정되었다면 작업이 발행되지 않습니다. 단, 재사용 원본은 실제 분석 판정뿐입니다(재사용된 판정과 확장자 정책 차단(`reason: blocked_extension`)은 원본이 되지 않음).

## 2. 파일 획득

**① Internal API** (권장, 분석 엔진에 S3 자격증명 불필요)

```
GET /internal/v1/attachments/{id}/content
Authorization: Bearer <internal_api.token>
→ 200 application/octet-stream  (X-SHA256 헤더 포함)
```

| 응답 | 의미 |
|---|---|
| 200 | 내용 (상태가 `PENDING`, 또는 타임아웃으로 `ERROR`(threat `analysis timeout`)라 판정을 아직 받을 수 있음) |
| 404 | 없는 첨부파일 |
| 409 | 이미 최종 판정됨(`CLEAN`/`MALICIOUS`/분석기가 회신한 `ERROR`) — 재큐잉 등으로 생긴 **중복·지난 작업이므로 분석하지 말고 판정 없이 건너뛰세요** |
| 410 | 보존 기간 만료(`EXPIRED`) — 역시 건너뛰세요 |

409/410은 판정 회신이 어차피 409가 될 작업을 파일 다운로드·분석 전에 걸러 내기 위한 것입니다. 타임아웃 `ERROR` 첨부는 계속 200으로 내려가므로 늦게 끝난 분석의 `CLEAN`/`MALICIOUS` 판정은 그대로 반영됩니다. ② 오브젝트 스토리지 직접 접근에는 이 확인이 없으니, 필요하면 메타데이터(`GET /internal/v1/attachments/{id}`)의 `status` 로 확인하세요.

**② 오브젝트 스토리지 직접 접근**: `storage.bucket` + `storage.key` (읽기 전용 권한만 부여).

## 3. 판정 회신

`status` 는 `CLEAN` | `MALICIOUS` | `ERROR` 중 하나. `detail` 은 임의의 JSON(보고서, YARA 룰 목록 등)으로 DB에 그대로 저장됩니다.

- `detail` 은 최대 **64 KiB**입니다. 초과 시 400(HTTP) 또는 dead-list(Redis)로 처리되므로, 대용량 보고서는 오브젝트 스토리지에 두고 링크만 넣으세요.
- `threat_name` 은 최대 256바이트로 잘리고(잘림은 UTF-8 문자 경계에서), 제어문자는 제거됩니다(다운로드 페이지·로그에 노출되므로).
- HTTP 본문은 1 MiB로 제한됩니다.

**① HTTP**

```
POST /internal/v1/attachments/{id}/verdict
Authorization: Bearer <token>
Content-Type: application/json

{"status":"MALICIOUS","threat_name":"Ransom.LockBit","detail":{"yara":["lockbit_note"],"entropy":7.98}}
```

| 응답 | 의미 |
|---|---|
| 200 | 반영됨 |
| 400 | 잘못된 status / JSON |
| 404 | 없는 첨부파일 |
| 409 | 이미 최종 판정됨 (중복 회신 — 무시해도 됨) |

**② Redis**: `LPUSH secmail:results '{"attachment_id":"...","status":"CLEAN","detail":{...}}'`

- 디코딩 불가 메시지, 그리고 반영이 **영구 실패**한 판정(잘못된 payload·없는 첨부·중복)은 `secmail:results:dead` 로 이동합니다. 운영 중 이 리스트가 쌓이면 분석기 payload 오류를 점검하세요.
- 반영이 **일시 실패**(DB·스토리지 순단)한 경우 게이트웨이가 지수 백오프로 몇 차례 재시도하며, 그래도 실패하면 판정을 버리고 stale-job 스윕이 작업을 재발행합니다(분석이 다시 수행됨). 즉 완료된 판정이 순간 장애로 유실되지 않습니다.
- 중복 회신(이미 최종 판정)은 조용히 무시됩니다(멱등).

## 4. 상태 전이

```
PENDING ──CLEAN──────▶ 다운로드 허용
        ──MALICIOUS──▶ 차단 (탐지명 표시)
        ──ERROR──────▶ 차단 (fail-closed)
        ──timeout × max_attempts──▶ ERROR
(any)   ──link_ttl 경과──▶ EXPIRED (오브젝트 삭제)
ERROR(timeout) ──CLEAN/MALICIOUS──▶ 늦게 도착한 판정 반영
ERROR    ──관리자 재분석──▶ PENDING (attempt 1부터 다시 큐잉)
```

판정은 한 번만 반영됩니다 (`PENDING` 에서만 전이, 예외: janitor 타임아웃으로 인한 `ERROR` 는
늦게 온 `CLEAN`/`MALICIOUS` 로 바뀔 수 있음). 분석기가 보고한 `ERROR` 와 `CLEAN`/`MALICIOUS` 는 최종입니다.

관리자 재분석: `internal_api.admin_token` 이 설정되면
`POST /internal/v1/attachments/{id}/reanalyze` (`Authorization: Bearer <admin_token>`, 본문 선택
`{"by":"sec@example.com"}`)로 `ERROR` 첨부를 다시 `PENDING` 으로 돌려 재큐잉합니다(200). `ERROR` 가
아니면 409, 없으면 404. 실행 기록은 관리자 감사 로그(`/internal/v1/dlp/audit`, action `reanalyze`)에 남습니다.

참고 구현: [`mock-analyzer`](../rust/src/bin/mock-analyzer.rs)(EICAR 대역).
실제 구현: [`analyzer/`](../analyzer/) — malengine(`../../p1`) 엔진을 라이브러리로 임베드한 분석 워커.
