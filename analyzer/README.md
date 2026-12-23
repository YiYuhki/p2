# secmail analyzer (malengine 연동)

secmail의 **첨부파일 악성코드 분석**을 담당합니다. [`docs/analyzer-contract.md`](../docs/analyzer-contract.md)
규격을 구현하며, 분석 엔진으로 [malengine](../../p1)(`github.com/YiYuhki/p1`)의 공개 라이브러리
API(`analyzer` 패키지)를 임베드합니다.

```
secmail ──job──▶ Redis(secmail:jobs:*) ──BRPOP──▶ [워커] ──scan.Scan──▶ verdict_url POST / LPUSH results
```

- `main.go`: 작업 수신, 파일 내려받기, 판정 회신
- `scan/`: malengine 실행과 판정 매핑

## 왜 별도 모듈인가

게이트웨이(`../rust`)는 Rust이고, malengine은 Go 라이브러리이며 **libyara(cgo)** 를 링크합니다. 그래서 이
워커는 자기 `go.mod`를 가진 독립 Go 모듈(`github.com/yiyuhki/p2/analyzer`)입니다. 게이트웨이와는
규격(Redis 작업과 내부 API)만 공유하고, 저장소의 다른 코드를 쓰지 않습니다. malengine은 `go.mod`의
`replace ../../p1`로 이 저장소 옆에 체크아웃한 폴더를 참조하므로 `p1`이 없으면 빌드·테스트할 수 없습니다
(CI는 `gofmt`와 `go.mod` 형식만 확인합니다).

## 빌드 / 실행 (로컬)

빌드 시 `libyara-dev` 와 `pkg-config` 가 필요합니다(Debian/Ubuntu 기준).

```sh
cd p2/analyzer
go build -o analyzer .

# secmail(+Redis)이 떠 있는 상태에서
SECMAIL_INTERNAL_TOKEN=<secmail internal_api.token> \
SECMAIL_REDIS_PASSWORD=<redis.password> \
  ./analyzer -redis localhost:6379 -api-base http://localhost:8081 -yara-dir ../../p1/rules/yara
```

테스트는 `go vet ./... && go test ./...`입니다(역시 `p1`과 libyara 필요).

여러 개를 띄우면 같은 큐를 BRPOP 하므로 자동으로 부하가 분산됩니다.

## 주요 플래그

| 플래그 | 기본값 | 설명 |
|---|---|---|
| `-redis` | `localhost:6379` | Redis 주소 |
| `-redis-password` | `$SECMAIL_REDIS_PASSWORD` | Redis 비밀번호 |
| `-api-base` | `$SECMAIL_API_BASE` | 게이트웨이 internal API 주소(필수). 이 주소 아래의 URL에만 토큰을 보냄 |
| `-prefix` | `secmail` | 큐 키 프리픽스 (`queue.key_prefix`와 같게) |
| `-token` | `$SECMAIL_INTERNAL_TOKEN` | internal API 베어러 토큰 |
| `-yara-dir` | `$MALENGINE_YARA_DIR` | YARA 룰 디렉터리(비우면 YARA 생략, 나머지 정적 탐지는 동작) |
| `-block-level` | `suspicious` | 이 등급 이상이면 MALICIOUS 로 차단: `clean`\|`suspicious`\|`likely`\|`malicious` |
| `-threat-intel` | `false` | abuse.ch·VirusTotal 등 외부 조회 활성화 |
| `-sandbox` | `false` | 동적 샌드박스 단계(Docker/Firecracker 필요) |
| `-max-size` | `0` | 분석 최대 입력 크기(바이트, 0=엔진 기본) |
| `-fetch-limit` | 256 MiB | 이보다 큰 첨부는 받지 않고 ERROR 판정 |
| `-tmp-dir` | OS temp | AnalyzeBytes 스크래치 디렉터리 |
| `-reply-redis` | `false` | verdict_url POST 대신 `secmail:results` 로 LPUSH |

## 판정 매핑

malengine의 등급(`CLEAN`<`SUSPICIOUS`<`LIKELY_MALICIOUS`<`MALICIOUS`)을 secmail 상태로 변환합니다.

- `-block-level`(기본 `suspicious`) **이상** → `MALICIOUS` (탐지명 = YARA 패밀리/대표 카테고리/등급).
  메일 게이트웨이는 fail-safe 가 기본이라 EICAR 같은 `SUSPICIOUS` 도 차단합니다.
- 그 미만 → `CLEAN`.
- 크기 초과·SHA-256 불일치·분석 오류 → `ERROR` (secmail은 fail-closed 로 차단).
- 네트워크 오류·5xx 같은 일시적 실패 → 판정을 보내지 않음(게이트웨이가 다시 큐에 넣음).

`detail` 에는 전체 malengine JSON 리포트를 넣되, secmail의 64 KiB 상한을 넘으면 핵심 요약
(등급·점수·상위 근거·ATT&CK 기법·SHA-256, `"truncated": true`)으로 축약합니다.

## Docker

빌드 컨텍스트는 p1·p2를 함께 담은 상위 폴더여야 합니다(`replace ../../p1` 해석).

```sh
cd ..          # …/program (p1/ 와 p2/ 의 부모)
docker build -f p2/analyzer/Dockerfile -t secmail-analyzer .
```

데모 스택에 붙이려면 [`deploy/docker-compose.analyzer.yml`](../deploy/docker-compose.analyzer.yml)
오버레이를 사용합니다(mock-analyzer 를 실제 워커로 교체).

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.analyzer.yml up --build
```

> 이 환경에서는 Docker 빌드를 실행해 검증하지 못했습니다. libyara 런타임 패키지명이 베이스
> 이미지에 따라 다를 수 있으니(`libyara9` 등) 필요 시 조정하세요. Go 바이너리/테스트는 로컬에서 검증했습니다.
