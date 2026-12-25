# 운영 배포 가이드

secmail을 인터넷과 내부 메일 서버 사이에 넣을 때 필요한 DNS, 내부 메일 서버, 포털 설정입니다.

```
인터넷 ─(MX)→ secmail :25 ─→ 내부 메일서버 :25 ─→ 사용자 메일함
                   │
사용자 브라우저 ─→ HTTPS 리버스 프록시 ─→ secmail 포털 :8080
분석 엔진 ───────────────────────────→ secmail internal API :8081 (내부망 전용)
```

## 1. DNS

| 레코드 | 값 | 설명 |
|---|---|---|
| `MX example.com` | `10 secmail.example.com.` | 외부 메일이 게이트웨이로 들어오게 함 |
| `A secmail.example.com` | 게이트웨이 공인 IP | SMTP 수신 |
| `A sec-mail.example.com` | 리버스 프록시 IP | 다운로드 포털 (`portal.public_base_url`) |
| `TXT secmail._domainkey.example.com` | `v=DKIM1; k=rsa; p=...` | `secmail dkim-keygen` 출력값 |

게이트웨이는 **수신 전용**입니다. 외부로 나가는 메일의 SPF에는 게이트웨이 IP를 넣을 필요가 없습니다.

## 2. 내부 메일 서버 설정 (핵심)

게이트웨이를 거친 메일은 다음 두 가지가 바뀝니다.
- 첨부파일이 링크로 바뀌어 **원래 발신자의 DKIM 서명이 깨집니다** (`X-SecMail-Original-DKIM-Signature`로 보존).
- 연결 IP가 원래 발신 서버가 아니라 **게이트웨이 IP**가 되므로 내부 서버에서 SPF를 다시 검사하면 실패합니다.

그래서 내부 메일 서버는 다음과 같이 설정해야 합니다.
1. 게이트웨이 IP에서 오는 연결을 **신뢰된 릴레이**로 등록하고, 그 연결에서는 SPF/DKIM/DMARC 재검사를 끕니다.
2. 게이트웨이가 남긴 `Authentication-Results: secmail.example.com; spf=...; dkim=...; dmarc=...` 헤더(수정 전 원본 검증 결과)를 신뢰합니다. `spf`(`spf.verify_inbound`)는 접속 IP를 MAIL FROM 도메인의 SPF 레코드와 대조하고, `dkim`(`dkim.verify_inbound`)은 원본 서명을 검증하며, `dmarc`(`dmarc.verify_inbound`)는 그 둘의 정렬(alignment)을 평가해 `dmarc=pass|fail header.from=...`를 남깁니다(SPF·DKIM 중 하나 이상 필요, 조직 도메인 폴백·relaxed/strict 정렬 지원; 조직 도메인 레코드로 폴백한 하위 도메인에는 `sp=`가 있으면 `sp=`, 없으면 `p=` 정책 적용). 헤더의 모든 From 필드를 위치와 무관하게 평가하며(서로 다른 From 도메인이 5개를 넘으면 fail), 최상위 헤더 필드가 1000개를 넘거나 헤더 블록이 1 MiB를 넘거나 From 주소의 도메인 자리에 도메인이 될 수 없는 것이 있으면(점 주위의 공백·주석, 표의 마침표 `。` 등은 메일 클라이언트처럼 풀어서 읽습니다; 주소가 아예 없는 시스템 메일은 해당 없음) `dmarc=permerror`로 기록하고 fail과 같이 취급합니다(강제 모드에서 거부, 게이트웨이 키로 재서명하지 않음). 헤더가 이 한도를 넘는 메일은 DKIM도 검증하지 않고 `dkim=permerror`로 기록합니다. 이 헤더의 `header.d`·`smtp.mailfrom`·`smtp.helo`는 도메인 이름이나 IP 리터럴(따옴표로 감쌈)일 때만 쓰고(다국어 도메인은 `xn--` 형태), 아니면 생략합니다. 필드 1000개를 넘긴 자리에 `Content-*` 필드가 있으면(MIME 파트 헤더 포함) 소프트웨어마다 구조를 다르게 읽을 수 있으므로 그 메일이나 파트를 통째로 격리하고, 발신 DLP는 검사 불가로 보고 엄격한 조치를 적용합니다. DMARC는 기본적으로 **평가만** 하며 게이트웨이가 거부하지는 않습니다(거부는 내부 메일 서버 정책에 맡김). `dmarc.enforce`를 켜면 `p=reject`인 도메인의 fail 메일을 `550`으로 거부하되, `pct=` 태그를 RFC 7489 §6.6.4대로 따릅니다: 실패한 메일을 무작위로 pct% 표본 추출하고, 표본 밖의 메일에는 한 단계 낮은 정책(reject→quarantine, quarantine→none)을 적용하므로 거부되지 않고 전달됩니다(`pct`가 없거나 0–100 정수가 아니면 100). 게이트웨이는 발신자가 넣은 `X-SecMail-*` 헤더를 항상 지우고, **자신의 authserv-id(`hostname`)를 사칭한 인바운드 `Authentication-Results` 헤더도 제거**하므로(RFC 8601 §5) 위조할 수 없습니다. 다른 authserv-id로 된 상류 결과는 그대로 보존됩니다. 따라서 내부 서버의 `TrustedAuthservIDs`에는 게이트웨이 `hostname`만 신뢰 대상으로 등록하세요. (SPF 검증에는 게이트웨이의 아웃바운드 DNS가 필요합니다.)
3. 게이트웨이 IP 외에는 25번 포트를 막아 **게이트웨이 우회를 차단**합니다. 우회가 가능하면 첨부파일 격리가 무력화됩니다.

### Postfix

```ini
# /etc/postfix/main.cf
mynetworks = 127.0.0.0/8 [::1]/128 10.0.5.20/32      # 10.0.5.20 = secmail
smtpd_client_restrictions = permit_mynetworks, reject  # 게이트웨이만 수신 허용 (우회 차단)

# 재검사 milter(opendkim/opendmarc/policyd-spf)가 있다면 게이트웨이 연결에서는 건너뜀
# opendkim: InternalHosts / ExemptDomains 에 10.0.5.20 추가
# opendmarc: IgnoreHosts 에 10.0.5.20 추가, TrustedAuthservIDs secmail.example.com
# policyd-spf: skip_addresses = 127.0.0.0/8,10.0.5.20/32
```

### Microsoft Exchange Server (온프레미스)

```powershell
# 게이트웨이 전용 Receive Connector: 익명 + 외부 보안 인증(신뢰된 릴레이)
New-ReceiveConnector -Name "From secmail" -TransportRole FrontendTransport `
  -Bindings 0.0.0.0:25 -RemoteIPRanges 10.0.5.20 `
  -PermissionGroups AnonymousUsers,ExchangeServers -AuthMechanism ExternalAuthoritative

# 게이트웨이를 내부 SMTP 서버로 등록 → 원래 발신자 IP 기준으로 스팸 판정
Set-TransportConfig -InternalSMTPServers @{Add="10.0.5.20"}
```
기본 수신 커넥터의 `RemoteIPRanges`는 게이트웨이만 허용하도록 줄입니다.

### Microsoft 365 / Google Workspace

- Microsoft 365: MX를 게이트웨이로 바꾸고, 게이트웨이 IP로 **Inbound connector**("Partner organization", IP 제한)를 만든 뒤 **Enhanced Filtering for Connectors**에 게이트웨이 IP를 등록합니다(원래 발신자 IP로 SPF/DMARC 평가). 업스트림 주소는 `<tenant>.mail.protection.outlook.com:25`, `starttls: true`.
- Google Workspace: 관리 콘솔 → Gmail → 스팸, 피싱, 멀웨어 → **Inbound gateway**에 게이트웨이 IP 등록, "Reject all mail not from gateway IPs" 체크. 업스트림 주소는 `aspmx.l.google.com:25`, `starttls: true`.

## 3. 포털

- 반드시 HTTPS 리버스 프록시 뒤에 둡니다 (쿠키 `Secure` 플래그는 `public_base_url`이 `https://`면 자동 적용).
- 프록시 뒤라면 `trust_proxy_headers: true`와 함께 **`trusted_proxies`에 프록시 주소(IP/CIDR)를 반드시 지정**하세요. 직접 연결한 상대가 이 목록에 있을 때만 `X-Forwarded-For`를 오른쪽부터 읽어 신뢰되지 않은 첫 주소를 클라이언트 IP로 씁니다(클라이언트가 위조한 값으로 IP별 제한을 우회하지 못함). `trusted_proxies` 없이 `trust_proxy_headers`만 켜면 설정 검증에서 거부됩니다.
- `portal.auth.mode: header`(SSO 프록시가 인증 이메일 헤더를 넣는 방식)도 `trusted_proxies`가 필요합니다. 신뢰된 프록시에서 온 요청의 헤더만 인정합니다.
- OTP 오입력 제한. 클라이언트 네트워크는 IPv4 주소 / IPv6 /64 단위입니다.
  - **코드·네트워크별 `otp_max_attempts`회**(기본 5): 한 네트워크가 대기 중인 코드에 이만큼 틀리면 **그 네트워크만** 그 코드를 더 입력할 수 없습니다. 다른 네트워크의 수신자는 같은 코드로 로그인할 수 있습니다.
  - **코드별 총 50회**: 모든 네트워크의 오입력을 합쳐 50회가 되면 코드를 폐기합니다.
  - **(주소, 네트워크)별 1시간 10회**: 코드 재발송과 무관하게 누적되며, 이에 이르면 그 네트워크에서는 올바른 코드도 1시간 동안 거부합니다.
  - **주소별 1시간 50회 → 잠금 모드**: 모든 네트워크·모든 코드의 오입력이 주소당 50회에 이르면 그 주소는 잠금 모드가 됩니다. 잠금 모드에서는 (1) 잠금 이전에 발급된 코드는 거부하고, (2) 새 코드는 최소 10분 간격으로만 발급하며(`otp_resend_after`가 더 짧아도), (3) 새 코드마다 모든 네트워크를 합쳐 `otp_max_attempts`회 틀리면 폐기합니다. 오입력이 계속되는 동안 잠금 창은 마지막 실패부터 1시간으로 연장됩니다.
  - **트레이드오프(정직한 한계)**: 이 방식은 무차별 대입을 "불가능"하게 만들지 않고 속도를 제한할 뿐입니다. 6자리 코드(100만 가지)에 대해, 지속적인 분산 공격은 잠금 진입 전 최대 약 50회 + 잠금 중 시간당 약 `6 × otp_max_attempts`회(기본 30회)를 추측할 수 있습니다. 기본값으로 1년간 쉬지 않고 공격하면 성공 확률이 수십 % 수준이므로, `portal: otp check failed` 경고 로그의 급증에 알림을 걸고, 가능하면 `header`(SSO) 모드를 쓰세요. 반대로 공격자는 수신자를 완전히 잠글 수는 없지만, 잠금 중 발급된 코드의 시도 횟수를 먼저 소진시켜 수신자가 다음 코드를 최대 10분 기다리게 만들 수 있습니다(대부분의 경우 수신자는 새 코드로 첫 시도에 로그인).

### 토큰 추측·열거 방어

다운로드 링크는 256비트 난수 토큰(해시만 저장)이라 추측이 사실상 불가능하지만, 무차별 대입 시도 자체를 억제하고 탐지할 수 있게 다층 방어를 둡니다.

- **일반 rate limit** (`rate_limit_rps`/`rate_limit_burst`): IP별 전체 요청 상한. 정상적인 페이지 열람·상태 폴링을 포괄합니다.
- **열거 방어** (`enum_per_ip_burst`/`enum_global_rps`): *실패한* 조회(존재하지 않거나 형식이 잘못된 토큰)에만 부과하는 별도 예산입니다. 정상 사용자는 유효한 링크를 따라오므로 거의 실패하지 않습니다. 실패가 몰리면 그 IP는 `enum_per_ip_burst`회(기본 10) 후 `429`로 제한되고, 여러 IP로 분산된 공격도 전체 `enum_global_rps`(기본 20/s) 상한으로 함께 막힙니다. 유효 토큰 요청은 이 예산을 소비하지 않으므로 공격 중에도 정상 다운로드는 영향받지 않습니다.
- 존재하지 않는 토큰은 형식 오류든 미등록이든 **동일하게 404/429**만 반환해, 추측한 토큰의 존재 여부를 노출하지 않습니다.
- 다운로드 파일은 항상 `Content-Disposition: attachment`(제어문자·경로 제거, 원본 파일명은 RFC 5987 `filename*`)로 내려보내 브라우저 인라인 렌더링(HTML/SVG 등)을 차단하고, `Content-Security-Policy: default-src 'none'; sandbox`를 함께 적용합니다.
- 열거 시도는 `secmail_portal_requests_total{outcome="notfound"|"throttled"}` 메트릭과 경고 로그로 드러납니다. `notfound`/`throttled`의 급증에 알림을 걸어 두세요. 성공 다운로드는 `download_events` 테이블에도 감사 기록됩니다.

### 수신자 인증 모드 (`portal.auth.mode`)

| 모드 | 동작 | 적합한 환경 |
|---|---|---|
| `none` | 링크만 있으면 다운로드 (256-bit 토큰) | 테스트, 내부망 전용 |
| `otp` | 메일 수신 주소를 입력 → 인증 코드 메일 → 코드 입력 후 세션 발급 | SSO가 없는 조직 (권장 기본값) |
| `header` | SSO 리버스 프록시가 넣어준 헤더의 이메일로 판단 | oauth2-proxy, Azure AD App Proxy 등 |

- 접근 허용 대상은 해당 메일의 **SMTP 수신자(envelope RCPT)** 입니다.
- 배포 그룹/별칭 주소로 받은 메일은 실제 사용자 주소가 수신자 목록에 없습니다. 이 경우 `allow_domain_users: true`로 `accepted_domains` 소속 사용자 전체를 허용하세요.
- OTP 메일은 업스트림 메일 서버로 직접 보내므로 `otp_from` 주소가 내부 서버에서 거부되지 않아야 합니다.
- OTP는 이메일당 `otp_resend_after`(기본 1분)마다 1회 발송됩니다. 한 네트워크에서 `otp_max_attempts`(기본 5회) 틀리면 그 네트워크만 해당 코드를 쓸 수 없고, 전체 오입력이 50회가 되면 코드가 폐기됩니다. 주소별 오입력이 1시간에 50회를 넘으면 잠금 모드(코드 발급 10분 간격, 코드당 총 `otp_max_attempts`회)가 됩니다(위 "OTP 오입력 제한" 참고).

`header` 모드 예시 (oauth2-proxy):
```yaml
portal:
  auth:
    mode: header
    trusted_header: X-Auth-Request-Email
```
> header 모드에서는 포털 포트(8080)가 **SSO 프록시에서만** 접근 가능해야 합니다. 직접 접근이 가능하면 헤더를 위조할 수 있습니다.

## 4. 분석 엔진 연동

- Internal API(:8081)는 분석 엔진 네트워크에서만 접근 가능하게 방화벽을 설정합니다.
- `internal_api.token`은 32자 이상 난수를 권장합니다 (`openssl rand -hex 32`).
- 연동 규격: [analyzer-contract.md](analyzer-contract.md)

## 5. 확장 / 가용성

- 상태는 PostgreSQL·Redis·S3에만 있으므로 `-components smtp`, `-components portal`을 여러 대 띄워 수평 확장할 수 있습니다.
- `worker`(판정 소비 + janitor)는 여러 대 떠도 안전하지만(판정은 `PENDING`에서 한 번만 반영) 1~2대면 충분합니다.
- MX를 여러 게이트웨이에 걸어 두면 한 대가 죽어도 발신 MTA가 다른 MX로 재시도합니다. 게이트웨이는 업스트림이 수락해야만 250을 응답하므로 메일이 유실되지 않습니다.
- **의존성 기동 대기**: 부팅 시 DB·스토리지·Redis가 아직 준비되지 않았으면 최대 30초(지수 백오프)까지 재시도한 뒤 실패합니다. compose/k8s에서 컨테이너 기동 순서가 어긋나도 게이트웨이가 스스로 붙습니다.
- **설정 핫리로드**: `SIGHUP`을 보내면 리스너·DB 재시작 없이 설정 파일을 다시 읽어 **조정 가능한 DLP 정책**(발신 예외 `exempt_senders`/`exempt_recipient_domains`, 등급별 `actions`, `dry_run`, `scan_internal`, 인바운드 `blocked_extensions`)만 원자적으로 교체합니다. 리스너 주소·DSN 등 그 외 설정은 재시작이 필요합니다(TLS 인증서 파일 경로 변경 포함). 새 파일이 잘못되었으면 오류 로그를 남기고 기존 설정을 그대로 씁니다. 재시작해야 적용되는 설정이 바뀌었으면 그 이름을 경고 로그로 알립니다(값은 남기지 않음). 현재 적용 중인 정책은 관리 API `GET /internal/v1/dlp/policy`로 확인합니다.
- **TLS 인증서 자동 재적재**: SMTP(STARTTLS, 인바운드·아웃바운드 리스너)와 포털 HTTPS는 `tls_cert_file`/`tls_key_file`의 수정 시각·크기를 최대 1분마다 확인해, 바뀌었으면 새 인증서를 읽어 다음 핸드셰이크부터 사용합니다. 갱신(certbot 등) 후 재시작이나 `SIGHUP`이 필요 없습니다. 새 파일을 읽지 못하면(쓰는 중, 키 불일치 등) 경고 로그를 남기고 **기존 인증서를 계속 서비스**하며 다음 확인 때 다시 시도합니다. `secmail_tls_cert_expiry_timestamp_seconds` 게이지는 디스크의 파일이 아니라 **실제로 서비스 중인 인증서**의 만료 시각을 보고하므로, 갱신된 파일이 적재되지 않으면 경보로 드러납니다.
- **커넥션 풀**: `database.max_conns`/`min_conns`/`conn_max_lifetime`로 PostgreSQL 풀을, `redis.pool_size`로 Redis 풀을 인스턴스별로 조정합니다. 수평 확장 시 인스턴스 수 × `max_conns` 가 PostgreSQL `max_connections`를 넘지 않게 하세요. Redis 연결 하나가 여러 명령을 함께 나르므로 기본값(`pool_size: 0`, 4개)이면 충분합니다. 연결과 응답에 각각 5초의 제한이 있어 장애 시 무한 대기하지 않고, 연결이 끊겨 실패한 명령은 새 연결에서 한 번 더 시도합니다.

### 컨테이너 이미지

저장소 루트의 `Dockerfile`이 `secmail`과 데모용 `mock-analyzer`를 담은 이미지를 만듭니다.

```bash
docker build -t secmail .
deploy/check-image.sh secmail     # 도구·권한·데모 설정 점검 (스택을 띄우지 않음)
```

- 컴파일러와 베이스 이미지는 다이제스트로, 크레이트는 `rust/Cargo.lock`으로 고정되어 있어 같은 커밋에서는 같은 바이너리가 나옵니다. Debian 패키지(tesseract, poppler 등)는 고정하지 않으므로, 보안 업데이트를 받으려면 `docker build --pull --no-cache`로 주기적으로 다시 빌드하세요. 베이스 이미지 자체(glibc 등)는 `Dockerfile`의 태그와 다이제스트를 함께 바꿔야 올라갑니다.
- 실행 파일은 `/usr/local/bin/secmail`, 설정은 `/etc/secmail/config.yaml`, 사용자는 `nonroot`(UID/GID 65532)입니다. TLS 키·DKIM 키처럼 마운트하는 파일은 이 사용자가 읽을 수 있어야 합니다. 2525·8080·8081을 선언하며, 발신 리스너 10025는 일부러 선언하지 않습니다.
- 25번 포트는 Docker에서는 그대로 열 수 있습니다(컨테이너의 `net.ipv4.ip_unprivileged_port_start`가 0). Kubernetes 등에서 `permission denied`가 나면 `smtp.listen: ":2525"`로 두고 서비스에서 25로 연결하세요.
- RAR 압축을 풀려고 Debian non-free의 `7zip-rar`를 넣습니다(unRAR 라이선스: 사용·배포는 자유, RAR 압축 프로그램 제작에는 사용 금지). 원하지 않으면 `Dockerfile`에서 지우면 되고, 그러면 RAR은 검사 불가로 보고됩니다.
- 이미지에는 `HEALTHCHECK`가 없습니다(`-components smtp`만 실행하는 컨테이너에는 상태를 물을 포트가 없음). 8절의 `/healthz`·`/readyz`를 오케스트레이터에서 확인하세요.

권한을 줄여 실행하는 예입니다. 쓰기가 필요한 곳은 `/tmp`뿐입니다(`storage.type: fs`나 `webhook.dead_letter_file`을 쓰면 그 경로도).

```yaml
services:
  secmail:
    image: secmail
    read_only: true
    tmpfs: ["/tmp:size=1g,mode=1777"]   # 풀어 놓은 첨부가 메모리를 차지함
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 3g
    pids_limit: 512
    stop_grace_period: 40s               # 처리 중인 메일을 최대 30초 기다림
```

## 6. 운영 점검 항목

- [ ] `secmail validate-config -config config.yaml`이 경고 없이 `OK`
- [ ] 게이트웨이 외 IP에서 내부 메일 서버 25번 포트 접속 불가
- [ ] `dig TXT secmail._domainkey.example.com` 으로 DKIM 공개키 확인
- [ ] 테스트 메일의 `Authentication-Results` / `X-SecMail-Processed` 헤더 확인
- [ ] EICAR 첨부 메일 → 포털에서 차단 확인
- [ ] 분석 엔진 중지 상태에서 `analysis.timeout × max_attempts` 후 `ERROR`(차단) 전환 확인
- [ ] `download_events` 테이블에 다운로드 감사 기록 확인

### SMTP 연결 보호

- 리스너마다 동시 연결 수(`smtp.max_connections`, 기본 1024)와 수신 리스너의 IP별 동시 연결 수(`smtp.max_connections_per_ip`, 기본 50)를 제한합니다. 초과 연결은 `421`을 받고 즉시 종료됩니다.
- 발신(outbound) 리스너는 IP별 제한을 적용하지 않습니다(허용된 내부 메일 서버가 다수 연결을 열 수 있으므로). 대신 `outbound.allowed_clients` IP 목록으로 접근을 통제합니다.
- 포털과 내부 API(HTTP)도 요청 헤더 15초(다음 요청을 기다리는 유휴 연결 포함), 본문 15초(`Content-Length`만 보내고 본문을 보내지 않는 slow-body 공격 차단), TLS 핸드셰이크 10초 타임아웃과 리스너당 동시 연결 4096개 한도를 적용합니다. 다운로드는 시간 제한이 없지만 클라이언트가 10분 동안 아무것도 받지 않으면 끊습니다. 포털은 클라이언트(IPv4 주소, IPv6 `/64`)당 동시 연결을 `portal.max_connections_per_ip`개(기본 64, `0`은 무제한)로 제한합니다. 초과 연결은 응답 없이 즉시 닫습니다. `portal.trusted_proxies`의 리버스 프록시는 모든 사용자의 연결을 나르므로 IP별 제한에서 제외됩니다. 내부 API는 토큰으로 인증되고 서비스 메시·SNAT 뒤에서 한 주소로 여러 연결이 모이는 경우가 많아 기본값이 무제한(`internal_api.max_connections_per_ip: 0`)이며, 필요하면 같은 키로 제한할 수 있습니다.
- 과도하게 긴 SMTP 라인(`smtp.max_line_length`), 메시지 크기(`smtp.max_message_bytes`, SIZE로 광고), 읽기/쓰기 타임아웃(slow-loris 방지)을 적용합니다.
- MIME 구조 자체도 제한합니다: 중첩 깊이 32단계, 전체 파트 수 2,000개를 넘으면 나머지를 더 나누지 않고 한 덩어리로 격리합니다(작은 파트 수백만 개로 메모리를 소진시키는 증폭 공격 방어). 메일 한 통에서 따로 격리하는 첨부는 500개까지이고, 나머지는 `remaining-attachments.bin` 하나로 묶습니다. 메일은 유실되지 않고 그대로 배달됩니다.
- 부하가 큰 환경에서는 `smtp.max_connections`를 파일 디스크립터 한도(`ulimit -n`)와 함께 조정하세요.
- **DNSBL**: `dnsbl.zones`에 블록리스트(zen.spamhaus.org 등)를 지정하면 연결 클라이언트 IP를 조회해 등재된 발신지를 `554`로 즉시 거부합니다(루프백·사설 IP는 조회하지 않음). 등재 코드 `127.0.0.2`–`127.0.0.255`만 등재로 보고, `127.255.255.0/24`(Spamhaus가 공용 리졸버 경유 조회 등에 돌려주는 **오류 코드**)는 무시하고 존별로 한 번 경고 로그를 남깁니다. 공용 리졸버(8.8.8.8 등)를 쓰면 Spamhaus는 항상 오류 코드를 돌려주므로 자체 리졸버를 사용하세요.
- **그레이리스팅**: `greylist.enabled`로 (클라이언트 네트워크, 발신자, 수신자) 트리플릿의 첫 시도를 `451`로 유예하고, `delay` 이후 재시도를 수락합니다. 클라이언트는 IPv4 `/24`, IPv6 `/64` 단위로 묶습니다(발송 풀의 다른 호스트에서 재시도해도 통과). 수신자는 **업스트림 RCPT가 먼저** 판정하므로 없는 사용자는 `451`이 아니라 업스트림의 `550`을 받습니다. 상태 표는 최대 20만 개로 제한되며, 한도는 다음과 같이 적용됩니다. 그레이리스팅은 **보안 통제가 아니라 스팸 휴리스틱**입니다(재시도만 하면 누구나 통과). 그래서 표가 가득 차도 다른 발신자의 대기 항목을 밀어내지 않고, 새 트리플릿을 통과시킵니다(fail open).
  1. **주소(IP)별 대기 한도 200개**: 넘치면 그 주소의 새 트리플릿은 기록하지 않고 유예만 합니다. 공격 주소는 자기 자신만 막고, 이미 기록된 항목은 순서대로 통과하므로 수신자가 많은 정상 대량 발송도 재시도마다 소진됩니다.
  2. **네트워크(/24, /64)별 대기 합계 한도 1,000개**: 한도에 이르러도 거부하지 않고, 그 네트워크 안에서 **대기 항목이 가장 많은 주소**의 가장 오래된 대기 항목을 밀어낸 뒤 새 트리플릿을 기록합니다. 대기 항목이 적은 이웃은 항상 기록되고(같은 /24·/64의 홍수에도 정상 발신자가 통과), 비용은 가장 많이 채운 주소가 치릅니다. 이 밀어내기는 **같은 네트워크 안에서만** 일어납니다. 네트워크 하나가 표 전체를 채우지는 못하지만, 여러 네트워크(예: IPv6 /64 수만 개)를 쓰면 표는 채울 수 있습니다 — 그 경우는 4번을 보세요.
  3. 재시도되지 않은 대기 항목은 4시간(또는 `delay`의 4배 중 큰 값) 뒤 지워집니다.
  4. **표가 가득 차면**(만료된 항목을 먼저 지운 뒤에도) 대기 항목을 밀어내지 않고, 새 트리플릿을 **기록하지 않은 채 통과**시킵니다. 이미 기록된 정상 발신자의 대기 항목은 그대로 남아 재시도 때 통과합니다(전역 밀어내기는 어떤 기준이든 공격자가 정상 대형 네트워크를 "가장 큰 네트워크"로 만들어 재시도 직전 항목을 밀어내게 할 수 있어 제거했습니다). 이렇게 통과된 건수는 `secmail_greylist_full_total` 메트릭으로 세고, 경고 로그는 최대 1분에 한 번 남깁니다. 이 값이 계속 오르면 서로 다른 트리플릿의 홍수이거나 트래픽에 비해 표가 작은 것입니다.
  5. **통과한 항목은 표의 80%까지만** 유지하고, 넘치면 가장 오래 쓰이지 않은 항목(LRU)부터 지웁니다(지워진 트리플릿은 다시 그레이리스팅될 뿐입니다). 따라서 통과 항목이 표를 채워도 새 발신자의 대기 항목 자리가 남습니다. 통과한 항목은 그 밖에는 마지막 사용 후 `expiry`까지 유지됩니다.
  6. 항목은 (네트워크, 발신자, 수신자)를 소문자로 바꿔 프로세스별 비밀 시드로 해시한 **고정 크기(128비트) 키**로 저장하므로, 주소 길이(MAIL FROM은 2 KB 가까이 될 수 있음)와 무관하게 항목당 메모리가 약 300바이트 이하입니다(20만 개 기준 약 60 MB 이하).
- **발신 속도 제한**: `smtp.rate_limit_per_ip_rps`/`_burst`로 한 클라이언트(IPv4 주소, IPv6 `/64`)의 메시지(MAIL) 속도를 토큰버킷으로 제한합니다(초과 시 `451`).
- **동시 처리 제한**: DATA 이후의 메시지 처리(파싱·격리·검사)는 전체 `smtp.max_concurrent_data`(기본 32)개, 수신 리스너에서 클라이언트당 8개까지 동시에 수행합니다. 초과 시 `451`로 재시도를 요청합니다. 받는 중이거나 처리 중인 메일의 크기 합계(수신·발신 리스너 공용)는 `smtp.max_inflight_bytes`(기본 512 MiB)로 제한하며, 넘으면 `452 4.3.1`로 재시도를 요청합니다. 처리 중에는 메일 크기의 몇 배를 쓰므로 메모리가 작은 서버에서는 이 값을 줄이세요.
- **트랜잭션 중 업스트림 단절**: MAIL 이후 업스트림이 `421`을 보내거나 연결이 끊기면, 게이트웨이는 그 트랜잭션을 유지한 채 "깨짐"으로 표시합니다. 이후 RCPT와 DATA 종료 응답은 모두 `451 4.4.1`(일시 오류)이므로 발신 MTA는 이미 수락된 수신자를 반송하지 않고 나중에 트랜잭션 전체를 재시도합니다. RSET(또는 새 MAIL)이 표시를 지우고 업스트림에 다시 연결합니다.
- **업스트림 본문 전송 시간 제한**: 업스트림이 DATA에 `354`로 답한 뒤 본문을 읽지 않고 멈추면(내부 서버 장애) 세션과 처리 슬롯이 무기한 묶이지 않도록, 본문(종료 `.` 포함) 쓰기에 `max(5분, 크기 ÷ 10 KB/s)`의 기한을 둡니다. 넘기면 클라이언트는 `451`을 받고 업스트림 연결은 끊깁니다(다음 트랜잭션에서 다시 연결).
- **CHUNKING(BDAT)**: CHUNKING을 광고하고, BDAT 조각을 마지막(`LAST`)까지 모두 모은 뒤 DATA로 받은 메일과 똑같이 처리합니다. 크기·시간·동시 처리 한도도 같습니다.
- **SMTP smuggling 방지 / 검사한 바이트 = 전달하는 바이트**: 게이트웨이의 모든 검사(SPF/DKIM/DMARC·MIME 해석·DLP)는 단독 CR/LF를 CRLF와 같은 줄바꿈으로 읽고, 다음 홉으로 보낼 때 같은 규칙으로 CRLF로 정규화합니다(DATA·BDAT, 인바운드·아웃바운드 모두). 따라서 단독 CR/LF 뒤에 숨긴 헤더나 MIME 구분선도 검사 대상이 되고, `\r.\r\n` 같은 시퀀스가 다음 홉에서 DATA 종료로 해석되지 않습니다. 이미 CRLF인 일반 메일은 바이트 단위로 그대로 전달됩니다.
- **MIME 구분선 충돌**: 메일 소프트웨어마다 `boundary` 파라미터를 다르게 읽습니다(따옴표 없는 특수문자 앞까지만 읽기, 70/80자까지만 비교, 주석·접힘·RFC 2231 처리 차이 등). 게이트웨이는 각 multipart의 `boundary`로 읽힐 수 있는 값을 모두 구해, `--`와 그 값으로 시작하면서 실제 구분선이 아닌 줄이 본문·파트 헤더·프리앰블·에필로그 어디에든 있으면(안쪽에 중첩된 더 긴 boundary의 실제 구분선은 제외) 첨부가 없는 메일이라도 그 multipart의 boundary를 새로 만듭니다. 예: `boundary=B2`일 때 `--B20`, `--B2 x`(RFC 2046 §5.1.1), `boundary=a b`일 때 `--a`. 읽는 값이 하나로 정해지지 않거나 Content-Type 문법이 엄격히 맞지 않으면, 프리앰블이나 에필로그에 내용이 있을 때도 새로 만듭니다(닫는 구분선이 다른 소프트웨어에서는 새 파트의 시작일 수 있음). 따옴표 없는 특수문자만 있고 에필로그가 비어 있는 평범한 메일은 바이트 그대로 전달됩니다. `boundary`로 읽힐 수 있는 값이 32개를 넘으면 `--`로 시작하는 모든 줄을 충돌로 봅니다. 닫는 구분선이 없는 multipart는 바깥 본문의 끝에서 끝난 것으로 보고(RFC 2046 §5.1.2) 평소처럼 검사하며, 바꿀 것이 없으면 바이트 그대로 전달하고 다시 쓸 때는 닫는 구분선을 넣습니다. boundary를 바꾼 메일은 변경된 것으로 취급되고(원본 DKIM 서명 이름 변경, DMARC pass이면 재서명), 서명된 내용 안에서 발생하면 multipart/signed 서명을 제거합니다.
- **해석이 갈리는 파트의 격리**: 다음은 파트(또는 메일) 전체를 격리합니다 — `boundary`가 없거나 비어 있음, 일반형과 RFC 2231형 `boundary` 값이 다름, `boundary` 값에 역슬래시(quoted-pair)가 있음, `Content-Type`/`Content-Disposition` 필드가 들어 있는 프리앰블·에필로그, multipart가 아닌데 `boundary` 파라미터와 그 구분선이 있는 파트. `Content-Disposition`이 비어 있거나 `inline`이 아니면 모두 첨부로 보고(RFC 2183), 파일 이름은 주석·`name*00=` 같은 변형까지 읽습니다. RFC 2231로 여러 조각으로 나뉜 이름(`filename*0*=`, `filename*1*=`…, 긴 한글 이름에 흔함)은 이어 붙인 값으로 판단하고, 조각 하나하나는 차단 확장자 검사에만 씁니다(`filename*0="evil.exe"; filename*1=".png"`는 격리). `x-name=`처럼 이름이 `name`으로 끝날 뿐인 파라미터는 파일 이름이 아닙니다. 같은 값으로 반복된 파라미터는 `boundary`를 빼고 문제 삼지 않습니다. `signed_policy: passthrough`에서도 이런 부분이 어느 깊이에든(첨부된 메일 안 포함) 있으면 통과시키지 않고 일반 처리합니다.
- **헤더의 NUL**: 최상위 헤더에 NUL이 있는 인바운드 메일은 `550`으로 거부합니다(Dovecot은 NUL을 무시하므로 `From\0:`이 From으로 읽힘). MIME 파트 헤더에 있으면 그 파트를 통째로 격리하고, 본문의 NUL은 허용합니다.

### 전송 구간 TLS

- secmail는 MX 직접 배달을 하지 않고 **고정 upstream MTA로 중계**합니다. 따라서 외부 수신지에 대한 **MTA-STS / DANE(TLSA) / TLS-RPT**는 실제 MX 배달을 수행하는 그 백엔드 MTA에서 설정합니다(예: Postfix `smtp_tls_security_level`, `smtp_dns_support_level=dnssec`, `smtp_tls_policy_maps`).
- upstream 중계 구간은 `upstream.starttls`로 STARTTLS를, `require_tls: true`로 **검증된 TLS 강제**를 겁니다. `require_tls`는 `starttls:false`이거나 `insecure_skip_verify:true`이면 기동을 거부해, 백엔드로 평문·무검증 전송되는 설정 실수를 막는 안전장치입니다.

## 7. 발신 메일 DLP 연동

내부 메일 서버가 **외부로 나가는 메일**을 secmail의 outbound 포트(`outbound.listen`, 기본 10025)로 넘기면, secmail이 검사한 뒤 `outbound.next_hop`으로 전달합니다. 정책과 탐지 항목은 [dlp.md](dlp.md)에 있습니다.

- `outbound.allowed_clients`에는 **내부 메일 서버 IP만** 넣으세요. 이 포트는 인증 없이 외부로 릴레이하므로 인터넷에 노출하면 안 됩니다. 사설 대역 전체(`10.0.0.0/8` 등)나 Docker 브리지 대역을 넣으면 같은 LAN·호스트의 누구나 DLP를 거쳐 외부로 릴레이할 수 있습니다(`deploy/docker-compose.postfix.yml`은 고정 서브넷과 `mail` 컨테이너 고정 IP 하나만 허용하며 10025를 호스트에 공개하지 않습니다).
- `dlp.exempt_senders`는 봉투 `MAIL FROM`과 **`From` 헤더의 모든 주소가 모두** 그 발신자일 때만 적용됩니다(봉투만 바꿔 DLP를 우회하는 것을 방지).
- `MAIL FROM` 도메인은 `sender_domains`(기본값 `smtp.accepted_domains`)만 허용합니다.
- `next_hop`은 인터넷으로 배달할 수 있는 MTA여야 합니다. secmail은 자체 발송 큐를 두지 않고, next hop이 수락해야만 250으로 응답합니다.
- 발신 메일은 수정하지 않으므로 내부 서버의 DKIM 서명이 그대로 유지됩니다.
- **메모리**: 압축을 푼 첨부가 차지하는 메모리는 `dlp.scan_memory_mb`(기본: 메모리의 1/4), 파서 자식 프로세스는 `dlp.parser_processes` × `dlp.parser_memory_mb`(기본: 합쳐서 메모리의 절반 이하, 2GB 미만 서버에서는 1GB)로 제한됩니다. 서버 메모리는 cgroup(컨테이너) 한도까지 고려해 계산하고, 시작할 때 `dlp limits` 로그로 남깁니다. 컨테이너에는 메모리 한도를 지정하고 2GB 이상을 권장합니다. 받는 중인 메일은 `smtp.max_inflight_bytes`로 따로 제한합니다.
- **읽기 전용 루트**(`read_only: true`)로 실행할 수 있습니다. 파서 자식 프로세스는 파일을 쓰지 않지만, 7-Zip·poppler·libheif용으로 `/tmp`(또는 `TMPDIR`)에 쓰기 가능한 볼륨이 필요합니다. 여기에는 풀어 놓은 첨부가 잠시 저장되므로 다른 사용자가 읽을 수 없는 곳이어야 합니다. tmpfs를 쓰면 그 내용이 메모리를 차지합니다(첨부 하나당 최대 512MB, 중첩 7z는 단계마다). 비정상 종료로 남은 디렉터리(`secmail-conv-*`)는 다음 시작 때 삭제됩니다.
- 파서 자식 프로세스와 외부 도구는 secmail이 자기 실행 파일(`/proc/self/exe`)을 다시 실행해 주소 공간·CPU 한도를 스스로 건 뒤 일을 시작합니다. 그래서 `/proc`이 마운트되어 있고 seccomp·AppArmor 프로필이 `execve`와 `setrlimit`(`prlimit64`)를 허용해야 합니다. Linux capability는 필요 없습니다. 막혀 있으면 PDF·hwp·doc·이미지와 7z·RAR 등이 모두 검사 불가로 처리됩니다.
- 한 발신자의 메일은 동시에 `outbound.max_concurrent_per_sender`통(기본: `smtp.max_concurrent_data`의 1/4)까지 처리합니다. 넘친 메일은 최대 30초 기다린 뒤 `451`을 받으므로, 한 계정이 대량 발송하는 서버라면 이 값을 늘리세요.

### Postfix (content_filter + 재주입)

```ini
# /etc/postfix/master.cf
# 1) 사용자가 보내는 메일(submission)을 secmail로 넘김
submission inet n - n - - smtpd
  -o syslog_name=postfix/submission
  -o smtpd_tls_security_level=encrypt
  -o smtpd_sasl_auth_enable=yes
  # 인증한 사용자가 자기 주소로만 보내도록 (발신자 위조 방지). 맵: "주소<TAB>SASL 로그인"
  -o smtpd_sender_login_maps=hash:/etc/postfix/sender_login
  -o smtpd_sender_restrictions=reject_sender_login_mismatch,permit_sasl_authenticated,reject
  -o content_filter=smtp:[10.0.5.20]:10025

# 2) secmail이 검사를 마친 메일을 되돌려 받는 재주입 포트 (필터 없음)
10.0.5.10:10026 inet n - n - - smtpd
  -o syslog_name=postfix/dlp-reinject
  -o content_filter=
  -o receive_override_options=no_unknown_recipient_checks,no_header_body_checks,no_milters
  -o mynetworks=10.0.5.20/32
  -o smtpd_client_restrictions=permit_mynetworks,reject
  -o smtpd_recipient_restrictions=permit_mynetworks,reject
```
secmail 설정: `outbound.next_hop.addr: 10.0.5.10:10026`, `outbound.allowed_clients: [10.0.5.10/32]`.
사내끼리 주고받는 메일도 content_filter를 거치지만, `dlp.scan_internal: false`(기본)면 검사 없이 통과합니다.
재주입 포트에서는 `content_filter=`로 필터를 비우고 일반 라우팅에 맡기세요. 사내 도메인 수신자는 로컬(가상 메일박스)로, 나머지만 `default_transport`/`relayhost`로 나갑니다. 재주입 포트에 `content_filter=smtp:[스마트호스트]`를 걸면 사내 수신자 메일까지 외부로 보내게 됩니다(`deploy/postfix`의 데모는 `default_transport=out:[mailpit]:1025`, mailpit 웹 UI는 `127.0.0.1:8025`에만 공개).

### Microsoft Exchange Server

```powershell
# 인터넷행 Send Connector를 secmail 스마트 호스트로 변경
Set-SendConnector "Internet" -SmartHosts 10.0.5.20 -SmartHostAuthMechanism None -DNSRoutingEnabled $false -Port 10025
```
secmail의 `next_hop`에는 인터넷으로 배달하는 릴레이 MTA를 지정합니다 (예: DMZ의 Postfix relay, ISP 스마트 호스트).

### Microsoft 365 / Google Workspace

- Microsoft 365: Exchange admin center → Mail flow → Connectors → **Office 365 → Partner organization** 커넥터를 만들어 모든 외부 도메인을 secmail로 라우팅합니다 (스마트 호스트 `secmail.example.com:10025`, TLS). `allowed_clients`에는 [Microsoft 365 발신 IP 대역](https://learn.microsoft.com/microsoft-365/enterprise/urls-and-ip-address-ranges)을 넣고, `next_hop`은 인터넷 배달용 relay로 지정합니다.
- Google Workspace: 관리 콘솔 → Gmail → 라우팅 → **Outbound gateway**에 `secmail.example.com:10025`를 지정합니다. `allowed_clients`는 Google 발신 대역(`_spf.google.com`)입니다.
- 클라우드 발신 IP 대역은 넓으므로 `sender_domains`를 반드시 좁게 설정하고, 가능하면 상호 TLS 인증을 앞단 프록시에서 적용하세요.

### 점검 항목

- [ ] 내부 서버 외 IP에서 10025 접속 시 `554 Access denied`
- [ ] 외부 도메인 발신자(`MAIL FROM:<x@other.org>`) → `550 Sender domain not allowed`
- [ ] 주민번호가 든 xlsx 첨부 → 보류, 보안담당자 메일에 검토 링크
- [ ] 검토 화면 승인 → 수신자 도착, 반려 → 발신자에게 사유 안내
- [ ] `dlp_events` 테이블 기록 확인

## 8. 관측(Observability)과 헬스체크

Internal API 리스너(`internal_api.listen`, 기본 8081)에서 다음을 인증 없이 제공합니다. 이 포트는 반드시 내부망 전용으로 두세요.

| 경로 | 용도 |
|---|---|
| `/metrics` | Prometheus 텍스트 형식 메트릭 |
| `/healthz` | liveness (프로세스 생존) |
| `/readyz` | readiness — DB·오브젝트 스토리지 ping, 실패 시 503 |

주요 메트릭:

| 메트릭 | 설명 |
|---|---|
| `secmail_inbound_messages_total{result}` | 수신 릴레이 건수 |
| `secmail_attachments_total{status}` | 격리 첨부(pending/reused-*) |
| `secmail_verdicts_total{status}` | 분석 판정 반영(clean/malicious/error). `error`에는 분석기가 응답하지 않아 포기한 첨부도 포함 |
| `secmail_outbound_messages_total{action}` | 발신 DLP 동작(allow/notify/hold/block/exempt) |
| `secmail_dlp_findings_total{severity}` | DLP 탐지 건수(high/medium/low) |
| `secmail_dlp_scan_seconds` | 발신 메일 검사 소요시간 히스토그램 |
| `secmail_external_tool_seconds{tool}` | OCR/변환/압축해제 소요시간(ocr/pdf/heif/archive)과 파서 자식 프로세스(parser_pdf/parser_ole/parser_image) |
| `secmail_holds_total{event}` | 보류 이벤트: 생성(`created`), 종결(`released`, `released_partial` 일부 수신자 거부, `relay_unknown` 릴레이 결과 불명, `rejected`, `expired`), 중단된 승인의 재개(`release_reopened`, 다시 대기). 대기 건수 = 생성 − 종결 5종 합 |
| `secmail_portal_requests_total{outcome}` | 포털 토큰 조회 결과(ok/notfound/throttled/denied/error) — notfound·throttled 급증은 토큰 열거 신호 |
| `secmail_inbound_auth_total{method,result}` | 인바운드 인증 결과(spf/dkim × pass/fail/none/…) — fail·none 급증은 스푸핑 신호 |
| `secmail_enqueue_failures_total{source}` | 큐(Redis)가 거부한 분석 작업 수(ingest/janitor/reanalyze). 시도 횟수는 소모하지 않고 다음 janitor 주기에 다시 넣음 — 증가가 계속되면 Redis 장애 신호 |
| `secmail_greylist_full_total` | 그레이리스트 상태 표가 가득 차 그레이리스팅 없이 통과시킨 새 트리플릿 수(대기 항목은 밀어내지 않음). 계속 증가하면 트리플릿 홍수 또는 표 크기 부족 신호 |
| `secmail_webhook_dropped_total` | 웹훅 전송 큐(기본 1000건, 워커 4개)가 가득 차 버려진 이벤트 수(dead-letter 파일이 있으면 그곳에 기록) |

웹훅 서명: `webhook.secret`을 설정하면 각 요청에 `X-Secmail-Timestamp: <unix 초>`와 `X-Secmail-Signature: sha256=<hex>`가 붙습니다. 서명은 `"<timestamp>.<body>"`의 HMAC-SHA256이므로, 수신 측은 서명을 검증하고 타임스탬프가 오래된(예: 5분 초과) 요청은 재전송 공격으로 보고 거부하세요.

표준 프로세스 메트릭(`process_resident_memory_bytes`, `process_cpu_seconds_total`, `process_open_fds` 등)도 같은 경로에 있습니다.

로그는 표준 출력에 한 줄에 하나씩 JSON으로 나옵니다: `time`(RFC 3339), `level`(`INFO`/`WARN`/`ERROR`), `msg`, 그 뒤에 항목별 필드. 시간 길이 필드는 나노초 정수입니다. 비밀번호·토큰은 남기지 않습니다.

Kubernetes 예: livenessProbe → `/healthz`, readinessProbe → `/readyz`. Prometheus scrape 대상은 `<secmail>:8081/metrics`.

- 경보 규칙: [`deploy/prometheus-alerts.yml`](../deploy/prometheus-alerts.yml) (다운/임시실패 급증/분석 오류/보류 적체/토큰 열거/인증 실패 급증 등)을 `rule_files`에 추가.
- 대시보드: [`deploy/grafana-dashboard.json`](../deploy/grafana-dashboard.json)을 Grafana에서 Import(Prometheus 데이터소스).

## 분석기(analyzer)와 Redis 보안

- Redis는 분석 작업과 판정 결과가 오가는 신뢰 경계입니다. 반드시 비밀번호(`requirepass`)를 설정하고 `redis.password`에 넣으세요. docker-compose는 `SECMAIL_REDIS_PASSWORD` 환경 변수로 설정합니다.
- 분석기(`analyzer`, `mock-analyzer`)는 `-redis-password`(또는 `SECMAIL_REDIS_PASSWORD`)와 `-api-base`(또는 `SECMAIL_API_BASE`, 예: `http://secmail:8081`)가 필요합니다. 작업에 담긴 `content_url`/`verdict_url`이 `-api-base` 아래가 아니면 토큰을 보내지 않고 거부합니다.
- 분석기는 일시적 오류(네트워크, 5xx, 타임아웃)에는 판정을 보내지 않고, 게이트웨이의 재시도(janitor)가 작업을 다시 넣습니다. 크기 초과나 SHA-256 불일치는 ERROR로 판정합니다.

## 9. 문제 해결

먼저 `secmail validate-config -config config.yaml`로 설정을 확인합니다(환경변수는 실행할 때와 같게). 틀린 값은 오류로, 모르는 키는 줄 번호와 함께 `warning:`으로 알려 줍니다. 그다음 로그에서 `level`이 `ERROR`·`WARN`인 줄을 봅니다.

| 증상 | 확인할 것 |
|---|---|
| `environment variables not set: X`로 시작하지 않음 | 설정의 `${X}`에 해당하는 환경변수가 없습니다. 선택 항목이면 `${X:-}`로 씁니다 |
| `config: unknown config key … is ignored` | 오타이거나 이 버전에 없는 설정입니다. 적용되지 **않습니다** |
| `dependency not ready, retrying` 뒤에 `… not ready after 30s` | PostgreSQL·S3·Redis 주소와 비밀번호, 네트워크. `err`에 원인이 있습니다. PostgreSQL이 TLS를 요구하면 DSN에 `sslmode=require` 이상, 사설 CA이면 `sslrootcert`를 지정합니다 |
| `listen tcp …: Permission denied` | 1024 미만 포트를 root가 아닌 사용자가 열 수 없는 환경입니다. 5절 [컨테이너 이미지](#컨테이너-이미지) 참고 |
| 발신 MTA에 `451`이 늘어남 | `secmail_inbound_messages_total{result="tempfail"}`과 같은 시각의 `ERROR` 로그. 스토리지·DB·업스트림 장애이면 복구 후 발신 측이 재시도합니다 |
| 발신 MTA에 `452 4.3.1` | 처리 중인 메일이 `smtp.max_inflight_bytes`에 닿았습니다. 메모리가 충분하면 늘립니다 |
| `421`로 바로 끊김 | `smtp.max_connections`·`max_connections_per_ip`. 앞단 로드밸런서가 모든 연결을 한 주소로 보내면 IP별 한도에 걸립니다 |
| 첨부가 계속 "검사 중" | 분석기가 떠 있는지, Redis 비밀번호와 `-prefix`가 게이트웨이와 같은지, `LLEN secmail:jobs:high`가 줄어드는지 확인합니다. 분석기가 `-api-base` 아래가 아닌 URL이라며 거부하면 `internal_api.advertise_url`과 맞춥니다 |
| 첨부가 `ERROR`("analysis timeout") | 분석이 `analysis.timeout × max_attempts` 안에 끝나지 않았습니다. 늦게 온 판정은 반영되며, `POST /internal/v1/attachments/{id}/reanalyze`로 다시 넣을 수 있습니다 |
| 인증 코드 메일이 오지 않음 | `portal: send otp mail` 로그, 업스트림이 `portal.auth.otp_from`을 거부하는지, 수신자가 그 메일의 SMTP 수신자인지(배포 그룹이면 `allow_domain_users`) |
| 로그인 후에도 다시 로그인 화면 | `public_base_url`이 `https://`이면 쿠키가 `Secure`라 HTTP로 접속하면 저장되지 않습니다. 여러 대라면 `session_secret`이 모두 같아야 합니다 |
| 포털 접속이 사용자 모두 함께 `429` | 프록시 뒤인데 `trust_proxy_headers`·`trusted_proxies`가 없어 모두 한 IP로 보입니다 |
| PDF·hwp·이미지가 모두 "검사 불가" | 시작 로그의 `dlp converters`에 `none`으로 나온 도구, 파서 자식 프로세스를 막는 seccomp·`noexec`·`/proc` 설정, `/tmp` 쓰기 권한. 이미지에서는 `deploy/check-image.sh`로 확인합니다 |
| 큰 첨부에서 "메모리 한도"·"시간 한도" 보고 | 시작 로그의 `dlp limits`에 적용된 한도가 있습니다. `dlp.scan_memory_mb`, `parser_memory_mb`, `parser_timeout`을 조정합니다 |
| 컨테이너가 OOM으로 종료 | 메모리 한도에 비해 `smtp.max_inflight_bytes`(기본 512 MiB)와 `dlp.scan_memory_mb`·`parser_processes`·OCR 동시 실행 수가 큽니다. 2GB 이상을 권장합니다 |
| 인증서를 갱신했는데 이전 것이 나감 | 최대 1분 뒤 적재됩니다. 새 파일을 읽지 못하면 경고 로그가 남습니다(권한, 인증서와 키 불일치) |
| `SIGHUP` 뒤에도 바뀌지 않음 | `changed settings need a restart to take effect` 로그에 재시작이 필요한 설정 이름이 나옵니다 |

## 10. Go 버전에서 전환

이전 버전은 Go로 만들어졌습니다. 지금 버전은 같은 설정 파일, 같은 데이터베이스·스토리지·Redis 키를 쓰므로 데이터를 옮길 필요가 없습니다.

### 달라지는 것

**설정**
- 환경변수는 `${NAME}`과 `${NAME:-기본값}`만 치환합니다. 오래된 Go 버전에서 되던 `$NAME`은 글자 그대로 남습니다. 설정되지 않은 `${NAME}`은 빈 값이 아니라 오류입니다.
- 모르는 키는 시작 로그와 `validate-config`에 경고로 나옵니다. 시작은 막지 않습니다.
- `analyzer:` 절(게이트웨이 안에서 분석기를 돌리던 `-tags malengine` 빌드)은 없어졌습니다. 읽기는 하지만 무시하고, `enabled: true`이면 경고합니다. 별도 워커(`analyzer/`)를 쓰세요. 외부 워커는 Redis가 필요하므로 `queue.type: memory`로 쓰던 곳은 `redis`로 바꿔야 합니다.
- `database.dsn`의 `require_auth`는 TLS를 쓸 때만 됩니다. `sslmode=disable`과 함께 쓰면 시작할 때 오류입니다.
- `GOMEMLIMIT`, `GOGC`, `GOMAXPROCS` 같은 Go 런타임 환경변수는 효과가 없습니다.

| 기본값이 다르거나 새로 생긴 설정 | Go | 지금 |
|---|---|---|
| `smtp.max_inflight_bytes` (처리 중인 메일의 총 바이트) | 없음(무제한) | 512 MiB, 넘으면 `452` |
| `smtp.max_data_per_ip` (클라이언트별 동시 DATA) | 8 고정 | 8, 조정 가능 |
| `redis.pool_size: 0` | CPU × 10 | 4 (연결 하나가 여러 명령을 함께 나름) |
| `portal.auth.otp_lockout_failures` / `otp_lockout_window` | 10회 / 1시간 고정 | 같은 값, 조정 가능 |
| `dlp.scan_timeout` (메일 한 통의 검사 시간) | 고정 | 105초, 조정 가능 |
| `timezone` | IANA 이름 | IANA 이름과 고정 오프셋(`+09:00`) |
| `upstream.require_tls` | `upstream`만 | `outbound.next_hop`에서도 사용 가능 |

**동작**
- MIME 파트는 메일당 2,000개까지 나눕니다(Go는 10,000개를 넘으면 메일 전체를 격리). 넘친 부분은 한 덩어리로 격리합니다.
- 같은 메일이 보류 중에 다시 들어오면(내부 서버의 재시도) 보류와 알림이 또 생기지 않고 같은 답을 받습니다.
- 응답이 늦은 분석은 작업이 큐에서 사라졌을 때만 다시 넣습니다. 분석기가 밀려도 같은 작업이 시간마다 쌓이지 않습니다. 내용을 `max_attempts`번 넘게 받아가고도 판정이 없으면 포기합니다.
- 판정 본문의 `attachment_id`가 URL과 다르면 400입니다.
- 발신 DLP는 같은 파일에서 같은 것을 찾습니다. 다른 점은 다음과 같습니다.
  - zstd를 풀어 검사합니다(7-Zip 24 이상). Go 버전은 모두 검사 불가로 보고했습니다.
  - 7-Zip이 일부만 푼 압축파일(손상, RAR 코덱 없음, 모르는 압축 방식)을 검사 불가로 보고합니다. Go 버전은 아무 말 없이 넘어갔습니다.
  - 글자가 몇 줄뿐인 스캔, 옆으로 저장된 사진(Exif 방향), TIFF의 둘째 페이지부터도 OCR로 읽습니다. Go 버전은 아무 말 없이 놓쳤습니다.
  - 압축파일 안에 든 읽을 수 없는 형식의 파일(SQLite, Access, EGG·ALZ, iWork 등)을 검사 불가로 보고합니다. Go 버전은 아무 말 없이 넘어갔습니다. 프로그램·미디어·글꼴·도면 등은 지금도 보고하지 않습니다([기준](dlp.md#첨부파일-형식)).
  - 아이콘이 많은 첨부에서도 그 뒤의 이미지를 읽고, 중간에 손상된 gzip·bzip2·HWP 본문, tar 끝 뒤의 데이터, 알 수 없는 종류의 tar 항목, OCR이 꺼져 있을 때의 HEIC/AVIF 사진을 읽거나 검사 불가로 보고합니다. Go 버전은 말없이 넘어갔습니다.
  - 옛 엑셀 파일(xls)의 숫자 셀과 표의 머리글을 읽고, 열람 암호가 걸린 옛 Office 파일(doc·xls·ppt)을 암호화로 보고합니다(`actions.encrypted`, 기본값은 보류). Go 버전은 숫자 셀을 놓치고 암호 파일은 아무 말 없이 넘어갔습니다.
  - 압축파일 안의 PGP·S/MIME 암호문도 암호화로 보고합니다.
  - Go의 파서가 멈추거나 메모리를 다 쓰던 일부 손상된 PDF를 읽습니다. 읽지 못하면 poppler로 넘기고 검사 불가로 보고합니다(엄격한 조치는 적용하지 않음).
- `dkim-keygen -bits`는 2048, 3072, 4096, 8192만 받습니다.

**로그와 메트릭**
- 로그 형식(JSON 한 줄, `time`·`level`·`msg`)은 그대로이고, 메시지와 필드 이름도 대부분 같습니다. 오류를 알리는 몇몇 메시지는 문구가 다릅니다(예: `postgres not ready, retrying` → `dependency not ready, retrying`과 `name: postgres`). 오류 원문(`err`)은 라이브러리가 달라 문구가 다르므로, `err`의 내용으로 거는 경보는 확인이 필요합니다.
- `secmail_*` 메트릭은 이름·레이블이 같고, `deploy/`의 경보 규칙과 대시보드를 그대로 씁니다. `go_*`(고루틴, GC, 힙)와 `process_network_*` 메트릭은 없습니다. 메모리는 `process_resident_memory_bytes`를 보세요.

**링크**
- 메일에 넣는 링크는 그대로 `/d/<token>`입니다. Go 버전이 보낸 링크·검토 링크(`/dlp/<token>`)·로그인 세션·인증 코드도 계속 유효합니다. 이 버전의 초기 빌드가 보낸 `/dl/<token>` 링크도 열립니다.

**이미지**
- Alpine 대신 Debian을 씁니다. 실행 파일 경로, 사용자(UID/GID 65532), 포트, 인자는 같습니다. 이미지 안에서 `apk`를 쓰던 파생 이미지는 `apt-get`으로 바꿔야 합니다. Alpine 이미지의 7-Zip은 RAR을 열지 못해 모두 검사 불가였지만 이제 검사합니다.

### 바꾸는 순서

1. PostgreSQL을 백업합니다(`pg_dump`). 되돌릴 이미지에 이름을 붙여 둡니다: `docker tag secmail secmail:go`.
2. 새 버전을 빌드하고 지금 설정으로 검사합니다. 경고를 모두 해결합니다.
   ```bash
   docker build -t secmail:new .
   docker run --rm --env-file secmail.env -v "$PWD/config.yaml:/etc/secmail/config.yaml:ro" \
     secmail:new validate-config -config /etc/secmail/config.yaml
   ```
3. Go 버전을 멈추고(`SIGTERM`, 처리 중인 메일을 기다림) 새 버전을 같은 설정으로 시작합니다. 시작할 때 테이블에 열과 인덱스가 추가됩니다. 그동안 들어오는 메일은 발신 MTA가 재시도합니다.
4. `/readyz`가 200인지, 시작 로그에 경고가 없는지, 6절과 7절의 점검 항목이 통과하는지 확인합니다. 전환 전에 받은 메일의 링크도 하나 열어 봅니다.

compose 스택은 서비스·볼륨·환경변수 이름이 같으므로 `docker compose … up -d --build`로 바뀝니다. 여러 대를 운영하면 한 대씩 바꿀 수 있습니다. 두 버전이 한동안 같은 DB와 Redis를 함께 써도 됩니다.

### 되돌리기

추가된 열과 인덱스는 Go 버전이 무시하므로 데이터베이스를 되돌릴 필요가 없습니다. 새 버전을 멈추고 `secmail:go`를 같은 설정으로 시작하면 됩니다. 새 버전이 저장한 첨부(암호화한 것 포함), 보류 메일, 링크, 큐의 작업을 Go 버전이 그대로 읽습니다.

- 새 설정(`smtp.max_inflight_bytes` 등)은 Go 버전에서 모르는 키로 경고만 나옵니다. `timezone: +09:00` 같은 고정 오프셋은 Go 버전에서 오류이므로 IANA 이름으로 되돌리세요.
- 초기 빌드가 보낸 `/dl/<token>` 링크는 Go 버전에서 열리지 않습니다.
- Go 버전의 소스는 이 저장소의 기록에 남아 있습니다(`cmd/`와 `internal/`을 지운 커밋의 바로 앞).
