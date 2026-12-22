# 발신 메일 DLP (개인정보·인증정보 유출 방지)

내부 메일 서버가 **외부로 보내는 메일**을 secmail이 먼저 받아 본문과 첨부파일을 검사합니다. 개인정보나 API 키가 있으면 정책에 따라 알리거나, 보류하거나, 차단합니다.

```
사용자 ─→ 내부 메일서버 ──(외부행 메일)──→ secmail :10025 ──검사──→ next_hop ──→ 인터넷
                                               │
                     허용 / 알림 / 보류(관리자 승인) / 차단
                                               │
                         발신자·보안담당자 알림 메일, 감사 로그(dlp_events)
```

## 탐지 항목

| ID | 항목 | 등급 | 오탐 방지 |
|---|---|---|---|
| `kr_rrn` | 주민등록번호 / 외국인등록번호 | high | 생년월일 유효성, 성별자리 1~8. 하이픈 앞뒤 공백(`900101 - 1234567`)도 같은 날짜 검증으로 인정. 하이픈 없는 13자리는 체크섬까지 일치해야 함 |
| `credit_card` | 신용카드번호 | high | 13–19자리, Luhn 체크섬, 발급사 BIN(Visa 4, Master 51–55·2221–2720, Amex 34/37, Diners 30/36/38, Discover 6011/644–649/65, UnionPay 62, JCB 35, 국내 9xxx 16자리). 자유 텍스트에서는 숫자 묶음 사이에 공백·탭·하이픈·점 최대 3글자를 구분자로 인정하며, 묶음 형식은 4-4-4-4, 4-4-4-4-3(19자리), Amex 4-6-5, Diners 4-6-4 또는 붙여 쓴 숫자. 같은 구분자로 이어진 3자리 이상의 묶음이 앞뒤에 더 있으면(표의 행·일련번호) 제외하고, 다른 형식으로 뒤따르는 숫자(`12/27`, CVC, `1227`)는 무시. 붙여 쓴 숫자, 탭·점·여러 글자·혼합 구분자, 같은 구분자로 이어진 1–2자리 묶음이 있으면 주변에 '카드·결제·card·유효기간' 같은 단어가 있어야 인정(영문 단어는 단어 단위로만 일치: `company`·`japan`·`panel` 속의 `pan`은 무시, 한글 단어는 부분 일치). 인쇄된 IBAN의 계좌 부분(`DE87 2253 1911 2628 7215 50`처럼 대문자 2자 + 숫자 2자 묶음 바로 뒤)은 카드로 보지 않음. 스프레드시트·문서 표의 셀 경계(xlsx/ods/hwpx 셀, docx·xlsx·pptx 차트 데이터 캐시의 값(`c:pt`/`c:v`), HTML 표 칸, TSV 열, 구형 Office 문자열 경계)와 줄바꿈은 어떤 탐지 규칙도 넘지 않는 경계 |
| `kr_passport` | 여권번호 | medium | 주변 60자 안에 '여권/passport'가 있어야 인정 |
| `kr_driver_license` | 운전면허번호 | medium | 지역코드 11~28, 주변에 '면허·licence·license'가 있거나 그런 머리글의 표 열이어야 인정(같은 모양의 문서번호 제외). `견적번호` 등 참조번호 단어 바로 뒤의 값은 제외 |
| `kr_biz_reg` | 사업자등록번호 | medium | 10자리 검증 숫자(체크섬) 일치 |
| `kr_corp_reg` | 법인등록번호 | medium | 13자리 검증 숫자(체크섬) 일치 |
| `bank_account` | 계좌번호 | medium | 주변에 '계좌·예금주·입금·송금·은행·bank·account no/number' 또는 은행명이 있어야 인정, 10~16자리. 일상어와 겹치는 은행명은 복합형만 인정(`우리은행`·`하나은행`·`기업은행`/`IBK`·`국민은행`/`KB`; "우리 회사", "하나 더", "account manager"는 문맥 아님). 단, `국민`·`우리`·`하나`·`기업`이 계좌 모양의 값 바로 옆에 독립된 셀이나 단어로 있으면 인정. 아래 [표와 참조번호](#표와-참조번호-계좌휴대전화) 참고. 전화번호 모양(`0X(X)-XXX(X)-XXXX`, 010 포함)과 `DDD-DD-DDDDD` 모양이면서 사업자등록번호 체크섬을 통과하는 값은 제외 |
| `iban` | IBAN(해외계좌) | medium | ISO 7064 mod-97 체크섬 일치 |
| `kr_mobile` | 휴대전화번호 **대량** | medium | 한 위치에 서로 다른 번호 5개 이상 (서명의 연락처는 제외됨). `+82 10-…`, `+82-10-…`, `+82 (0)10 …`, `+8210…`도 인정하며, 표기가 달라도 같은 번호는 한 번만 셈. 앞의 0이 빠진 `10` + 8자리는 아래 [표와 참조번호](#표와-참조번호-계좌휴대전화)의 조건에서만 인정 |
| `email_address` | 이메일 주소 **대량** | low | 20개 이상 |
| `private_key` | 개인키 (RSA/EC/OpenSSH/PGP) | high | PEM 헤더 |
| `aws_access_key` / `aws_secret_key` | AWS 키 | high | 접두어, 엔트로피 |
| `github_token`, `gitlab_token`, `slack_token`, `slack_webhook`, `google_api_key`, `stripe_key`, `anthropic_key`, `openai_key`, `azure_storage_key` | 클라우드·SaaS 키 | high | 서비스별 고정 형식 |
| `db_connection` | 계정이 포함된 DB 접속 URL | high | `user:password@` 형태. `password`, `${...}` 같은 예시·플레이스홀더는 제외 |
| `jwt` | JWT 토큰 | medium | `eyJ…` 3조각 |
| `generic_secret` | `password=`, `api_key:`, `비밀번호:` 뒤의 값 | medium | 엔트로피 3.0 이상, `****`·`your_…`·`example` 등 예시값 제외 |
| `pii_combination` | 신원 항목의 결합·대량 (파생) | high | 아래 [개인정보 결합·대량 탐지](#개인정보-결합대량-탐지-dlpcombine_pii) 참조 |

- 알림과 관리자 화면에는 **마스킹된 값만** 표시하고 저장합니다 (예: `900101-1******`, `AKIA**************LE`).
- 게이트웨이가 보내는 알림 메일(DLP 알림, 처리 결과, 다이제스트, 수신자 검사 결과 알림)은 일반 메일박스 형식(`local@domain`, `%`·`!`·따옴표·주소 리터럴 없음)이 아닌 수신자를 경고 로그와 함께 건너뛰고 나머지에게 보냅니다. 주소 하나 때문에 알림 전체가 누락되지 않습니다.
- 조직 전용 패턴은 `dlp.rules`에 추가합니다 (정규식, 캡처 그룹 1개까지).
- 특정 탐지기를 끄려면 `dlp.disabled`, 대량 판정 기준을 바꾸려면 `dlp.min_counts`를 씁니다.

## 첨부파일 형식

| 형식 | 방식 |
|---|---|
| txt, csv, json, xml, html, log, env, yaml, 소스코드 등 | UTF-8/UTF-16/EUC-KR 자동 판별 (아래 "선언된 charset" 참고) |
| docx, xlsx, pptx, odt/ods, **hwpx** | ZIP 안의 XML 추출 (Word의 쪼개진 텍스트 조각 결합, 엑셀 셀 구분; 차트 캐시의 값(`c:pt`/`c:v`)과 ODF 셀(`table:table-cell`, `table:covered-table-cell`)도 셀 경계라 인접한 숫자가 하나로 이어지지 않음. ODF `text:s`는 공백, `text:line-break`는 줄바꿈). XML이 아닌 부분(`embeddings/`의 내장 xlsx·docx·csv, `oleObject*.bin` OLE 개체와 그 안의 패키지 파일 등)도 일반 파일처럼 판별해 추출하고, 읽을 수 없는 내장 개체는 **검사 불가**로 보고합니다. 미디어 폴더의 실제 그림(헤더 해석까지 확인)은 OCR로, 실제 음성·영상·벡터 그림(EMF/WMF)은 건너뛰며, 그 밖의 파일은 이름과 무관하게 내용으로 판별합니다. 프린터 설정(`printerSettings*.bin`)·글꼴·미리보기 그림은 문서·압축·텍스트가 아닌 한 보고하지 않습니다 |
| **hwp (한글 5.x)** | OLE → BodyText 섹션 해제 → 문단 텍스트 |
| pdf | 텍스트 레이어 추출. 텍스트는 **위치로** 읽습니다: 기준선이 바뀌면 줄바꿈, 글자 크기의 0.9배를 넘는 가로 간격(문서가 공백 문자를 쓰면 0.17배)은 셀 구분, 그보다 작으면 공백입니다. 여러 줄로 접힌 셀은 한 셀로 봅니다. 숫자가 한 글자씩(서식 칸, 자간, 글꼴 폭 정보 누락) 또는 하이픈·카드번호 묶음에서 나뉘어 그려진 경우는 조각을 이어 붙인 두 번째 읽기에서 찾으며, 같은 값은 한 번만 셉니다. 간격이 전혀 없이 맞닿아 그려진 두 셀의 숫자는 구분하지 못합니다. 유니코드 하이픈·공백(U+2212 등)은 ASCII로 바꿔 검사합니다. 이름 없는 글리프 코드(Ghostscript Type 3 글꼴)는 `/ToUnicode`로, 한국어 표준 CMap(`UniKS-UCS2-H`, `KSC*`)은 해당 인코딩으로 읽습니다. 페이지 트리는 방문한 객체를 기록하며 직접 순회하고(깊이 64, 노드 131,072개 한도), 상속 리소스는 `/Parent`를 방문 기록과 함께 따라갑니다. 순환 참조는 반복 부분을 무시하고 **검사 불가**로 보고합니다. 글꼴은 리소스 이름이 아니라 객체 단위로 캐시하고, `Do`로 그리는 Form XObject 안의 텍스트도 추출합니다(같은 양식·리소스는 한 번, 중첩 12단계). 파서의 파일 읽기는 검사 시간과 읽기 총량(파일 크기의 64배, 최소 512MB, 읽기 1회당 최소 4KB로 계산)으로 제한해, 순환 `/Prev`·`/Extends` 같은 구조에서 끝나지 않으면 중단하고 엄격한 조치를 적용합니다 |
| zip, **gzip, tar, tar.gz** | Go 표준 라이브러리로 해제 |
| **7z, RAR, xz, zstd** | 7-Zip CLI로 해제 (`sevenzip_command`, 자동 탐지) |
| 압축파일 공통 | 첨부 1개당 최대 5단계 중첩(Office·HWPX 문서 안의 문서 포함), 압축파일·문서 1개당 항목 10,000개, 첨부당 해제 한도는 200MB와 첨부 크기의 40배 중 큰 값(평범한 로그·문서는 40배보다 훨씬 덜 압축되므로 38MB 로그 gz가 250MB로 풀려도 끝까지 검사), 메일 한 통 전체 해제 512MB 한도(첨부당 한도도 이 남은 양을 넘지 않음). 해제 한도에는 압축 해제한 바이트뿐 아니라 PDF 콘텐츠 스트림·글꼴 맵의 해제 크기와 PDF에서 추출한 텍스트도 포함되며(PDF 이미지 픽셀은 제외, 아래 참고), 추출은 검사 시간 한도(취소)도 지킵니다. 이 한도들은 일반 메일보다 훨씬 높게 잡혀 있으므로, 중첩·항목 수 한도에 닿거나 해제 한도(첨부당 또는 메일 전체)가 남은 내용을 읽기 전에 소진되면 압축 비율과 무관하게 회피 시도로 보고 `actions.high`와 `actions.uninspectable` 중 **더 엄격한 동작**을 적용합니다(평범한 로그로 한도를 채운 뒤 명단을 넣는 방식 차단). 검사 시간 초과·취소도 같습니다. 추출 텍스트는 전부 모아 두지 않고 10MB 단위로 나누어 추출되는 대로 검사합니다. 조각 사이 겹침은 가장 긴 탐지 범위의 2배(최소 16KB)이고, 겹침 구간의 값은 한 번만 세며, 대량 판정 개수는 파일 전체에서 합산합니다. |
| doc, xls, ppt (구형) | 스트림에서 문자열 추출 |
| 첨부된 메일(.eml) | 재귀 검사. `message/rfc822`로 선언된 것뿐 아니라 `application/octet-stream`·`text/plain` 등으로 선언된 첨부나 압축파일 안의 항목도, 이름이 `.eml`이거나 내용이 메일 헤더(From·Subject·Received 등)로 시작하면 메일로 풀어 base64·quoted-printable 파트를 디코딩해 검사합니다(원문 텍스트 검사도 함께 수행). 첨부 메일 1단계가 중첩 1단계로 계산되고 디코딩한 크기는 해제 한도에 포함됩니다 |
| **이미지** (png/jpg/gif/bmp/tiff/webp) | **OCR** (아래 참고) |
| 동영상·음성·실행파일 | 검사 대상 아님 |

**선언된 charset**: 본문·텍스트 첨부·첨부 메일 안의 파트·제목(encoded-word)에 선언된 charset은 발신자가 고르는 값이고, 수신자의 프로그램(엑셀·메모장 등)은 이를 무시하고 바이트를 그대로 보여 주기도 합니다. 그래서 선언된 charset으로 디코딩한 텍스트와 함께, charset과 무관한 해석(BOM → 유효한 UTF-8 → EUC-KR(CP949) → 손실 UTF-8)이 다르면 그것도 **같은 위치에서** 검사합니다. 같은 값은 위치마다 한 번만 세므로 두 해석에 모두 있어도 대량 판정 개수가 늘지 않습니다. 또 내용을 가리는 charset은 믿지 않고 자동 판별합니다: 어떤 데이터든 U+FFFD 하나로 디코딩되는 WHATWG "replacement" 레이블(`iso-2022-kr`, `csiso2022kr`, `hz-gb-2312`, `iso-2022-cn`, `iso-2022-cn-ext`), BOM·NUL 없이 유효한 UTF-8(ASCII) 데이터에 선언된 `utf-16le`/`utf-16be`, 디코딩 결과의 10%를 넘는 문자가 U+FFFD인 경우입니다. 본문·파일에서는 UTF-8/UTF-16 BOM이 선언된 charset보다 우선하지만, 헤더 값(encoded-word·RFC 2231 파일명)은 메일 클라이언트처럼 **선언된 charset으로만** 디코딩합니다: `filename="=?windows-1252?B?//5ldmlsLmV4ZQ==?="`는 `ÿþevil.exe`이지 UTF-16이 아닙니다.

**평문 해석**: 모든 텍스트 디코딩(본문, 텍스트 첨부, 첨부 메일 안의 파트, 제목, 서명·원문)에는 BOM·선언된 charset·UTF-16 추정을 모두 무시한 해석도 함께 검사합니다: NUL 바이트를 지운 바이트를 손실 UTF-8로 읽은 것과, 그것이 유효한 UTF-8이 아니면 CP949로 읽은 것입니다(BOM 없는 UTF-16LE ASCII `k\0i\0m\0`도 `kim`으로 읽힘). 텍스트 첨부는 선언된 charset 해석도 받으며, `charset=utf-16*`으로 선언된 `text/*` 첨부는 확장자가 없어도 NUL을 지운 내용이 텍스트이면 텍스트로 검사합니다. 첨부 파일명의 차단 확장자 검사도 선언된 charset·charset 무관·평문 해석으로 얻은 모든 이름을 봅니다.

**HTML**: 본문(`text/html`), `.html`/`.htm` 첨부, 첨부 메일 안의 HTML 파트는 브라우저와 같은 HTML 토크나이저(`golang.org/x/net/html`)로 읽습니다. 태그가 아닌 `<`(`a < b`, `<3`)는 텍스트로 남고, 문자 참조(`&#57;&#48;`)를 디코딩하며, 인라인 태그로 나뉜 값(`900101-<b></b>1234567`)은 화면처럼 이어 읽습니다. 렌더링되는 텍스트, 속성 이름·값(따옴표 없는 값 포함), 주석·script·style 내용을 각각 별도 해석으로 같은 위치에서 검사하고, 원문도 함께 검사합니다.

**프리앰블·에필로그**: multipart의 프리앰블(첫 구분선 앞)과 에필로그(종료 구분선 뒤)는 원문 그대로 전달되므로, 공백만이 아니면 발신 DLP가 본문 텍스트처럼 검사합니다(위치 `본문 (프리앰블)`, `본문 (에필로그)`; 안의 uuencode/yEnc 블록도 내장 첨부로 검사). 수신 메일에서도 본문 텍스트와 같이 처리합니다: 첨부를 여는 시작 줄은 앞에 공백을 넣어 무력화하고 블록의 사본을 격리하며, 무력화해도 시작 줄이 남으면 그 텍스트 전체를 `preamble.txt`/`epilogue.txt`로 격리하고 메일에서 뺍니다. 이런 줄이 있으면 서명·암호화 통과 대상도 아닙니다.

**format=flowed**: `text/plain; format=flowed` 본문·파트는 RFC 3676에 따라 소프트 줄바꿈을 이은 해석도 검사합니다(`delsp=yes`면 줄 끝 공백 삭제, 인용 깊이별로 결합).

**uuencode / yEnc / BinHex**: `Content-Transfer-Encoding: x-uuencode`(`x-uue`, `uuencode`)는 디코딩하고 `begin` 줄의 이름을 파일명으로 씁니다. 텍스트 본문·텍스트 첨부 안의 블록은 "진짜 uuencode인지" 추측하지 않고 Thunderbird(mimeunty.cpp)가 첨부를 여는 **시작 줄** 그대로 인식합니다: uuencode는 **줄 맨 앞(0열)**의 `begin` + 공백/탭 + 8진수 3~4자리 + 공백/탭 + 아무 내용(이름, 비어도 됨), yEnc는 `=ybegin `으로 시작하는 모든 줄(이름은 ` name=` 뒤), BinHex는 `(This file must be converted with BinHex`로 시작하는 줄입니다(줄 끝은 LF, CRLF, 단독 CR — Thunderbird와 같음). 데이터 줄 휴리스틱은 없습니다: Thunderbird 디코더는 문자 범위를 보지 않으므로(`DEC(c) = (c - ' ') & 077`) 소문자로 옮긴 데이터도 똑같이 디코딩되어 어떤 휴리스틱도 우회되기 때문입니다. 블록은 Thunderbird처럼 관대하게 디코딩합니다(빈 줄·길이 0 줄은 아무것도 더하지 않음, 길이 문자가 말하는 바이트만 읽고 뒤의 문자는 무시, 문자 범위 검사 없음; uuencode 블록은 공백·탭·`end`(대소문자 무관)로 시작하는 줄, yEnc는 `=yend`, BinHex는 두 번째 `:`, 또는 다음 시작 줄에서 끝남). BinHex는 디코딩하지 않습니다. 디코딩 결과가 빈 블록은 사본 예산을 쓰지 않습니다.

시작 줄은 본문의 **세 가지 해석** 모두에서 찾습니다(Rust): 전송 인코딩을 푼 바이트, 인코딩된 그대로의 원문 줄(Content-Type이 없는 파트는 Thunderbird가 전송 인코딩을 무시하고 원문 줄을 보기 때문), 선언된 charset으로 디코딩한 텍스트(UTF-7 `+AGI-egin`은 `begin`). 전송 인코딩은 첫 토큰만 봅니다(소문자, `;`·`,`·공백·`(`에서 자름: `base64; x`, `base64 (c)`, `base64,`는 base64). 앞에 오는 RFC 822 주석은 건너뛰고(`(c) base64`는 base64) 토큰을 감싼 큰따옴표는 지우며(`"base64"`는 base64), 값은 있는데 토큰이 없으면(`(c)`, `;base64`, 닫히지 않은 주석) 알 수 없는 전송 인코딩으로 취급합니다(fail closed). base64는 Thunderbird처럼 관대하게 디코딩하고(알파벳 밖 문자 무시, 패딩이 없거나 중간에 있어도 계속, 끝의 불완전한 묶음도 디코딩), quoted-printable도 잘못된 `=` 시퀀스·원시 바이트를 그대로 두고 멈추지 않습니다. 이 게이트웨이가 풀 수 없는 전송 인코딩(`x-foo` 등)의 text/plain 파트는 검사할 수 없으므로 **첨부로 격리**합니다(fail closed). uuencode 전송 인코딩(`x-uuencode`·`uuencode`·`x-uue`)의 파트는 이름이 없어도 첨부입니다. multipart/digest의 헤더 없는 자식은 RFC 2046 §5.1.5대로 message/rfc822로 처리합니다.

- **수신 메일 — 무력화(defang) + 사본 격리**: 메일에 남는 text/plain 파트(Content-Type이 없는 파트 포함; Thunderbird처럼 text/html은 제외)에서 위 시작 줄마다 **줄 맨 앞에 공백 한 칸**을 넣어 Thunderbird가 더 이상 첨부로 열지 못하게 합니다(`format=flowed` 파트는 리더가 space-stuffing으로 한 칸을 지우므로 두 칸). 나머지 본문은 **한 바이트도 바꾸지 않고**, 파트는 원래의 charset·Content-Transfer-Encoding으로 다시 인코딩합니다(7bit/8bit는 그대로, quoted-printable/base64는 재인코딩). 시작 줄이 charset 해석에서만 보이면(UTF-7 등) 무력화한 텍스트를 UTF-8 quoted-printable로 다시 씁니다(Rust). 배너를 붙이며 본문을 UTF-8로 다시 쓸 때도 최종 텍스트에 같은 무력화를 적용하고, quoted-printable 줄(하드·소프트 줄바꿈 뒤)이 `-`·`b`·`(`로 시작하면 `=2D`·`=62`·`=28`로 써서(`=`는 항상 `=3D`, 줄 길이 76자 이내 유지) 원문 줄이 `--boundary`나 시작 줄이 되지 않게 합니다. 배너는 본문을 손실 없이 읽을 수 있을 때만 본문에 붙입니다(Rust): 선언된 charset을 WHATWG(encoding_rs) 레이블로 정확히 디코딩하고, 알 수 없는 레이블(`unknown-8bit`, `utf-7` 등)·replacement 레이블(`iso-2022-kr`, `hz-gb-2312` 등)·잘못된 바이트 시퀀스·US-ASCII 레이블의 8비트 바이트이면, charset이 없을 때는 유효한 UTF-8(ASCII 포함)이 아니면(HTML은 앞 1024바이트의 `<meta charset>`/`http-equiv`가 UTF-8이 아닌 charset을 선언해도), 본문 파트를 **한 바이트도 바꾸지 않고** 배너를 별도 파트로 넣습니다(그 파트의 무력화는 이미 위에서 적용됨). multipart/alternative에서 text/plain·text/html 중 한쪽만 이렇게 실패하면, 실패한 본문 파트를 그 자리에서 multipart/mixed[원래 파트 그대로, 같은 형식(text/plain 또는 text/html)의 UTF-8 배너 파트]로 감싸 두 보기 모두에 다운로드 링크가 보이게 합니다. 본문이 없거나 둘 다 실패하면 별도 배너 파트를 넣습니다. UTF-16 레이블에서는 UTF-16 BOM이 바이트 순서를 정하고 BOM은 지웁니다(RFC 2781: `charset=utf-16`에 FE FF면 big-endian). BOM 없는 맨 `utf-16`(`unicode`, `ucs-2` 등)은 RFC 2781(big-endian)과 WHATWG 디코더(little-endian)의 해석이 달라 수신자가 볼 내용을 알 수 없으므로 파트를 그대로 두고 배너를 별도 파트로 넣습니다(`utf-16le`/`utf-16be`는 레이블대로). 레이블과 다른 인코딩의 BOM(예: `windows-1252`에 FF FE)도 같습니다. WHATWG 목록에 없는 흔한 레이블은 별칭으로 읽습니다: `cp949`·`ms949`·`x-windows-949`·`uhc` → EUC-KR, `cp932`·`ms932` → Shift_JIS, `cp936`·`euc-cn` → GBK, `cp950` → Big5, `cp874` → windows-874, `latin-1` → windows-1252(무력화 charset 해석과 DLP 디코딩도 같은 별칭 표를 씀). HTML을 UTF-8로 다시 쓸 때는 앞부분의 `<meta charset=…>`·`http-equiv` Content-Type의 charset 값도 `utf-8`로 바꿉니다. 무력화의 charset 해석은 본문이 BOM으로 시작하고 레이블 해석과 다르면 BOM 해석과 레이블 해석을 모두 검사합니다(DLP 텍스트 검사도 레이블 해석을 추가로 검사). 첨부 분리 없이 무력화만 했는데 서명이 제거된 메일에는 다운로드 링크 없이 서명 제거 안내만 담은 배너를 넣습니다. 파트의 본문·헤더·프리앰블·에필로그에 상위 multipart의 `--boundary`로 **시작하는** 줄이 있으면(뒤에 다른 글자가 이어져도 — Dovecot 등은 앞부분만 비교해 구분선으로 읽음; 80자를 넘는 boundary는 앞 80자로 비교) 수정하지 않은 메일이라도 그 multipart의 boundary를 새로 만듭니다. 안쪽 multipart의 더 긴 boundary가 실제로 쓰는 구분선은 예외입니다. 그 multipart가 multipart/signed의 서명 대상 안에 있으면 서명이 깨지므로, 내용이 바뀐 서명 메일과 똑같이 multipart/signed 래퍼(와 서명 파트)를 걷어내고 서명 제거로 기록합니다(배너 안내문 포함). 메일 전체를 격리하지 않으므로 `begin 1400 sharp.` 같은 산문 오탐은 줄 하나가 들여쓰기되는 것으로 끝납니다. 메일은 **변경된 것으로** 취급됩니다(원본 DKIM 서명 이름 변경, DMARC pass이면 게이트웨이 재서명). 또한 각 블록을 디코딩한 결과가 비어 있지 않으면 **사본을 첨부로 격리**해(이름은 시작 줄에서, 기존 파일명 정리 규칙 적용 — 제어·서식 문자(NUL 포함) 제거, 끝의 점·공백을 Windows처럼 반복 제거: `invoice.exe .` → `invoice.exe`; 이름이 없으면 `attachment.bin`, BinHex는 `attachment.hqx`) 포털에서 받을 수 있고 분석기도 검사합니다. 차단 확장자 검사는 설정된 `blocked_extensions`를 정리된 이름의 마지막 확장자에 적용합니다(`-` 포함 확장자도 그대로: `.library-ms`, `.search-ms`, `.settingcontent-ms`). 본문의 무력화된 줄은 그대로 남고 사본은 추가로 격리됩니다. 메일당 상한(Go: 사본 64개, 초과분은 디코딩하지 않은 텍스트를 `remaining-encoded-files.txt` 하나로; Rust: MIME 엔터티와 공유하는 엔터티 예산·`MAX_ATTACHMENTS`, 초과분은 `remaining-attachments.bin`)은 유지됩니다. 여러 해석에서 다시 보이는 같은 블록은 한 번만 세므로 상한에 다시 세지 않습니다(DLP 검사도 같음).
- **전송 인코딩 원문·digest·charset (Go)**: Thunderbird는 Content-Type이 없는 본문의 Content-Transfer-Encoding을 무시하고 원문 줄에서 시작 줄을 찾으므로, text/plain·무형식 파트는 디코딩한 본문과 함께 **전송된 원문**(base64·quoted-printable)도 검사합니다. 원문의 시작 줄도 앞에 공백을 넣어 무력화하고(base64에서는 디코딩 결과가 그대로, quoted-printable에서는 공백 한 칸이 더해짐) 그 블록의 사본도 격리하며, 그렇게 해도 디코딩 결과에 시작 줄이 남으면 파트 전체를 격리합니다. uuencode 전송 인코딩(`x-uuencode`, `uuencode`, `x-uue`)인 텍스트·무형식 파트는 이름이 없어도 첨부입니다(`attachment.bin`). Content-Transfer-Encoding은 첫 토큰만 봅니다(`base64; x`, `base64 (c)`, `base64,`는 base64). quoted-printable은 Thunderbird처럼 오류에서 멈추지 않고 끝까지 디코딩합니다(잘못된 `=` 시퀀스·제어 문자는 그대로; 올바른 입력에서는 표준 디코더와 같아서 강제 줄바꿈 앞의 인코딩되지 않은 공백·탭은 지우고, `=` 뒤에 단독 CR이 오면 소프트 줄바꿈으로 봅니다). 선언된 charset 해석은 **거부하지 않는** WHATWG 디코더로 얻습니다(U+FFFD가 많거나 UTF-16이 ASCII에 선언돼도 그대로 읽음, BOM 우선): 이 해석에 시작 줄이 하나라도 있으면 그 블록의 사본을 격리하고(다른 해석의 사본과 sha256으로 중복 제거), 원래 바이트를 무력화해도 이 해석에 시작 줄이 남으면(UTF-16 등) 이 해석을 무력화해 파트를 UTF-8 quoted-printable로 다시 씁니다(ASCII 호환 charset은 그대로). 다시 쓴 파트는 원문·전송 인코딩을 푼 본문·charset 해석 어느 것에도 시작 줄이 없어야 하며, 남으면(공백 삽입으로 UTF-16 정렬이 바뀌는 경우 등) 파트 전체를 격리합니다. 서명 통과(`signed_policy: passthrough`) 판정과 발신 DLP의 내장 파일 검사도 같은 charset 해석을 봅니다. 게이트웨이가 쓰는 quoted-printable은 `-`나 시작 줄로 시작하는 줄을 만들지 않고(첫 문자를 `=XX`로) 모든 줄이 76자 이내입니다. 내용이 빈 블록은 메일당 사본 상한에 세지 않고, 다른 해석에서 이미 격리한 블록도 상한을 쓰지 않습니다. uuencode 전송 인코딩 파트는 내용이 있는 첫 블록을 파트 내용으로 쓰고(이름도 그 블록에서), 나머지 비어 있지 않은 블록도 사본으로 격리하며 발신 DLP도 검사합니다. 이 나머지 블록도 메일당 사본 상한(64개)을 텍스트 파트의 블록과 함께 쓰고, 초과분은 같은 `remaining-encoded-files.txt` 하나에 이어 붙입니다(파트마다 새 상한·새 overflow 파일을 쓰지 않으므로, 격리 객체 수는 첨부 파트 수 + 64 + 1 이내). `KeepInlineImages`에서 uuencode 전송 인코딩인 인라인 이미지는 첫 블록만 검증되므로, 다른 비어 있지 않은 블록이 있으면 인라인으로 남기지 않고 첨부로 추출합니다. 배너를 본문에 붙일 때는 내용이 바뀌지 않게 읽을 수 있을 때만 UTF-8로 다시 씁니다: 알 수 없는 charset(`unknown-8bit` 등)·WHATWG "replacement" 레이블(`iso-2022-kr` 등)·디코딩 오류가 있으면 원래 파트를 바이트 그대로 두고 배너를 별도 파트로 붙입니다. charset이 없으면 유효한 UTF-8(ASCII 포함)일 때만 그대로 쓰고, HTML은 앞 1024바이트의 `<meta charset>`을 따르며, 그 밖에는 별도 배너 파트를 씁니다. text/plain과 text/html 중 하나만 거부되면 거부된 파트를 그 자리에서 multipart/mixed[원래 파트(헤더·본문 바이트 그대로), 같은 타입의 UTF-8 배너 파트]로 감싸 multipart/alternative의 두 보기 모두에 배너가 보이게 하고(Rust도 같은 구조), 둘 다 거부되거나 본문이 없을 때만 별도 배너 파트를 씁니다. HTML을 UTF-8로 다시 쓸 때는 앞 1024바이트의 `<meta charset=…>`·`http-equiv … charset=` 선언도 `utf-8`로 바꿉니다(Outlook의 `ks_c_5601-1987` 등). charset 레이블은 WHATWG 레이블 외에 벤더 코드 페이지 별칭도 받습니다: `cp949`·`ms949`·`x-windows-949`·`uhc` → EUC-KR, `cp932` → Shift_JIS, `cp936`·`euc-cn` → GBK, `cp950` → Big5, `cp874` → windows-874(배너·무력화 해석). `multipart/digest`의 Content-Type 없는 파트는 RFC 2046 §5.1.5대로 `message/rfc822`(첨부 메일)로 취급합니다(수신 격리·발신 DLP 모두).
- **서명 메일**: 서명된 파트(첨부 포함 모든 text/plain 파트)에 이런 시작 줄이 하나라도 있으면 `passthrough`하지 않고 일반 재작성 경로로 처리합니다(줄을 무력화하므로 서명이 제거됨 — 차단 이름이 있는 경우와 같음).
- **발신 DLP**: 원래 텍스트를 그대로 검사하고, 추가로 모든 블록을 위와 같이 관대하게 디코딩해 검사합니다. 디코딩 결과가 16바이트 미만이거나 텍스트로 보이면(NUL 없음, 95% 이상 출력 가능 문자) **텍스트로** 검사하고(그래서 산문 `begin` 줄이 만든 몇 바이트의 쓰레기는 검사 불가로 보고되지 않음), 그 밖의 디코딩 결과는 블록이 **형식에 맞을 때만** 그 이름의 첨부 파일처럼 검사합니다(Rust: uuencode는 데이터 줄 대부분의 길이가 길이 문자와 맞고 `` ` ``/`end` 줄로 끝날 때, yEnc는 `line=`·`size=`·`name=`이 있고 `=yend`로 닫힐 때). 형식에 맞지 않는 블록(`begin 1400 sharp in room 3.` 뒤의 산문)은 텍스트로 검사하며 검사 불가로 보고하지 않습니다. BinHex 블록은 `(This file must be converted with BinHex 4.0)` 표지와 두 `:` 사이 데이터가 있을 때 **검사 불가**로 보고합니다. Go도 같은 기준으로 형식에 맞지 않는 uuencode 블록은 검사 불가로 보고하지 않습니다.

다음 파일은 내용을 볼 수 없으므로 **검사 불가**로 보고되고, `actions.uninspectable` 정책이 적용됩니다.
- 암호화된 zip 항목
- 열람 암호가 걸린 Office·PDF·HWP 문서 (열람 암호 없이 편집·인쇄만 제한된 PDF는 poppler로 검사됨)
- 한글 **배포용 문서**
- `Content-Type`·`Content-Transfer-Encoding`·`Content-Disposition`이 서로 다른 값으로 중복된 파트 (수신 클라이언트가 어느 값을 쓸지 알 수 없음). 이런 파트는 가능한 모든 해석으로 검사한 뒤 검사 불가로도 보고합니다. 한 필드 안에서 매개변수가 서로 다른 값으로 반복된 경우(`boundary="A"; boundary="Z"`)도 같습니다: 마지막 값(파서 기본)과 첫 값 양쪽으로 해석하며, 마지막 값으로 구조를 읽을 수 없으면 첫 값으로 읽습니다(어느 쪽으로 읽었는지 파서가 알려 주므로 나머지 해석도 반드시 검사합니다). 어떤 해석이 구조를 해석할 수 없으면 그 해석은 원문 텍스트로만 검사하고 엄격한 조치를 적용합니다. 해석은 실제로 쓰이는 값(미디어 타입·boundary·charset·전송 인코딩·disposition·파일명)이 다른 것만 따로 셉니다. 각 필드 값은 한 번만 해석해 중복을 없애고, 필드마다 서로 다른 값은 최대 4개(첫 값·마지막 값·그 밖의 앞쪽 값)만 조합합니다(조합 최대 64개). 버린 값이 있으면 엄격한 조치를 적용합니다. 대체 해석 검사량은 메일 한 통 전체(첨부 메일 포함)에서 32개, 메일 크기의 2배(+256KB)로 제한되며, 한도를 넘어도 각 모호한 파트의 첫 값·마지막 값 해석은 별도 예비 한도 안에서 검사합니다. 그래도 건너뛴 해석이 있거나 검사가 시간 초과로 중단되면 `dlp.actions.high`와 `dlp.actions.uninspectable` 중 **더 엄격한 동작**을 적용합니다(미끼 파트로 한도를 소진시켜 통과하는 것을 막기 위함).
- MIME 구조를 해석할 수 없는 메일: 원문 전체를 텍스트로만 검사하고(base64 등 인코딩된 파트는 디코딩되지 않음) 엄격한 조치를 적용합니다.
- OCR 한도(이미지 수·시간·PDF 페이지 수)를 넘긴 이미지
- 변환 도구가 설치되지 않은 환경의 HEIC/AVIF 사진, JBIG2/JPEG2000 스캔 PDF (Docker 이미지에는 모두 포함)

## 이미지 OCR (`dlp.ocr`)

[Tesseract](https://github.com/tesseract-ocr/tesseract)(한국어+영어)로 이미지 속 글자를 읽은 뒤 같은 탐지기로 검사합니다.

| OCR 대상 | 위치 표기 예 |
|---|---|
| 이미지 첨부파일 (스크린샷, 휴대폰 사진) | `첨부 캡처.png (OCR)` |
| 본문에 삽입된 이미지 | `본문 삽입 이미지 (OCR)` |
| 문서에 붙여 넣은 그림 (docx/xlsx/pptx `media/`, hwpx `BinData/`, **hwp BinData**, odt `Pictures/`) | `첨부 가이드.docx > word/media/image1.png (OCR)` |
| **스캔 PDF** 페이지 이미지 | `첨부 scan.pdf > 이미지 1 (OCR)` 또는 `> 페이지 1 (OCR)` |
| **HEIC/AVIF** 사진 (아이폰 기본 형식) | `첨부 IMG_2231.heic (OCR)` |
| zip 안의 위 파일들 | `첨부 a.zip > 신분증.jpg (OCR)` |

### 형식별 처리

Go로 바로 디코딩하는 형식과, 외부 도구로 변환한 뒤 OCR하는 형식이 있습니다.

| 형식 | 처리 |
|---|---|
| PNG, JPEG, GIF, BMP, TIFF(팩스 G3/G4 포함), WebP | Go 디코더 |
| PDF 이미지: DCT(JPEG), Flate 8비트·**1비트**, ASCII85/ASCIIHex 체인, PNG predictor, **CCITT G4 / G3 1D** | Go 디코더 (`x/image/ccitt`) |
| **HEIC / AVIF** | libheif `heif-dec`(또는 `heif-convert`)로 PNG 변환 |
| PDF 이미지: **JBIG2**, **JPEG2000**, CCITT G3 2D | poppler `pdftoppm`으로 **페이지 전체를 렌더링** (최대 `pdf_max_pages`쪽, 긴 변 `pdf_scale_to`px) |
| Go 파서가 못 여는 PDF (AES-256 암호화, 비표준 구조, **열람 암호 없는 사용 제한 PDF**) | poppler `pdftotext`로 텍스트 레이어 추출 + 페이지 렌더링 OCR |

- PDF 이미지는 OCR이 켜져 있을 때만 디코딩합니다. 첨부 1개당(압축파일 안의 PDF 포함) 아이콘 크기를 넘는 이미지는 최대 `max_images`(OCR 이미지 한도)개까지, 텍스트 해제 한도와 별도인 이미지 해제 한도(첨부당 256MB) 안에서만 디코딩하고, 한도에 닿으면 나머지 이미지는 "이미지 일부 미검사"로 보고합니다(회피 판정 아님). OCR이 꺼져 있으면 디코딩하지 않고 "이미지 N개 (OCR 비활성화로 검사 불가)"로 보고합니다. 이미지가 많은 PDF도 텍스트는 끝까지 검사합니다.
- 페이지를 렌더링하는 PDF는 개별 추출한 이미지를 버리고 페이지 이미지만 OCR합니다. 같은 내용이 두 번 탐지되지 않습니다.
- 변환 도구는 시작할 때 PATH에서 자동으로 찾고 로그에 남깁니다 (`dlp converters`). 없으면 해당 파일만 "검사 불가"로 보고됩니다. `none`으로 끌 수도 있습니다.
- 외부 도구는 신뢰할 수 없는 파일을 처리하는 C 프로그램입니다. 다음과 같이 격리해서 실행합니다.
  - 시간 제한과 동시 실행 수 제한을 적용합니다.
  - 파일마다 전용 임시 디렉터리를 만들고 처리 후 삭제합니다.
  - 컨테이너 안에서 root가 아닌 사용자로 실행합니다.
  - 추가로 격리하려면 게이트웨이를 seccomp·read-only 파일시스템 컨테이너로 실행하세요.

### OCR 전처리
- OCR 전에 흑백 변환, 작은 이미지 확대·큰 이미지 축소, **대비 정규화**, **기울기 보정(deskew, ±8°)** 을 적용합니다. 비뚤게 찍은 사진이나 스캔의 인식률이 올라갑니다. 흑백 반전된 팩스 이미지는 자동으로 뒤집습니다.
- 글자 사이가 벌어진 한글(`주 민 등 록 번 호`)을 붙여서, '여권'·'카드' 같은 문맥 단어 검사가 동작하게 합니다.
- OCR이 자주 헷갈리는 글자를 **숫자 덩어리 안에서만** 보정합니다 (`O→0`, `l/I/|→1`, `900101 - 1234567`의 공백 제거). 일반 단어는 건드리지 않습니다.
- 서명 로고처럼 같은 이미지가 반복되면 한 번만 OCR하고, 아이콘처럼 작은 이미지(`min_pixels` 미만)는 건너뜁니다.
- 부하 제한:
  - 메일당 `max_images`(20개), 이미지당 `timeout`(20초), 메일당 `total_timeout`(60초)
  - 메일당 동시 처리 `concurrency`(2), 서버 전체 동시 tesseract 프로세스 `max_processes`(4)
  - 한도를 넘은 이미지는 **검사 불가**로 보고되어 `actions.uninspectable` 정책을 따릅니다.
- 처리 시간은 A4 한 장 분량 이미지 기준 약 0.3~1초입니다. SMTP 응답이 그만큼 늦어집니다.
- Docker 이미지에는 tesseract(한국어 데이터), libheif, poppler가 모두 포함되어 있습니다. 직접 설치할 때는 다음 패키지를 설치합니다.
  - Debian/Ubuntu: `apt install tesseract-ocr tesseract-ocr-kor libheif-examples libheif-plugin-libde265 libheif-plugin-dav1d poppler-utils`
  - Alpine: `apk add tesseract-ocr tesseract-ocr-data-kor libheif-tools poppler-utils` `ocr.enabled: true`인데 설치되어 있지 않으면 시작 시 오류로 알려줍니다.

정확도 한계:
- 인쇄체·화면 캡처는 잘 읽습니다. 손글씨, 심하게 기울거나 흐린 사진, 배경이 복잡한 신분증 사진은 놓칠 수 있습니다.
- OCR은 보조 수단입니다. 신분증 사본처럼 반드시 막아야 하는 경우에는 `dlp.rules`에 "신분증", "주민등록증" 같은 파일명·제목 규칙을 함께 두기를 권장합니다.

## 정책 (`dlp.actions`)

| 동작 | 메일 | 알림 |
|---|---|---|
| `allow` | 발송 | 없음 (감사 로그만 기록) |
| `notify` | 발송 | 발신자와 보안담당자에게 알림. 인증정보가 포함됐으면 즉시 폐기(재발급) 안내 |
| `hold` | **보류** (발신자에게는 정상 접수로 응답) | 발신자에게 보류 안내, 보안담당자에게 검토 링크 발송 |
| `block` | 거부 (`550 5.7.1 Message blocked by data loss prevention policy (…)`) | 발신자와 보안담당자에게 알림. 내부 메일 서버가 반송 메일도 생성 |

### 암호가 걸린 첨부파일 (`dlp.actions.encrypted`)

암호가 걸린 압축파일(zip/7z/rar)·PDF·Office 문서는 내용을 볼 수 없으므로 별도 정책을 적용합니다. 기본값은 `hold`(보류)입니다. `""`로 두면 `uninspectable`과 같게 동작합니다.

- 게이트웨이는 암호를 추측하거나 우회하지 않습니다. 열 수 없는 파일은 "암호 잠김"으로 보고하고 정책에 따라 처리합니다.
- 발신자에게는 "암호 파일 대신 회사가 승인한 보안 전송 수단을 이용하라"는 안내를 보냅니다.
- 관리자는 검토 화면에서 발신자에게 확인한 뒤 승인·반려합니다.
- HWP 열람 암호·배포용 문서처럼 형식이 비공개라 열 수 없는 것도 이 정책을 따릅니다.
- **암호화 메일**도 이 정책을 따릅니다: PGP/MIME(`multipart/encrypted`), 본문에 넣은 `-----BEGIN PGP MESSAGE-----` 블록, `.gpg/.pgp/.asc` 암호문 첨부, S/MIME `application/pkcs7-mime`(enveloped-data / authEnveloped-data, `.p7m`). 형식만 흉내 낸 것은 인정하지 않습니다. PGP는 armor를 풀고(CRC 확인) 첫 패킷이 PKESK/SKESK이고 그 뒤가 암호화 데이터 패킷(SEIPD/AEAD/SED)이어야 하며, S/MIME은 CMS ContentInfo의 첫 요소가 enveloped-data/authEnveloped-data OID여야 합니다. PGP armor인데 암호화가 아닌 것(literal/압축 데이터 등)은 **검사 불가**로 보고됩니다.
- 서명만 된 메일(`multipart/signed`)의 분리 서명 파트(`application/pkcs7-signature`, `application/pgp-signature`)와 PGP/MIME 제어 파트(`Version: 1`)는 검사 불가로 보고하지 않습니다. 서명된 본문은 평소처럼 검사합니다. 분리 서명은 구조까지 확인합니다: S/MIME은 CMS ContentInfo가 signed-data OID이고 앞뒤에 다른 데이터가 없으며 encapContentInfo에 내용(eContent)이 없는 **분리형**이어야 하고(DER/BER 모두 허용), PGP는 파트 전체가 `PGP SIGNATURE` armor 블록 하나이고(CRC 확인) 서명 패킷(tag 2)만 들어 있어야 합니다. 진짜 분리 서명도 내용은 **텍스트로 검사**합니다: 인증서·CRL·서명 속성(CMS)이나 notation 등 서브패킷(PGP)에 임의의 데이터를 넣을 수 있기 때문입니다. CMS는 모든 BER 원시 요소의 내용(DER을 담은 OCTET/BIT STRING 내부 포함)과 인코딩 전체의 출력 가능 문자열, PGP는 armor 텍스트·각 서브패킷 데이터·패킷 바이트의 출력 가능 문자열, 그리고 파트 원문(base64)을 검사합니다. 이 조건을 만족하지 않는 "서명" 파트는 일반 첨부처럼 텍스트 검사·추출하며, 수신 메일에서도 일반 첨부로 처리합니다(서명 통과 대상 아님).

메일 한 통의 최종 동작은 발견 항목들의 등급별 동작 중 **가장 엄격한 것**입니다.

### 표와 참조번호 (계좌·휴대전화)

계좌번호, 운전면허번호, 앞의 0이 빠진 휴대전화번호는 값만으로는 다른 번호와 구별되지 않아 주변을 봅니다. Go와 Rust 구현의 규칙은 같고, 같은 표(`internal/dlp/testdata/detection/cases.json`)로 시험합니다.

- **표의 머리글**: 셀 경계·탭·쉼표·세미콜론·`|`로 나뉜 줄을 표로 읽습니다(열 64개, 줄 4096바이트까지).
  - 전화 머리글(`연락처`, `휴대폰`, `Phone`, `Mobile`, `Tel`, `H.P` 등) 아래의 `10` + 8자리는 휴대전화번호입니다. `휴대폰 요금`처럼 금액·건수를 뜻하는 머리글은 아닙니다.
  - 전화 머리글이 없으면, `102`~`109`로 시작하는 10자리가 같은 열에 한 줄에 하나씩 연속 **10줄** 이상일 때만 인정합니다. 머리글이 주문번호·금액·코드 등이면 인정하지 않습니다.
  - 계좌·면허 머리글 아래의 값은 머리글에서 멀어도 인정합니다. 거래번호·주문번호 등 참조번호 머리글 아래의 값은 계좌로 세지 않습니다.
- **같은 모양**: 한 위치에서 계좌(면허) 하나가 문맥으로 확인되면, 같은 위치의 같은 모양(자릿수 묶음) 값도 셉니다.
- **참조번호 제외**: `ref`·`invoice`·`order`·`거래번호`·`주문번호`·`전표`·`송장` 등의 바로 뒤에 있는 값, 그리고 연도(1990~2049) 다음에 월(`2026-11-…`)이나 월일(`2026-1101-…`)이 오는 값은 계좌로 보지 않습니다. 날짜 모양이라도 `계좌`나 은행명이 바로 앞에 있으면 계좌입니다. `2012-345-678901`처럼 20으로 시작할 뿐인 값은 해당하지 않습니다.
- **국제 전화번호**: `+82` 등 국가번호 바로 뒤의 값은 계좌로 보지 않습니다.
- **엑셀**: 공유 문자열(64바이트까지)을 각 셀 자리에 넣어 화면에 보이는 행 그대로 검사합니다. 수식은 계산된 값과 분리합니다.

### 개인정보 결합·대량 탐지 (`dlp.combine_pii`)

개별 항목 하나하나는 위험도가 낮아도, 한곳에 여러 종류가 모이면 특정 개인을 식별할 수 있는 데이터셋이 되어 위험도가 급격히 올라갑니다. 게이트웨이는 이런 경우를 별도 항목 `pii_combination`(high)으로 승격합니다.

- **결합**: 같은 위치(본문, 또는 하나의 첨부/이미지)에서 서로 다른 신원 항목이 `combine_min_pii`개(기본 2) 이상 발견되고, 그중 **개인 식별자**가 하나 이상 있으면 high로 승격합니다.
  - 개인 식별자: 주민등록번호/외국인등록번호, 여권번호, 운전면허번호, 신용카드번호, 휴대전화번호. 단, 휴대전화가 **유일한** 개인 식별자이면 서로 다른 번호가 **10개 이상**일 때만 계좌·IBAN·이메일과 결합합니다(인용된 스레드의 서명 몇 개와 입금 계좌 하나로 보류되지 않도록). 주민등록번호·여권·면허·카드와의 결합에는 이 기준이 없습니다. 이 값은 고정이며 설정 항목이 아닙니다.
  - 보조 항목: 계좌번호, IBAN, 이메일 주소(대량) — 개인 식별자와 함께 있을 때만 종류 수에 들어갑니다. 예: 계좌번호 + 이메일만으로는 승격하지 않습니다.
  - 사업자등록번호·법인등록번호는 종류 수에 **넣지 않습니다**. 거래처 메일 서명(사업자등록번호 + 법인등록번호, 사업자등록번호 + 입금 계좌)은 평범한 B2B 메일이기 때문입니다.
  - 한 값이 여러 탐지기에 걸리면(예: `214-86-18758`이 사업자등록번호와 계좌번호 모양에 모두 맞음) **한 번만**, 가장 강한 종류로 셉니다. 강도 순서: 주민등록번호 > 여권 > 운전면허 > 신용카드 > 법인등록번호 > 사업자등록번호 > IBAN > 휴대전화 > 계좌 > 이메일. 값은 숫자만 비교합니다(구분자 무시).
  - API 키·비밀번호 같은 인증정보는 결합 계산에서 제외합니다.
- **대량**: 한 종류라도 `combine_bulk`개(기본 20) 이상 나오면(예: 전화번호 200개가 담긴 명단 파일) high로 승격합니다. **이메일 주소는 서로 다른 주소 200개부터**(`combine_bulk`가 더 크면 그 값부터) 대량으로 봅니다. 대소문자만 다른 주소는 하나로 셉니다. 인용된 스레드의 `From: 이름 <주소>` 줄이나 긴 수신자 목록(20~50개)으로 메일이 보류되지 않으면서 고객 명단은 잡기 위한 기준입니다. **사업자등록번호·법인등록번호는 대량 승격에서 제외**합니다(세금계산서 발행 대상 거래처 목록 등). 이메일 주소 대량(`email_address`, low)은 그대로 보고되며, 개인 식별자와 함께 있으면 결합의 보조 항목이 됩니다.
- `pii_combination`은 파생 항목이므로 원본 항목은 그대로 함께 보고되고, 탐지 건수 메트릭에는 중복으로 집계되지 않습니다.
- `combine_pii: false`로 끌 수 있습니다.

예외 설정:
- `exempt_senders`: 이 발신자의 메일은 검사하지 않습니다 (예: 급여 명세 발송 시스템).
- `exempt_recipient_domains`: 수신자가 **모두** 이 도메인이면 탐지 내용은 기록하되 `allow`로 처리합니다 (계약된 위탁사 등).
- `scan_internal: false` (기본): 수신자가 모두 사내 도메인인 메일은 검사하지 않습니다.

## 보류 메일 검토

1. 보안담당자(`dlp.admins`)가 알림 메일의 **검토 링크**를 엽니다 (`https://<portal>/dlp/<token>`).
2. `portal.auth`가 `otp`나 `header`면 관리자 본인 확인을 거칩니다. `dlp.admins`에 있는 주소만 통과합니다.
3. 화면에서 탐지 내역(마스킹)을 보고 **승인 후 발송** 또는 **반려(사유 입력)** 를 누릅니다.
   - 승인하면 원본을 `next_hop`으로 그대로 전달합니다. 전달에 실패하면 보류 상태로 되돌아가 다시 시도할 수 있습니다.
   - 일부 수신자만 `next_hop`에서 영구 거부(RCPT 5xx)되면 나머지 수신자에게는 전달하고, 보류는 `RELEASED`로 끝내며 사유에 `released with failures: <수신자> (<응답>)`를 기록하고 발신자에게 알립니다(재시도해도 같은 결과이므로 보류로 되돌리지 않음). 모든 수신자가 거부되거나 일시 거부(4xx)가 있으면 아무것도 보내지 않고 보류 상태로 되돌립니다.
   - 승인 후의 전달은 요청과 분리되어 진행되므로(원본 읽기·표시 최대 2분, `next_hop` 중계 최대 8분 — 시간이 지나면 연결을 끊음, 결과 기록은 별도의 새 시한 30초), 승인 직후 브라우저를 닫거나 연결이 끊겨도, 중계가 오래 걸려도 발송되거나(실패 시) 보류로 되돌아갑니다. 전달 중인 보류는 사유에 `relay pending`(아직 `next_hop`에 넘기기 전) 또는 `relaying`(넘기는 중)이 표시됩니다. 프로세스가 그 사이에 죽어 15분(진행 중인 전달의 최대 소요 시간보다 긴 값) 넘게 이 표시가 남으면 janitor가 `relay pending`은 **보류로 되돌리고**, `relaying`은 이미 전달됐을 수 있으므로 되돌리지 않고 `relay result unknown`으로 표시합니다(원본 보관, 수동 확인 필요).
   - 반려하면 원본을 삭제하고, 발신자에게 사유를 포함한 결과를 알립니다.
   - `hold_ttl`(기본 72시간)이 지나면 **발송하지 않고 폐기**합니다 (fail-closed).
4. 원본 메일은 결정 즉시 저장소에서 삭제되고, DB에는 마스킹된 탐지 내역만 남습니다.

관리자는 포털의 **대시보드**(`/dlp/admin`)에서 보류 메일을 한 화면에 모아 봅니다. **보류 메일** 탭은 상태 필터·커서 페이지네이션·행별 및 **일괄 승인/반려**를, **감사 로그** 탭은 동작/등급 필터로 `dlp_events`를 보여주며, 양쪽 모두 현재 필터 그대로 **CSV 내보내기**를 제공합니다. **수신자 인증(`portal.auth.mode` = `otp` 또는 `header`)이 설정된 경우에만** 열립니다(인증이 `none`이면 관리자를 식별할 수 없어 비활성). 접근은 `dlp.admins`에 등록된 주소로 제한됩니다.

프로그램 연동용 관리 API (`internal_api.admin_token`, 분석 엔진 토큰과 별도):
```bash
curl -H "Authorization: Bearer $ADMIN" http://secmail:8081/internal/v1/dlp/holds?status=HELD
curl -H "Authorization: Bearer $ADMIN" -d '{"by":"sec@example.com"}' \
     http://secmail:8081/internal/v1/dlp/holds/<id>/release
curl -H "Authorization: Bearer $ADMIN" -d '{"by":"sec@example.com","reason":"마스킹 후 재발송"}' \
     http://secmail:8081/internal/v1/dlp/holds/<id>/reject
curl -H "Authorization: Bearer $ADMIN" http://secmail:8081/internal/v1/dlp/events?limit=100
```

`events` 목록은 `action`(allow/notify/hold/block/exempt)·`severity`(high/medium/low/…)로 서버측 필터링할 수 있습니다(예: `?action=block&severity=high`). `holds`·`events` 목록은 `limit`(최대 500)과 **커서 페이지네이션**을 지원합니다. 응답이 `limit`만큼 가득 차면 `X-Next-Cursor` 헤더에 다음 페이지 커서가 담기며, 이를 `?cursor=` 로 넘겨 이어서 조회합니다(시각·id 복합 키 기준이라 같은 시각의 항목도 누락·중복 없이 페이징됩니다).
```bash
next=$(curl -sD - -H "Authorization: Bearer $ADMIN" \
       "http://secmail:8081/internal/v1/dlp/events?limit=100" | grep -i x-next-cursor | cut -d' ' -f2 | tr -d '\r')
curl -H "Authorization: Bearer $ADMIN" "http://secmail:8081/internal/v1/dlp/events?limit=100&cursor=$next"
```

## 감사 로그

탐지 내역이 있는 모든 발신 메일은 `dlp_events` 테이블에 기록됩니다: 발신자, 수신자, 제목, 동작, 최고 등급, 마스킹된 탐지 내역, 보류 ID.

```sql
-- 최근 7일 발신자별 고위험 발송 시도 건수
SELECT mail_from, count(*) FROM dlp_events
WHERE severity = 'high' AND at > now() - interval '7 days'
GROUP BY 1 ORDER BY 2 DESC;
```

## 메일 서버 연결

아래 설정 예시는 [deployment.md의 발신 메일 절](deployment.md#7-발신-메일-dlp-연동)에 있습니다.
- Postfix: `content_filter` + 재주입 포트
- Exchange: 스마트 호스트 Send Connector
- Microsoft 365 / Google Workspace: 아웃바운드 커넥터 / Outbound gateway

secmail은 발신 메일을 **수정하지 않고** 전달하므로, 내부 서버가 넣은 DKIM 서명이 그대로 유효합니다.

## 성능

- 탐지기는 리터럴 힌트(`AKIA`, `ghp_`, `password` 등)나 숫자 토큰 위치 주변에서만 정규식을 실행합니다. 숫자가 빽빽한 최악 조건에서 약 40MB/s입니다 (`go test -bench ScanText ./internal/dlp`).
- 소스코드·문서 2만여 파일(217MB) 코퍼스 기준 검사 시간은 6초이고, 카드번호 오탐은 2건이었습니다.
- OCR은 이미지당 약 0.3~1초로, 텍스트 검사보다 훨씬 비쌉니다. 위의 한도 설정으로 조절하세요.
