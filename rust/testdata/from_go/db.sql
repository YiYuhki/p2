
\restrict T8A0wQmMpmP8MTA37mkrWjp6M3zdNrOUYwdXqBmzR4gTaFLw7Dhj7A7wFxflIAR

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'SQL_ASCII';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

CREATE SCHEMA from_go;

SET default_tablespace = '';

SET default_table_access_method = heap;

CREATE TABLE from_go.admin_actions (
    id text NOT NULL,
    at timestamp with time zone NOT NULL,
    actor text NOT NULL,
    action text NOT NULL,
    target text DEFAULT ''::text NOT NULL,
    detail text DEFAULT ''::text NOT NULL,
    source text DEFAULT ''::text NOT NULL,
    result text DEFAULT ''::text NOT NULL
);

CREATE TABLE from_go.attachments (
    id uuid NOT NULL,
    message_id uuid NOT NULL,
    filename text NOT NULL,
    content_type text NOT NULL,
    size bigint NOT NULL,
    sha256 character(64) NOT NULL,
    storage_key text NOT NULL,
    token_hash character(64) NOT NULL,
    status text NOT NULL,
    threat_name text DEFAULT ''::text NOT NULL,
    verdict_detail jsonb,
    attempts integer DEFAULT 1 NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    queued_at timestamp with time zone NOT NULL,
    analyzed_at timestamp with time zone,
    expires_at timestamp with time zone NOT NULL,
    download_count integer DEFAULT 0 NOT NULL,
    last_downloaded_at timestamp with time zone,
    picked_at timestamp with time zone,
    timed_out boolean DEFAULT false NOT NULL,
    CONSTRAINT attachments_status_check CHECK ((status = ANY (ARRAY['PENDING'::text, 'CLEAN'::text, 'MALICIOUS'::text, 'ERROR'::text, 'EXPIRED'::text])))
);

CREATE TABLE from_go.dlp_events (
    id uuid NOT NULL,
    mail_from text DEFAULT ''::text NOT NULL,
    rcpt_to text[] DEFAULT '{}'::text[] NOT NULL,
    subject text DEFAULT ''::text NOT NULL,
    action text NOT NULL,
    severity text NOT NULL,
    findings jsonb NOT NULL,
    hold_id uuid,
    at timestamp with time zone NOT NULL
);

CREATE TABLE from_go.dlp_holds (
    id uuid NOT NULL,
    token_hash character(64) NOT NULL,
    mail_from text DEFAULT ''::text NOT NULL,
    rcpt_to text[] DEFAULT '{}'::text[] NOT NULL,
    subject text DEFAULT ''::text NOT NULL,
    storage_key text NOT NULL,
    size bigint NOT NULL,
    findings jsonb NOT NULL,
    status text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    decided_at timestamp with time zone,
    decided_by text DEFAULT ''::text NOT NULL,
    reason text DEFAULT ''::text NOT NULL,
    CONSTRAINT dlp_holds_status_check CHECK ((status = ANY (ARRAY['HELD'::text, 'RELEASED'::text, 'REJECTED'::text, 'EXPIRED'::text])))
);

CREATE TABLE from_go.download_events (
    id bigint NOT NULL,
    attachment_id uuid NOT NULL,
    username text DEFAULT ''::text NOT NULL,
    remote_ip text DEFAULT ''::text NOT NULL,
    user_agent text DEFAULT ''::text NOT NULL,
    at timestamp with time zone NOT NULL
);

CREATE SEQUENCE from_go.download_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE from_go.download_events_id_seq OWNED BY from_go.download_events.id;

CREATE TABLE from_go.mail_messages (
    id uuid NOT NULL,
    message_id text DEFAULT ''::text NOT NULL,
    mail_from text DEFAULT ''::text NOT NULL,
    rcpt_to text[] DEFAULT '{}'::text[] NOT NULL,
    subject text DEFAULT ''::text NOT NULL,
    remote_addr text DEFAULT ''::text NOT NULL,
    received_at timestamp with time zone NOT NULL,
    attachment_count integer DEFAULT 0 NOT NULL
);

CREATE TABLE from_go.schema_migrations (
    name text NOT NULL,
    applied_at timestamp with time zone DEFAULT now() NOT NULL
);

ALTER TABLE ONLY from_go.download_events ALTER COLUMN id SET DEFAULT nextval('from_go.download_events_id_seq'::regclass);

INSERT INTO from_go.attachments VALUES ('424f96e6-c82b-4515-bd99-cf71cc4c661d', '1833ef5b-7ae0-442b-92d7-68b690fe25a6', 'swept.pdf', 'application/pdf', 16, '115e2c2657742cc3a8de197c4f1e4cef75f1dc4e16c195a69294c43f2dbc6790', 'attachments/2026/12/23/424f96e6-c82b-4515-bd99-cf71cc4c661d', '2edd86a894191038479c5a069416e1dd416f1cfafde526fb766a5933fa8b4979', 'EXPIRED', '', NULL, 1, '2026-12-23 00:04:33.841134+00', '2026-12-23 00:04:35.798836+00', '2026-12-23 00:04:33.841134+00', NULL, '2026-12-23 00:04:34.841134+00', 0, NULL, NULL, false);
INSERT INTO from_go.attachments VALUES ('00368792-4827-42d1-b27d-193a934e4c55', '48483dc0-19ac-4fdf-8e43-e9e1c1bf93a0', 'late.pdf', 'application/pdf', 15, '042171f17ae0f95c5415ede604530e55643d35f150c1f7d361b3a0913331f67a', 'attachments/2026/12/23/00368792-4827-42d1-b27d-193a934e4c55', 'ffb3a06faba362b48b95ecf40d1b44156a6ad55bee586e6288f345b5377fcccb', 'ERROR', 'analysis timeout', '{"reason": "analysis timeout", "attempts": 1}', 1, '2026-12-23 00:04:38.932942+00', '2026-12-23 00:04:40.916664+00', '2026-12-23 00:04:38.932942+00', '2026-12-23 00:04:40.916664+00', '2126-11-29 00:04:38.932942+00', 0, NULL, NULL, true);
INSERT INTO from_go.attachments VALUES ('b305ddaf-ae7c-4f8f-877e-d67a7a03e54e', 'f0c0cd98-0593-49d0-ab60-19a231f4e456', 'pending.pdf', 'application/pdf', 18, 'c7c6bcd46ab8d8b94fc4e8379e73bf3e15005406a9f1644c33931f0f7935e437', 'attachments/2026/12/23/b305ddaf-ae7c-4f8f-877e-d67a7a03e54e', 'b70a0cdfe8fc5136f59eca375f6ff24c0d79c8bfc2895cf201d72d2bb65b477a', 'PENDING', '', NULL, 1, '2026-12-23 00:04:44.499602+00', '2026-12-23 00:04:44.499602+00', '2026-12-23 00:04:44.499602+00', NULL, '2126-11-29 00:04:44.499602+00', 0, NULL, NULL, false);
INSERT INTO from_go.attachments VALUES ('205ea76c-5b65-4e59-8814-6ba6ecb443a5', 'b8e132ab-0715-45b7-a34a-44dfb1651ec7', 'queued-verdict.pdf', 'application/pdf', 25, 'c38cbb632280ef77941039bc40048cd25b8d1d5f74d1efb24985e4896c1a5081', 'attachments/2026/12/23/205ea76c-5b65-4e59-8814-6ba6ecb443a5', '7c179e6f8a7a79a4abf1e2113be1ffe17858657b451eccc7544fef0110598477', 'PENDING', '', NULL, 1, '2026-12-23 00:04:44.580831+00', '2026-12-23 00:04:44.580831+00', '2026-12-23 00:04:44.580831+00', NULL, '2126-11-29 00:04:44.580831+00', 0, NULL, NULL, false);
INSERT INTO from_go.attachments VALUES ('d79eb9d7-b8f1-4d43-a0c1-8f19deaa8be1', '4dccbb6e-afeb-4570-861b-4a2de7cac741', 'clean.pdf', 'application/pdf', 16, '8929b75547fa38bb11f88ab3288d7d83a17fd41997fe0577e26e691dfd974f7a', 'attachments/2026/12/23/d79eb9d7-b8f1-4d43-a0c1-8f19deaa8be1', '6b7806cf08da617bca2bfa2a67a9b52eae6691e2c45a4c39675cbf8e8b088400', 'CLEAN', '', '{"score": 0, "engine": "x"}', 1, '2026-12-23 00:04:44.112694+00', '2026-12-23 00:04:44.712431+00', '2026-12-23 00:04:44.112694+00', '2026-12-23 00:04:44.712431+00', '2126-11-29 00:04:44.112694+00', 0, NULL, NULL, false);
INSERT INTO from_go.attachments VALUES ('fd858004-6b1a-449a-977e-9c6e9b7c18dc', '36e9592f-7541-4882-9aae-f7640fe9b51a', 'ticket.pdf', 'application/pdf', 17, 'def37d2dbb11d3eed63322d1feffa2bf899d42e8a2c5ebb99a6af517b34ac638', 'attachments/2026/12/23/fd858004-6b1a-449a-977e-9c6e9b7c18dc', '8adc4fa90a10a4f47c78c3203587fcc02470af24fe7d6a1e81a8bf372f1dada6', 'CLEAN', '', '{"score": 0, "engine": "x"}', 1, '2026-12-23 00:04:44.308705+00', '2026-12-23 00:04:44.717887+00', '2026-12-23 00:04:44.308705+00', '2026-12-23 00:04:44.717887+00', '2126-11-29 00:04:44.308705+00', 0, NULL, NULL, false);
INSERT INTO from_go.attachments VALUES ('2539fedf-7188-4834-b151-afbb29e12e31', '51d9d1b5-4e47-4772-a7f3-a8b94ed744de', 'others.pdf', 'application/pdf', 17, '8b2856d7d7e3cd8b3126395dd1e37fadb455f437ba45fda9526528a1a0d2bc6e', 'attachments/2026/12/23/2539fedf-7188-4834-b151-afbb29e12e31', '28103a43167b20475cdd9ed562bdb04548d4deacfe21dc549eaf8851a272fb8d', 'CLEAN', '', NULL, 1, '2026-12-23 00:04:44.64881+00', '2026-12-23 00:04:44.718794+00', '2026-12-23 00:04:44.64881+00', '2026-12-23 00:04:44.718794+00', '2126-11-29 00:04:44.64881+00', 0, NULL, NULL, false);
INSERT INTO from_go.attachments VALUES ('e04fdc12-1e34-4eda-8c65-8be3e661ead2', 'e740757c-cfbc-4af6-8d44-67870b502b5f', 'malicious.pdf', 'application/pdf', 20, '795be622370ed9e23ab3863afd4a5e0455afd328dae74c6c3bfa1d5ff099a000', 'attachments/2026/12/23/e04fdc12-1e34-4eda-8c65-8be3e661ead2', '326798786765b329dbf9a9ae9d39cb99264c7376acf26d4c680f421cf1abee31', 'MALICIOUS', 'Test.Threat', '{"engine": "x"}', 1, '2026-12-23 00:04:44.351488+00', '2026-12-23 00:04:44.71966+00', '2026-12-23 00:04:44.351488+00', '2026-12-23 00:04:44.71966+00', '2126-11-29 00:04:44.351488+00', 0, NULL, NULL, false);
INSERT INTO from_go.attachments VALUES ('f05ea682-32d7-40f9-b4b5-b201a764af2b', 'a46def80-7974-4f55-a264-cb46dca6ed8d', 'error.pdf', 'application/pdf', 16, '7b1eb74a5a00fec69c7aea0e9088819f95cae5e104a529bd965374eee96404ee', 'attachments/2026/12/23/f05ea682-32d7-40f9-b4b5-b201a764af2b', 'dfdf1b1daf640f8b22170ef8698d4a95f59ca79cdf481c8ca3d43bee057d0908', 'ERROR', '', '{"error": "engine crashed"}', 1, '2026-12-23 00:04:44.414496+00', '2026-12-23 00:04:44.720739+00', '2026-12-23 00:04:44.414496+00', '2026-12-23 00:04:44.720739+00', '2126-11-29 00:04:44.414496+00', 0, NULL, NULL, false);
INSERT INTO from_go.attachments VALUES ('bc11096b-97a3-4ec7-85d7-1c4dc85a2fa0', '401803c4-2c62-4584-8ae5-9b3a481c3097', 'downloaded.pdf', 'application/pdf', 21, '681cd7847cd1f9329cfca716140c08cbda12bf4ef5989a09b788ee49e4ad1cf2', 'attachments/2026/12/23/bc11096b-97a3-4ec7-85d7-1c4dc85a2fa0', '4d14ca02d7aff8e3a7d39efc6945f62eb85ba173ba88dcce0825a698862846e1', 'CLEAN', '', '{"score": 0, "engine": "x"}', 1, '2026-12-23 00:04:44.240904+00', '2026-12-23 00:04:44.716702+00', '2026-12-23 00:04:44.240904+00', '2026-12-23 00:04:44.716702+00', '2126-11-29 00:04:44.240904+00', 1, '2026-12-23 00:04:45.249359+00', NULL, false);
INSERT INTO from_go.attachments VALUES ('1f5b4c22-01f6-406f-9a1e-03a4128444b6', '279efaf2-a6c1-4e22-8c63-0abe97f4b52d', 'expired.pdf', 'application/pdf', 18, '25a02d0821b14f112fd6e8e78ddf525a2af5ac5443620750f95392cf9c5aecbf', 'attachments/2026/12/23/1f5b4c22-01f6-406f-9a1e-03a4128444b6', '48436250fd6fe6f8dd77dedac1c2d81c4fd89822bffa2ade0909b899b4b1bdcd', 'PENDING', '', NULL, 1, '2026-12-23 00:04:49.196652+00', '2026-12-23 00:04:49.196652+00', '2026-12-23 00:04:49.196652+00', NULL, '2026-12-23 00:04:50.196652+00', 0, NULL, NULL, false);

INSERT INTO from_go.dlp_events VALUES ('be50f3a0-fe3e-4bc6-ad66-b8824e4d993d', 'x@corp.test', '{b@ext.test}', 'hold-swept', 'hold', 'high', '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', '9a2169b5-16d7-47d3-b116-0c772bfbf835', '2026-12-23 00:04:33.924801+00');
INSERT INTO from_go.dlp_events VALUES ('07deed1a-fcb4-4f77-bd74-96fe9a844e77', 'x@corp.test', '{b@ext.test}', 'hold-release', 'hold', 'high', '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', '9c6e2373-2917-4569-9453-e18736876a99', '2026-12-23 00:04:44.725007+00');
INSERT INTO from_go.dlp_events VALUES ('81a1ed37-244c-4c7b-bc8b-77aa8433b052', 'x@corp.test', '{b@ext.test}', 'hold-reject', 'hold', 'high', '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', '297fb02b-84d8-4b42-a415-b3e85a3102db', '2026-12-23 00:04:44.856927+00');
INSERT INTO from_go.dlp_events VALUES ('705e4f8a-2ea1-406f-9751-c3e2f65b871e', 'x@corp.test', '{b@ext.test}', 'hold-api', 'hold', 'high', '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', '2d0354f4-ed4a-4077-b443-3c4fe47b010f', '2026-12-23 00:04:44.980955+00');
INSERT INTO from_go.dlp_events VALUES ('bc76d787-d113-4ca3-ae41-e3f27635b692', 'x@corp.test', '{b@ext.test}', 'hold-kept', 'hold', 'high', '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', '5cae263b-d7dc-4bb2-869d-837a1211619f', '2026-12-23 00:04:45.111628+00');
INSERT INTO from_go.dlp_events VALUES ('10a7f36f-a973-4d6f-af59-614e04de3135', 'x@corp.test', '{b@ext.test}', 'hold-expired', 'hold', 'high', '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', '0b95b9f0-cecf-4401-80cc-2518b33f7235', '2026-12-23 00:04:49.251921+00');

INSERT INTO from_go.dlp_holds VALUES ('9a2169b5-16d7-47d3-b116-0c772bfbf835', 'fd4df6e2c9f533a032ddcae93f581d6237570a46a862a8c8545cc14691321b00', 'x@corp.test', '{b@ext.test}', 'hold-swept', 'holds/2026/12/23/9a2169b5-16d7-47d3-b116-0c772bfbf835.eml', 89, '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', 'EXPIRED', '2026-12-23 00:04:33.924815+00', '2026-12-23 00:04:34.924815+00', '2026-12-23 00:04:35.805218+00', 'system', '검토 기한 만료');
INSERT INTO from_go.dlp_holds VALUES ('9c6e2373-2917-4569-9453-e18736876a99', '8e1b79e14475d314030c6ae5a36683c0979193255f1f688da86c7009766bee4a', 'x@corp.test', '{b@ext.test}', 'hold-release', 'holds/2026/12/23/9c6e2373-2917-4569-9453-e18736876a99.eml', 93, '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', 'HELD', '2026-12-23 00:04:44.725021+00', '2126-11-29 00:04:44.725021+00', NULL, '', '');
INSERT INTO from_go.dlp_holds VALUES ('297fb02b-84d8-4b42-a415-b3e85a3102db', '1d4d85dc66ec3371ab2a3dc6bc546a9324946588e2b62f30da8512e1e91d19b2', 'x@corp.test', '{b@ext.test}', 'hold-reject', 'holds/2026/12/23/297fb02b-84d8-4b42-a415-b3e85a3102db.eml', 91, '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', 'HELD', '2026-12-23 00:04:44.856947+00', '2126-11-29 00:04:44.856947+00', NULL, '', '');
INSERT INTO from_go.dlp_holds VALUES ('2d0354f4-ed4a-4077-b443-3c4fe47b010f', 'f10a0b3ce7de2f54c315ea262d9f2915c0935a845d762fa81712a53febce98f2', 'x@corp.test', '{b@ext.test}', 'hold-api', 'holds/2026/12/23/2d0354f4-ed4a-4077-b443-3c4fe47b010f.eml', 85, '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', 'HELD', '2026-12-23 00:04:44.980998+00', '2126-11-29 00:04:44.980998+00', NULL, '', '');
INSERT INTO from_go.dlp_holds VALUES ('5cae263b-d7dc-4bb2-869d-837a1211619f', '158258677291dcbb1a5b155815ccb3300e419e1240d984fb39f39063995b8b5b', 'x@corp.test', '{b@ext.test}', 'hold-kept', 'holds/2026/12/23/5cae263b-d7dc-4bb2-869d-837a1211619f.eml', 87, '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', 'HELD', '2026-12-23 00:04:45.111646+00', '2126-11-29 00:04:45.111646+00', NULL, '', '');
INSERT INTO from_go.dlp_holds VALUES ('0b95b9f0-cecf-4401-80cc-2518b33f7235', '3d429c4fda1b4210debe7a23a714b3b1c083dcbd68616760ae97d81a8fb035b7', 'x@corp.test', '{b@ext.test}', 'hold-expired', 'holds/2026/12/23/0b95b9f0-cecf-4401-80cc-2518b33f7235.eml', 93, '{"findings": [{"name": "주민등록번호/외국인등록번호", "count": 1, "samples": ["900101-1******"], "category": "pii", "detector": "kr_rrn", "location": "본문", "severity": "high"}]}', 'HELD', '2026-12-23 00:04:49.251937+00', '2026-12-23 00:04:50.251937+00', NULL, '', '');

INSERT INTO from_go.download_events VALUES (1, 'bc11096b-97a3-4ec7-85d7-1c4dc85a2fa0', 'u@corp.test', '127.0.0.1', '', '2026-12-23 00:04:45.249359+00');

INSERT INTO from_go.mail_messages VALUES ('1833ef5b-7ae0-442b-92d7-68b690fe25a6', '', 'a@ext.test', '{u@corp.test}', '첨부 swept', '127.0.0.1:53054', '2026-12-23 00:04:33.841134+00', 1);
INSERT INTO from_go.mail_messages VALUES ('48483dc0-19ac-4fdf-8e43-e9e1c1bf93a0', '', 'a@ext.test', '{u@corp.test}', '첨부 late', '127.0.0.1:33274', '2026-12-23 00:04:38.932942+00', 1);
INSERT INTO from_go.mail_messages VALUES ('4dccbb6e-afeb-4570-861b-4a2de7cac741', '', 'a@ext.test', '{u@corp.test}', '첨부 clean', '127.0.0.1:33306', '2026-12-23 00:04:44.112694+00', 1);
INSERT INTO from_go.mail_messages VALUES ('401803c4-2c62-4584-8ae5-9b3a481c3097', '', 'a@ext.test', '{u@corp.test}', '첨부 downloaded', '127.0.0.1:33318', '2026-12-23 00:04:44.240904+00', 1);
INSERT INTO from_go.mail_messages VALUES ('36e9592f-7541-4882-9aae-f7640fe9b51a', '', 'a@ext.test', '{u@corp.test}', '첨부 ticket', '127.0.0.1:33330', '2026-12-23 00:04:44.308705+00', 1);
INSERT INTO from_go.mail_messages VALUES ('e740757c-cfbc-4af6-8d44-67870b502b5f', '', 'a@ext.test', '{u@corp.test}', '첨부 malicious', '127.0.0.1:33346', '2026-12-23 00:04:44.351488+00', 1);
INSERT INTO from_go.mail_messages VALUES ('a46def80-7974-4f55-a264-cb46dca6ed8d', '', 'a@ext.test', '{u@corp.test}', '첨부 error', '127.0.0.1:33362', '2026-12-23 00:04:44.414496+00', 1);
INSERT INTO from_go.mail_messages VALUES ('f0c0cd98-0593-49d0-ab60-19a231f4e456', '', 'a@ext.test', '{u@corp.test}', '첨부 pending', '127.0.0.1:33368', '2026-12-23 00:04:44.499602+00', 1);
INSERT INTO from_go.mail_messages VALUES ('b8e132ab-0715-45b7-a34a-44dfb1651ec7', '', 'a@ext.test', '{u@corp.test}', '첨부 queued-verdict', '127.0.0.1:33376', '2026-12-23 00:04:44.580831+00', 1);
INSERT INTO from_go.mail_messages VALUES ('51d9d1b5-4e47-4772-a7f3-a8b94ed744de', '', 'a@ext.test', '{v@corp.test}', '첨부 others', '127.0.0.1:33384', '2026-12-23 00:04:44.64881+00', 1);
INSERT INTO from_go.mail_messages VALUES ('279efaf2-a6c1-4e22-8c63-0abe97f4b52d', '', 'a@ext.test', '{u@corp.test}', '첨부 expired', '127.0.0.1:37010', '2026-12-23 00:04:49.196652+00', 1);

INSERT INTO from_go.schema_migrations VALUES ('migrations/001_init.sql', '2026-12-23 00:04:33.776572+00');
INSERT INTO from_go.schema_migrations VALUES ('migrations/002_download_events.sql', '2026-12-23 00:04:33.782396+00');
INSERT INTO from_go.schema_migrations VALUES ('migrations/003_dlp.sql', '2026-12-23 00:04:33.784029+00');
INSERT INTO from_go.schema_migrations VALUES ('migrations/004_admin_actions.sql', '2026-12-23 00:04:33.78849+00');
INSERT INTO from_go.schema_migrations VALUES ('migrations/005_analysis_timeout.sql', '2026-12-23 00:04:33.789626+00');
INSERT INTO from_go.schema_migrations VALUES ('migrations/006_hold_relay_recovery.sql', '2026-12-23 00:04:33.790516+00');

SELECT pg_catalog.setval('from_go.download_events_id_seq', 1, true);

ALTER TABLE ONLY from_go.admin_actions
    ADD CONSTRAINT admin_actions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY from_go.attachments
    ADD CONSTRAINT attachments_pkey PRIMARY KEY (id);

ALTER TABLE ONLY from_go.attachments
    ADD CONSTRAINT attachments_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY from_go.dlp_events
    ADD CONSTRAINT dlp_events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY from_go.dlp_holds
    ADD CONSTRAINT dlp_holds_pkey PRIMARY KEY (id);

ALTER TABLE ONLY from_go.dlp_holds
    ADD CONSTRAINT dlp_holds_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY from_go.download_events
    ADD CONSTRAINT download_events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY from_go.mail_messages
    ADD CONSTRAINT mail_messages_pkey PRIMARY KEY (id);

ALTER TABLE ONLY from_go.schema_migrations
    ADD CONSTRAINT schema_migrations_pkey PRIMARY KEY (name);

CREATE INDEX admin_actions_at_idx ON from_go.admin_actions USING btree (at DESC, id DESC);

CREATE INDEX attachments_expiry_idx ON from_go.attachments USING btree (expires_at) WHERE (status <> 'EXPIRED'::text);

CREATE INDEX attachments_message_idx ON from_go.attachments USING btree (message_id);

CREATE INDEX attachments_pending_idx ON from_go.attachments USING btree (queued_at) WHERE (status = 'PENDING'::text);

CREATE INDEX attachments_sha256_idx ON from_go.attachments USING btree (sha256, analyzed_at DESC);

CREATE INDEX dlp_events_at_idx ON from_go.dlp_events USING btree (at DESC);

CREATE INDEX dlp_events_sender_idx ON from_go.dlp_events USING btree (mail_from, at DESC);

CREATE INDEX dlp_holds_expiry_idx ON from_go.dlp_holds USING btree (expires_at) WHERE (status = 'HELD'::text);

CREATE INDEX dlp_holds_relaying_idx ON from_go.dlp_holds USING btree (decided_at) WHERE ((status = 'RELEASED'::text) AND (reason = ANY (ARRAY['relay pending'::text, 'relaying'::text])));

CREATE INDEX dlp_holds_status_idx ON from_go.dlp_holds USING btree (status, created_at DESC);

CREATE INDEX download_events_attachment_idx ON from_go.download_events USING btree (attachment_id, at DESC);

ALTER TABLE ONLY from_go.attachments
    ADD CONSTRAINT attachments_message_id_fkey FOREIGN KEY (message_id) REFERENCES from_go.mail_messages(id) ON DELETE CASCADE;

ALTER TABLE ONLY from_go.download_events
    ADD CONSTRAINT download_events_attachment_id_fkey FOREIGN KEY (attachment_id) REFERENCES from_go.attachments(id) ON DELETE CASCADE;

\unrestrict T8A0wQmMpmP8MTA37mkrWjp6M3zdNrOUYwdXqBmzR4gTaFLw7Dhj7A7wFxflIAR

