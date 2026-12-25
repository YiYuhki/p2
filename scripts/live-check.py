#!/usr/bin/env python3
"""Runs the gateway between a client and a mail server of its own, sends it
ordinary and hostile mail and looks at what comes out. Takes about a minute.

    scripts/live-check.py path/to/secmail

Prints a line for each check; exit status 1 if one fails. Everything is on
127.0.0.1, on free ports and in a temporary directory, without a database."""

import base64
import email
import email.policy
import http.client
import io
import json
import os
import random
import re
import resource
import signal
import smtplib
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from email.message import EmailMessage

RRN = "900101-1234568"  # (made up; the check digit is right)
failed = 0


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {detail}" if detail and not ok else ""), flush=True)


def free_port():
    """One below those the system gives to connections, which could take it."""
    while True:
        port = random.randrange(20000, 32000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                pass


class Sink(socketserver.StreamRequestHandler):
    """The next mail server: takes everything and keeps it."""

    got = []

    def handle(self):
        say = lambda s: self.wfile.write(s.encode() + b"\r\n")
        say("220 sink ESMTP")
        while line := self.rfile.readline():
            verb = line.split()[0].upper() if line.split() else b""
            if verb == b"EHLO":
                say("250-sink\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250 SIZE 100000000")
            elif verb == b"DATA":
                say("354 go")
                body = []
                while (l := self.rfile.readline()) not in (b".\r\n", b""):
                    body.append(l[1:] if l.startswith(b".") else l)
                Sink.got.append(b"".join(body))
                say("250 kept")
            elif verb == b"QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


def send(port, raw, sender="a@ext.example", rcpt=("bob@corp.example",), timeout=60):
    """The reply to the message: (code, text)."""
    if isinstance(raw, EmailMessage):
        raw = raw.as_bytes(policy=email.policy.SMTP)
    try:
        with smtplib.SMTP("127.0.0.1", port, timeout=timeout) as c:
            c.sendmail(sender, list(rcpt), raw)
            return 250, ""
    except smtplib.SMTPResponseException as e:
        return e.smtp_code, e.smtp_error.decode(errors="replace")
    except smtplib.SMTPRecipientsRefused as e:
        return next(iter(e.recipients.values()))[0], ""
    except (OSError, smtplib.SMTPException) as e:
        return 0, repr(e)


def received(marker, wait=10):
    """The message with this text, once it has arrived."""
    end = time.time() + wait
    while time.time() < end:
        for m in Sink.got:
            if marker.encode() in m:
                return m
        time.sleep(0.05)
    return None


def message(subject, text="hello\n", files=()):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "a@ext.example", "bob@corp.example", subject
    m.set_content(text)
    for name, data in files:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return m


def zipped(name, data):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return b.getvalue()


def rss_mb(pid):
    with open(f"/proc/{pid}/status") as f:
        return int(re.search(r"VmHWM:\s+(\d+)", f.read())[1]) // 1024


def get(port, path, headers={}, method="GET", body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    c.request(method, path, body=body, headers=headers)
    r = c.getresponse()
    return r.status, r.read(), dict(r.getheaders())


def inbound(p, gw):
    raw = b"From: a@ext.example\r\nTo: bob@corp.example\r\nSubject: plain-1\r\n\r\nline one\rcontinued\r\n..dots\r\n"
    code = send(p["in"], raw)[0]
    m = received("plain-1") or b""
    # (A bare CR is a line end for some servers: it becomes one for all.)
    want = raw.split(b"\r\n\r\n", 1)[1].replace(b"one\rcon", b"one\r\ncon")
    check("a plain message arrives as it was", code == 250 and m.endswith(b"\r\n\r\n" + want), m[-80:])

    secret = b"MZ quarantined " + os.urandom(32)
    code = send(p["in"], message("att-1", files=[("견적서.exe.pdf", secret)]))[0]
    m = received("att-1") or b""
    text = "".join(x.get_content() for x in email.message_from_bytes(m, policy=email.policy.default).walk()
                   if x.get_content_type() in ("text/plain", "text/html"))
    link = re.search(r"http://portal\.example(/d/[\w-]+)", text)
    check("an attachment becomes a link", code == 250 and link is not None)
    check("the attachment itself is not relayed", base64.b64encode(secret)[:20] not in m and secret not in m)
    check("its Korean name is kept", "견적서.exe.pdf" in text)
    if link:
        path = link[1]
        early = [get(p["portal"], path + "/file?t=x"), get(p["portal"], path + "/download", {}, "POST", "")]
        check("not downloadable before the verdict", not any(c == 200 or secret in b for c, b, _ in early), early)
        id_ = next((json.loads(l).get("attachment") for l in open(gw.log) if '"attachment"' in l), None)
        check("a made-up link is unknown", get(p["portal"], "/d/" + "A" * 43)[0] == 404)
        if id_:
            url = f"/internal/v1/attachments/{id_}/verdict"
            v = json.dumps({"attachment_id": id_, "status": "CLEAN"})
            js = {"Content-Type": "application/json"}
            check("a verdict needs the token", get(p["api"], url, js, "POST", v)[0] == 401)

    raw_name = "From: a@ext.example\r\nTo: bob@corp.example\r\nSubject: cp949-1\r\nContent-Type: application/x; name=\"견적서.bin\"\r\n" \
               "Content-Disposition: attachment; filename=\"견적서.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n"
    send(p["in"], raw_name.encode("cp949"))
    m = received("cp949-1") or b""
    text = "".join(x.get_content() for x in email.message_from_bytes(m, policy=email.policy.default).walk() if x.get_content_maintype() == "text")
    check("a name in raw CP949 is read", "견적서.bin" in text, text[:200])

    check("no open relay", send(p["in"], message("relay-1"), rcpt=["x@other.example"])[0] in (550, 554))


def outbound(p):
    def out(subject, **kw):
        return send(p["out"], message(subject, **kw), sender="kim@corp.example", rcpt=["x@ext.example"])[0]

    check("ordinary outgoing mail is relayed", out("out-ok") == 250 and received("out-ok") is not None)
    out("out-rrn", text=f"주민번호 {RRN}\n")
    out("out-zip", files=[("a.zip", zipped("a.csv", f"이름,주민번호\n홍길동,{RRN}\n"))])
    out("out-b64", files=[("a.txt", f"주민등록번호: {RRN}".encode("utf-16"))])
    out("out-marker")
    received("out-marker")
    for s in ("out-rrn", "out-zip", "out-b64"):
        check(f"{s}: a resident number is held", received(s, 0.3) is None)


def smuggling(p):
    for i, end in enumerate([b"\n.\n", b"\n.\r\n", b"\r\n.\n", b"\r.\r", b"\r\n.\r", b"\r.\r\n", b"\n\n.\r\n"]):
        with socket.create_connection(("127.0.0.1", p["in"]), 20) as s:
            f = s.makefile("rb")

            def reply():
                while (l := f.readline())[3:4] == b"-":
                    pass
                return l

            reply()
            for c in (b"EHLO x", b"MAIL FROM:<a@ext.example>", b"RCPT TO:<bob@corp.example>", b"DATA"):
                s.sendall(c + b"\r\n")
                reply()
            s.sendall(b"Subject: outer-%d\r\n\r\nx" % i + end + b"MAIL FROM:<evil@ext.example>\r\nRCPT TO:<bob@corp.example>\r\n"
                      b"DATA\r\nSubject: smuggled-%d\r\n\r\nx\r\n.\r\n" % i)
            reply()
    time.sleep(0.5)
    bad = [m for m in Sink.got if re.match(rb"(?s)(?:(?!\r\n\r\n).)*Subject: smuggled", m)]
    check("no smuggled message", not bad, bad[:1])
    with socket.create_connection(("127.0.0.1", p["in"]), 20) as s:
        s.sendall(b"EHLO x\r\nMAIL FROM:<a@ext.example>\r\nRCPT TO:<" + b"b" * 100000 + b"@corp.example>\r\n")
        got = b""
        while d := s.recv(65536):
            got += d
            if got.count(b"\r\n5") or b"\r\n4" in got:
                break
    check("an endless command line is refused", b"\r\n5" in got or b"\r\n4" in got, got[-100:])


def hostile(p, gw):
    """Must be answered in time, whatever the answer, in little memory."""
    head = b"From: a@ext.example\r\nSubject: hostile\r\n"
    nest = head + b"".join(b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i) for i in range(20000))
    cases = {
        "header lines": b"a:\n" * (10 << 20),
        "nested multiparts": nest,
        "many parts": head + b"Content-Type: multipart/mixed; boundary=b\r\n\r\n" + b"--b\r\n\r\nx\r\n" * 400000,
        "UTF-7": head + b"Content-Type: text/plain; charset=utf-7\r\n\r\n" + b"+AGE-" * (2 << 20),
        "encoded words": head + b"X: " + b"=?utf-8?q?a?= " * 60000 + b"\r\n\r\nx",
        "parameters": head + b"Content-Type: text/plain; " + b"a*0*=x; " * 100000 + b"\r\n\r\nx",
        "zip bomb": message("bomb", files=[("b.zip", zipped("b.txt", b"\0" * (300 << 20)))]).as_bytes(policy=email.policy.SMTP),
        "zip of zips": message("bombs", files=[("b.zip", zipped("c.zip", zipped("d.zip", zipped("e", b"1" * (100 << 20)))))]).as_bytes(policy=email.policy.SMTP),
    }
    for name, raw in cases.items():
        took = {}
        for port, frm, to in ((p["in"], "a@ext.example", "bob@corp.example"), (p["out"], "eve@corp.example", "x@ext.example")):
            t = time.time()
            code, why = send(port, raw, frm, [to], 60)
            took[port] = (code, round(time.time() - t, 1), why)
        ok = all(c != 0 and t < 25 for c, t, _ in took.values())
        check(f"{name}: answered in time", ok and gw.process.poll() is None, took)
    big = message("big", files=[("big.bin", os.urandom(20 << 20))]).as_bytes(policy=email.policy.SMTP)
    codes = [None] * 8

    def one(i):
        codes[i] = send(p["in"], big if i % 2 else cases["header lines"])[0]

    ts = [threading.Thread(target=one, args=(i,)) for i in range(8)]
    [t.start() for t in ts]
    t = time.time()
    code = send(p["in"], message("meanwhile"))[0]
    check("an ordinary message passes meanwhile", code == 250 and time.time() - t < 10, (code, time.time() - t))
    [t.join() for t in ts]
    check("large messages at once are answered", all(codes), codes)
    check("little memory", rss_mb(gw.process.pid) < 1200, f"{rss_mb(gw.process.pid)} MB")


def load(p):
    codes, n = [], 40
    raw = message("load", files=[("a.csv", b"a,b\n" * 5000)]).as_bytes(policy=email.policy.SMTP)

    def client(i):
        for k in range(n):
            codes.append(send(p["in"], raw.replace(b"load", b"load-%d-%d-" % (i, k), 1))[0])

    ts = [threading.Thread(target=client, args=(i,)) for i in range(8)]
    t = time.time()
    [x.start() for x in ts]
    [x.join() for x in ts]
    took = time.time() - t
    got = {m for g in Sink.got for m in re.findall(rb"Subject: (load-\d+-\d+-)", g)}
    check("every accepted message arrives", codes.count(250) == len(got) == 8 * n, (codes.count(250), len(got)))
    check("in good time", took < 20, f"{took:.1f} s")


class Gateway:
    def __init__(self, program, directory, ports, next_hop):
        config = os.path.join(directory, "config.yaml")
        with open(config, "w") as f:
            f.write(CONFIG.format(dir=directory, next=next_hop, **{k: v for k, v in ports.items()}))
        self.log = os.path.join(directory, "log")
        limit = lambda: resource.setrlimit(resource.RLIMIT_AS, (12 << 30, 12 << 30))
        self.process = subprocess.Popen([program, "-config", config], stdout=open(self.log, "w"),
                                        stderr=subprocess.STDOUT, preexec_fn=limit)
        for _ in range(200):
            if self.process.poll() is not None:
                break
            try:
                if get(ports["api"], "/readyz")[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        sys.exit("the gateway does not start:\n" + open(self.log).read()[-3000:])


# (YAML, for str.format.)
CONFIG = """
smtp:
  listen: "127.0.0.1:{in}"
  hostname: gw.corp.example
  accepted_domains: [corp.example]
  max_message_bytes: 52428800
upstream: {{addr: "{next}", starttls: false}}
dkim: {{verify_inbound: true}}
portal:
  listen: "127.0.0.1:{portal}"
  public_base_url: http://portal.example
  rate_limit_rps: 1000
  rate_limit_burst: 1000
internal_api:
  listen: "127.0.0.1:{api}"
  token: live-check-token-0123456789abcdef
  advertise_url: "http://127.0.0.1:{api}"
storage: {{type: fs, fs: {{dir: "{dir}/objects"}}}}
database: {{type: memory}}
queue: {{type: memory}}
outbound:
  enabled: true
  listen: "127.0.0.1:{out}"
  allowed_clients: ["127.0.0.1/32"]
  next_hop: {{addr: "{next}", starttls: false}}
dlp:
  admins: [sec@corp.example]
  notify_from: dlp@corp.example
  actions: {{high: hold, medium: notify, low: allow, uninspectable: notify}}
"""


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sink = Server(("127.0.0.1", 0), Sink)
    threading.Thread(target=sink.serve_forever, daemon=True).start()
    ports = {k: free_port() for k in ("in", "out", "portal", "api")}
    with tempfile.TemporaryDirectory() as d:
        gw = Gateway(sys.argv[1], d, ports, f"127.0.0.1:{sink.server_address[1]}")
        try:
            inbound(ports, gw)
            outbound(ports)
            smuggling(ports)
            load(ports)
            hostile(ports, gw)
            gw.process.send_signal(signal.SIGTERM)
            check("it stops when told to", gw.process.wait(30) == 0)
            text = open(gw.log).read()
            check("no panic in the log", "panicked" not in text)
            check("no resident number in the log", RRN not in text)
        finally:
            if gw.process.poll() is None:
                gw.process.kill()
    print(f"{failed} failure(s)")
    sys.exit(failed > 0)


if __name__ == "__main__":
    main()
