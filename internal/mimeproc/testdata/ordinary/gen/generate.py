#!/usr/bin/env python3
"""Generates the corpus of ordinary mail in the directory above.

generate.py <dir with jakarta.mail-1.6.7.jar, jakarta.activation-1.2.2.jar,
             PHPMailer-6.9.3/ and nm/package (nodemailer 6.9.16)>

Needs java, node, php, gpg and openssl. The Python, JavaMail, PHPMailer and
nodemailer messages are made by those libraries and the signatures by gpg and
openssl; the others are written here in the form the named client sends.

expect.json says, for each message, what the gateway does with it:
  attachments  the names extracted (with none, the message is relayed byte
               for byte)
  body         text that is still in the message
  inline       Content-IDs of the images that are still in it, unchanged
  signed       the message is a valid multipart/signed: byte for byte with
               signed_policy passthrough; otherwise the signature is removed
               when, and only when, something is extracted
"""
import base64
import email.message
import email.policy
import email.utils
import json
import os
import subprocess
import sys
import tempfile
from email.header import Header
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(HERE)
LIBS = os.path.abspath(sys.argv[1])
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEUlEQVR4nGP4z8AARGDiPwMAHfAD/aAzCYkAAAAASUVORK5CYII=")
GIF = base64.b64decode("R0lGODlhAgACAIAAAAAAAP///ywAAAAAAgACAAACAoRRADs=")
DATE = "Mon, 21 Dec 2026 10:00:00 +0900"
BODY = "안녕하세요 본문"
NAMES = {
    "ascii": "logo.png",
    "ascii-long": "company-logo-final-version-2024-for-email-signature-use-only-do-not-edit-the-original-file.png",
    "korean": "로고.png",
    "korean-long": "회사로고_최종_2024년_서명용_이미지.png",
    "korean-longest": "주식회사 한국전자상거래 " * 5 + "서명용 이미지 (최종).png",
}
REPORT = "2024년 4분기 영업실적 보고서 (최종본) 검토용.pdf"

expect = {}


def save(name, raw, attachments=(), body=(BODY,), inline=("logo1",), signed=False):
    if isinstance(raw, str):
        raw = raw.encode()
    raw = raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    with open(f"{OUT}/{name}.mime", "wb") as f:
        f.write(raw)
    expect[name] = {"attachments": list(attachments), "body": list(body), "inline": list(inline), "signed": signed}


def b64(b, width=76):
    if isinstance(b, str):
        b = b.encode()
    s = base64.b64encode(b).decode()
    return "\n".join(s[i:i + width] for i in range(0, len(s), width))


def head(mid, extra=""):
    return (f"From: Alice <alice@example.org>\nTo: bob@example.com\nSubject: =?UTF-8?B?{b64('안녕하세요')}?=\n"
            f"Date: {DATE}\nMessage-ID: <{mid}@example.org>\nMIME-Version: 1.0\n{extra}")


# --- forms of a file name parameter ---

def split(s, n):
    return [s[i:i + n] for i in range(0, len(s), n)]


def words(name, cs="utf-8", enc="B", n=12, sep="\n "):
    """RFC 2047 encoded words, folded."""
    def one(c):
        b = c.encode(cs)
        if enc == "B":
            return f"=?{cs}?B?{base64.b64encode(b).decode()}?="
        return f"=?{cs}?Q?" + "".join(chr(x) if chr(x).isascii() and chr(x).isalnum() else f"={x:02X}" for x in b) + "?="
    return sep.join(one(c) for c in split(name, n))


def param(key, name, form):
    q = lambda s: quote(s, safe="")
    if form == "plain":
        return f'{key}="{name}"'
    if form == "token":
        return f"{key}={name}"
    if form == "words":
        return f'{key}="{words(name)}"'
    if form == "word":  # one, however long
        return f'{key}="{words(name, n=1000)}"'
    if form == "word-unquoted":
        return f"{key}={words(name, n=1000)}"
    if form == "words-q":
        return f'{key}="{words(name, enc="Q")}"'
    if form == "words-euckr":
        return f'{key}="{words(name, cs="euc-kr")}"'
    if form == "ext":
        return f"{key}*=UTF-8''{q(name)}"
    if form == "ext-euckr":
        return f"{key}*=euc-kr''{quote(name.encode('euc-kr'), safe='')}"
    if form == "sections":  # RFC 2231 continuations, percent-encoded
        # Thunderbird cuts by length, also inside a character.
        return ";\n ".join(f"{key}*{i}*={'' if i else 'UTF-8' + chr(39) * 2}{s}" for i, s in enumerate(cut(q(name), 55)))
    if form == "sections-plain":
        return ";\n ".join(f'{key}*{i}="{s}"' for i, s in enumerate(split(name, 60)))
    if form == "sections-mixed":  # the ASCII end is not encoded
        s = [f"{key}*{i}*={'' if i else 'UTF-8' + chr(39) * 2}{s}" for i, s in enumerate(cut(q(name[:-4]), 55))]
        return ";\n ".join(s + [f'{key}*{len(s)}="{name[-4:]}"'])
    raise ValueError(form)


def cut(s, n):
    """Pieces of about n characters that do not end inside a %XX."""
    out = []
    while s:
        k = n
        while k < len(s) and "%" in s[k - 2:k]:
            k -= 1
        out.append(s[:k])
        s = s[k:]
    return out


def logo(ct_name, cd_name, extra="", ctype="image/png", data=PNG, cid="logo1", disp="inline"):
    ct = f"Content-Type: {ctype}" + (f";\n {ct_name}" if ct_name else "")
    cd = f"\nContent-Disposition: {disp}" + (f";\n {cd_name}" if cd_name else "") if disp else ""
    return f"{ct}\nContent-Transfer-Encoding: base64\nContent-ID: <{cid}>{cd}{extra}\n\n{b64(data)}\n"


def multi(sub, bd, parts, params="", pre="", post=""):
    return (f'Content-Type: multipart/{sub};{params} boundary="{bd}"\n\n{pre}'
            + "".join(f"--{bd}\n{p}\n" for p in parts) + f"--{bd}--\n{post}")


HTML = f'<html><body><p>{BODY}</p><img src="cid:logo1"></body></html>'
TEXT8 = f'Content-Type: text/plain; charset="UTF-8"\nContent-Transfer-Encoding: base64\n\n{b64(BODY + chr(10))}\n'
HTML8 = f'Content-Type: text/html; charset="UTF-8"\nContent-Transfer-Encoding: base64\n\n{b64(HTML)}\n'


def pdf(ct_name, cd_name):
    return (f"Content-Type: application/pdf;\n {ct_name}\nContent-Transfer-Encoding: base64\n"
            f"Content-Disposition: attachment;\n {cd_name}\n\n{b64('%PDF-1.4 report')}\n")


# --- clients ---

def outlook(mid, *parts, pre="This is a multipart message in MIME format.\n\n"):
    alt = multi("alternative", "----=_NextPart_001_0013_01DB5349.1A2B3C40", [TEXT8, HTML8], "\n\t")
    rel = multi("related", "----=_NextPart_000_0012_01DB5349.1A2B3C40", [alt, *parts], '\n\ttype="multipart/alternative";\n\t', pre)
    return head(mid, "X-Mailer: Microsoft Outlook 16.0\nThread-Index: AdtTxyz=\nContent-Language: ko\n") + rel


def outlook_mails():
    for key, form in [("ascii", "plain"), ("korean", "word"), ("korean-long", "words"), ("korean-long", "words-euckr")]:
        n = NAMES[key]
        save(f"outlook-{key}-{form}", outlook("o1", logo(param("name", n, form), param("filename", n, form))))
    # Exchange also writes the size and dates, and Content-Description.
    n = NAMES["korean-long"]
    ex = (";\n size=88; creation-date=\"Mon, 21 Dec 2026 01:00:00 GMT\";\n modification-date=\"Mon, 21 Dec 2026 01:00:00 GMT\"")
    p = logo(param("name", n, "words"), param("filename", n, "words") + ex, "\nContent-Description: " + words(n))
    save("exchange-korean-dates", outlook("o2", p, pre=""))
    rel = outlook("o3", logo('name="image001.png"', 'filename="image001.png"'), pre="").split("Content-Language: ko\n")[1]
    save("outlook-attachment", head("o3", "Content-Language: ko\n") + multi("mixed", "----=_NextPart_9",
         [rel, pdf(param("name", REPORT, "words"), param("filename", REPORT, "words"))], "\n\t",
         "This is a multipart message in MIME format.\n\n"), [REPORT])


def gmail_mails():
    alt = multi("alternative", "000000000000c1a2b2", [TEXT8, HTML8])
    for key, form in [("ascii", "plain"), ("ascii-long", "plain"), ("korean", "word"), ("korean-long", "word"),
                      ("korean-longest", "word")]:
        n = NAMES[key]
        img = logo(param("name", n, form), param("filename", n, form), "\nX-Attachment-Id: logo1")
        save(f"gmail-{key}", head("g1") + multi("related", "000000000000c1a2b3", [alt, img]))
    img = logo("", "", "\nX-Attachment-Id: logo1")
    save("gmail-attachment", head("g2") + multi("mixed", "000000000000c1a2b4", [
        multi("related", "000000000000c1a2b3", [alt, img]),
        pdf(param("name", REPORT, "word"), param("filename", REPORT, "word"))]), [REPORT])


def apple_mails():
    import unicodedata
    for key, form, cd in [("ascii", "token", "token"), ("korean", "words", "ext"), ("korean-long", "words", "sections")]:
        n = unicodedata.normalize("NFD", NAMES[key])
        img = logo("x-unix-mode=0644;\n " + param("name", n, form), param("filename", n, cd))
        rel = multi("related", "Apple-Mail=_2B", [HTML8, img], '\n\ttype="text/html";\n\t', "\n")
        save(f"apple-{key}", head("a1", "X-Mailer: Apple Mail (2.3774.100.2)\n")
             + multi("alternative", "Apple-Mail=_1A", [TEXT8, rel], "\n\t", "\n\n"))


def thunderbird(img, name=None, *more, **kw):
    rel = multi("related", "------------rel0aB", [HTML8, img])
    alt = multi("alternative", "------------alt0aB", [TEXT8, rel], pre="This is a multi-part message in MIME format.\n")
    if more:
        alt = multi("mixed", "------------mix0aB", [alt, *more], pre="This is a multi-part message in MIME format.\n")
    save(name, head("t1", "User-Agent: Mozilla Thunderbird\nContent-Language: ko\n") + alt, **kw)


def thunderbird_mails():
    for key, form, cd in [("ascii", "plain", "plain"), ("ascii-long", "plain", "sections-plain"), ("korean", "word", "ext"),
                          ("korean-long", "words", "sections"), ("korean-longest", "words", "sections")]:
        n = NAMES[key]
        thunderbird(logo(param("name", n, form), param("filename", n, cd)), f"thunderbird-{key}")
    n = NAMES["korean-long"]
    thunderbird(logo(param("name", n, "sections"), param("filename", n, "sections-mixed")), "thunderbird-sections-both")
    thunderbird(logo("", param("filename", n, "sections")), "thunderbird-no-type-name")
    thunderbird(logo('name="logo.gif"', 'filename="logo.gif"', ctype="image/gif", data=GIF), "thunderbird-attachment",
                pdf(param("name", REPORT, "words"), param("filename", REPORT, "sections")), attachments=[REPORT])


def webmail_mails():
    """Naver, Hanmail (Daum) and older Korean webmail / groupware."""
    for who, form, ua in [("naver", "word", "X-Originating-IP: 203.0.113.9\nX-Naver-CIP: x\n"),
                          ("hanmail", "words", "X-Mailer: Daum Web Mailer 1.1\nX-HM-UT: x\n"),
                          ("groupware", "words-euckr", "X-Mailer: ezEKP\n"), ("groupware-q", "words-q", "")]:
        for key in ["korean", "korean-long"]:
            n = NAMES[key]
            img = logo(param("name", n, form), param("filename", n, form))
            alt = multi("alternative", "----=_Part_2_1", [TEXT8, HTML8], "\n\t")
            save(f"{who}-{key}", head("n1", ua) + multi("related", "----=_Part_1_1", [alt, img], "\n\t"))
        # A big attachment goes with a name in the same form.
        save(f"{who}-attachment", head("n2", ua) + multi("mixed", "----=_Part_0_1", [HTML8.replace("logo1", "x"),
             pdf(param("name", REPORT, form), param("filename", REPORT, form))], "\n\t"), [REPORT], inline=[])
    # The names as raw bytes, and extended values in EUC-KR.
    n = NAMES["korean-long"]
    m = head("n3") + multi("related", "----=_Part_1_1", [HTML8, logo(param("name", n, "plain"), param("filename", n, "plain"))])
    save("raw-utf8-name", m)
    save("raw-euckr-name", m.replace("name=\"" + n, "name=\"" + "@@").encode().replace(b"@@", n.encode("euc-kr")))
    save("ext-euckr-name", head("n4") + multi("related", "----=_Part_1_1", [
        HTML8, logo(param("name", n, "words-euckr"), param("filename", n, "ext-euckr"))]))
    euc = base64.encodebytes(HTML.encode("euc-kr")).decode()
    save("euckr-body", head("n5") + multi("related", "----=_Part_1_1", [
        f"Content-Type: text/html; charset=ks_c_5601-1987\nContent-Transfer-Encoding: base64\n\n{euc}", logo("", "")]))


# --- libraries ---

def python_mails():
    for key, n in NAMES.items():
        m = email.message.EmailMessage()
        m["From"], m["To"], m["Subject"], m["Date"] = "alice@example.org", "bob@example.com", "파이썬 메일", DATE
        m["Message-ID"] = "<py1@example.org>"
        m.set_content(BODY + "\n")
        m.add_alternative(HTML, subtype="html")
        m.get_payload()[1].add_related(PNG, "image", "png", cid="<logo1>", filename=n, disposition="inline")
        save(f"python-smtp-{key}", m.as_bytes(policy=email.policy.SMTP))
    m.add_attachment(b"%PDF-1.4 report", "application", "pdf", filename=REPORT)
    save("python-smtp-attachment", m.as_bytes(policy=email.policy.SMTP), [REPORT])
    # The older API: RFC 2231 (not folded) and encoded words.
    for form in ["rfc2231", "words"]:
        for key in ["korean", "korean-long"]:
            m = MIMEMultipart("related")
            m["From"], m["To"], m["Date"] = "alice@example.org", "bob@example.com", DATE
            m["Subject"] = Header("파이썬 메일", "utf-8")
            m.attach(MIMEText(HTML, "html", "utf-8"))
            img = MIMEImage(PNG)
            img.add_header("Content-ID", "<logo1>")
            n = NAMES[key]
            img.add_header("Content-Disposition", "inline",
                           filename=("utf-8", "", n) if form == "rfc2231" else Header(n, "utf-8").encode())
            m.attach(img)
            save(f"python-mime-{form}-{key}", m.as_bytes())


def run(*cmd, **kw):
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, **kw).stdout


def library_mails(tmp):
    logo_file = f"{tmp}/logo.png"
    open(logo_file, "wb").write(PNG)
    cp = f"{LIBS}/jakarta.mail-1.6.7.jar:{LIBS}/jakarta.activation-1.2.2.jar"
    env = dict(os.environ, NODE_PATH=f"{LIBS}/nm")

    def read():
        return open(f"{tmp}/out", "rb").read()
    for key in ["ascii-long", "korean", "korean-long", "korean-longest"]:
        n = NAMES[key]
        for form in ["words", "rfc2231"]:
            w = str(form == "words").lower()
            r = str(form != "words").lower()
            run("java", f"-Dmail.mime.encodefilename={w}", f"-Dmail.mime.encodeparameters={r}", "-cp", cp,
                f"{HERE}/JavaMail.java", f"{tmp}/out", logo_file, base64.b64encode(n.encode()).decode())
            save(f"javamail-{form}-{key}", read())
        run("node", f"{HERE}/nodemailer.js", f"{LIBS}/nm/package", f"{tmp}/out", logo_file, n, "")
        save(f"nodemailer-{key}", read())
        run("php", f"{HERE}/phpmailer.php", f"{LIBS}/PHPMailer-6.9.3", f"{tmp}/out", logo_file, n, "")
        save(f"phpmailer-{key}", read())
    run("node", f"{HERE}/nodemailer.js", f"{LIBS}/nm/package", f"{tmp}/out", logo_file, n, REPORT)
    save("nodemailer-attachment", read(), [REPORT])
    run("php", f"{HERE}/phpmailer.php", f"{LIBS}/PHPMailer-6.9.3", f"{tmp}/out", logo_file, n, REPORT)
    save("phpmailer-attachment", read(), [REPORT])


# --- signed ---

def signed_mails(tmp):
    env = dict(os.environ, GNUPGHOME=f"{tmp}/gpg")
    os.mkdir(f"{tmp}/gpg", 0o700)
    run("gpg", "--batch", "--quiet", "--passphrase", "", "--quick-gen-key", "Alice <alice@example.org>", "ed25519", "sign", "never", env=env)

    def pgp(content, name, desc, wrap="", outer=""):
        content = content.replace("\n", "\r\n").encode()
        sig = run("gpg", "--batch", "--quiet", "--armor", "--detach-sign", "--digest-algo", "SHA256", input=content, env=env).decode()
        ct = f'; name="{name}"' if name else ""
        cd = f'\nContent-Disposition: attachment; filename="{name}"' if name else ""
        part = f"Content-Type: application/pgp-signature{ct}\nContent-Description: {desc}{cd}\n\n{sig}"
        return (head("s1", outer) + 'Content-Type: multipart/signed; micalg=pgp-sha256;\n protocol="application/pgp-signature";\n'
                ' boundary="------------sig0aB"\n\n' + wrap + "--------------sig0aB\n" + content.decode().replace("\r\n", "\n")
                + "\n--------------sig0aB\n" + part + "\n--------------sig0aB--\n")

    n = NAMES["korean-long"]
    img = logo(param("name", n, "words"), param("filename", n, "sections"))
    plain = TEXT8.rstrip("\n") + "\n"
    rel = multi("related", "------------rel0aB", [HTML8, img])
    tb = 'Content-Type: multipart/mixed; boundary="------------prot0aB";\n protected-headers="v1"\nFrom: Alice <alice@example.org>\nTo: bob@example.com\n\n'
    prot = lambda *parts: tb + "".join(f"--------------prot0aB\n{p}\n" for p in parts) + "--------------prot0aB--\n"
    wrap = "This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\n"
    d = "OpenPGP digital signature"
    ua = "User-Agent: Mozilla Thunderbird\n"
    save("pgp-thunderbird", pgp(prot(plain), "OpenPGP_signature.asc", d, wrap, ua), inline=[], signed=True)
    save("pgp-thunderbird-logo", pgp(prot(rel), "OpenPGP_signature.asc", d, wrap, ua), signed=True)
    save("pgp-thunderbird-78", pgp(prot(plain), "OpenPGP_signature", d, wrap, ua), inline=[], signed=True)
    save("pgp-enigmail", pgp(plain, "signature.asc", d, wrap), inline=[], signed=True)
    save("pgp-gpgol", pgp(plain, "openpgp-digital-signature.asc", d), inline=[], signed=True)
    save("pgp-mutt", pgp(plain, "signature.asc", "Digital signature"), inline=[], signed=True)
    save("pgp-kmail", pgp(plain, "signature.asc", "This is a digitally signed message part."), inline=[], signed=True)
    save("pgp-nameless", pgp(plain, "", "OpenPGP signature"), inline=[], signed=True)
    key = ('Content-Type: application/pgp-keys; name="OpenPGP_0x1234.asc"\nContent-Disposition: attachment;\n'
           ' filename="OpenPGP_0x1234.asc"\nContent-Description: OpenPGP public key\nContent-Transfer-Encoding: quoted-printable\n\n'
           + run("gpg", "--armor", "--export", env=env).decode().replace("=", "=3D"))
    save("pgp-thunderbird-key", pgp(prot(multi("mixed", "------------in0aB", [plain, key])), "OpenPGP_signature.asc", d, wrap, ua),
         ["OpenPGP_0x1234.asc"], inline=[], signed=True)

    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=Alice/emailAddress=alice@example.org",
        "-days", "3650", "-keyout", f"{tmp}/k.pem", "-out", f"{tmp}/c.pem", stderr=subprocess.DEVNULL)
    for name, content, kw in [("smime-plain", plain, {"inline": []}), ("smime-logo", rel, {}),
                              ("smime-attachment", multi("mixed", "mix0", [rel, pdf(param("name", REPORT, "words"), param("filename", REPORT, "sections"))]),
                               {"attachments": [REPORT]})]:
        m = run("openssl", "smime", "-sign", "-signer", f"{tmp}/c.pem", "-inkey", f"{tmp}/k.pem", input=content.encode()).decode()
        save(name, head("s2").replace("MIME-Version: 1.0\n", "") + m, signed=True, **kw)
    # A mailing list keeps the signature and adds its footer around it.
    m = pgp(plain, "OpenPGP_signature.asc", d)
    inner = m[m.index("Content-Type: multipart/signed"):]
    save("mailman-pgp", mailman(inner), inline=[])


# --- lists, reports, invitations ---

FOOTER = ('Content-Type: text/plain; charset="us-ascii"\nMIME-Version: 1.0\nContent-Transfer-Encoding: 7bit\n'
          "Content-Disposition: inline\n\n_______________________________________________\nUsers mailing list\n"
          "Users@lists.example.org\nhttps://lists.example.org/mailman/listinfo/users\n")


def mailman(inner):
    return (head("l1", "Precedence: list\nX-Mailman-Version: 2.1.39\nList-Id: <users.lists.example.org>\n")
            + multi("mixed", "===============1234567890==", [inner, FOOTER]))


def list_mails():
    n = NAMES["korean-long"]
    rel = multi("related", "000000000000c1a2b3", [HTML8, logo(param("name", n, "words"), param("filename", n, "sections"))])
    save("mailman-footer", mailman(rel))
    save("mailman-plain", mailman(TEXT8), inline=[])


def reports():
    status = ("Reporting-MTA: dns; mail.example.org\nArrival-Date: " + DATE + "\n\nFinal-Recipient: rfc822; nobody@example.net\n"
              "Action: failed\nStatus: 5.1.1\nDiagnostic-Code: smtp; 550 5.1.1 User unknown\n")
    orig = "From: Alice <alice@example.org>\nTo: nobody@example.net\nSubject: hi\nMessage-ID: <x@example.org>\n"
    text = "Content-Description: Notification\nContent-Type: text/plain; charset=us-ascii\n\nI'm sorry to have to inform you.\n"
    ds = "Content-Description: Delivery report\nContent-Type: message/delivery-status\n\n" + status
    kw = {"body": ["I'm sorry to have to inform you."], "inline": []}
    h = head("d1", "Auto-Submitted: auto-replied\n")
    rep = "\n\treport-type=delivery-status;\n\t"
    save("dsn-postfix-headers", h + multi("report", "4XyZ.1734742800/mail.example.org",
         [text, ds, "Content-Description: Undelivered Message Headers\nContent-Type: text/rfc822-headers\n\n" + orig], rep,
         "This is a MIME-encapsulated message.\n\n"), **kw)
    save("dsn-postfix-full", h + multi("report", "4XyZ.1734742800/mail.example.org",
         [text, ds, "Content-Description: Undelivered Message\nContent-Type: message/rfc822\n\n" + orig + "\nhello\n"], rep,
         "This is a MIME-encapsulated message.\n\n"), ["forwarded-message.eml"], **kw)
    save("mdn", head("d2") + multi("report", "mdn1", [text, "Content-Type: message/disposition-notification\n\n"
         "Final-Recipient: rfc822;bob@example.com\nDisposition: manual-action/MDN-sent-manually; displayed\n"],
         " report-type=disposition-notification;"), **kw)


def invitations():
    ics = ("BEGIN:VCALENDAR\nPRODID:-//Example//EN\nVERSION:2.0\nMETHOD:REQUEST\nBEGIN:VEVENT\nUID:1@example.org\n"
           "DTSTART:20261222T010000Z\nDTEND:20261222T020000Z\nSUMMARY:주간 회의\nEND:VEVENT\nEND:VCALENDAR\n")
    cal = f'Content-Type: text/calendar; charset="UTF-8"; method=REQUEST\nContent-Transfer-Encoding: base64\n\n{b64(ics)}\n'
    alt = multi("alternative", "000000000000c1a2b2", [TEXT8, HTML8, cal])
    save("invite-outlook", head("i1", "X-MS-Has-Attach:\n") + alt, inline=[])
    app = (f'Content-Type: application/ics; name="invite.ics"\nContent-Disposition: attachment; filename="invite.ics"\n'
           f"Content-Transfer-Encoding: base64\n\n{b64(ics)}\n")
    save("invite-google", head("i2") + multi("mixed", "000000000000c1a2b5", [alt, app]), ["invite.ics"], inline=[])


def parameters():
    """Parameters that name no file, and harmless repeats."""
    for name, ct in {
        "param-x-name": "text/plain; charset=utf-8; x-name=foo",
        "param-other-names": 'text/plain; charset="utf-8"; x-filename="a.dat"; hostname=pc1.example.org; list_name=users',
        "param-charset-twice": "text/plain; charset=utf-8; charset=utf-8",
        "param-charset-twice-quoted": 'text/plain; charset=utf-8; format=flowed; Charset="utf-8"',
        "param-flowed": "text/plain; charset=UTF-8; format=flowed; delsp=yes",
        "param-trailing-semicolon": "text/plain; charset=utf-8;",
    }.items():
        save(name, head("p1", "Content-Transfer-Encoding: 8bit\n") + f"Content-Type: {ct}\n\n{BODY}\n", inline=[])
    save("param-name-twice", head("p2") + multi("related", "b1", [
        HTML8, logo('name="logo.png"; name="logo.png"', 'filename="logo.png"')]))


def newsletters():
    """Sloppy bulk mail: no close delimiter, unquoted type=, repeated fields."""
    alt = multi("alternative", "alt_1", [TEXT8, HTML8.replace("logo1", "x")])
    open_alt = alt.replace("--alt_1--\n", "")
    save("unclosed-alternative", head("u1") + open_alt, inline=[])
    save("unclosed-inner", head("u2") + multi("mixed", "mix_1", [open_alt]), inline=[])
    save("unclosed-both", head("u3") + multi("mixed", "mix_1", [open_alt]).replace("--mix_1--\n", ""), inline=[])
    rel = multi("related", "rel_1", [HTML8, logo('name="logo.png"', 'filename="logo.png"')], " type=text/html;", "",
                "\n-- \nUnsubscribe: https://news.example.org/?name=u\n")
    save("related-type-unquoted", head("u4") + rel)
    save("unclosed-attachment", head("u5") + multi("mixed", "mix_1", [
        rel.replace("--rel_1--\n", "").split("\n-- \n")[0] + "\n", pdf('name="a.pdf"', 'filename="a.pdf"')]).replace("--mix_1--\n", ""), ["a.pdf"])
    # </body> after letters whose lower case has another length.
    html = f"<html><body><p>{BODY}</p><p>{'Ω' * 20} 10 Å</p></body></html>".replace("Ω", "\u2126").replace("Å", "\u212b")
    part = ("Content-Type: text/html; charset=ks_c_5601-1987\nContent-Transfer-Encoding: base64\n\n"
            + base64.encodebytes(html.encode("cp949")).decode())
    save("cp949-ohm-attachment", head("u6") + multi("mixed", "mix_1", [part, pdf('name="a.pdf"', 'filename="a.pdf"')]), ["a.pdf"],
         [BODY, "\u2126" * 20 + " 10 \u212b</p>"], [])
    save("type-comma", head("u7", "Content-Transfer-Encoding: 8bit\n") + f"Content-Type: text/html, charset=utf-8\n\n{HTML}\n", inline=[])
    save("repeated-fields-case", head("u8", "Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: 8bit\n"
         "Content-Transfer-Encoding: 8BIT\n") + f"Content-Type: text/html; charset=UTF-8\n\n{HTML}\n", inline=[])


with tempfile.TemporaryDirectory() as tmp:
    newsletters()
    outlook_mails()
    gmail_mails()
    apple_mails()
    thunderbird_mails()
    webmail_mails()
    python_mails()
    library_mails(tmp)
    signed_mails(tmp)
    list_mails()
    reports()
    invitations()
    parameters()
with open(f"{OUT}/expect.json", "w") as f:
    json.dump(expect, f, ensure_ascii=False, indent=1, sort_keys=True)
    f.write("\n")
print(len(expect), "messages")
