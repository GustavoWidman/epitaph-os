"""What the tests of the mail servers share. nixos/mail.nix says who is who."""

import email
import email.message
import email.policy
import email.utils
import imaplib
import smtplib
import socket
import ssl
import subprocess
import sys
import time

KEYS = "/var/lib/mail-keys"
ONE, TWO = "192.0.2.1", "192.0.2.2"
THIRD, FORGER = "198.51.100.7", "198.51.100.66"


def explain(kind, error, trace):
    """What each service said last goes before why the test failed."""
    # Postfix, which says why mail waits, is nearest to the end: the summary of
    # a run has the last twenty lines of a test.
    for unit in ["rspamd", "dovecot", "postfix-two", "postfix"]:
        print(f"The last lines of {unit}:", flush=True)
        subprocess.run(["journalctl", "--no-pager", "-n", "20", "-o", "cat", "-u", unit])
    sys.__excepthook__(kind, error, trace)


sys.excepthook = explain


def tls():
    return ssl.create_default_context(cafile=f"{KEYS}/ca.pem")


def until(what, check, limit=30):
    """The first true answer of `check`, which has `limit` seconds for it."""
    end = time.monotonic() + limit
    while True:
        answer = check()
        if answer:
            return answer
        assert time.monotonic() < end, f"{what}: not after {limit} seconds"
        time.sleep(0.05)


def listens(host, port):
    try:
        socket.create_connection((host, port), timeout=1).close()
        return True
    except OSError:
        return False


def resolves(name):
    try:
        socket.gethostbyname(name)
        return True
    except OSError:
        return False


def ready():
    """The services that say nothing when they are up have to take connections."""
    for host, port in [("127.0.0.1", 53), ("127.0.0.1", 11332), ("127.0.0.1", 11334), (ONE, 25), (TWO, 25), ("127.0.0.1", 993)]:
        until(f"{host}:{port}", lambda: listens(host, port))
    # AdGuard Home reads a list that is new to it five seconds after it started.
    # Postfix puts mail aside for minutes if it cannot find the other server.
    until("the names", lambda: resolves("mx.two.test"))


def message(sender, to, subject, body="Hello.\n", **headers):
    text = email.message.EmailMessage()
    text["From"], text["To"], text["Subject"] = sender, to, subject
    text["Date"] = email.utils.formatdate()
    text["Message-ID"] = email.utils.make_msgid(domain=sender.split("@")[1])
    for name, value in headers.items():
        text[name.replace("_", "-")] = value
    text.set_content(body)
    return text


def smtp(source, host=ONE, port=25, name=None, limit=30):
    return smtplib.SMTP(host, port, local_hostname=name or "sender.test", timeout=limit, source_address=(source, 0))


def submit(user, port=587, limit=30):
    if port == 465:
        client = smtplib.SMTP_SSL("localhost", port, context=tls(), timeout=limit)
    else:
        client = smtplib.SMTP("localhost", port, timeout=limit)
        client.starttls(context=tls())
    client.login(user, password(user))
    return client


def password(user):
    return "secret-" + user.split("@")[0]


def imap(user, folder="INBOX"):
    client = imaplib.IMAP4_SSL("localhost", 993, ssl_context=tls(), timeout=30)
    client.login(user, password(user))
    if folder:
        ok(client.select(folder))
    return client


def ok(answer):
    assert answer[0] == "OK", answer
    return answer[1]


def found(client, subject):
    """The numbers of the messages in the selected mailbox with this subject."""
    ok(client.noop())
    return ok(client.search(None, "HEADER", "Subject", f'"{subject}"'))[0].split()


def fetch(client, number):
    data = ok(client.fetch(number, "(BODY.PEEK[])"))
    # News of flags that another session set may come before it.
    text = next(part[1] for part in data if isinstance(part, tuple))
    return email.message_from_bytes(text.replace(b"\r\n", b"\n"), policy=email.policy.default)


def received(user, subject, folder="INBOX", limit=30):
    """The one message with this subject, once it has arrived."""
    client = imap(user, folder)
    numbers = until(f"{subject!r} for {user}", lambda: found(client, subject), limit)
    assert len(numbers) == 1, (subject, numbers)
    text = fetch(client, numbers[0])
    client.logout()
    return text


def results(text):
    """What the receiving server found out about who sent it."""
    return " ".join(str(value) for value in text.get_all("Authentication-Results", []))
