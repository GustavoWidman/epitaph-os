# Scripts of a user: uploaded, in force, and answering once.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
import base64
import re
from mail import *

ready()
USER = "carol@two.test"


class Manage:
    """The few commands of managesieve that a mail program uses."""

    def __init__(self, user):
        self.stream = socket.create_connection(("localhost", 4190), timeout=30)
        self.read = self.stream.makefile("rb")
        self.answer()
        self.command("STARTTLS")
        self.stream = tls().wrap_socket(self.stream, server_hostname="localhost")
        self.read = self.stream.makefile("rb")
        self.answer()
        plain = base64.b64encode(f"\0{user}\0{password(user)}".encode()).decode()
        self.command(f'AUTHENTICATE "PLAIN" "{plain}"')

    def answer(self):
        lines = []
        while True:
            line = self.read.readline()
            assert line, lines
            lines.append(line)
            if re.match(rb"(OK|NO|BYE)\b", line):
                return lines

    def command(self, text, wanted=b"OK"):
        self.stream.sendall(text.encode() + b"\r\n")
        lines = self.answer()
        assert lines[-1].startswith(wanted), (text, lines)
        return lines

    def put(self, name, script, wanted=b"OK"):
        return self.command(f'PUTSCRIPT "{name}" {{{len(script.encode())}+}}\r\n{script}', wanted)


manage = Manage(USER)
print(manage.put("broken", 'fileinto "x"', b"NO"))
manage.put(
    "main",
    """require ["fileinto", "mailbox", "vacation", "imap4flags"];
if header :contains "Subject" "[list]" {
  fileinto :create :flags "\\\\Seen" "Lists/project";
  stop;
}
if header :is "Subject" "are you there" {
  vacation :days 7 :subject "Away" "Back in January.";
}
""",
)
manage.command('SETACTIVE "main"')
assert b'"main" ACTIVE\r\n' in manage.command("LISTSCRIPTS")

with submit("alice@one.test") as client:
    for subject in ["[list] news", "are you there"]:
        client.send_message(message("alice@one.test", USER, subject))
sorted_ = imap(USER, None)
until("the folder", lambda: sorted_.select("Lists/project")[0] == "OK")
number = until("the list's mail", lambda: found(sorted_, "[list] news"))[0]
flags = ok(sorted_.fetch(number, "(FLAGS)"))[0]
assert rb"\Seen" in flags, flags
assert not found(imap(USER), "[list] news")
received(USER, "are you there")
answer = received("alice@one.test", "Away")
assert "Back in January." in answer.get_content(), answer

# The same person is told once.
with submit("alice@one.test") as client:
    client.send_message(message("alice@one.test", USER, "are you there"))
inbox = imap(USER)
until("the second", lambda: len(found(inbox, "are you there")) == 2)
time.sleep(2)
assert len(found(imap("alice@one.test"), "Away")) == 1

manage.command('SETACTIVE ""')
manage.command('DELETESCRIPT "main"')
PY
