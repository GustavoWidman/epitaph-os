# A full mailbox, over IMAP and for mail from outside.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
from mail import *

ready()
USER = "full@one.test"
client = imap(USER)
print(ok(client.getquotaroot("INBOX")))
big = message("dora@third.test", USER, "fits", "x" * 70 + "\n" + ("y" * 70 + "\n") * 900)
ok(client.append("INBOX", None, None, big.as_bytes()))
kind, answer = client.append("INBOX", None, None, big.as_bytes())
print(kind, answer)
assert kind == "NO" and b"OVERQUOTA" in answer[0], answer

# The server has taken it by then, so its sender gets it back.
with submit("alice@one.test") as sender:
    sender.send_message(message("alice@one.test", USER, "too much", ("z" * 70 + "\n") * 900))
text = received("alice@one.test", "Undelivered Mail Returned to Sender")
report = next(part for part in text.walk() if part.get_content_type() == "message/delivery-status")
report = " ".join(str(part) for part in report.get_payload())
print(report)
assert "5.2.2" in report and USER in report

# It takes mail again once there is room.
ok(client.store("1", "+FLAGS", r"(\Deleted)"))
ok(client.expunge())
with submit("alice@one.test") as sender:
    sender.send_message(message("alice@one.test", USER, "small"))
received(USER, "small")
PY
