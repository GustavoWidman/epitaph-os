# Mail from other servers over port 25, through Rspamd and LMTP into a maildir.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
import smtplib
from mail import *

ready()

# The server that the domain names in its SPF record.
with smtp(THIRD, name="mx.third.test") as client:
    client.send_message(message("dora@third.test", "alice@one.test", "from the right server"))
text = received("alice@one.test", "from the right server")
print(results(text))
for word in ["spf=pass", "dmarc=pass", "dkim=none"]:
    assert word in results(text), word
assert text.get_content() == "Hello.\n", text.get_content()

# Anybody else in its name.
with smtp(FORGER) as client:
    client.send_message(message("dora@third.test", "alice@one.test", "from the wrong server"))
text = received("alice@one.test", "from the wrong server")
print(results(text))
for word in ["spf=fail", "dmarc=fail"]:
    assert word in results(text), word

# Both readers of an alias.
with smtp(THIRD, name="mx.third.test") as client:
    client.send_message(message("dora@third.test", "team@one.test", "for the team"))
for user in ["alice@one.test", "bob@one.test"]:
    received(user, "for the team")


def refused(sender, to, body, code):
    with smtp(THIRD, name="mx.third.test") as client:
        try:
            client.send_message(message(sender, to, "refused", body))
        except smtplib.SMTPRecipientsRefused as error:
            answer = error.recipients[to]
        except smtplib.SMTPDataError as error:
            answer = error.smtp_code, error.smtp_error
        else:
            raise AssertionError(f"{to} took it")
        print(*answer)
        assert answer[0] == code, answer


refused("dora@third.test", "nobody@one.test", "Hello.\n", 550)
refused("dora@third.test", "carol@two.test", "Hello.\n", 454)
# What every spam filter refuses, before the server has answered for it.
gtube = "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X\n"
refused("dora@third.test", "alice@one.test", gtube, 554)
PY
