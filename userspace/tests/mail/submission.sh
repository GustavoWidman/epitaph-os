# Users send with a password, and the other domain checks the signature.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
import smtplib
import ssl
from mail import *

ready()

for port in [587, 465]:
    subject = f"signed on {port}"
    with submit("alice@one.test", port) as client:
        client.send_message(message("alice@one.test", "carol@two.test", subject))
    text = received("carol@two.test", subject)
    print(results(text))
    assert "d=one.test" in text["DKIM-Signature"], text["DKIM-Signature"]
    for word in ["dkim=pass", "spf=pass", "dmarc=pass"]:
        assert word in results(text), word
    # The two servers spoke TLS, too.
    assert any("by mx.two.test (Postfix) with ESMTPS" in " ".join(line.split()) for line in text.get_all("Received")), text.get_all("Received")

# Without encryption nobody is asked for a password.
client = smtplib.SMTP("localhost", 587, timeout=30)
client.ehlo()
assert not client.has_extn("auth")
assert client.docmd("MAIL", "FROM:<alice@one.test>")[0] == 530
client.close()

client = smtplib.SMTP("localhost", 587, timeout=30)
client.starttls(context=tls())
try:
    client.login("alice@one.test", "wrong")
    raise AssertionError("a wrong password was taken")
except smtplib.SMTPAuthenticationError as error:
    assert error.smtp_code == 535, error
client.close()

# A changed message no longer has the signature it says.
with submit("alice@one.test") as client:
    client.send_message(message("alice@one.test", "carol@two.test", "to be changed"))
text = received("carol@two.test", "to be changed")
del text["Authentication-Results"]
text.set_payload("Something else.\n")
del text["Subject"]
text["Subject"] = "forged"
with smtp(FORGER, host=TWO) as client:
    client.sendmail("alice@one.test", "carol@two.test", text.as_bytes())
text = received("carol@two.test", "forged")
print(results(text))
for word in ["dkim=fail", "dmarc=fail"]:
    assert word in results(text), word
PY
