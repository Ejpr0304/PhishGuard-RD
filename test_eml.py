from app.services.email_parser import parse_eml_file

eml_content = b"""From: test@test.com
To: test@test.com
Subject: Test
Content-Type: text/html; charset="UTF-8"
Content-Transfer-Encoding: quoted-printable

<html>
<body>
<a href=3D"https://malicious.com/link">Click here</a>
</body>
</html>"""

print(parse_eml_file(eml_content))
