import re

# Original
# r"https?://[^\s<>\"'{}|\\^`\[\]]*"

# New
# Match https?://... OR bare domains like google.com, test.weebly.com
URL_REGEX = re.compile(
    r"(?:https?://[^\s<>\"'{}|\\^`\[\]]+)|(?:(?<!@)\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s<>\"'{}|\\^`\[\]]*)?\b)",
    re.IGNORECASE
)

text = """
Aquí hay unos links:
1. https://google.com/test
2. act-linebhdsoloffol.weebly.com
3. www.popular.com.do/login
4. Mi correo es test@example.com (no debe extraer example.com aislado)
5. archivo_foto.jpg
"""

matches = list(set(URL_REGEX.findall(text)))
print("Extracted:")
for m in matches:
    print(m)
