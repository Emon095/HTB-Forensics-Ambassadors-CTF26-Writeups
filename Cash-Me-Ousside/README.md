# Cash Me Ousside

**Platform:** Hack The Box  
**Category:** Forensics  
**Difficulty:** Easy  
**Flag:** `HTB{c@ugh7_th3_bAd_guY!}`

## Challenge

A public-facing web server was compromised and files were lost. Analyze the traffic to understand what happened.

## Solution

The HTTP capture shows the attacker uploaded and invoked `/uploads/webshell.php`. PowerShell ran as `NT AUTHORITY\\IUSR` and read `C:\Documents\Credentials.xlsx`. It XORed the spreadsheet bytes with the account name, compressed the bytes with gzip, Base64-encoded them, wrote the result to a temporary file, then deleted the original spreadsheet.

Reverse those operations to recover the workbook. The XLSX is a ZIP archive. Its `xl/sharedStrings.xml` contains the flag. In Wireshark, find the packet containing `H4sIA`, follow its TCP stream, and save the server-to-client data in Raw format as `stream.bin`. The encoded workbook spans multiple packets.

```python
import base64
import gzip
import io
import re
import zipfile
from pathlib import Path

capture = Path("stream.bin").read_bytes()
encoded = re.search(rb"H4sIA[A-Za-z0-9+/=]+", capture).group()
obfuscated = gzip.decompress(base64.b64decode(encoded))
key = b"nt authority\\iusr"
xlsx = bytes(value ^ key[i % len(key)] for i, value in enumerate(obfuscated))

with zipfile.ZipFile(io.BytesIO(xlsx)) as workbook:
    strings = workbook.read("xl/sharedStrings.xml").decode()
    print(re.search(r"HTB\{[^}]+\}", strings).group())
```

![Recovered workbook signature and flag in the shared strings XML.](images/evidence.png)

## Artifact

Original supplied archive: [files/challenge.zip](files/challenge.zip)
