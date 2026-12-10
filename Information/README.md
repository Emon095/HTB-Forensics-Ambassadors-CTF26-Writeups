# Information

**Platform:** Hack The Box  
**Category:** Forensics  
**Difficulty:** Easy  
**Flag:** `HTB{m4cr0s_st1ll_p0s3_4_s3cur1ty_r1sk}`

## Challenge

An HR employee forwarded a suspicious Excel workbook received during a spear phishing campaign. What information does the document collect, and where is the flag hidden?

## Solution

Extract the VBA source from the workbook with `olevba` (part of `oletools`).

```sh
olevba staff_info.xls > macros.txt
```

In the `ThisWorkbook` module, `Workbook_Open` calls a routine that builds two strings. One holds the destination URL. The other holds a shell command assembled from hexadecimal strings, decimal character codes, and literal characters wrapped in `Chr(Asc(...))`. The following Python snippet decodes both assignments from the extracted source.

```python
import re
from pathlib import Path

source = Path("macros.txt").read_text()
token = re.compile(r'ueslqmlgwtze\("([0-9a-f]+)"\)|Chr\((\d+)\)|Chr\(Asc\("(.)"\)\)')
for line in source.splitlines():
    if line.startswith(("iesjxryuarznqnn = ueslqmlgwtze", "szyytivshjnsnma = ueslqmlgwtze")):
        parts = []
        for hex_text, number, literal in token.findall(line):
            if hex_text:
                parts.append(bytes.fromhex(hex_text).decode("ascii"))
            elif number:
                parts.append(chr(int(number)))
            else:
                parts.append(literal)
        print("".join(parts))
```

The decoded command is `systeminfo&&echo=HTB{m4cr0s_st1ll_p0s3_4_s3cur1ty_r1sk}`. The flag follows `echo=`.

If macros run, the workbook invokes the command through `cmd.exe` and attempts an HTTP POST to `hxxp://windowsliveupdater[.]com:8080/news`. The `id` field contains the computer name and domain. The `cmdOutput` field carries the text the macro reads from the clipboard. These findings come from static analysis of the workbook.

![Workbook open handler and its decoded destination and command containing the flag.](images/evidence.png)
