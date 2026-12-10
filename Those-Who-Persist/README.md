# Those Who Persist

**Hack The Box · Forensics · Very easy**

## Challenge

> During a recent incident it was discovered that malicious actors have compromised many hosts in our internal network. We need to identify and analyze the mechanism they used to achieve persistence.

## Solution

The archive contains `NTUSER.DAT`, the affected user's Windows registry hive. Under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, the value named `Updater` launches PowerShell when the user signs in. Its command reads a second registry value named `Defender` directly under `CurrentVersion` and passes its contents to a hidden PowerShell process as an encoded command.

The `Defender` value decodes from Base64 to UTF-16LE text. The script assigns the flag to `$flag`. To reproduce the finding, extract `NTUSER.DAT` from the challenge ZIP using the password `hackthebox`, install `python-registry` with `python -m pip install python-registry`, and run this Python script beside the hive. It reads both registry values and extracts the flag without executing the recovered PowerShell.

```python
import base64
import re

from Registry import Registry

hive = Registry.Registry("NTUSER.DAT")
current = hive.open(r"Software\Microsoft\Windows\CurrentVersion")
print(current.subkey("Run").value("Updater").value())

encoded = current.value("Defender").value()
script = base64.b64decode(encoded).decode("utf-16le")
print(re.search(r"\$flag\s*=\s*'(HTB\{[^}]+\})'", script).group(1))
```

## Flag

```text
HTB{3v3n_th0s3_wh0_p3rs1st_c4n_b3_d3t3ct3d}
```
