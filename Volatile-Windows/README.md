# Volatile Windows

**Platform:** Hack The Box  
**Category:** Forensics  
**Difficulty:** Easy  
**Flag:** `HTB{be1ng_v0l4t1l3_1s_b4d!!}`

## Challenge

A newly created virtual machine produced unusual traffic before an intrusion was detected on the network. Analyze the captured memory dump.

## Solution

The challenge is an interactive question sequence backed by a Windows memory image. Extract the supplied archive's `memory.raw` and inspect Windows strings and process artifacts. The image identifies Windows build 19044. The suspicious `powershell.exe` process loads `C:\Users\User\Desktop\WindowsUpdateHelper.dll`. The DLL is a .NET assembly written in C# and contains the C2 domain `windowsliveupdater.com`.

The DLL reads `MICROSOFT_API_KEY`, Base64-decodes it, and uses the first 16 bytes as the symmetric encryption key. Decode the value from the memory image:

```sh
printf '%s' 'DiEcnCcyM2NoxSPTPM8H+5ZIiNXZOBNomsD+sWuogdg=' | base64 -d | head -c 16 | xxd -p -c 32
```

The resulting key is `0e211c9c2732336368c523d33ccf07fb`. Submitting the investigation answers and this key to the challenge service returns the flag.

![Base64 value from the writeup, decoded bytes, and first 16 bytes used as the encryption key.](images/evidence.png)

## Artifact

Original supplied archive: [files/challenge.zip](files/challenge.zip). It contains the 1 GiB memory dump in compressed form.
