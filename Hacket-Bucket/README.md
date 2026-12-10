# Hacket Bucket

**Platform:** Hack The Box  
**Category:** Forensics  
**Difficulty:** Very easy  
**Flag:** `HTB{n0_pr0j3ct_1s_s4f3}`

## Challenge

The SOC monitoring the OASIS game infrastructure noticed suspicious traffic from the Bitbucket server hosting the source code. Analyze the traffic and determine whether the Sixers stole the code.

## Solution

The PCAPNG contains REST API requests to Bitbucket followed by an interactive shell transcript running as the `bitbucket` account in the repositories directory. The attacker enumerated the host and installed a cron job. An `echo` command printed a Base64-encoded flag.

Decode the string from the shell output:

```sh
printf '%s' 'SFRCe24wX3ByMGozY3RfMXNfczRmM30K' | base64 -d
```

Output: `HTB{n0_pr0j3ct_1s_s4f3}`

The capture proves the server was compromised. It does not show a completed source-code transfer.

![Captured Bitbucket shell prompt, encoded echo argument, and decoded flag.](images/evidence.png)

## Artifact

Original supplied archive: [files/challenge.zip](files/challenge.zip)
