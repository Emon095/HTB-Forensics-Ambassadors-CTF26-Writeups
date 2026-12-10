# Penetrated

**Platform:** Hack The Box  
**Category:** Forensics  
**Difficulty:** Medium  
**Flag:** `HTB{ICMP_3xf1lTr4t10n_3a$y_t0_d3teCt}`

## Challenge

A strange file appeared in the WordPress uploads folder. Network traffic from the same time is available. Determine whether the file came from the attacker and whether the attacker achieved their goal.

## Solution

The PCAP records a malicious PHP upload through the wpDiscuz upload endpoint, followed by requests to a randomized PHP web shell. The shell downloads `rev.php`, which provides an interactive command channel. The attacker runs as `www-data`, accesses the user's documents, and creates a password-protected ZIP containing `ConfidentialReport.pdf`.

The attacker exfiltrates the ZIP by encoding its bytes as ICMP echo-request payloads sent to `192.168.127.1`. Reassemble the ICMP data in packet order, then use the password visible in the shell command history, `Im4H4ck3rL0rd`, to extract the PDF. The report contains the flag.

![ICMP packet and byte counts, recovered ZIP member, and flag extracted from the PDF.](images/evidence.png)

## Artifact

Original supplied archive: [files/challenge.zip](files/challenge.zip)
