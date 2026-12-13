# SOC Home Lab: Detecting a Successful SSH Brute Force with Wazuh

A hands-on blue team lab. I attacked my own Ubuntu server from Kali, found a gap in Wazuh's default detection, wrote a custom rule to close it, and hardened the server.

**Full incident report (PDF):** [reports/ssh-brute-force-incident-report.pdf](reports/ssh-brute-force-incident-report.pdf)

## Key finding

Wazuh's default rules flagged the failed password guesses, but rated the attacker's **successful login as level 3**, which counts as normal activity. The compromise was in the logs, but nothing escalated it.

| | Before | After custom rule 100100 |
|---|---|---|
| Alert for the successful login | Rule 5715, level 3 | Rule 100100, level 12 |
| High-severity alerts | 0 | 1 |
| MITRE ATT&CK shown | T1078 Valid Accounts | T1110 Brute Force |
| Analyst sees the compromise? | No | Yes |

## Lab setup

All machines are UTM virtual machines (ARM64) on a MacBook Air, on an isolated private network (192.168.64.0/24) with no inbound internet access.

| Role | Machine | Details |
|---|---|---|
| Attacker | Kali Linux, 192.168.64.5 | nmap, Hydra |
| Victim | victim-ubuntu (Ubuntu 24.04.5 LTS), 192.168.64.4 | OpenSSH 9.6p1, Wazuh agent v4.14.10 |
| SIEM | Wazuh server, 192.168.64.3 | Wazuh v4.14.10 manager, indexer and dashboard |

![Agent active](screenshots/01-agent-active.png)

## Attack

1. **Reconnaissance (T1046):** `nmap -sS -sV` found only port 22 open (OpenSSH 9.6p1).
2. **Credential attack (T1110.001):** Hydra with a 6-password wordlist cracked `testuser` in about 4 seconds.

![nmap scan](screenshots/02-nmap-scan.png)
![Hydra success](screenshots/03-hydra-success.png)

## Detection gap (before the fix)

Only the failed logins showed up, all at level 5. The successful login raised nothing.

![Before: 0 high-severity alerts](screenshots/04-before-overview-high-0.png)
![Before: Threat Hunting](screenshots/05-before-threat-hunting.png)
![wazuh-logtest: success is rule 5715, level 3](screenshots/06-logtest-5715-level-3.png)

## Fix: custom rule 100100

A level 12 alert when an SSH login succeeds within 120 seconds of a failed login from the same IP. See [rules/local_rules.xml](rules/local_rules.xml).

```xml
<rule id="100100" level="12" timeframe="120">
  <if_sid>5715</if_sid>
  <if_matched_sid>5760</if_matched_sid>
  <same_srcip />
  <description>SSH brute force SUCCEEDED: login after failed attempts from $(srcip)</description>
  <mitre><id>T1110</id></mitre>
</rule>
```

Validated with `wazuh-logtest` first, then confirmed with a live attack.

![logtest: rule 100100 at level 12](screenshots/07-logtest-100100-level-12.png)

## Result

![After: High severity 0 to 1](screenshots/08-after-overview-high-1.png)
![After: Threat Hunting shows rule 100100](screenshots/09-after-threat-hunting.png)
![Alert details](screenshots/10-alert-100100-details.png)

## Hardening

SSH password authentication was disabled on the victim. The same Hydra attack now fails before a single guess.

![Hydra blocked](screenshots/11-hydra-blocked-after-hardening.png)

## Lessons learned

- Default SIEM rules catch noisy attacks but miss quiet ones.
- Logs that exist are not alerts.
- Test rules with `wazuh-logtest` before deploying. One bad XML save took my SIEM offline.
- Known false positive: rule 100100 also fires on one mistyped password followed by a valid login. Tune it with `frequency` or an IP allowlist before using it in production.

## Next

- Close the open gap: the nmap scan produced no alerts. Plan: log inbound connections (UFW or auditd) and add a port-scan rule.
- Enable Wazuh active response to block the attacker IP when rule 100100 fires.

---

**Author:** Rudy San Juan · BS Computer Engineering, Mapúa University · Cybersecurity (SOC / Blue Team)
