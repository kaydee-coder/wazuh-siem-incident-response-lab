# SOC Incident Response Playbook — Wazuh SIEM Home Lab

**Framework Alignment:** NIST SP 800-61 Rev. 2 (Preparation → Detection & Analysis → Containment, Eradication & Recovery → Post-Incident Activity)  
**SIEM Platform:** Wazuh v4.14.11  
**Monitored Scope:** Linux Endpoints (`ubuntu-target` / `192.168.56.101`)

---

## Playbook 1: SSH Brute-Force Attack & Automated Containment

### Alert Metadata

| Field | Value |
| :--- | :--- |
| **Trigger Rules** | `5760` (sshd: authentication failed, Level 5) → `5763` (sshd: brute force, Level 10) |
| **Containment Rule** | `651` (Host Blocked by `firewall-drop` Active Response, Level 3) |
| **MITRE ATT&CK** | `T1110.001` (Password Guessing), `T1021.004` (Remote Services: SSH) |
| **Tactics** | Credential Access, Lateral Movement |
| **Compliance Mapping** | PCI DSS `10.2.4`, `10.2.5`, `11.4` · NIST 800-53 `AC-7`, `AU-14`, `SI-4` |
| **Initial Triage SLA** | < 15 minutes (Critical / Level 10 alert) |

### 1. Detection & Triage

1. **Query the escalation alert in Wazuh Threat Hunting → Events:**
   ```text
   rule.id: 5763
   ```
2. **Extract key Indicators of Compromise (IoCs) from Document Details:**
   - Source IP (`data.srcip`) — e.g., `192.168.56.102`
   - Targeted account (`data.dstuser`) — e.g., `vboxuser`
   - Targeted host (`agent.name` / `agent.ip`) — e.g., `ubuntu-target` / `192.168.56.101`
   - Raw log evidence (`full_log` and `previous_output`)
3. **Check immediately for compromise (did any login succeed after the brute-force?):**
   ```text
   agent.name: "ubuntu-target" AND data.srcip: "192.168.56.102" AND rule.groups: "authentication_success"
   ```
   - **If `0 hits`:** Attempted brute-force only; proceed to Containment verification.
   - **If `>= 1 hit`:** Escalate immediately to **Confirmed Account Compromise** (isolate host, kill active SSH sessions, rotate credentials, and inspect persistence).

### 2. Containment Verification

1. **Confirm automated Active Response triggered in Wazuh Dashboard:**
   ```text
   rule.id: 651
   ```
   Verify `data.command: add`, `data.origin.module: wazuh-execd`, and the blocked IP matches `data.srcip`.
2. **Verify enforcement directly on the endpoint (`ubuntu-target`):**
   ```bash
   sudo tail -20 /var/ossec/logs/active-responses.log
   sudo iptables -L INPUT -n -v
   ```
   Confirm a `DROP` rule exists for the attacker's IP with incrementing dropped packet counters.
3. **Manual Containment (if Active Response failed or permanent block is required):**
   ```bash
   sudo iptables -I INPUT -s <ATTACKER_IP> -j DROP
   ```

### 3. Eradication & Recovery

- **If no login succeeded:**
  - Allow the 600-second Active Response timeout to expire naturally (logged by Wazuh **Rule `652`** — *Host Unblocked*) OR add the offending IP to a perimeter firewall blocklist if it is a repeat offender.
- **SSH Hardening Checklist (prevent recurrence):**
  - Disable password authentication (`PasswordAuthentication no`) and enforce SSH key-based authentication.
  - Disable direct root SSH login (`PermitRootLogin no`).
  - Restrict SSH access via host firewall or jump host to trusted administrative subnets only.

### 4. Post-Incident Activity

- Document the incident timeline (first `5760` event → `5763` escalation → `651` block timestamp → Mean Time to Detect / Respond).
- Verify whether the detection threshold (`frequency=8` in `120s`) appropriately balances false positives against slow-and-low password spraying.

---

## Playbook 2: Real-Time File Integrity Monitoring (FIM) Alert

### Alert Metadata

| Field | Value |
| :--- | :--- |
| **Trigger Rules** | `550` (Integrity checksum changed, Level 7) · `554` (File added to the system, Level 5) |
| **MITRE ATT&CK** | `T1565.001` (Stored Data Manipulation) |
| **Tactic** | Impact |
| **Compliance Mapping** | PCI DSS `11.5` · NIST 800-53 `SI-7` · HIPAA `164.312.c.1`, `164.312.c.2` |
| **Initial Triage SLA** | < 30 minutes |

### 1. Detection & Triage

1. **Query FIM alerts in Wazuh File Integrity Monitoring → Events:**
   ```text
   rule.id: (550 OR 554)
   ```
2. **Inspect forensic attributes in Document Details:**
   - Monitored path (`syscheck.path`) — e.g., `/home/vboxuser/fim_test/testfile.txt`
   - Event type (`added`, `modified`, `deleted`) and mode (`realtime`)
   - Exact changes (`full_log`): before/after file size (e.g., `41` → `85` bytes), modification timestamp, and before/after MD5/SHA1/SHA256 hashes.
3. **Validate authorization:**
   - Cross-check the timestamp and file path against approved maintenance windows, deployments, or package upgrades.
   - Check active and recent user sessions on the host:
     ```bash
     who
     last -n 10
     ```

### 2. Containment & Evidence Preservation

If the file modification is **unauthorized**:
1. Preserve file metadata and cryptographic hash before modifying anything:
   ```bash
   stat /home/vboxuser/fim_test/testfile.txt
   sha256sum /home/vboxuser/fim_test/testfile.txt
   ```
2. Copy the suspicious file to a restricted forensic staging directory for analysis.
3. Review recent authentication and privilege escalation logs on the endpoint:
   ```bash
   sudo journalctl -u ssh --since "1 hour ago"
   sudo grep -i "sudo" /var/log/auth.log | tail -20
   ```

### 3. Eradication & Recovery

- Restore the modified file from a verified, known-good backup or version-controlled source.
- Verify restored file hash matches the expected baseline.
- Tighten filesystem ownership and permissions (`chmod` / `chown`) so unauthorized users cannot write to sensitive directories.

### 4. Post-Incident Activity

- Add noisy, non-security-relevant temporary paths to `<ignore>` in `/var/ossec/etc/ossec.conf` to prevent alert fatigue.
- Expand `realtime="yes" report_changes="yes"` coverage to additional high-value paths (e.g., `/etc/ssh/sshd_config`, `/etc/sudoers`, `/etc/crontab`, and web root directories).
