# Cybersecurity SIEM & Incident Response Home Lab (Wazuh)

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh%20v4.14.11-00A9E0?style=flat-square)
![Ubuntu](https://img.shields.io/badge/Target-Ubuntu%2024.04.3%20LTS-E95420?style=flat-square)
![Kali](https://img.shields.io/badge/Attacker-Kali%20Linux%202026.3-557C94?style=flat-square)
![Docker](https://img.shields.io/badge/Container-Docker%20Desktop-2496ED?style=flat-square)
![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-C8102E?style=flat-square)

An end-to-end **Security Operations Center (SOC) & Incident Response home lab** built with **Wazuh SIEM (Docker)**, **Ubuntu Server 24.04 LTS**, and **Kali Linux** on an isolated VirtualBox Host-Only network (`192.168.56.0/24`).

This project demonstrates practical blue-team workflows across the full detection and response lifecycle: **endpoint telemetry ingestion, SSH brute-force correlation, real-time File Integrity Monitoring (FIM), MITRE ATT&CK mapping, and automated host-level firewall containment using Wazuh Active Response.**

---

## Lab Architecture

The lab uses a **dual-adapter VirtualBox network design** so VMs retain outbound internet access for package updates (NAT) while all attack traffic and SIEM telemetry stay strictly isolated on the `192.168.56.0/24` Host-Only subnet.

```mermaid
flowchart LR
    subgraph Attacker["Attacker Node (VirtualBox)"]
        K["Kali Linux 2026.3<br/>192.168.56.102<br/>Hydra / SSH"]
    end

    subgraph Target["Monitored Endpoint (VirtualBox)"]
        U["Ubuntu 24.04.3 LTS<br/>192.168.56.101<br/>OpenSSH + iptables"]
        A["Wazuh Agent v4.14.11<br/>syscheck + wazuh-execd"]
        U --- A
    end

    subgraph SIEM["SIEM Stack (Windows Host + Docker)"]
        M["Wazuh Manager<br/>192.168.56.1<br/>TCP 1514 / 1515"]
        I["Wazuh Indexer<br/>OpenSearch"]
        D["Wazuh Dashboard<br/>https://localhost"]
        M --> I --> D
    end

    K -->|"1. SSH Brute-Force (TCP 22)"| U
    A -->|"2. Logs & FIM Telemetry (TCP 1514)"| M
    M -->|"3. Active Response: firewall-drop (Rule 5763)"| A
    A -.->|"4. iptables INPUT DROP 192.168.56.102"| U
```

### Network & Asset Inventory

| Role | Hostname / Node | Platform | Lab IP (`Host-Only`) | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **SIEM Manager & Host** | Windows Host (Docker) | Windows + Wazuh `v4.14.11` | `192.168.56.1` | Single-node Wazuh Manager, Indexer, and Dashboard |
| **Monitored Target** | `ubuntu-target` (`ID: 001`) | Ubuntu 24.04.3 LTS | `192.168.56.101` | Monitored Linux endpoint running Wazuh Agent & OpenSSH |
| **Testing / Attacker VM** | `kali` | Kali Linux 2026.3 | `192.168.56.102` | Controlled attack simulation (`hydra`, `ssh`, `ping`) |

---

## Detection & Response Summary (MITRE ATT&CK)

| Use Case | Attack / Activity Simulated | Wazuh Rule ID(s) | Severity | MITRE ATT&CK Technique | Automated Action |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **1. SSH Brute-Force** | Multi-threaded Hydra SSH password attack | `5760` → `5763` | Level `5` → `10` | `T1110.001` (Password Guessing)<br/>`T1021.004` (Remote Services: SSH) | Triggers Active Response |
| **2. File Integrity Monitoring** | Real-time creation & modification of monitored file | `550` | Level `7` | `T1565.001` (Stored Data Manipulation) | Real-time hash/size diff alert |
| **3. Active Response** | Automated host-based IP block on brute-force escalation | `651` | Level `3` | Containment (NIST SP 800-61) | `firewall-drop` (`iptables DROP`, 600s) |

---

## Phase 1: Infrastructure & Agent Enrollment

1. Deployed the official **Wazuh v4.14.11 single-node Docker stack** (`wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`) on the Windows host with generated TLS certificates.
2. Configured **Ubuntu 24.04.3 LTS** (`ubuntu-target`) with dual VirtualBox NICs (NAT + Host-Only `192.168.56.101`) and enabled OpenSSH.
3. Installed and enrolled the **Wazuh Agent v4.14.11** pointing to `WAZUH_MANAGER='192.168.56.1'`, then verified active telemetry in the Wazuh Dashboard.

![Wazuh Agent Enrolled and Active](images/01-agent-enrolled.png)

---

## Phase 2: Detection Validation & Incident Response

### Use Case 1: SSH Brute-Force Detection & Correlation

**Objective:** Simulate a targeted SSH credential brute-force attack against a valid Linux account (`vboxuser`) and verify SIEM alert correlation and MITRE ATT&CK enrichment.

**Simulation (Kali Linux — `192.168.56.102`):**
```bash
hydra -l vboxuser -P /tmp/wrongpasses.txt ssh://192.168.56.101 -t 4 -V
```

![Kali Hydra SSH Brute-Force Execution](images/02-use-case-1-hydra-attack.png)

**Detection & Analysis:**
- Individual failed SSH logins triggered **Rule `5760`** (*"sshd: authentication failed."*, Level 5), capturing `data.srcip` (`192.168.56.102`), `agent.ip` (`192.168.56.101`), `data.dstuser` (`vboxuser`), and MITRE mappings `T1110.001` and `T1021.004`.
- Repeated failures from the same source IP (`frequency=8` within `timeframe=120s`) correlated into **Rule `5763`** (*"sshd: brute force trying to get access to the system. Authentication failed."*, **Level 10**).

![Wazuh Rule 5763 SSH Brute-Force Escalation](images/03-use-case-1-ssh-bruteforce-rule5763.png)

![Wazuh SSH Alert Document Details](images/04-use-case-1-ssh-document-details.png)

---

### Use Case 2: Real-Time File Integrity Monitoring (FIM)

**Objective:** Detect unauthorized file creation and modification in real time—including file size changes and cryptographic checksum diffs.

**Agent Configuration (`/var/ossec/etc/ossec.conf` on `ubuntu-target`):**
```xml
<directories realtime="yes" report_changes="yes">/home/vboxuser/fim_test</directories>
```
*(Full sanitized config snippet available in [`configs/agent-fim-snippet.xml`](configs/agent-fim-snippet.xml).)*

**Validation & Analysis:**
- Created and appended content to `/home/vboxuser/fim_test/testfile.txt`.
- Wazuh immediately generated **Rule `550`** (*"Integrity checksum changed."*, **Level 7**), mapped to MITRE **`T1565.001` (Stored Data Manipulation — Impact)**.
- Because `report_changes="yes"` and `realtime="yes"` were enabled, the alert captured exact forensic details: size changed from `41` to `85` bytes along with before/after MD5, SHA1, and SHA256 hashes.

![Wazuh FIM Alert Document Details](images/05-use-case-2-fim-document-details.png)

---

### Use Case 3: Automated Containment via Wazuh Active Response

**Objective:** Automatically block attacking IP addresses at the endpoint firewall the moment an SSH brute-force escalation (`Rule 5763`) is detected.

**Manager Configuration (`/var/ossec/etc/ossec.conf` on `single-node-wazuh.manager-1`):**
```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>5763</rules_id>
  <timeout>600</timeout>
</active-response>
```
*(Full sanitized config snippet available in [`configs/manager-active-response-snippet.xml`](configs/manager-active-response-snippet.xml).)*

**Live Containment Verification:**
1. Triggered a 15-attempt Hydra brute-force from Kali (`192.168.56.102`).
2. **Rule `5763`** fired on the Wazuh Manager, instructing `wazuh-execd` on `ubuntu-target` to execute `active-response/bin/firewall-drop` (`command: add`) for `192.168.56.102`.
3. Immediately after the attack, `ping -c 2 192.168.56.101` from Kali resulted in **`100% packet loss`** (`2 packets transmitted, 0 received`), while administrative SSH access from the Windows host (`192.168.56.1`) remained uninterrupted.
4. Wazuh Dashboard logged **Rule `651`** (*"Host Blocked by firewall-drop Active Response"*), and `sudo iptables -L INPUT -n -v` on `ubuntu-target` confirmed a live `DROP` rule actively blocking **86 packets (7,524 bytes)** from `192.168.56.102`.

![Wazuh Rule 651 Active Response Alert](images/06-use-case-3-active-response-alert.png)

![Wazuh Active Response Document Details](images/07-use-case-3-active-response-details.png)

![Ubuntu iptables Live DROP Rule](images/08-use-case-3-iptables-drop.png)

---

## Troubleshooting & Engineering Lessons Learned

Real-world SIEM engineering rarely works on the first try. Key issues diagnosed and resolved during this build:

1. **Rule `5712` vs. `5763` Correlation Mismatch:** Initially configured Active Response to trigger on Rule `5712`. Inspecting `/var/ossec/ruleset/rules/0095-sshd_rules.xml` directly revealed that `5712` correlates failures for *non-existent* users (`5710`), whereas brute-force attempts against a *valid* account (`5760`) escalate to **Rule `5763`**. Updating `<rules_id>5763</rules_id>` fixed the trigger.
2. **Minimal Container Configuration Management:** The official Wazuh Manager Docker image ships without `nano`, `vi`, or `vim`. Edited `/var/ossec/etc/ossec.conf` safely using an inline Python3 script inside the container and validated clean reloads via `/var/ossec/bin/wazuh-control restart`.
3. **Active Response Execution Locality (`<location>local</location>`):** Verified that `<location>local</location>` executes `firewall-drop` on the **monitored agent** (`ubuntu-target`), not on the manager—meaning execution logs live in `/var/ossec/logs/active-responses.log` on the endpoint, and the resulting `iptables DROP` rule silently discards attacker packets (causing connection timeouts rather than immediate TCP resets).

---

## Repository Structure

```text
siem-ir-lab-portfolio/
├── README.md                                     # Project overview, architecture, & detection walkthrough
├── docs/
│   └── incident-response-playbook.md             # SOC IR Playbook (SSH Brute-Force & FIM Containment)
├── configs/
│   ├── agent-fim-snippet.xml                     # Wazuh Agent real-time FIM (<syscheck>) configuration
│   └── manager-active-response-snippet.xml       # Wazuh Manager Active Response (<active-response>) config
└── images/                                       # Cropped SIEM, terminal, and firewall verification screenshots
```

---

## Future Enhancements

- [ ] Onboard a Windows 10/11 VM with **Sysmon** to monitor PowerShell, process creation, and registry persistence.
- [ ] Integrate **Suricata IDS** on the target subnet for network-level signature detection alongside host telemetry.
- [ ] Author custom Wazuh decoder/rule XML files for application-layer brute-force and privilege escalation (`sudo`) anomalies.
