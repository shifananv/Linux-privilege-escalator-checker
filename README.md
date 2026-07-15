# 🔐 Linux Privilege Escalation Checker

> A comprehensive Linux privilege escalation enumeration tool for penetration testers, security researchers, CTF players, and system administrators.

![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)
![Platform](https://img.shields.io/badge/Platform-Linux-green.svg)
![License](https://img.shields.io/badge/License-MIT-yellow.svg)
![Security](https://img.shields.io/badge/Purpose-Defensive%20Security-red.svg)

---

## 📖 Overview

Linux Privilege Escalation Checker is a Python-based security auditing tool that performs extensive enumeration of a Linux system to identify common privilege escalation vectors and security misconfigurations.

Instead of exploiting vulnerabilities, the tool safely reports findings, assigns risk levels, and provides remediation guidance, making it useful for both offensive and defensive security assessments.

---

## ✨ Features

### 🔍 Enumeration Modules

- ✅ SUID & SGID Binary Detection
- ✅ GTFOBins Identification
- ✅ World-Writable Files & Directories
- ✅ Writable System Configuration Files
- ✅ PATH Misconfigurations
- ✅ Weak File Permissions
- ✅ Cron Job Enumeration
- ✅ Docker & LXD Group Checks
- ✅ Linux Capabilities Detection
- ✅ Sensitive File Discovery
- ✅ Environment Variable Inspection
- ✅ Process Enumeration
- ✅ User & Group Enumeration
- ✅ System Information Collection
- ✅ Risk Scoring Engine
- ✅ JSON Report Generation
- ✅ Terminal Color Output

---

## 🛠️ What It Checks

### Privilege Escalation Opportunities

- SUID binaries
- SGID binaries
- GTFOBins
- Writable PATH directories
- World-writable files
- Writable cron jobs
- Weak permissions
- Writable system files
- Docker socket
- Docker group membership
- LXD group membership
- Linux capabilities
- Dangerous environment variables
- Sensitive configuration files
- Credential leaks
- Root-owned writable files
- SSH key exposure
- Cloud credential files
- System services
- Kernel information

---


## ⚙️ Requirements

- Python 3.8+
- Linux Operating System
- Standard Linux Utilities

No external Python packages are required.

---

## 🚀 Installation

Clone the repository

```bash
git clone https://github.com/yourusername/Linux-Privilege-Escalation-Checker.git
```

Navigate into the project

```bash
cd Linux-Privilege-Escalation-Checker
```

Run the tool in target machine

```bash
python3 privesc.py   or   ./privesc.sh
```

---

## 🚀 Usage

Basic scan

```bash
python3 linux_privesc_checker.py
```

Quick scan

```bash
python3 linux_privesc_checker.py --quick
```

Specify output directory

```bash
python3 linux_privesc_checker.py --output-dir ./reports
```

---

## 📊 Sample Output

```
========================================================
        Linux Privilege Escalation Checker
========================================================

✔ System Information

✔ User Information

✔ SUID Binaries

⚠ Critical Finding:
    /usr/bin/find (GTFOBin)

⚠ Writable PATH Directory Found

⚠ Docker Group Membership Detected

Risk Score: 86/100

Report saved to reports/report.json
```

---

## 📄 Generated Reports

The tool generates structured reports containing:

- System Information
- User Information
- Enumeration Results
- Security Findings
- Risk Levels
- Risk Score
- Suggested Remediation
- JSON Output

---

## 🚨 Risk Levels

| Level | Description |
|--------|-------------|
| 🔴 Critical | Immediate privilege escalation possible |
| 🟠 High | Highly exploitable configuration |
| 🟡 Medium | Requires additional conditions |
| 🟢 Low | Informational finding |

---

## 🎯 Intended Use

This project is designed for:

- Penetration Testing
- Red Team Assessments
- Blue Team Auditing
- CTF Practice
- Security Audits
- Linux Hardening
- Lab Environments
- Cybersecurity Education

---


## 🔒 Safety

This tool is **enumeration only**.

It **does not**:

- Exploit vulnerabilities
- Modify the target system
- Change permissions
- Execute malicious payloads
- Create persistence
- Escalate privileges automatically

Its purpose is to identify potential security weaknesses for defensive assessment and authorized penetration testing.

---

## 📜 License

This project is licensed under the MIT License.

---

## ⚠️ Disclaimer

This tool is intended **only for authorized security testing, education, and defensive security assessments**.

The author is **not responsible** for any misuse, unauthorized access, or damage resulting from the use of this software. Always obtain proper authorization before scanning or assessing systems you do not own.

---

## 👨‍💻 Author

**Shifana NV**

Cybersecurity Enthusiast | Ethical Hacker | Security Researcher

GitHub: https://github.com/shifananv

---

⭐ If you found this project useful, consider giving it a star!
