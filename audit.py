#!/usr/bin/env python3
"""
Ubuntu Security Auditor
Comprehensive Security Audit & Inspection Tool for Ubuntu Linux Environments.
"""

import sys
import os
import re
import json
import argparse
import subprocess
import platform
import datetime
from pathlib import Path

# Terminal colors
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

class SecurityAuditor:
    def __init__(self, verbose=False):
        self.verbose = verbose
        self.findings = []
        self.score_total = 0
        self.score_max = 0
        self.timestamp = datetime.datetime.now().isoformat()
        
    def add_finding(self, category, title, status, severity, score, max_score, details, recommendation=""):
        """
        Status: PASS, WARN, FAIL, INFO
        Severity: CRITICAL, HIGH, MEDIUM, LOW, PASS
        """
        self.findings.append({
            "category": category,
            "title": title,
            "status": status,
            "severity": severity,
            "score": score,
            "max_score": max_score,
            "details": details,
            "recommendation": recommendation
        })
        self.score_total += score
        self.score_max += max_score

    def run_cmd(self, cmd):
        try:
            res = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
            return res.stdout.strip(), res.returncode
        except Exception as e:
            return f"Error: {str(e)}", -1

    def audit_system_info(self):
        cat = "System Information"
        uname = platform.uname()
        os_release = ""
        if os.path.exists("/etc/os-release"):
            with open("/etc/os-release") as f:
                os_release = f.read()
        
        ubuntu_ver = re.search(r'PRETTY_NAME="([^"]+)"', os_release)
        distro_name = ubuntu_ver.group(1) if ubuntu_ver else platform.platform()
        
        self.add_finding(
            category=cat,
            title="Operating System & Kernel Version",
            status="INFO",
            severity="INFO",
            score=10,
            max_score=10,
            details=f"Distro: {distro_name} | Kernel: {uname.release} ({uname.machine})",
            recommendation="Keep system kernel updated with latest security patches."
        )

    def audit_user_accounts(self):
        cat = "User Accounts & Authentication"
        
        # Check UID 0 users
        uid_zero_users = []
        interactive_users = []
        with open("/etc/passwd", "r") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 7:
                    user, uid, shell = parts[0], parts[2], parts[6]
                    if uid == "0" and user != "root":
                        uid_zero_users.append(user)
                    if shell not in ["/usr/sbin/nologin", "/bin/false", "/sbin/nologin"]:
                        interactive_users.append((user, uid, shell))
                        
        if uid_zero_users:
            self.add_finding(
                category=cat,
                title="Non-Root Accounts with UID 0",
                status="FAIL",
                severity="CRITICAL",
                score=0,
                max_score=15,
                details=f"Found unauthorized UID 0 accounts: {', '.join(uid_zero_users)}",
                recommendation="Remove unauthorized UID 0 privileges immediately."
            )
        else:
            self.add_finding(
                category=cat,
                title="Non-Root Accounts with UID 0",
                status="PASS",
                severity="PASS",
                score=15,
                max_score=15,
                details="Only root has UID 0.",
                recommendation=""
            )

        # Check service accounts with interactive shells
        service_shell_users = []
        service_accounts = ['ftpuser', 'ftp', 'www-data', 'nginx', 'apache', 'mysql', 'postgres']
        for u, uid, shell in interactive_users:
            if u in service_accounts:
                service_shell_users.append(f"{u} ({shell})")
                
        if service_shell_users:
            self.add_finding(
                category=cat,
                title="Service Accounts with Interactive Shells",
                status="WARN",
                severity="HIGH",
                score=5,
                max_score=15,
                details=f"Service accounts assigned interactive login shells: {', '.join(service_shell_users)}",
                recommendation="Change service account shell to /usr/sbin/nologin."
            )
        else:
            self.add_finding(
                category=cat,
                title="Service Accounts with Interactive Shells",
                status="PASS",
                severity="PASS",
                score=15,
                max_score=15,
                details="All checked service accounts have non-interactive shells.",
                recommendation=""
            )

        # Check Sudo Users
        sudo_users_out, _ = self.run_cmd("getent group sudo | cut -d: -f4")
        self.add_finding(
            category=cat,
            title="Sudo Group Members",
            status="INFO",
            severity="INFO",
            score=10,
            max_score=10,
            details=f"Users with administrative sudo privileges: {sudo_users_out or 'None'}",
            recommendation="Audit sudo user list periodically. Enforce principle of least privilege."
        )

    def audit_sysctl_hardening(self):
        cat = "Kernel Security & Sysctl"
        sysctl_params = [
            ("kernel.randomize_va_space", ["2"], "ASLR (Address Space Layout Randomization)", "HIGH", 15),
            ("net.ipv4.ip_forward", ["0"], "IP Packet Forwarding Disabled", "HIGH", 10),
            ("net.ipv4.conf.all.accept_redirects", ["0"], "ICMP Redirect Acceptance Disabled", "MEDIUM", 10),
            ("net.ipv4.conf.all.rp_filter", ["1"], "Reverse Path Reverse Filter (Strict IP Spoof Protection)", "HIGH", 10),
            ("net.ipv4.tcp_syncookies", ["1"], "TCP SYN Cookies (DoS Defense)", "HIGH", 10),
            ("kernel.kptr_restrict", ["1", "2"], "Kernel Pointer Restriction", "MEDIUM", 5),
            ("kernel.dmesg_restrict", ["1"], "Dmesg Buffer Restriction", "MEDIUM", 5),
            ("fs.protected_hardlinks", ["1"], "Hardlink Exploitation Protection", "MEDIUM", 5),
            ("fs.protected_symlinks", ["1"], "Symlink Exploitation Protection", "MEDIUM", 5)
        ]
        
        for param, expected_vals, label, severity, max_score in sysctl_params:
            out, code = self.run_cmd(f"sysctl -n {param} 2>/dev/null")
            val = out.strip()
            if val in expected_vals:
                self.add_finding(
                    category=cat,
                    title=f"Sysctl: {label}",
                    status="PASS",
                    severity="PASS",
                    score=max_score,
                    max_score=max_score,
                    details=f"{param} = {val} (Configured securely)",
                    recommendation=""
                )
            else:
                self.add_finding(
                    category=cat,
                    title=f"Sysctl: {label}",
                    status="WARN" if severity != "HIGH" else "FAIL",
                    severity=severity,
                    score=0,
                    max_score=max_score,
                    details=f"{param} = {val or 'Not set'} (Expected: {', '.join(expected_vals)})",
                    recommendation=f"Set {param} = {expected_vals[0]} in /etc/sysctl.d/99-security-hardening.conf"
                )

    def audit_firewall_network(self):
        cat = "Network & Firewall Security"
        
        ufw_enabled = False
        if os.path.exists("/etc/ufw/ufw.conf"):
            with open("/etc/ufw/ufw.conf", "r") as f:
                content = f.read()
                if "ENABLED=yes" in content:
                    ufw_enabled = True
        
        active_out, _ = self.run_cmd("systemctl is-active ufw 2>/dev/null")
        if ufw_enabled and "active" in active_out:
            self.add_finding(
                category=cat,
                title="Uncomplicated Firewall (UFW) Status",
                status="PASS",
                severity="PASS",
                score=20,
                max_score=20,
                details="UFW Firewall service is ENABLED and ACTIVE.",
                recommendation=""
            )
        else:
            self.add_finding(
                category=cat,
                title="Uncomplicated Firewall (UFW) Status",
                status="FAIL",
                severity="CRITICAL",
                score=0,
                max_score=20,
                details="UFW Firewall is INACTIVE or DISABLED.",
                recommendation="Enable firewall immediately: sudo ufw enable"
            )

        ss_out, code = self.run_cmd("ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null")
        open_services = []
        for line in ss_out.splitlines():
            if "LISTEN" in line or "UNCONN" in line:
                parts = line.split()
                if len(parts) >= 5:
                    addr = parts[4]
                    if addr.startswith("0.0.0.0:") or addr.startswith("*:") or addr.startswith("[::]:"):
                        open_services.append(addr)
                        
        if open_services:
            self.add_finding(
                category=cat,
                title="Services Bound to All Public Interfaces",
                status="WARN",
                severity="MEDIUM",
                score=5,
                max_score=10,
                details=f"Ports listening on all network interfaces (0.0.0.0 / ::): {', '.join(open_services[:5])}",
                recommendation="Bind administrative and local services to 127.0.0.1 or block via firewall."
            )
        else:
            self.add_finding(
                category=cat,
                title="Services Bound to All Public Interfaces",
                status="PASS",
                severity="PASS",
                score=10,
                max_score=10,
                details="No unmanaged public listening ports detected.",
                recommendation=""
            )

    def audit_file_permissions(self):
        cat = "Filesystem & Critical Permissions"
        critical_files = [
            ("/etc/shadow", 0o640, "0640 or 0600", 15),
            ("/etc/passwd", 0o644, "0644", 10),
            ("/etc/group", 0o644, "0644", 10),
            ("/etc/sudoers", 0o440, "0440 or 0400", 15),
            ("/etc/gshadow", 0o640, "0640 or 0600", 10)
        ]
        
        for path, max_mode, mode_str, max_score in critical_files:
            if os.path.exists(path):
                st = os.stat(path)
                mode = st.st_mode & 0o777
                if mode <= max_mode:
                    self.add_finding(
                        category=cat,
                        title=f"Permissions on {path}",
                        status="PASS",
                        severity="PASS",
                        score=max_score,
                        max_score=max_score,
                        details=f"{path} permissions: {oct(mode)[-4:]} (Secure)",
                        recommendation=""
                    )
                else:
                    self.add_finding(
                        category=cat,
                        title=f"Permissions on {path}",
                        status="FAIL",
                        severity="HIGH",
                        score=0,
                        max_score=max_score,
                        details=f"{path} permissions: {oct(mode)[-4:]} (Recommended: {mode_str})",
                        recommendation=f"Restrict file mode: sudo chmod {oct(max_mode)[-4:]} {path}"
                    )

    def audit_security_services(self):
        cat = "Security Services & Defense In Depth"
        sec_packages = [
            ("fail2ban", "Brute-force Intrusion Prevention", "HIGH", 15),
            ("auditd", "Linux Audit Framework Daemon", "HIGH", 15),
            ("apparmor", "AppArmor Mandatory Access Control", "HIGH", 15),
            ("unattended-upgrades", "Automatic Security Updates", "HIGH", 15),
            ("clamav", "Antivirus / Malware Scanner", "LOW", 5),
            ("rkhunter", "Rootkit Hunter Scanner", "LOW", 5),
            ("lynis", "System Security Auditing Engine", "LOW", 5)
        ]
        
        for pkg, label, severity, max_score in sec_packages:
            out, _ = self.run_cmd(f"dpkg-query -W -f='${{Status}}' {pkg} 2>/dev/null")
            if "installed" in out:
                active_out, _ = self.run_cmd(f"systemctl is-active {pkg} 2>/dev/null")
                state = "active" if "active" in active_out else "installed (inactive)"
                self.add_finding(
                    category=cat,
                    title=f"Security Tool: {pkg} ({label})",
                    status="PASS",
                    severity="PASS",
                    score=max_score,
                    max_score=max_score,
                    details=f"{pkg} is installed and status is '{state}'.",
                    recommendation=""
                )
            else:
                self.add_finding(
                    category=cat,
                    title=f"Security Tool: {pkg} ({label})",
                    status="WARN" if severity != "HIGH" else "FAIL",
                    severity=severity,
                    score=0,
                    max_score=max_score,
                    details=f"{pkg} is NOT installed.",
                    recommendation=f"Install package: sudo apt install -y {pkg}"
                )

    def audit_ssh_configuration(self):
        cat = "SSH Server Hardening"
        ssh_config_paths = ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/"]
        ssh_exists = any(os.path.exists(p) for p in ssh_config_paths)
        
        if not ssh_exists:
            self.add_finding(
                category=cat,
                title="SSH Server Daemon",
                status="INFO",
                severity="INFO",
                score=15,
                max_score=15,
                details="OpenSSH server daemon (sshd) is not installed on this system.",
                recommendation="If SSH access is needed, install openssh-server and harden configuration."
            )
            return

        out, _ = self.run_cmd("grep -iE '^(PermitRootLogin|PasswordAuthentication|X11Forwarding|MaxAuthTries|Port)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null")
        self.add_finding(
            category=cat,
            title="SSH Hardening Directives",
            status="INFO",
            severity="INFO",
            score=15,
            max_score=15,
            details=f"Current SSH configuration lines:\n{out or 'Default settings in use'}",
            recommendation="Enforce PermitRootLogin no and PasswordAuthentication no in /etc/ssh/sshd_config.d/99-hardening.conf"
        )

    def run_all(self):
        self.audit_system_info()
        self.audit_user_accounts()
        self.audit_sysctl_hardening()
        self.audit_firewall_network()
        self.audit_file_permissions()
        self.audit_security_services()
        self.audit_ssh_configuration()
        return self.get_summary()

    def get_summary(self):
        pct = (self.score_total / self.score_max * 100) if self.score_max > 0 else 0
        if pct >= 90:
            grade = "A+"
        elif pct >= 80:
            grade = "A"
        elif pct >= 70:
            grade = "B"
        elif pct >= 60:
            grade = "C"
        elif pct >= 50:
            grade = "D"
        else:
            grade = "F"

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "PASS": 0, "INFO": 0}
        for f in self.findings:
            sev = f["severity"]
            counts[sev] = counts.get(sev, 0) + 1

        return {
            "timestamp": self.timestamp,
            "score": round(self.score_total, 1),
            "max_score": self.score_max,
            "percentage": round(pct, 1),
            "grade": grade,
            "summary_counts": counts,
            "findings": self.findings
        }

    def print_cli_report(self, summary):
        print(f"\n{Colors.BOLD}{Colors.HEADER}====================================================================")
        print("                   UBUNTU SECURITY AUDIT REPORT")
        print(f"===================================================================={Colors.ENDC}\n")
        print(f"{Colors.BOLD}Timestamp:{Colors.ENDC} {summary['timestamp']}")
        print(f"{Colors.BOLD}Security Score:{Colors.ENDC} {summary['score']} / {summary['max_score']} ({summary['percentage']}%)")
        
        grade_color = Colors.OKGREEN if summary['grade'] in ['A+', 'A'] else (Colors.WARNING if summary['grade'] in ['B', 'C'] else Colors.FAIL)
        print(f"{Colors.BOLD}Overall Grade:{Colors.ENDC} {grade_color}{Colors.BOLD}{summary['grade']}{Colors.ENDC}\n")

    def export_html(self, summary, output_file="security_report.html"):
        pass

def main():
    auditor = SecurityAuditor()
    summary = auditor.run_all()
    auditor.print_cli_report(summary)

if __name__ == "__main__":
    main()
