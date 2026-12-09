"""
MITRE ATT&CK Mapper Engine

Maps security alerts to MITRE ATT&CK techniques based on
keywords, behaviors, and indicators in the alert text.
"""

import re
from typing import List, Dict, Any
import logging

from utils.text_match import contains_keyword

logger = logging.getLogger(__name__)


class MITREMapper:
    """
    Maps alert text to relevant MITRE ATT&CK techniques.
    """
    
    def __init__(self):
        # MITRE ATT&CK technique database (subset of common techniques)
        self.techniques = {
            # Initial Access
            'T1566': {
                'name': 'Phishing',
                'tactic': 'Initial Access',
                'description': 'Adversaries may send phishing messages to gain access to victim systems.',
                'keywords': ['phishing', 'spearphishing', 'malicious email', 'suspicious attachment', 
                            'credential harvest', 'fake login', 'email link']
            },
            'T1566.001': {
                'name': 'Phishing: Spearphishing Attachment',
                'tactic': 'Initial Access',
                'description': 'Adversaries may send spearphishing emails with a malicious attachment.',
                'keywords': ['attachment', 'macro', 'document', 'spreadsheet', 'malicious file']
            },
            'T1190': {
                'name': 'Exploit Public-Facing Application',
                'tactic': 'Initial Access',
                'description': 'Adversaries may exploit vulnerabilities in internet-facing applications.',
                'keywords': ['exploit', 'vulnerability', 'cve', 'rce', 'injection', 'web attack']
            },
            'T1133': {
                'name': 'External Remote Services',
                'tactic': 'Initial Access',
                'description': 'Adversaries may leverage external-facing remote services to gain access.',
                'keywords': ['vpn', 'rdp', 'ssh', 'remote access', 'citrix', 'terminal services']
            },
            
            # Execution
            'T1059': {
                'name': 'Command and Scripting Interpreter',
                'tactic': 'Execution',
                'description': 'Adversaries may abuse command and script interpreters to execute commands.',
                'keywords': ['powershell', 'cmd', 'bash', 'script', 'wscript', 'cscript', 'python', 'vbscript']
            },
            'T1059.001': {
                'name': 'PowerShell',
                'tactic': 'Execution',
                'description': 'Adversaries may abuse PowerShell for execution.',
                'keywords': ['powershell', 'pwsh', 'invoke-expression', 'iex', 'encodedcommand', '-enc']
            },
            'T1204': {
                'name': 'User Execution',
                'tactic': 'Execution',
                'description': 'Adversary relies on user to execute malicious code.',
                'keywords': ['user executed', 'double-click', 'opened file', 'ran program']
            },
            
            # Persistence
            'T1547': {
                'name': 'Boot or Logon Autostart Execution',
                'tactic': 'Persistence',
                'description': 'Adversaries may configure persistence via autostart mechanisms.',
                'keywords': ['autorun', 'startup', 'registry run', 'scheduled task', 'logon script']
            },
            'T1053': {
                'name': 'Scheduled Task/Job',
                'tactic': 'Persistence',
                'description': 'Adversaries may abuse task scheduling to execute malicious code.',
                'keywords': ['scheduled task', 'schtasks', 'cron', 'at job', 'task scheduler']
            },
            
            # Privilege Escalation
            'T1548': {
                'name': 'Abuse Elevation Control Mechanism',
                'tactic': 'Privilege Escalation',
                'description': 'Adversaries may bypass UAC or sudo to elevate privileges.',
                'keywords': ['uac bypass', 'privilege escalation', 'sudo', 'runas', 'elevation']
            },
            'T1068': {
                'name': 'Exploitation for Privilege Escalation',
                'tactic': 'Privilege Escalation',
                'description': 'Adversaries may exploit vulnerabilities to escalate privileges.',
                'keywords': ['local privilege escalation', 'lpe', 'kernel exploit', 'root', 'admin']
            },
            
            # Defense Evasion
            'T1070': {
                'name': 'Indicator Removal',
                'tactic': 'Defense Evasion',
                'description': 'Adversaries may delete or modify artifacts to remove evidence.',
                'keywords': ['clear logs', 'delete history', 'remove evidence', 'wipe', 'timestomp']
            },
            'T1027': {
                'name': 'Obfuscated Files or Information',
                'tactic': 'Defense Evasion',
                'description': 'Adversaries may obfuscate content to evade detection.',
                'keywords': ['obfuscation', 'encoded', 'base64', 'encrypted payload', 'packed']
            },
            'T1562': {
                'name': 'Impair Defenses',
                'tactic': 'Defense Evasion',
                'description': 'Adversaries may disable security tools.',
                'keywords': ['disable antivirus', 'stop service', 'kill process', 'tamper protection']
            },
            
            # Credential Access
            'T1110': {
                'name': 'Brute Force',
                'tactic': 'Credential Access',
                'description': 'Adversaries may use brute force to gain access to accounts.',
                'keywords': ['brute force', 'password spray', 'credential stuffing', 'failed login', 
                            'authentication failure', 'multiple attempts']
            },
            'T1003': {
                'name': 'OS Credential Dumping',
                'tactic': 'Credential Access',
                'description': 'Adversaries may dump credentials from the OS.',
                'keywords': ['mimikatz', 'lsass', 'credential dump', 'password hash', 'ntds', 'sam database', 'sam hive', 'hklm\\sam']
            },
            'T1555': {
                'name': 'Credentials from Password Stores',
                'tactic': 'Credential Access',
                'description': 'Adversaries may search password stores for credentials.',
                'keywords': ['password manager', 'keychain', 'credential store', 'browser passwords']
            },
            
            # Discovery
            'T1046': {
                'name': 'Network Service Discovery',
                'tactic': 'Discovery',
                'description': 'Adversaries may scan for services running on remote hosts.',
                'keywords': ['port scan', 'network scan', 'service discovery', 'nmap', 'masscan']
            },
            'T1087': {
                'name': 'Account Discovery',
                'tactic': 'Discovery',
                'description': 'Adversaries may attempt to get a list of accounts.',
                'keywords': ['user enumeration', 'account discovery', 'net user', 'ldap query']
            },
            
            # Lateral Movement
            'T1021': {
                'name': 'Remote Services',
                'tactic': 'Lateral Movement',
                'description': 'Adversaries may use remote services to move laterally.',
                'keywords': ['lateral movement', 'remote desktop', 'psexec', 'wmi', 'winrm', 'ssh']
            },
            'T1550': {
                'name': 'Use Alternate Authentication Material',
                'tactic': 'Lateral Movement',
                'description': 'Adversaries may use alternate authentication material.',
                'keywords': ['pass the hash', 'pass the ticket', 'kerberos', 'golden ticket', 'silver ticket']
            },
            
            # Collection
            'T1560': {
                'name': 'Archive Collected Data',
                'tactic': 'Collection',
                'description': 'Adversaries may compress or encrypt collected data.',
                'keywords': ['archive', 'compress', 'zip', 'rar', '7z', 'data staging']
            },
            'T1113': {
                'name': 'Screen Capture',
                'tactic': 'Collection',
                'description': 'Adversaries may capture screenshots.',
                'keywords': ['screenshot', 'screen capture', 'screen grab']
            },
            
            # Command and Control
            'T1071': {
                'name': 'Application Layer Protocol',
                'tactic': 'Command and Control',
                'description': 'Adversaries may communicate using application layer protocols.',
                'keywords': ['c2', 'c&c', 'beacon', 'callback', 'http', 'https', 'dns tunneling']
            },
            'T1105': {
                'name': 'Ingress Tool Transfer',
                'tactic': 'Command and Control',
                'description': 'Adversaries may transfer tools into the environment.',
                'keywords': ['download', 'certutil', 'bitsadmin', 'wget', 'curl', 'tool transfer']
            },
            
            # Exfiltration
            'T1041': {
                'name': 'Exfiltration Over C2 Channel',
                'tactic': 'Exfiltration',
                'description': 'Adversaries may steal data over their C2 channel.',
                'keywords': ['exfiltration', 'data theft', 'data leak', 'upload', 'send data']
            },
            'T1048': {
                'name': 'Exfiltration Over Alternative Protocol',
                'tactic': 'Exfiltration',
                'description': 'Adversaries may use alternative protocols to exfiltrate data.',
                'keywords': ['ftp upload', 'dns exfil', 'dns exfiltration', 'icmp tunnel', 'alternative protocol']
            },
            'T1567': {
                'name': 'Exfiltration Over Web Service',
                'tactic': 'Exfiltration',
                'description': 'Adversaries may use web services to exfiltrate data.',
                'keywords': ['cloud upload', 'dropbox', 'google drive', 'onedrive', 'pastebin']
            },
            
            # Impact
            'T1486': {
                'name': 'Data Encrypted for Impact',
                'tactic': 'Impact',
                'description': 'Adversaries may encrypt data to disrupt operations (ransomware).',
                'keywords': ['ransomware', 'encrypt', 'ransom', 'locked files']
            },
            'T1489': {
                'name': 'Service Stop',
                'tactic': 'Impact',
                'description': 'Adversaries may stop services to render systems unusable.',
                'keywords': ['stop service', 'disable service', 'service terminated']
            },
        }
    
    def map_techniques(self, alert_text: str, max_techniques: int = 5) -> List[Dict[str, Any]]:
        """
        Map alert text to relevant MITRE ATT&CK techniques.
        
        Args:
            alert_text: Alert text to analyze
            max_techniques: Maximum number of techniques to return
            
        Returns:
            List of matched techniques with scores
        """
        if not alert_text:
            return []
        
        matches = []
        
        for technique_id, technique in self.techniques.items():
            score = 0
            matched_keywords = []
            
            for keyword in technique['keywords']:
                if contains_keyword(alert_text, keyword):
                    score += 1
                    matched_keywords.append(keyword)
            
            if score > 0:
                matches.append({
                    'technique_id': technique_id,
                    'name': technique['name'],
                    'tactic': technique['tactic'],
                    'description': technique['description'],
                    'score': score,
                    'matched_keywords': matched_keywords
                })
        
        # Sort by score (descending) and return top matches
        matches.sort(key=lambda x: x['score'], reverse=True)
        return matches[:max_techniques]
    
    def get_technique_by_id(self, technique_id: str) -> Dict[str, Any]:
        """
        Get technique details by ID.
        
        Args:
            technique_id: MITRE ATT&CK technique ID
            
        Returns:
            Technique dictionary or empty dict if not found
        """
        return self.techniques.get(technique_id, {})
    
    def get_techniques_by_tactic(self, tactic: str) -> List[Dict[str, Any]]:
        """
        Get all techniques for a specific tactic.
        
        Args:
            tactic: MITRE ATT&CK tactic name
            
        Returns:
            List of techniques for the tactic
        """
        return [
            {'technique_id': tid, **tech}
            for tid, tech in self.techniques.items()
            if tech['tactic'].lower() == tactic.lower()
        ]
