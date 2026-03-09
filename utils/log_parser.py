"""
Log Parser Module

Parses alert text and extracts structured information from security alerts.
"""

import re
from typing import Dict, Any, Optional
from datetime import datetime


class LogParser:
    """
    Parses security alert text and extracts structured components.
    """
    
    def __init__(self):
        # Common alert field patterns
        self.patterns = {
            'timestamp': r'\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}',
            'severity': r'(?:severity|priority|level)[:\s]*(critical|high|medium|low|info)',
            'source': r'(?:source|src)[:\s]*([\w\.-]+)',
            'destination': r'(?:destination|dst|dest)[:\s]*([\w\.-]+)',
            'user': r'(?:user|username|account)[:\s]*([\w\.-]+)',
            'host': r'(?:host|hostname|computer)[:\s]*([\w\.-]+)',
            'action': r'(?:action|event)[:\s]*(\w+)',
        }
    
    def parse(self, alert_text: str) -> Dict[str, Any]:
        """
        Parse alert text and extract structured information.
        
        Args:
            alert_text: Raw alert text
            
        Returns:
            Dictionary containing parsed alert components
        """
        if not alert_text or not alert_text.strip():
            return {
                'raw_text': '',
                'parsed_fields': {},
                'alert_type': 'unknown',
                'parse_timestamp': datetime.now().isoformat()
            }
        
        parsed = {
            'raw_text': alert_text.strip(),
            'parsed_fields': {},
            'alert_type': self._detect_alert_type(alert_text),
            'parse_timestamp': datetime.now().isoformat()
        }
        
        # Extract common fields
        for field_name, pattern in self.patterns.items():
            match = re.search(pattern, alert_text, re.IGNORECASE)
            if match:
                parsed['parsed_fields'][field_name] = match.group(1) if match.groups() else match.group(0)
        
        # Extract alert title/name (first line or bracketed content)
        title_match = re.search(r'^([^\n]+)', alert_text)
        if title_match:
            parsed['parsed_fields']['title'] = title_match.group(1).strip()[:200]
        
        return parsed
    
    def _detect_alert_type(self, alert_text: str) -> str:
        """
        Detect the type of security alert based on keywords.
        
        Args:
            alert_text: Raw alert text
            
        Returns:
            Alert type string
        """
        alert_lower = alert_text.lower()
        
        alert_types = {
            'phishing': ['phishing', 'suspicious email', 'malicious link', 'credential harvest'],
            'malware': ['malware', 'virus', 'trojan', 'ransomware', 'backdoor', 'rootkit'],
            'brute_force': ['brute force', 'failed login', 'authentication failure', 'multiple attempts'],
            'lateral_movement': ['lateral movement', 'pass the hash', 'remote execution', 'psexec'],
            'data_exfiltration': ['exfiltration', 'data leak', 'unauthorized transfer', 'large upload'],
            'privilege_escalation': ['privilege escalation', 'admin access', 'elevated privileges'],
            'command_and_control': ['c2', 'c&c', 'beacon', 'command and control', 'callback'],
            'reconnaissance': ['scan', 'enumeration', 'discovery', 'reconnaissance', 'port scan'],
            'insider_threat': ['insider', 'policy violation', 'unauthorized access'],
            'denial_of_service': ['dos', 'ddos', 'denial of service', 'flood'],
        }
        
        for alert_type, keywords in alert_types.items():
            if any(kw in alert_lower for kw in keywords):
                return alert_type
        
        return 'unknown'
    
    def normalize_text(self, text: str) -> str:
        """
        Normalize alert text for better processing.
        
        Args:
            text: Raw text
            
        Returns:
            Normalized text
        """
        if not text:
            return ''
        
        # Remove excessive whitespace
        text = re.sub(r'\s+', ' ', text)
        # Remove special characters but keep relevant ones
        text = re.sub(r'[^\w\s\-\._@:/\\]', '', text)
        return text.strip()
