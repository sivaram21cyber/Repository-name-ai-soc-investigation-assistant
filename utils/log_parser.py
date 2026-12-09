"""
Log Parser Module

Parses alert text and extracts structured information from security alerts.
"""

import re
from typing import Dict, Any, Optional
from datetime import datetime

from utils.text_match import (
    ACTION_LABELS, DEST_LABELS, HOST_LABELS, SEVERITY_LABELS, SOURCE_LABELS, USER_LABELS,
    contains_keyword, labeled_value,
)

SEVERITY_VALUES = {'critical', 'high', 'medium', 'low', 'info', 'informational'}


class LogParser:
    """
    Parses security alert text and extracts structured components.
    """
    
    def __init__(self):
        # Fields are read only when written as "Label: value" or "label=value".
        # Free-text matching here used to return user = "name" for "Username: bob"
        # and destination = "IP" for "Destination IP: 1.2.3.4".
        self.timestamp_pattern = re.compile(r'\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}')
        self.field_labels = {
            'source': SOURCE_LABELS,
            'destination': DEST_LABELS,
            'user': USER_LABELS,
            'host': HOST_LABELS,
            'action': ACTION_LABELS,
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
        fields = parsed['parsed_fields']
        ts = self.timestamp_pattern.search(alert_text)
        if ts:
            fields['timestamp'] = ts.group(0)
        severity = labeled_value(alert_text, SEVERITY_LABELS)
        if severity and severity.lower() in SEVERITY_VALUES:
            fields['severity'] = severity.lower()
        for field_name, labels in self.field_labels.items():
            value = labeled_value(alert_text, labels)
            if value:
                fields[field_name] = value
        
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
        
        # Whole-word matching: "c2" must not fire on a hash that contains "c2"
        for alert_type, keywords in alert_types.items():
            if any(contains_keyword(alert_text, kw) for kw in keywords):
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
