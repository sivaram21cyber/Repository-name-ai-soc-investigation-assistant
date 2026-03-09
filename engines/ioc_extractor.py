"""
IOC Extractor Engine

Extracts Indicators of Compromise (IOCs) from alert text including:
- IP addresses (IPv4 and IPv6)
- Domains
- URLs
- File hashes (MD5, SHA1, SHA256)
- Usernames
- Hostnames
- Process names
"""

import re
from typing import Dict, List, Set
import logging

logger = logging.getLogger(__name__)


class IOCExtractor:
    """
    Extracts various types of IOCs from text using regex patterns.
    """
    
    def __init__(self):
        # Compile regex patterns for better performance
        self.patterns = {
            'ipv4': re.compile(
                r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
                r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
            ),
            'ipv6': re.compile(
                r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|'
                r'\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|'
                r'\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b'
            ),
            'domain': re.compile(
                r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
                r'(?:com|org|net|edu|gov|mil|int|io|co|info|biz|xyz|top|'
                r'ru|cn|de|uk|fr|jp|br|it|nl|au|ca|es|pl|ch|be|se|at|dk|'
                r'no|fi|cz|pt|gr|hu|ro|bg|hr|sk|lt|lv|ee|si|lu|mt|cy|is|'
                r'local|internal|corp|lan|onion)\b',
                re.IGNORECASE
            ),
            'url': re.compile(
                r'https?://[^\s<>"\']+'   ,
                re.IGNORECASE
            ),
            'md5': re.compile(
                r'\b[a-fA-F0-9]{32}\b'
            ),
            'sha1': re.compile(
                r'\b[a-fA-F0-9]{40}\b'
            ),
            'sha256': re.compile(
                r'\b[a-fA-F0-9]{64}\b'
            ),
            'email': re.compile(
                r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
            ),
            'mac_address': re.compile(
                r'\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b'
            ),
            'windows_path': re.compile(
                r'[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*'
            ),
            'unix_path': re.compile(
                r'(?:/[^/\s]+)+'
            ),
        }
        
        # Process name patterns (common malicious process names)
        self.process_patterns = re.compile(
            r'\b(?:cmd\.exe|powershell\.exe|pwsh\.exe|wscript\.exe|cscript\.exe|'
            r'mshta\.exe|rundll32\.exe|regsvr32\.exe|certutil\.exe|bitsadmin\.exe|'
            r'msiexec\.exe|schtasks\.exe|at\.exe|wmic\.exe|psexec\.exe|'
            r'mimikatz\.exe|procdump\.exe|lazagne\.exe|'
            r'[a-zA-Z0-9_-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|scr|pif))\b',
            re.IGNORECASE
        )
        
        # Username patterns
        self.username_patterns = re.compile(
            r'(?:user(?:name)?|account|login|uid)[:\s=]+([a-zA-Z0-9_.\\-]+)',
            re.IGNORECASE
        )
        
        # Hostname patterns
        self.hostname_patterns = re.compile(
            r'(?:host(?:name)?|computer|machine|server|workstation)[:\s=]+([a-zA-Z0-9_.-]+)',
            re.IGNORECASE
        )
        
        # Common private IP ranges to optionally filter
        self.private_ip_patterns = [
            re.compile(r'^10\.'),
            re.compile(r'^172\.(?:1[6-9]|2[0-9]|3[01])\.'),
            re.compile(r'^192\.168\.'),
            re.compile(r'^127\.'),
            re.compile(r'^169\.254\.'),
        ]
    
    def extract_all(self, text: str, include_private_ips: bool = True) -> Dict[str, List[str]]:
        """
        Extract all IOCs from text.
        
        Args:
            text: Input text to analyze
            include_private_ips: Whether to include private IP addresses
            
        Returns:
            Dictionary with IOC types as keys and lists of unique IOCs as values
        """
        if not text:
            return self._empty_result()
        
        results = {
            'ip_addresses': [],
            'domains': [],
            'urls': [],
            'hashes': [],
            'emails': [],
            'usernames': [],
            'hostnames': [],
            'processes': [],
            'file_paths': [],
            'mac_addresses': [],
        }
        
        # Extract IPs
        ipv4_matches = set(self.patterns['ipv4'].findall(text))
        ipv6_matches = set(self.patterns['ipv6'].findall(text))
        
        if not include_private_ips:
            ipv4_matches = {ip for ip in ipv4_matches if not self._is_private_ip(ip)}
        
        results['ip_addresses'] = list(ipv4_matches | ipv6_matches)
        
        # Extract URLs (before domains to avoid duplication)
        urls = set(self.patterns['url'].findall(text))
        results['urls'] = list(urls)
        
        # Extract domains (excluding those in URLs)
        domains = set(self.patterns['domain'].findall(text))
        # Filter out common false positives
        domains = {d for d in domains if not self._is_common_domain(d)}
        results['domains'] = list(domains)
        
        # Extract hashes
        hashes = set()
        hashes.update(self.patterns['sha256'].findall(text))
        hashes.update(self.patterns['sha1'].findall(text))
        hashes.update(self.patterns['md5'].findall(text))
        results['hashes'] = list(hashes)
        
        # Extract emails
        emails = set(self.patterns['email'].findall(text))
        results['emails'] = list(emails)
        
        # Extract usernames
        username_matches = self.username_patterns.findall(text)
        results['usernames'] = list(set(username_matches))
        
        # Extract hostnames
        hostname_matches = self.hostname_patterns.findall(text)
        results['hostnames'] = list(set(hostname_matches))
        
        # Extract processes
        processes = set(self.process_patterns.findall(text))
        results['processes'] = list(processes)
        
        # Extract file paths
        win_paths = set(self.patterns['windows_path'].findall(text))
        unix_paths = set(self.patterns['unix_path'].findall(text))
        # Filter out short/common paths
        unix_paths = {p for p in unix_paths if len(p) > 5 and not p.startswith('/api/')}
        results['file_paths'] = list(win_paths | unix_paths)
        
        # Extract MAC addresses
        mac_addresses = set(self.patterns['mac_address'].findall(text))
        results['mac_addresses'] = list(mac_addresses)
        
        return results
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private range."""
        return any(pattern.match(ip) for pattern in self.private_ip_patterns)
    
    def _is_common_domain(self, domain: str) -> bool:
        """Check if domain is a common false positive."""
        common = {
            'microsoft.com', 'google.com', 'windows.com', 'office.com',
            'example.com', 'localhost.local', 'test.local'
        }
        return domain.lower() in common
    
    def _empty_result(self) -> Dict[str, List[str]]:
        """Return empty result structure."""
        return {
            'ip_addresses': [],
            'domains': [],
            'urls': [],
            'hashes': [],
            'emails': [],
            'usernames': [],
            'hostnames': [],
            'processes': [],
            'file_paths': [],
            'mac_addresses': [],
        }
    
    def get_ioc_summary(self, iocs: Dict[str, List[str]]) -> str:
        """
        Generate a human-readable summary of extracted IOCs.
        
        Args:
            iocs: IOC dictionary from extract_all()
            
        Returns:
            Formatted summary string
        """
        lines = []
        for ioc_type, values in iocs.items():
            if values:
                lines.append(f"{ioc_type.replace('_', ' ').title()}: {len(values)} found")
                for v in values[:5]:  # Show first 5
                    lines.append(f"  - {v}")
                if len(values) > 5:
                    lines.append(f"  ... and {len(values) - 5} more")
        
        return "\n".join(lines) if lines else "No IOCs extracted"
