"""
Investigation Source Engine

Suggests relevant data sources for investigating alerts based on
IOC types, alert categories, and available security tools.
"""

import os
import json
from typing import Dict, Any, List, Optional, Set
import logging

logger = logging.getLogger(__name__)


class InvestigationSourceEngine:
    """
    Suggests investigation data sources based on alert context.
    """
    
    def __init__(self, config_path: str = None, authorized_scanners_path: str = None):
        """
        Initialize the investigation source engine.
        
        Args:
            config_path: Path to investigation_sources.json
            authorized_scanners_path: Path to authorized_scanners.json
        """
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        
        if config_path is None:
            config_path = os.path.join(base_dir, 'data', 'investigation_sources.json')
        if authorized_scanners_path is None:
            authorized_scanners_path = os.path.join(base_dir, 'data', 'authorized_scanners.json')
        
        self.config_path = config_path
        self.authorized_scanners_path = authorized_scanners_path
        self.sources = []
        self.authorized_scanners = []
        self._load_config()
    
    def _load_config(self):
        """
        Load investigation sources and authorized scanners configuration.
        """
        # Load investigation sources
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, 'r') as f:
                    data = json.load(f)
                    self.sources = data.get('sources', []) if isinstance(data, dict) else data
            except Exception as e:
                logger.error(f"Error loading investigation sources: {e}")
        else:
            logger.warning(f"Investigation sources file not found: {self.config_path}")
            self.sources = self._get_default_sources()
        
        # Load authorized scanners
        if os.path.exists(self.authorized_scanners_path):
            try:
                with open(self.authorized_scanners_path, 'r') as f:
                    data = json.load(f)
                    self.authorized_scanners = data.get('scanners', []) if isinstance(data, dict) else data
            except Exception as e:
                logger.error(f"Error loading authorized scanners: {e}")
    
    def _get_default_sources(self) -> List[Dict[str, Any]]:
        """
        Return default investigation sources if config file is missing.
        """
        return [
            {
                "name": "EDR Platform",
                "type": "EDR",
                "description": "Endpoint detection and response for host-based investigation",
                "relevance": ["malware", "process", "host", "file"],
                "queries": ["Process timeline", "File activity", "Network connections"]
            },
            {
                "name": "SIEM",
                "type": "SIEM",
                "description": "Security event correlation and log analysis",
                "relevance": ["all"],
                "queries": ["Event correlation", "Timeline analysis", "User activity"]
            },
            {
                "name": "Firewall Logs",
                "type": "Firewall",
                "description": "Network traffic and connection data",
                "relevance": ["ip", "network", "connection", "port"],
                "queries": ["Connection logs", "Blocked traffic", "Traffic volume"]
            }
        ]
    
    def suggest_sources(
        self,
        alert_type: str = None,
        iocs: Dict[str, List[str]] = None,
        mitre_techniques: List[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        Suggest relevant investigation sources based on alert context.
        
        Args:
            alert_type: Type of alert (phishing, malware, etc.)
            iocs: Extracted IOCs by type
            mitre_techniques: Mapped MITRE techniques
            
        Returns:
            List of relevant investigation sources with recommendations
        """
        if not self.sources:
            return []
        
        # Build relevance keywords from context
        relevance_keywords: Set[str] = set()
        
        if alert_type:
            relevance_keywords.add(alert_type.lower())
        
        if iocs:
            # Add IOC type-based keywords
            if iocs.get('ip_addresses'):
                relevance_keywords.update(['ip', 'network', 'connection'])
            if iocs.get('domains'):
                relevance_keywords.update(['domain', 'dns', 'network'])
            if iocs.get('urls'):
                relevance_keywords.update(['url', 'web', 'proxy'])
            if iocs.get('hashes'):
                relevance_keywords.update(['file', 'hash', 'malware'])
            if iocs.get('processes'):
                relevance_keywords.update(['process', 'host', 'endpoint'])
            if iocs.get('usernames'):
                relevance_keywords.update(['user', 'identity', 'authentication'])
            if iocs.get('hostnames'):
                relevance_keywords.update(['host', 'endpoint', 'asset'])
            if iocs.get('emails'):
                relevance_keywords.update(['email', 'phishing', 'mail'])
        
        if mitre_techniques:
            # Add tactic-based keywords
            for tech in mitre_techniques:
                tactic = tech.get('tactic', '').lower()
                if 'credential' in tactic:
                    relevance_keywords.update(['identity', 'authentication', 'ad'])
                if 'lateral' in tactic:
                    relevance_keywords.update(['network', 'host', 'endpoint'])
                if 'exfiltration' in tactic:
                    relevance_keywords.update(['network', 'proxy', 'dlp'])
                if 'execution' in tactic:
                    relevance_keywords.update(['process', 'endpoint', 'host'])
        
        # Score and rank sources
        scored_sources = []
        for source in self.sources:
            score = 0
            source_relevance = set(r.lower() for r in source.get('relevance', []))
            
            # Check for 'all' relevance
            if 'all' in source_relevance:
                score += 1
            
            # Score based on keyword matches
            for keyword in relevance_keywords:
                if keyword in source_relevance:
                    score += 2
                # Also check name and type
                if keyword in source.get('name', '').lower():
                    score += 1
                if keyword in source.get('type', '').lower():
                    score += 1
            
            if score > 0:
                scored_sources.append({
                    **source,
                    '_relevance_score': score
                })
        
        # Sort by score and return
        scored_sources.sort(key=lambda x: x['_relevance_score'], reverse=True)
        return scored_sources
    
    def is_authorized_scanner(self, ip: str) -> bool:
        """
        Check if an IP belongs to an authorized vulnerability scanner.
        
        Args:
            ip: IP address to check
            
        Returns:
            True if IP is an authorized scanner
        """
        for scanner in self.authorized_scanners:
            if ip in scanner.get('ip_addresses', []):
                return True
            # Check CIDR ranges (simplified)
            for cidr in scanner.get('ip_ranges', []):
                if self._ip_in_cidr(ip, cidr):
                    return True
        return False
    
    def get_scanner_info(self, ip: str) -> Optional[Dict[str, Any]]:
        """
        Get information about an authorized scanner by IP.
        
        Args:
            ip: IP address to look up
            
        Returns:
            Scanner info or None
        """
        for scanner in self.authorized_scanners:
            if ip in scanner.get('ip_addresses', []):
                return scanner
        return None
    
    def _ip_in_cidr(self, ip: str, cidr: str) -> bool:
        """
        Simple CIDR check (for /24 and /16 networks).
        """
        try:
            if '/' not in cidr:
                return ip == cidr
            
            network, prefix = cidr.split('/')
            prefix = int(prefix)
            
            ip_parts = [int(p) for p in ip.split('.')]
            net_parts = [int(p) for p in network.split('.')]
            
            if prefix == 24:
                return ip_parts[:3] == net_parts[:3]
            elif prefix == 16:
                return ip_parts[:2] == net_parts[:2]
            elif prefix == 8:
                return ip_parts[0] == net_parts[0]
            else:
                return ip == network
        except:
            return False
    
    def get_all_sources(self) -> List[Dict[str, Any]]:
        """
        Get all configured investigation sources.
        
        Returns:
            List of all sources
        """
        return self.sources
