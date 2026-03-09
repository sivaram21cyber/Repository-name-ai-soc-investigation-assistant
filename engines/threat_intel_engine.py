"""
Threat Intelligence Engine

Mock threat intelligence enrichment for IOCs.
Provides offline reputation and context data for security analysis.
"""

import os
import json
import hashlib
from typing import Dict, Any, List, Optional
import logging
import random

logger = logging.getLogger(__name__)


class ThreatIntelEngine:
    """
    Mock threat intelligence engine for offline IOC enrichment.
    """
    
    def __init__(self, threat_intel_dir: str = None):
        """
        Initialize threat intelligence engine.
        
        Args:
            threat_intel_dir: Directory containing threat intel data files
        """
        if threat_intel_dir is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            threat_intel_dir = os.path.join(base_dir, 'data', 'threat_intel')
        
        self.threat_intel_dir = threat_intel_dir
        self.intel_data = {
            'ip_addresses': {},
            'domains': {},
            'hashes': {},
            'urls': {}
        }
        self._load_intel_data()
    
    def _load_intel_data(self):
        """
        Load threat intelligence data from files.
        """
        if not os.path.exists(self.threat_intel_dir):
            logger.warning(f"Threat intel directory not found: {self.threat_intel_dir}")
            return
        
        # Load each intel type
        for intel_type in ['ip_addresses', 'domains', 'hashes', 'urls']:
            filepath = os.path.join(self.threat_intel_dir, f"{intel_type}.json")
            if os.path.exists(filepath):
                try:
                    with open(filepath, 'r') as f:
                        self.intel_data[intel_type] = json.load(f)
                except Exception as e:
                    logger.error(f"Error loading {intel_type} intel: {e}")
    
    def enrich_iocs(self, iocs: Dict[str, List[str]]) -> Dict[str, Any]:
        """
        Enrich extracted IOCs with threat intelligence.
        
        Args:
            iocs: Dictionary of IOCs by type
            
        Returns:
            Enrichment results
        """
        results = {
            'enrichments': {},
            'summary': {
                'total_iocs': 0,
                'known_malicious': 0,
                'known_suspicious': 0,
                'unknown': 0
            }
        }
        
        # Enrich IP addresses
        for ip in iocs.get('ip_addresses', []):
            intel = self._lookup_ip(ip)
            results['enrichments'][ip] = intel
            self._update_summary(results['summary'], intel)
        
        # Enrich domains
        for domain in iocs.get('domains', []):
            intel = self._lookup_domain(domain)
            results['enrichments'][domain] = intel
            self._update_summary(results['summary'], intel)
        
        # Enrich hashes
        for hash_val in iocs.get('hashes', []):
            intel = self._lookup_hash(hash_val)
            results['enrichments'][hash_val] = intel
            self._update_summary(results['summary'], intel)
        
        # Enrich URLs
        for url in iocs.get('urls', []):
            intel = self._lookup_url(url)
            results['enrichments'][url] = intel
            self._update_summary(results['summary'], intel)
        
        return results
    
    def _lookup_ip(self, ip: str) -> Dict[str, Any]:
        """
        Look up threat intel for an IP address.
        """
        if ip in self.intel_data['ip_addresses']:
            return self.intel_data['ip_addresses'][ip]
        
        # Generate mock intel based on IP patterns
        return self._generate_mock_intel('ip', ip)
    
    def _lookup_domain(self, domain: str) -> Dict[str, Any]:
        """
        Look up threat intel for a domain.
        """
        if domain in self.intel_data['domains']:
            return self.intel_data['domains'][domain]
        
        return self._generate_mock_intel('domain', domain)
    
    def _lookup_hash(self, hash_val: str) -> Dict[str, Any]:
        """
        Look up threat intel for a file hash.
        """
        if hash_val in self.intel_data['hashes']:
            return self.intel_data['hashes'][hash_val]
        
        return self._generate_mock_intel('hash', hash_val)
    
    def _lookup_url(self, url: str) -> Dict[str, Any]:
        """
        Look up threat intel for a URL.
        """
        if url in self.intel_data['urls']:
            return self.intel_data['urls'][url]
        
        return self._generate_mock_intel('url', url)
    
    def _generate_mock_intel(self, ioc_type: str, value: str) -> Dict[str, Any]:
        """
        Generate mock threat intel for unknown IOCs.
        Uses deterministic randomness based on IOC value for consistency.
        """
        # Use hash of value for deterministic results
        hash_int = int(hashlib.md5(value.encode()).hexdigest()[:8], 16)
        random.seed(hash_int)
        
        # Determine reputation (weighted toward unknown/clean)
        rep_roll = random.random()
        if rep_roll < 0.1:
            reputation = 'malicious'
            threat_score = random.randint(80, 100)
        elif rep_roll < 0.25:
            reputation = 'suspicious'
            threat_score = random.randint(40, 79)
        elif rep_roll < 0.5:
            reputation = 'clean'
            threat_score = random.randint(0, 20)
        else:
            reputation = 'unknown'
            threat_score = None
        
        threat_types = [
            'botnet', 'malware', 'phishing', 'spam', 'scanner',
            'c2', 'tor_exit', 'proxy', 'vpn', 'hosting'
        ]
        
        result = {
            'ioc_type': ioc_type,
            'value': value,
            'reputation': reputation,
            'threat_score': threat_score,
            'source': 'mock_intel_db',
            'first_seen': None,
            'last_seen': None,
            'threat_context': ''
        }
        
        if reputation == 'malicious':
            result['threat_types'] = random.sample(threat_types, random.randint(1, 3))
            result['threat_context'] = f"Associated with {', '.join(result['threat_types'])} activity"
        elif reputation == 'suspicious':
            result['threat_types'] = random.sample(threat_types, 1)
            result['threat_context'] = f"Potentially associated with {result['threat_types'][0]} activity"
        elif reputation == 'clean':
            result['threat_context'] = 'No known malicious associations'
        else:
            result['threat_context'] = 'No threat intelligence data available'
        
        return result
    
    def _update_summary(self, summary: Dict[str, int], intel: Dict[str, Any]):
        """
        Update summary statistics based on intel result.
        """
        summary['total_iocs'] += 1
        reputation = intel.get('reputation', 'unknown')
        
        if reputation == 'malicious':
            summary['known_malicious'] += 1
        elif reputation == 'suspicious':
            summary['known_suspicious'] += 1
        else:
            summary['unknown'] += 1
    
    def get_summary_text(self, results: Dict[str, Any]) -> str:
        """
        Generate human-readable summary of enrichment results.
        """
        summary = results.get('summary', {})
        lines = [
            f"Total IOCs analyzed: {summary.get('total_iocs', 0)}",
            f"Known malicious: {summary.get('known_malicious', 0)}",
            f"Suspicious: {summary.get('known_suspicious', 0)}",
            f"Unknown/Clean: {summary.get('unknown', 0)}"
        ]
        return "\n".join(lines)
