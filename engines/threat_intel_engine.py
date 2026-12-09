"""
Threat Intelligence Engine

Offline IOC enrichment from local data only:

1. Curated entries in data/threat_intel/*.json (the bundled ones are fictitious
   demo data that use reserved IP ranges and example.* domains).
2. Plain-text blocklists dropped into data/threat_intel/feeds/, one indicator per
   line, '#' for comments. Exports such as abuse.ch Feodo Tracker (IPs), URLhaus
   (URLs) or MalwareBazaar (SHA256) work as they are. Every entry in a feed is
   treated as malicious and cited by file name.

An IOC that matches nothing is reported as "unknown". The engine never guesses a
verdict, because the result goes into the LLM prompt and an analyst may act on it.
"""

import ipaddress
import json
import logging
import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

INTEL_TYPES = ['ip_addresses', 'domains', 'hashes', 'urls']
HEX_RE = re.compile(r'^[a-f0-9]+$')


def classify_indicator(value: str) -> Optional[str]:
    """Work out which intel type a raw indicator belongs to."""
    v = value.strip()
    if not v:
        return None
    if re.match(r'^https?://', v, re.IGNORECASE):
        return 'urls'
    try:
        ipaddress.ip_address(v)
        return 'ip_addresses'
    except ValueError:
        pass
    if HEX_RE.match(v.lower()) and len(v) in (32, 40, 64):
        return 'hashes'
    if '.' in v and ' ' not in v and '/' not in v:
        return 'domains'
    return None


def normalise(intel_type: str, value: str) -> str:
    """Hashes and domains are case-insensitive, so store and look them up in lowercase."""
    v = value.strip()
    if intel_type in ('hashes', 'domains'):
        return v.lower().rstrip('.')
    return v


class ThreatIntelEngine:
    """Offline threat intelligence lookups. No verdict is ever invented."""

    def __init__(self, threat_intel_dir: str = None):
        if threat_intel_dir is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            threat_intel_dir = os.path.join(base_dir, 'data', 'threat_intel')

        self.threat_intel_dir = threat_intel_dir
        self.feeds_dir = os.path.join(threat_intel_dir, 'feeds')
        self.intel_data: Dict[str, Dict[str, Dict[str, Any]]] = {t: {} for t in INTEL_TYPES}
        self.feed_data: Dict[str, Dict[str, str]] = {t: {} for t in INTEL_TYPES}
        self.feed_files: List[str] = []

        self._load_curated()
        self._load_feeds()

    # ------------------------------------------------------------------ loading
    def _load_curated(self):
        """Load hand-curated entries (JSON keyed by indicator)."""
        if not os.path.isdir(self.threat_intel_dir):
            logger.warning(f"Threat intel directory not found: {self.threat_intel_dir}")
            return
        for intel_type in INTEL_TYPES:
            path = os.path.join(self.threat_intel_dir, f"{intel_type}.json")
            if not os.path.exists(path):
                continue
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    entries = json.load(f)
                self.intel_data[intel_type] = {normalise(intel_type, k): v for k, v in entries.items()}
            except (OSError, json.JSONDecodeError) as e:
                logger.error(f"Error loading {path}: {e}")

    def _load_feeds(self):
        """Load every *.txt / *.csv blocklist in the feeds folder."""
        if not os.path.isdir(self.feeds_dir):
            return
        for filename in sorted(os.listdir(self.feeds_dir)):
            if not filename.lower().endswith(('.txt', '.csv')):
                continue
            path = os.path.join(self.feeds_dir, filename)
            loaded = 0
            try:
                with open(path, 'r', encoding='utf-8', errors='replace') as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith('#'):
                            continue
                        # First column only, so "ip,port" or "url<TAB>tag" lines still work
                        token = re.split(r'[\s,;]+', line.strip('"'), maxsplit=1)[0].strip('"')
                        intel_type = classify_indicator(token)
                        if intel_type:
                            self.feed_data[intel_type].setdefault(normalise(intel_type, token), filename)
                            loaded += 1
            except OSError as e:
                logger.error(f"Error reading feed {path}: {e}")
                continue
            self.feed_files.append(filename)
            logger.info(f"Loaded {loaded} indicators from feed {filename}")

    def get_source_stats(self) -> Dict[str, int]:
        """How much intel is loaded, so the UI can say what a lookup was checked against."""
        return {
            'curated_entries': sum(len(v) for v in self.intel_data.values()),
            'feed_entries': sum(len(v) for v in self.feed_data.values()),
            'feed_files': len(self.feed_files),
        }

    # ------------------------------------------------------------------ lookups
    def _match(self, intel_type: str, value: str) -> Optional[Dict[str, Any]]:
        key = normalise(intel_type, value)
        curated = self.intel_data[intel_type].get(key)
        if curated:
            result = dict(curated)
            result.setdefault('value', value)
            result.setdefault('source', 'curated')
            return result
        feed = self.feed_data[intel_type].get(key)
        if feed:
            return {
                'ioc_type': intel_type,
                'value': value,
                'reputation': 'malicious',
                'threat_score': None,
                'threat_types': [],
                'threat_context': f"Listed in feed {feed}",
                'source': f"feed:{feed}",
            }
        return None

    @staticmethod
    def _no_match(ioc_type: str, value: str) -> Dict[str, Any]:
        return {
            'ioc_type': ioc_type,
            'value': value,
            'reputation': 'unknown',
            'threat_score': None,
            'threat_types': [],
            'threat_context': 'No match in local threat intel. This is not a clean verdict.',
            'source': None,
        }

    def _lookup_domain_with_parents(self, domain: str) -> Optional[Dict[str, Any]]:
        """cdn.bad.example.com matches an entry for bad.example.com."""
        labels = normalise('domains', domain).split('.')
        for i in range(len(labels) - 1):
            candidate = '.'.join(labels[i:])
            hit = self._match('domains', candidate)
            if hit:
                if i > 0:
                    hit = dict(hit)
                    hit['threat_context'] = f"Parent domain {candidate} listed: {hit.get('threat_context', '')}"
                return hit
        return None

    def _lookup_ip(self, ip: str) -> Dict[str, Any]:
        return self._match('ip_addresses', ip) or self._no_match('ip', ip)

    def _lookup_domain(self, domain: str) -> Dict[str, Any]:
        return self._lookup_domain_with_parents(domain) or self._no_match('domain', domain)

    def _lookup_hash(self, hash_val: str) -> Dict[str, Any]:
        return self._match('hashes', hash_val) or self._no_match('hash', hash_val)

    def _lookup_url(self, url: str) -> Dict[str, Any]:
        hit = self._match('urls', url)
        if hit:
            return hit
        # Fall back to the URL's host, which feeds list far more often than exact URLs
        host = (urlparse(url).hostname or '').strip()
        if host:
            host_type = classify_indicator(host)
            host_hit = (self._match('ip_addresses', host) if host_type == 'ip_addresses'
                        else self._lookup_domain_with_parents(host))
            if host_hit:
                host_hit = dict(host_hit)
                host_hit['threat_context'] = f"URL host {host} listed: {host_hit.get('threat_context', '')}"
                return host_hit
        return self._no_match('url', url)

    # ------------------------------------------------------------------ public
    def enrich_iocs(self, iocs: Dict[str, List[str]]) -> Dict[str, Any]:
        """Enrich extracted IOCs. Returns per-IOC results and a summary."""
        results = {
            'enrichments': {},
            'summary': {
                'total_iocs': 0,
                'known_malicious': 0,
                'known_suspicious': 0,
                'known_clean': 0,
                'unknown': 0,
            },
            'sources_checked': self.get_source_stats(),
        }
        lookups = [
            ('ip_addresses', self._lookup_ip),
            ('domains', self._lookup_domain),
            ('hashes', self._lookup_hash),
            ('urls', self._lookup_url),
        ]
        for ioc_type, lookup in lookups:
            for value in iocs.get(ioc_type, []):
                intel = lookup(value)
                results['enrichments'][value] = intel
                self._update_summary(results['summary'], intel)
        return results

    def _update_summary(self, summary: Dict[str, int], intel: Dict[str, Any]):
        summary['total_iocs'] += 1
        reputation = intel.get('reputation', 'unknown')
        if reputation == 'malicious':
            summary['known_malicious'] += 1
        elif reputation == 'suspicious':
            summary['known_suspicious'] += 1
        elif reputation == 'clean':
            summary['known_clean'] += 1
        else:
            summary['unknown'] += 1

    def get_summary_text(self, results: Dict[str, Any]) -> str:
        summary = results.get('summary', {})
        return "\n".join([
            f"Total IOCs analyzed: {summary.get('total_iocs', 0)}",
            f"Known malicious: {summary.get('known_malicious', 0)}",
            f"Suspicious: {summary.get('known_suspicious', 0)}",
            f"Known clean: {summary.get('known_clean', 0)}",
            f"No intel match: {summary.get('unknown', 0)}",
        ])
