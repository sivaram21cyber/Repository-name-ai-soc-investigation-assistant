"""
Detection Dictionary Engine

Matches alerts to detection rules and provides rule context
including logic, description, and investigation focus areas.
"""

import os
import json
from typing import Dict, Any, List, Optional
import logging

logger = logging.getLogger(__name__)


class DetectionDictionaryEngine:
    """
    Matches alerts to detection rules and provides contextual information.
    """
    
    def __init__(self, detection_dir: str = None):
        """
        Initialize the detection dictionary engine.
        
        Args:
            detection_dir: Directory containing detection rule files
        """
        if detection_dir is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            detection_dir = os.path.join(base_dir, 'data', 'detection_dictionary')
        
        self.detection_dir = detection_dir
        self.rules = []
        self._load_rules()
    
    def _load_rules(self):
        """
        Load all detection rules from the directory.
        """
        self.rules = []
        
        if not os.path.exists(self.detection_dir):
            logger.warning(f"Detection directory not found: {self.detection_dir}")
            return
        
        for filename in os.listdir(self.detection_dir):
            if filename.endswith('.json'):
                filepath = os.path.join(self.detection_dir, filename)
                try:
                    with open(filepath, 'r') as f:
                        data = json.load(f)
                        # Handle both single rules and arrays of rules
                        if isinstance(data, list):
                            self.rules.extend(data)
                        else:
                            self.rules.append(data)
                except Exception as e:
                    logger.error(f"Error loading detection rule {filename}: {e}")
        
        logger.info(f"Loaded {len(self.rules)} detection rules")
    
    def match_rule(self, alert_text: str) -> Optional[Dict[str, Any]]:
        """
        Find the best matching detection rule for an alert.
        
        Args:
            alert_text: Alert text to match
            
        Returns:
            Best matching rule or None
        """
        if not alert_text or not self.rules:
            return None
        
        alert_lower = alert_text.lower()
        best_match = None
        best_score = 0
        
        for rule in self.rules:
            score = 0
            
            # Check rule name
            rule_name = rule.get('rule_name', '').lower()
            if rule_name and rule_name in alert_lower:
                score += 5
            
            # Check keywords
            keywords = rule.get('keywords', [])
            for keyword in keywords:
                if keyword.lower() in alert_lower:
                    score += 1
            
            # Check MITRE techniques
            mitre = rule.get('mitre_techniques', [])
            for tech in mitre:
                if tech.lower() in alert_lower:
                    score += 2
            
            # Check data sources
            data_sources = rule.get('data_sources', [])
            for ds in data_sources:
                if ds.lower() in alert_lower:
                    score += 0.5
            
            if score > best_score:
                best_score = score
                best_match = rule
        
        if best_match and best_score > 0:
            return {
                **best_match,
                '_match_score': best_score
            }
        
        return None
    
    def search_rules(self, query: str, max_results: int = 5) -> List[Dict[str, Any]]:
        """
        Search for rules matching a query.
        
        Args:
            query: Search query
            max_results: Maximum number of results
            
        Returns:
            List of matching rules
        """
        if not query:
            return []
        
        query_lower = query.lower()
        scored_rules = []
        
        for rule in self.rules:
            score = 0
            
            # Search in various fields
            searchable_text = ' '.join([
                rule.get('rule_name', ''),
                rule.get('description', ''),
                rule.get('logic', ''),
                ' '.join(rule.get('keywords', [])),
            ]).lower()
            
            # Simple word matching
            for word in query_lower.split():
                if word in searchable_text:
                    score += 1
            
            if score > 0:
                scored_rules.append((score, rule))
        
        # Sort by score and return top results
        scored_rules.sort(key=lambda x: x[0], reverse=True)
        return [rule for _, rule in scored_rules[:max_results]]
    
    def get_rule_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        """
        Get a rule by its exact name.
        
        Args:
            name: Rule name
            
        Returns:
            Rule dict or None
        """
        name_lower = name.lower()
        for rule in self.rules:
            if rule.get('rule_name', '').lower() == name_lower:
                return rule
        return None
    
    def get_all_rules(self) -> List[Dict[str, Any]]:
        """
        Get all loaded rules.
        
        Returns:
            List of all rules
        """
        return self.rules
    
    def reload_rules(self):
        """
        Reload rules from disk.
        """
        self._load_rules()
