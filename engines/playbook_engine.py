"""
Playbook Engine

Keyword-based playbook matching for SOC investigation workflows.
Matches alert text to predefined playbooks based on keywords.
"""

import os
import json
from typing import List, Dict, Any, Optional
import logging

from utils.text_match import contains_keyword

logger = logging.getLogger(__name__)


class PlaybookEngine:
    """
    Keyword-based playbook matching engine.
    Loads playbooks from JSON files and matches them to alerts.
    """
    
    def __init__(self, playbooks_dir: str = None):
        """
        Initialize the playbook engine.
        
        Args:
            playbooks_dir: Directory containing playbook JSON files
        """
        if playbooks_dir is None:
            # Default to data/playbooks relative to project root
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            playbooks_dir = os.path.join(base_dir, 'data', 'playbooks')
        
        self.playbooks_dir = playbooks_dir
        self.playbooks = []
        self._load_playbooks()
    
    def _load_playbooks(self):
        """
        Load all playbooks from the playbooks directory.
        """
        self.playbooks = []
        
        if not os.path.exists(self.playbooks_dir):
            logger.warning(f"Playbooks directory not found: {self.playbooks_dir}")
            return
        
        for filename in os.listdir(self.playbooks_dir):
            if filename.endswith('.json'):
                filepath = os.path.join(self.playbooks_dir, filename)
                try:
                    with open(filepath, 'r') as f:
                        playbook = json.load(f)
                        playbook['_filename'] = filename
                        self.playbooks.append(playbook)
                except Exception as e:
                    logger.error(f"Error loading playbook {filename}: {e}")
        
        logger.info(f"Loaded {len(self.playbooks)} playbooks")
    
    def match_playbook(self, alert_text: str) -> Optional[Dict[str, Any]]:
        """
        Find the best matching playbook for an alert.
        
        Args:
            alert_text: Alert text to match against
            
        Returns:
            Best matching playbook or None if no match
        """
        if not alert_text or not self.playbooks:
            return None
        
        best_match = None
        best_score = 0
        
        for playbook in self.playbooks:
            score = 0
            keywords = playbook.get('keywords', [])
            
            for keyword in keywords:
                if contains_keyword(alert_text, keyword):
                    score += 1
            
            # Also check the playbook name
            if contains_keyword(alert_text, playbook.get('name', '')):
                score += 2
            
            if score > best_score:
                best_score = score
                best_match = playbook
        
        if best_score > 0:
            return {
                **best_match,
                '_match_score': best_score
            }
        
        return None
    
    def get_all_playbooks(self) -> List[Dict[str, Any]]:
        """
        Get all loaded playbooks.
        
        Returns:
            List of all playbooks
        """
        return self.playbooks
    
    def get_playbook_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        """
        Get a playbook by name.
        
        Args:
            name: Playbook name to search for
            
        Returns:
            Playbook dict or None if not found
        """
        name_lower = name.lower()
        for playbook in self.playbooks:
            if playbook.get('name', '').lower() == name_lower:
                return playbook
        return None
    
    def reload_playbooks(self):
        """
        Reload playbooks from disk.
        """
        self._load_playbooks()
