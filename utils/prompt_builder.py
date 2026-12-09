"""
Prompt Builder Module

Builds structured prompts for LLM-based investigation guidance.
"""

from typing import Dict, Any, List, Optional


class PromptBuilder:
    """
    Builds comprehensive prompts for the LLM to generate investigation guidance.
    """
    
    def __init__(self):
        self.system_prompt = """You are an expert Security Operations Center (SOC) analyst with extensive experience in threat detection, incident response, and cybersecurity investigations. Your role is to analyze security alerts and provide actionable investigation guidance.

You should:
1. Explain what the alert means in clear, technical terms
2. Identify potential true positive scenarios
3. Identify potential false positive scenarios
4. Provide specific investigation steps
5. Recommend containment actions if the threat is confirmed

Be thorough but concise. Focus on actionable guidance."""
    
    def build_investigation_prompt(
        self,
        alert_text: str,
        iocs: Dict[str, List[str]],
        mitre_techniques: List[Dict[str, str]],
        playbook: Optional[Dict[str, Any]],
        detection_rule: Optional[Dict[str, Any]],
        threat_intel: Dict[str, Any],
        investigation_sources: List[Dict[str, Any]]
    ) -> str:
        """
        Build a comprehensive investigation prompt with all context.
        
        Args:
            alert_text: Raw alert text
            iocs: Extracted IOCs by type
            mitre_techniques: Mapped MITRE ATT&CK techniques
            playbook: Matched SOC playbook
            detection_rule: Matched detection rule
            threat_intel: Threat intelligence enrichment
            investigation_sources: Suggested investigation sources
            
        Returns:
            Formatted prompt string
        """
        prompt_parts = []
        
        # Alert context
        prompt_parts.append("## Security Alert")
        prompt_parts.append(f"```\n{alert_text}\n```\n")
        
        # IOCs section
        if any(iocs.values()):
            prompt_parts.append("## Extracted Indicators of Compromise (IOCs)")
            for ioc_type, values in iocs.items():
                if values:
                    prompt_parts.append(f"- **{ioc_type.upper()}**: {', '.join(values[:10])}")
            prompt_parts.append("")
        
        # MITRE techniques
        if mitre_techniques:
            prompt_parts.append("## MITRE ATT&CK Techniques")
            for tech in mitre_techniques[:5]:
                prompt_parts.append(f"- **{tech.get('technique_id', 'N/A')}**: {tech.get('name', 'Unknown')} - {tech.get('description', '')[:100]}...")
            prompt_parts.append("")
        
        # Playbook context
        if playbook:
            prompt_parts.append("## Recommended Playbook")
            prompt_parts.append(f"**{playbook.get('name', 'Unknown Playbook')}**\n")
            
            if playbook.get('investigation_steps'):
                prompt_parts.append("**Investigation Steps:**")
                for i, step in enumerate(playbook['investigation_steps'][:8], 1):
                    prompt_parts.append(f"{i}. {step}")
            
            if playbook.get('containment_steps'):
                prompt_parts.append("\n**Containment Steps:**")
                for i, step in enumerate(playbook['containment_steps'][:5], 1):
                    prompt_parts.append(f"{i}. {step}")
            prompt_parts.append("")
        
        # Detection rule logic
        if detection_rule:
            prompt_parts.append("## Detection Rule Context")
            prompt_parts.append(f"**Rule**: {detection_rule.get('rule_name', 'Unknown')}")
            prompt_parts.append(f"**Logic**: {detection_rule.get('logic', 'N/A')}")
            prompt_parts.append(f"**Description**: {detection_rule.get('description', 'N/A')}")
            if detection_rule.get('investigation_focus'):
                prompt_parts.append(f"**Investigation Focus**: {detection_rule.get('investigation_focus', '')}")
            prompt_parts.append("")
        
        # Threat intelligence: listed hits first, and say plainly that "unknown" is not a verdict
        if threat_intel and threat_intel.get('enrichments'):
            prompt_parts.append("## Threat Intelligence (local data only)")
            prompt_parts.append(
                "Reputations below come from local intel files. 'unknown' means the indicator was not found; "
                "it is neither clean nor malicious. Do not state a reputation that is not listed here."
            )
            severity = {'malicious': 0, 'suspicious': 1, 'clean': 2}
            ranked = sorted(
                threat_intel['enrichments'].items(),
                key=lambda item: severity.get(item[1].get('reputation'), 3)
            )
            for ioc_value, intel in ranked[:8]:
                reputation = intel.get('reputation', 'unknown')
                context = intel.get('threat_context', 'No context available')
                source = intel.get('source') or 'no match'
                prompt_parts.append(f"- **{ioc_value}**: {reputation} (source: {source}) - {context}")
            prompt_parts.append("")
        
        # Investigation sources
        if investigation_sources:
            prompt_parts.append("## Available Investigation Sources")
            for source in investigation_sources[:6]:
                prompt_parts.append(f"- **{source.get('name', 'Unknown')}** ({source.get('type', 'N/A')}): {source.get('description', '')}")
            prompt_parts.append("")
        
        # Response format instructions
        prompt_parts.append("## Your Analysis Task")
        prompt_parts.append("""Based on the above context, provide a comprehensive investigation analysis with the following sections:

### 1. Alert Explanation
Explain what this alert indicates and its potential security implications.

### 2. True Positive Possibilities
List scenarios where this alert would indicate a genuine threat.

### 3. False Positive Possibilities
List scenarios where this alert might be benign or a false alarm.

### 4. Investigation Steps
Provide specific, actionable steps to investigate this alert.

### 5. Containment Actions
Recommend immediate containment actions if the threat is confirmed.""")
        
        return "\n".join(prompt_parts)
    
    def build_simple_prompt(self, alert_text: str) -> str:
        """
        Build a simple prompt when no additional context is available.
        
        Args:
            alert_text: Raw alert text
            
        Returns:
            Simple prompt string
        """
        return f"""Analyze the following security alert and provide investigation guidance:

## Alert
```
{alert_text}
```

Provide:
1. What does this alert mean?
2. Is it likely a true positive or false positive?
3. What investigation steps should be taken?
4. What containment actions are recommended if confirmed?"""
    
    def get_system_prompt(self) -> str:
        """
        Get the system prompt for the LLM.
        
        Returns:
            System prompt string
        """
        return self.system_prompt
