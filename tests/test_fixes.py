"""
Regression tests for the matching and threat-intel fixes.

Run from the repo root (standard library only, no Ollama needed):
    python -m unittest discover -s tests -v
"""

import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engines.ioc_extractor import IOCExtractor  # noqa: E402
from engines.mitre_mapper import MITREMapper  # noqa: E402
from engines.threat_intel_engine import ThreatIntelEngine, classify_indicator  # noqa: E402
from utils.log_parser import LogParser  # noqa: E402
from utils.prompt_builder import PromptBuilder  # noqa: E402
from utils.text_match import USER_LABELS, contains_keyword, labeled_values  # noqa: E402

README_ALERT = """[ALERT] Suspicious PowerShell Execution Detected
Host: WORKSTATION-001
User: john.doe
Process: powershell.exe -enc SQBFAFgAIAAoAE4AZQB3...
Parent Process: explorer.exe
Destination IP: 203.0.113.66
Time: 2025-03-09 10:30:45 UTC
Severity: High"""

SHA256_WITH_C2 = '3f9ac2e1d4b5a6c7d8e9f00112233445566778899aabbccddeeff00112233445'


class KeywordMatchingTests(unittest.TestCase):
    def test_whole_words_only(self):
        self.assertFalse(contains_keyword('uploaded sample.docx to the sandbox', 'sam'))
        self.assertFalse(contains_keyword(f'SHA256: {SHA256_WITH_C2}', 'c2'))
        self.assertTrue(contains_keyword('C2 beacon detected', 'c2'))
        self.assertTrue(contains_keyword(r'C:\Windows\System32\cmd.exe /c whoami', 'cmd'))

    def test_word_endings_still_match(self):
        self.assertTrue(contains_keyword('port scanning from 10.0.0.5', 'scan'))
        self.assertTrue(contains_keyword('files encrypted overnight', 'encrypt'))
        self.assertTrue(contains_keyword('credential dumping via procdump', 'credential dump'))
        self.assertTrue(contains_keyword('password spraying against 40 accounts', 'password spray'))

    def test_technique_ids(self):
        self.assertTrue(contains_keyword('mapped to T1059.001', 'T1059'))
        self.assertFalse(contains_keyword('mapped to T10590', 'T1059'))


class LabelledFieldTests(unittest.TestCase):
    def test_label_must_be_followed_by_colon_or_equals(self):
        self.assertEqual(labeled_values('Username: svc-backup', USER_LABELS), ['svc-backup'])
        self.assertEqual(labeled_values('user=CORP\\jdoe action=allow', USER_LABELS), ['CORP\\jdoe'])
        self.assertEqual(labeled_values('{"user": "bob", "x": 1}', USER_LABELS), ['bob'])
        self.assertEqual(labeled_values('Target User Name: alice', USER_LABELS), ['alice'])
        self.assertEqual(labeled_values('User Account Control prompt shown', USER_LABELS), [])
        self.assertEqual(labeled_values('Multiple failed login attempts', USER_LABELS), [])


class LogParserTests(unittest.TestCase):
    def setUp(self):
        self.parser = LogParser()

    def test_readme_example(self):
        fields = self.parser.parse(README_ALERT)['parsed_fields']
        self.assertEqual(fields['destination'], '203.0.113.66')  # was "IP"
        self.assertEqual(fields['user'], 'john.doe')
        self.assertEqual(fields['host'], 'WORKSTATION-001')
        self.assertEqual(fields['severity'], 'high')

    def test_multi_word_labels(self):
        alert = 'Username: svc-backup\nHostname: DC01\nSource IP: 203.0.113.45\nEvent ID: 4625'
        fields = self.parser.parse(alert)['parsed_fields']
        self.assertEqual(fields['user'], 'svc-backup')      # was "name"
        self.assertEqual(fields['host'], 'DC01')            # was "name"
        self.assertEqual(fields['source'], '203.0.113.45')  # was "IP"
        self.assertNotIn('action', fields)                  # was "ID" from "Event ID"

    def test_hash_is_not_c2(self):
        alert = f'File quarantined\nSHA256: {SHA256_WITH_C2}'
        self.assertEqual(self.parser.parse(alert)['alert_type'], 'unknown')


class IOCExtractorTests(unittest.TestCase):
    def test_prose_is_not_a_username(self):
        iocs = IOCExtractor().extract_all('Multiple failed login attempts. Username: svc-backup')
        self.assertEqual(iocs['usernames'], ['svc-backup'])  # "attempts" used to be extracted


class MitreMapperTests(unittest.TestCase):
    def setUp(self):
        self.ids = lambda text: [t['technique_id'] for t in MITREMapper().map_techniques(text)]

    def test_false_positives_removed(self):
        self.assertNotIn('T1003', self.ids('Analyst uploaded sample.docx to the sandbox'))
        self.assertNotIn('T1071', self.ids(f'SHA256: {SHA256_WITH_C2}'))
        self.assertNotIn('T1486', self.ids('User installed a crypto library via pip'))
        self.assertNotIn('T1190', self.ids('Source IP: 203.0.113.45'))  # "rce" inside "Source"

    def test_true_positives_kept(self):
        self.assertIn('T1110', self.ids('Password spraying detected against 40 accounts'))
        self.assertIn('T1003', self.ids('procdump.exe accessed lsass.exe memory'))
        self.assertIn('T1486', self.ids('Mass file encryption detected, ransom note dropped'))


class ThreatIntelTests(unittest.TestCase):
    def setUp(self):
        self.engine = ThreatIntelEngine()

    def test_unmatched_iocs_are_unknown_never_guessed(self):
        rng = random.Random(1)
        ips = [f'{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}'
               for _ in range(300)]
        ips = [ip for ip in ips if ip not in self.engine.intel_data['ip_addresses']]
        result = self.engine.enrich_iocs({'ip_addresses': ips})
        reputations = {r['reputation'] for r in result['enrichments'].values()}
        self.assertEqual(reputations, {'unknown'})
        self.assertEqual(result['summary']['known_malicious'], 0)

    def test_curated_demo_entry(self):
        hit = self.engine.enrich_iocs({'ip_addresses': ['203.0.113.66']})['enrichments']['203.0.113.66']
        self.assertEqual(hit['reputation'], 'malicious')
        self.assertEqual(hit['source'], 'demo_data')

    def test_eicar_is_labelled_as_eicar(self):
        sha = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
        hit = self.engine.enrich_iocs({'hashes': [sha.upper()]})['enrichments'][sha.upper()]
        self.assertIn('EICAR', hit['threat_context'])

    def test_bundled_demo_data_uses_reserved_values_only(self):
        for ip in self.engine.intel_data['ip_addresses']:
            self.assertTrue(ip.startswith(('192.0.2.', '198.51.100.', '203.0.113.', '10.', '192.168.')), ip)
        for domain in self.engine.intel_data['domains']:
            self.assertRegex(domain, r'(^|\.)example\.(com|net|org)$')

    def test_offline_feed(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'feeds'))
            with open(os.path.join(tmp, 'feeds', 'blocklist.txt'), 'w') as f:
                f.write('# comment\n198.51.100.99\nbad.example.org\n' + 'A' * 64 + '\n')
            with open(os.path.join(tmp, 'ip_addresses.json'), 'w') as f:
                json.dump({}, f)
            engine = ThreatIntelEngine(tmp)
            result = engine.enrich_iocs({
                'ip_addresses': ['198.51.100.99', '198.51.100.100'],
                'domains': ['cdn.bad.example.org'],
                'hashes': ['a' * 64],
                'urls': ['https://bad.example.org/x.ps1'],
            })['enrichments']
        self.assertEqual(result['198.51.100.99']['source'], 'feed:blocklist.txt')
        self.assertEqual(result['198.51.100.100']['reputation'], 'unknown')
        self.assertEqual(result['cdn.bad.example.org']['reputation'], 'malicious')  # parent domain listed
        self.assertEqual(result['a' * 64]['reputation'], 'malicious')              # case-insensitive hash
        self.assertEqual(result['https://bad.example.org/x.ps1']['reputation'], 'malicious')  # URL host listed

    def test_classify_indicator(self):
        self.assertEqual(classify_indicator('203.0.113.5'), 'ip_addresses')
        self.assertEqual(classify_indicator('2001:db8::1'), 'ip_addresses')
        self.assertEqual(classify_indicator('d41d8cd98f00b204e9800998ecf8427e'), 'hashes')
        self.assertEqual(classify_indicator('http://x.example.com/a'), 'urls')
        self.assertEqual(classify_indicator('x.example.com'), 'domains')


class PromptTests(unittest.TestCase):
    def test_prompt_says_unknown_is_not_a_verdict(self):
        intel = ThreatIntelEngine().enrich_iocs({'ip_addresses': ['198.51.100.200', '203.0.113.66']})
        prompt = PromptBuilder().build_investigation_prompt(
            alert_text='test', iocs={}, mitre_techniques=[], playbook=None, detection_rule=None,
            threat_intel=intel, investigation_sources=[])
        self.assertIn("'unknown' means the indicator was not found", prompt)
        self.assertIn('198.51.100.200**: unknown (source: no match)', prompt)
        # listed hits come first
        self.assertLess(prompt.index('203.0.113.66'), prompt.index('198.51.100.200'))


if __name__ == '__main__':
    unittest.main()
