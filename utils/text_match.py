"""
Text matching helpers shared by the parser and the engines.

Plain substring checks ("sam" in text) caused false matches: "sam" hit "sample",
"c2" hit any hash containing those two characters, "Username: bob" was read as
user = "name". These helpers match whole words and labelled fields instead.
"""

import re
from functools import lru_cache
from typing import Iterable, List, Optional

# Endings allowed after a keyword, so "scan" still matches "scans", "scanned",
# "scanning" and "scanner", and "encrypt" matches "encrypted" and "encryption".
_SUFFIXES = r'(?:s|es|d|ed|ing|er|ers|ion|ions|ation|ly|ally)'


@lru_cache(maxsize=2048)
def _keyword_regex(keyword: str) -> re.Pattern:
    kw = keyword.strip().lower()
    body = re.escape(kw)
    if kw and kw[-1].isalpha():
        # Optional doubled last letter covers scan -> scanning / scanned / scanner
        body += f'(?:{re.escape(kw[-1])}?{_SUFFIXES})?'
    return re.compile(rf'(?<![a-z0-9]){body}(?![a-z0-9])', re.IGNORECASE)


def contains_keyword(text: str, keyword: str) -> bool:
    """True when keyword appears in text as a whole word or phrase."""
    if not text or not keyword or not keyword.strip():
        return False
    return _keyword_regex(keyword).search(text) is not None


def matched_keywords(text: str, keywords: Iterable[str]) -> List[str]:
    """The keywords from the list that appear in text as whole words."""
    return [k for k in keywords if contains_keyword(text, k)]


@lru_cache(maxsize=256)
def _label_regex(label_pattern: str) -> re.Pattern:
    # The label must be followed by ':' or '=', so prose like "User Account Control"
    # or "failed login attempts" is never read as a field.
    return re.compile(
        rf'(?<![\w.-])["\']?(?:{label_pattern})["\']?\s*[:=]\s*["\']?([^\s"\',;|}}\]]+)',
        re.IGNORECASE,
    )


def labeled_values(text: str, label_pattern: str) -> List[str]:
    """Every value written as 'Label: value' or 'label=value' (JSON style quotes allowed)."""
    if not text:
        return []
    values = []
    for value in _label_regex(label_pattern).findall(text):
        value = value.rstrip('.,;:')
        if value and value not in values:
            values.append(value)
    return values


def labeled_value(text: str, label_pattern: str) -> Optional[str]:
    """The first labelled value, or None."""
    values = labeled_values(text, label_pattern)
    return values[0] if values else None


# Label patterns shared by the alert parser and the IOC extractor
USER_LABELS = (r'(?:target[ _-]?|subject[ _-]?|src[ _-]?|source[ _-]?)?user(?:[ _-]?name)?'
               r'|account(?:[ _-]?name)?|login(?:[ _-]?name)?|uid|upn')
HOST_LABELS = (r'host(?:[ _-]?name)?|computer(?:[ _-]?name)?|device(?:[ _-]?name)?'
               r'|machine(?:[ _-]?name)?|workstation(?:[ _-]?name)?|endpoint')
SOURCE_LABELS = r'source(?:[ _-]?(?:ip|address|addr|host))?|src(?:[ _-]?(?:ip|address|addr|host))?'
DEST_LABELS = (r'destination(?:[ _-]?(?:ip|address|addr|host))?|dest(?:[ _-]?(?:ip|address|addr|host))?'
               r'|dst(?:[ _-]?(?:ip|address|addr|host))?')
SEVERITY_LABELS = r'severity|priority|level'
ACTION_LABELS = r'action|outcome'
