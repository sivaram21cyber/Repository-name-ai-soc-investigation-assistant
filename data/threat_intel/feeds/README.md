# Offline blocklist feeds

Drop plain-text blocklists here: one indicator per line, `#` for comments. The engine reads every `.txt` and `.csv`
file at start-up, classifies each line as an IP, domain, URL or hash, and reports a match as malicious with the file
name as the source. Only the first column of a line is used.

Exports that work as they are include abuse.ch Feodo Tracker (IP blocklist), URLhaus (plain-text URL list) and
MalwareBazaar (SHA256 list). Download them on a machine with internet access and copy them here; analysis stays offline.

Feed files are ignored by git (see `.gitignore`), so real intel is never committed. `example-feed.txt` is the only
exception: it holds fictitious documentation values so the feature can be tried out.
