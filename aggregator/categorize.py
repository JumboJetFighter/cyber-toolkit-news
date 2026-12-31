"""Categories by keywords. The first match is the main category."""
import re

RULES = [
    ("ransomware", r"ransomware|ransom (demand|note|payment)|extortion|lockbit|double extortion"),
    ("breaches", r"data breach|breach(es|ed)?\b|data leak|leaked|(stole|stolen|steals?|theft)\b.{0,30}\b(data|code|records|information)|(data|code) theft|exposed (data|personal|records)|exfiltrat"),
    ("malware", r"malware|trojan|botnet|spyware|infostealer|stealer|backdoor|rootkit|worm\b|wiper|loader\b|rat\b|malicious (package|extension|app|npm|code)"),
    ("vulnerabilities", r"cve-\d{4}|vulnerabilit|zero[- ]day|0-day|\bflaws?\b|\bbugs?\b|exploit|patch(es|ed)?\b|remote code execution|\brce\b|security update"),
    ("ai", r"\bai\b|artificial intelligence|\bllms?\b|chatgpt|openai|gemini|claude|copilot|machine learning|prompt injection|deepfake|\bai-"),
    ("bugbounty", r"bug bounty|bounty program|bounties|hackerone|bugcrowd|pwn2own|responsible disclosure"),
    ("network", r"router|firewall|\bvpn\b|\bdns\b|ddos|\bbgp\b|cisco|fortinet|palo alto|juniper|network (device|edge|security)|sd-wan|ivanti|sonicwall|wi-?fi"),
]
RULES = [(name, re.compile(pattern, re.I)) for name, pattern in RULES]
CATEGORIES = [name for name, _ in RULES] + ["general"]


def categorize(title, summary=""):
    """Matches in the headline come before matches in the summary."""
    in_title = [n for n, r in RULES if r.search(title)]
    in_summary = [n for n, r in RULES if n not in in_title and r.search(summary)]
    return (in_title + in_summary)[:4] or ["general"]
