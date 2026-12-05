"""The MITRE ATT&CK techniques these detections map to (https://attack.mitre.org)."""

TECHNIQUES = {
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1621": ("Multi-Factor Authentication Request Generation", "Credential Access"),
    "T1078.004": ("Valid Accounts: Cloud Accounts", "Initial Access"),
    "T1098.001": ("Account Manipulation: Additional Cloud Credentials", "Persistence"),
    "T1562.008": ("Impair Defenses: Disable or Modify Cloud Logs", "Defense Evasion"),
    "T1530": ("Data from Cloud Storage", "Collection"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "Credential Access"),
}


def describe(technique_id: str) -> str:
    name, tactic = TECHNIQUES.get(technique_id, ("Unknown technique", "Unknown"))
    return f"{technique_id} {name} ({tactic})"


def url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"
