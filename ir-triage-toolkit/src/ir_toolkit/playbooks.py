"""Response playbooks: what to contain, how to recover, what is still unknown, and who to bring in.

Kept as data so responders can review and extend them without touching detection code.
"""

PLAYBOOKS: dict[str, dict[str, list[str]]] = {
    "mfa_fatigue": {
        "containment": [
            "Revoke the user's active sessions and tokens in the identity provider",
            "Reset the password and re-enrol MFA; switch to number matching or phishing-resistant MFA",
            "Block the source IPs at the identity provider",
        ],
        "recovery": ["Confirm with the user (out of band) which MFA prompts were theirs"],
        "open_questions": [
            "Did the user approve a push, or was another factor used?",
            "Where did the attacker get the password? Check for phishing or a credential leak",
        ],
        "involve": ["Identity / IT team", "the affected user's manager"],
    },
    "password_spray": {
        "containment": [
            "Block the source IP and add it to the threat intelligence watchlist",
            "Check whether any targeted account had a successful login from the same IP",
        ],
        "recovery": ["Force password resets for targeted accounts that use weak or reused passwords"],
        "open_questions": ["Is the same IP or ASN spraying other services?"],
        "involve": ["Identity / IT team"],
    },
    "new_country_login": {
        "containment": ["Verify the login with the user before taking action"],
        "recovery": [],
        "open_questions": ["Is the user travelling or using a VPN that explains the location?"],
        "involve": [],
    },
    "cloud_access_key_created": {
        "containment": [
            "Deactivate the new access key, then delete it once evidence is preserved",
            "Review every API call made with the key (filter CloudTrail on its key ID)",
        ],
        "recovery": ["Rotate other credentials for the affected identity"],
        "open_questions": ["Was the key used from outside the organisation's network?"],
        "involve": ["Cloud platform team"],
    },
    "cloud_logging_disabled": {
        "containment": ["Re-enable the trail immediately and protect it with an organisation-level policy"],
        "recovery": ["Use other sources (VPC flow logs, S3 access logs) to fill the logging gap"],
        "open_questions": ["What happened while logging was off? Treat that window as unobserved"],
        "involve": ["Cloud platform team"],
    },
    "bulk_storage_read": {
        "containment": [
            "Restrict the bucket policy and revoke the identity's access",
            "Preserve S3 server access logs for the bucket",
        ],
        "recovery": ["Classify the data that was read to assess impact"],
        "open_questions": [
            "Did the data contain personal data? This decides breach notification duties",
            "Was the data copied outside the organisation?",
        ],
        "involve": ["Data owner", "Privacy", "Legal", "Communications (if customer data is affected)"],
    },
    "encoded_powershell": {
        "containment": ["Isolate the host with the EDR tool, keeping it powered on to preserve memory"],
        "recovery": ["Decode and analyse the command; reimage the host if it ran a payload"],
        "open_questions": ["How did the command start? Check the parent process and recent downloads or emails"],
        "involve": ["IT / endpoint team"],
    },
    "lsass_dump": {
        "containment": [
            "Isolate the host immediately",
            "Treat every credential used on the host as compromised and reset them",
        ],
        "recovery": ["Collect a memory image before reimaging; reimage the host"],
        "open_questions": ["Which accounts had logged in to the host? All of them are at risk"],
        "involve": ["IT / endpoint team", "Identity / IT team"],
    },
}
