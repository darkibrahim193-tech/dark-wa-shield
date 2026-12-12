"""Privacy exposure checklist and risk score engine.

The user reads the current settings from their own WhatsApp app
(Settings > Privacy) and enters them here. The engine scores how
exposed each setting is and produces plain-language fix advice.
No network calls are made and no third-party data is fetched.
"""

from dataclasses import dataclass, field

# Audience options and how exposed each one is (0.0 = private, 1.0 = public)
AUDIENCE_EXPOSURE = {
    "everyone": 1.0,
    "contacts": 0.4,
    "contacts_except": 0.3,
    "nobody": 0.0,
    "same_as_last_seen": 0.5,
}

AUDIENCE_LABELS = {
    "everyone": "Everyone",
    "contacts": "My Contacts",
    "contacts_except": "My Contacts Except...",
    "nobody": "Nobody",
    "same_as_last_seen": "Same as Last Seen",
}

# key, label, weight (importance), allowed audiences, fix advice
PRIVACY_SETTINGS = [
    {
        "key": "profile_photo",
        "label": "Profile Photo",
        "weight": 18,
        "options": ["everyone", "contacts", "contacts_except", "nobody"],
        "path": "Settings > Privacy > Profile Photo",
        "why": "Anyone with your number can see and save your photo. "
               "Scammers reuse profile photos to build fake accounts in your name.",
        "fix": "Set Profile Photo to 'My Contacts' or 'Nobody'.",
    },
    {
        "key": "about",
        "label": "About",
        "weight": 8,
        "options": ["everyone", "contacts", "contacts_except", "nobody"],
        "path": "Settings > Privacy > About",
        "why": "Your About text is visible to strangers and can reveal "
               "your work, location or routine.",
        "fix": "Set About to 'My Contacts' and keep personal details out of it.",
    },
    {
        "key": "last_seen",
        "label": "Last Seen",
        "weight": 16,
        "options": ["everyone", "contacts", "contacts_except", "nobody"],
        "path": "Settings > Privacy > Last Seen and Online",
        "why": "Strangers can track exactly when you were last active, "
               "which reveals your daily routine and sleep pattern.",
        "fix": "Set Last Seen to 'My Contacts' or 'Nobody'.",
    },
    {
        "key": "online",
        "label": "Online Status",
        "weight": 12,
        "options": ["everyone", "same_as_last_seen"],
        "path": "Settings > Privacy > Last Seen and Online > Who can see when I'm online",
        "why": "Anyone can watch in real time when you come online, "
               "even if Last Seen is hidden.",
        "fix": "Set Online visibility to 'Same as Last Seen'.",
    },
    {
        "key": "status",
        "label": "Status",
        "weight": 12,
        "options": ["contacts", "contacts_except", "nobody"],
        "path": "Settings > Privacy > Status",
        "why": "Status posts often show your face, family, home and "
               "live location to everyone who can view them.",
        "fix": "Share Status with 'My Contacts Except...' and exclude "
               "people you do not know well.",
    },
    {
        "key": "read_receipts",
        "label": "Read Receipts (Blue Ticks)",
        "weight": 6,
        "options": ["on", "off"],
        "path": "Settings > Privacy > Read Receipts",
        "why": "Blue ticks tell senders exactly when you read a message, "
               "which scammers and harassers use to pressure replies.",
        "fix": "Turn Read Receipts off if you want to read without signalling it.",
    },
    {
        "key": "groups",
        "label": "Who Can Add Me to Groups",
        "weight": 14,
        "options": ["everyone", "contacts", "contacts_except", "nobody"],
        "path": "Settings > Privacy > Groups",
        "why": "With 'Everyone', strangers can add you to spam, scam and "
               "crypto groups where your number is exposed to all members.",
        "fix": "Set Groups to 'My Contacts' or 'My Contacts Except...'.",
    },
    {
        "key": "calls",
        "label": "Silence Unknown Callers",
        "weight": 6,
        "options": ["off", "on"],
        "path": "Settings > Privacy > Calls > Silence unknown callers",
        "why": "Unknown-number calls are a top route for bank and OTP scams.",
        "fix": "Turn on 'Silence unknown callers' so unknown numbers are muted.",
    },
    {
        "key": "live_location",
        "label": "Live Location Sharing",
        "weight": 8,
        "options": ["sharing", "not_sharing"],
        "path": "Settings > Privacy > Live Location",
        "why": "An active live location share broadcasts your real-time "
               "position until it expires or is stopped.",
        "fix": "Stop any live location share you no longer need.",
    },
]

SETTINGS_BY_KEY = {item["key"]: item for item in PRIVACY_SETTINGS}

# Exposure factor for the non-audience options
SPECIAL_EXPOSURE = {
    "on": 1.0,           # read receipts on = exposed
    "off": 0.0,
    "sharing": 1.0,      # live location actively sharing
    "not_sharing": 0.0,
}


def _exposure_factor(setting_key, value):
    """Return 0.0-1.0 exposure for one setting value."""
    if setting_key == "calls":
        # For silence-unknown-callers, ON is the safe state.
        return 0.0 if value == "on" else 1.0
    if value in AUDIENCE_EXPOSURE:
        return AUDIENCE_EXPOSURE[value]
    return SPECIAL_EXPOSURE.get(value, 0.5)


def risk_level(score):
    """Map a 0-100 exposure score to a level name."""
    if score < 25:
        return "LOW"
    if score < 50:
        return "MEDIUM"
    if score < 75:
        return "HIGH"
    return "CRITICAL"


@dataclass
class AuditState:
    """Everything collected during one audit session."""

    settings: dict = field(default_factory=dict)       # key -> chosen value
    two_step_enabled: object = None                    # True / False / None
    backup_encrypted: object = None                    # True / False / None
    linked_devices_reviewed: object = None             # True / False / None
    scan_results: list = field(default_factory=list)   # scanner dicts
    contact_analysis: dict = field(default_factory=dict)

    def set_setting(self, key, value):
        setting = SETTINGS_BY_KEY.get(key)
        if setting is None:
            raise ValueError("Unknown setting: %s" % key)
        if value not in setting["options"]:
            raise ValueError(
                "Invalid value %r for %s. Allowed: %s"
                % (value, key, ", ".join(setting["options"]))
            )
        self.settings[key] = value


def score_settings(settings):
    """Score the entered privacy settings.

    Returns (overall_score_0_100, per_setting_rows).
    Only settings the user actually entered are scored.
    """
    rows = []
    earned = 0.0
    possible = 0.0
    for setting in PRIVACY_SETTINGS:
        key = setting["key"]
        if key not in settings:
            continue
        value = settings[key]
        factor = _exposure_factor(key, value)
        points = round(setting["weight"] * factor, 1)
        earned += points
        possible += setting["weight"]
        rows.append({
            "key": key,
            "label": setting["label"],
            "value": value,
            "value_label": AUDIENCE_LABELS.get(value, value.replace("_", " ").title()),
            "exposure_percent": int(round(factor * 100)),
            "level": risk_level(factor * 100),
            "why": setting["why"],
            "fix": setting["fix"] if factor > 0 else "Good - keep it this way.",
            "path": setting["path"],
        })
    overall = int(round(earned / possible * 100)) if possible else 0
    return overall, rows


def account_protection_score(state):
    """Score account-level protections: 2FA, backup, linked devices.

    Returns (score_0_100_exposure, rows). Unanswered items are skipped.
    """
    checks = [
        ("two_step_enabled", "Two-Step Verification (PIN)",
         "Without a PIN, anyone who gets an SMS code for your number "
         "can register your WhatsApp on their phone.",
         "Settings > Account > Two-step verification > Turn on, "
         "set a 6-digit PIN and a recovery email."),
        ("backup_encrypted", "End-to-End Encrypted Backup",
         "An unencrypted cloud backup can be read by anyone who "
         "compromises your Google/iCloud account.",
         "Settings > Chats > Chat backup > End-to-end encrypted backup > Turn on."),
        ("linked_devices_reviewed", "Linked Devices Reviewed",
         "An unknown linked device reads all your chats in real time "
         "without any sign on your phone's chat list.",
         "Settings > Linked Devices - log out every device you do not recognise."),
    ]
    rows = []
    exposed = 0
    answered = 0
    for attr, label, why, fix in checks:
        value = getattr(state, attr)
        if value is None:
            continue
        answered += 1
        is_exposed = value is False
        if is_exposed:
            exposed += 1
        rows.append({
            "key": attr,
            "label": label,
            "value_label": "Enabled / Done" if value else "NOT enabled / NOT done",
            "exposure_percent": 100 if is_exposed else 0,
            "level": "CRITICAL" if is_exposed else "LOW",
            "why": why,
            "fix": fix if is_exposed else "Good - keep it this way.",
            "path": fix.split(" - ")[0],
        })
    score = int(round(exposed / answered * 100)) if answered else 0
    return score, rows


def full_audit(state):
    """Combine privacy settings + account protection into one result."""
    privacy_score, privacy_rows = score_settings(state.settings)
    protection_score, protection_rows = account_protection_score(state)
    parts = []
    if privacy_rows:
        parts.append(privacy_score)
    if protection_rows:
        parts.append(protection_score)
    overall = int(round(sum(parts) / len(parts))) if parts else 0
    return {
        "overall_score": overall,
        "overall_level": risk_level(overall),
        "privacy_score": privacy_score,
        "protection_score": protection_score,
        "privacy_rows": privacy_rows,
        "protection_rows": protection_rows,
        "answered_settings": len(privacy_rows),
        "total_settings": len(PRIVACY_SETTINGS),
    }
