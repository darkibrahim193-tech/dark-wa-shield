"""Suspicious contact pattern analyzer.

The user describes behaviour they have observed from a number
(frequency, timing, content type). The analyzer scores the pattern
with transparent rules. It fetches no data about any number and
identifies nobody - it only judges the behaviour described.
"""

from .auditor import risk_level

# field, points, title, detail, advice
RULES = [
    ("unknown_number", 10, "Unknown number",
     "The sender is not in your contacts.",
     "Do not share personal information until identity is proven "
     "through a channel you already trust."),
    ("money_request", 30, "Asks for money or payment",
     "Money requests from chat contacts are the core of impersonation "
     "and advance-fee scams.",
     "Verify by calling the person on their known number before "
     "sending anything."),
    ("asks_for_code", 35, "Asks for OTP / PIN / password",
     "No legitimate service or person needs your WhatsApp code or PIN.",
     "Never share it. Block and report the number."),
    ("sent_link_or_file", 15, "Sent links or files",
     "Unsolicited links/files are the main malware and phishing route.",
     "Do not open them. Scan the text with menu option 4 first."),
    ("impersonation", 25, "Claims to be someone official / known",
     "Claiming to be bank staff, support, police or a relative in "
     "trouble is a standard impersonation script.",
     "Hang up and contact the real organisation/person yourself."),
    ("threats_or_pressure", 25, "Threats or heavy pressure",
     "Threats and countdown pressure are used to stop you thinking.",
     "Stop replying. Screenshot, block, and report; contact police "
     "if there is a real-world threat."),
    ("late_night_messages", 10, "Messages late at night",
     "Repeated late-night contact is a harassment and scam-shift pattern.",
     "Mute and restrict the chat; use 'Silence unknown callers'."),
    ("continues_after_no", 20, "Continues after being told to stop",
     "Ignoring a clear 'stop' is a harassment marker.",
     "Block the number and report the chat inside WhatsApp."),
    ("new_number_claim", 20, "Claims 'this is my new number'",
     "The 'new number' script impersonates family/friends to extract money.",
     "Call the person's old, known number to confirm before trusting it."),
    ("video_call_pressure", 15, "Pushes video calls / personal photos",
     "Video-call and photo pressure is used for blackmail scams.",
     "Decline, do not send photos, block if it continues."),
]


def analyze_contact_pattern(observations):
    """Score observed behaviour.

    observations: dict with boolean rule fields plus
    'messages_per_day' (int) and 'days_active' (int).
    """
    observations = observations or {}
    findings = []
    score = 0

    for field_name, points, title, detail, advice in RULES:
        if observations.get(field_name):
            score += points
            findings.append({
                "title": title, "points": points,
                "detail": detail, "advice": advice,
            })

    per_day = observations.get("messages_per_day") or 0
    try:
        per_day = int(per_day)
    except (TypeError, ValueError):
        per_day = 0
    if per_day >= 50:
        score += 20
        findings.append({
            "title": "Flood-level message volume", "points": 20,
            "detail": "%d messages a day is automated or obsessive contact."
                      % per_day,
            "advice": "Block the number; report as spam.",
        })
    elif per_day >= 20:
        score += 12
        findings.append({
            "title": "Very high message volume", "points": 12,
            "detail": "%d messages a day from one contact is abnormal."
                      % per_day,
            "advice": "Mute, restrict, and consider blocking.",
        })
    elif per_day >= 8:
        score += 6
        findings.append({
            "title": "High message volume", "points": 6,
            "detail": "%d messages a day deserves attention if unwanted."
                      % per_day,
            "advice": "Set a boundary once; block if it is ignored.",
        })

    days = observations.get("days_active") or 0
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = 0
    if days >= 7 and score > 0:
        score += 8
        findings.append({
            "title": "Persistent over %d days" % days, "points": 8,
            "detail": "Sustained contact over a week or more shows intent, "
                      "not a wrong number.",
            "advice": "Block and report; keep screenshots as evidence.",
        })

    score = min(100, score)
    level = risk_level(score)
    if score >= 75:
        verdict = ("DANGER PATTERN: Block and report this number now. "
                   "Keep screenshots as evidence.")
    elif score >= 50:
        verdict = ("HIGH RISK PATTERN: Stop engaging, verify identity "
                   "independently, and be ready to block.")
    elif score >= 25:
        verdict = ("SUSPICIOUS PATTERN: Share nothing personal, send no "
                   "money or codes, and watch how it develops.")
    elif score > 0:
        verdict = "LOW RISK PATTERN: Stay alert and keep boundaries clear."
    else:
        verdict = "No suspicious pattern in the behaviour described."

    return {
        "score": score,
        "level": level,
        "findings": findings,
        "verdict": verdict,
        "observations": {k: observations.get(k) for k in
                         [r[0] for r in RULES] +
                         ["messages_per_day", "days_active"]},
    }
