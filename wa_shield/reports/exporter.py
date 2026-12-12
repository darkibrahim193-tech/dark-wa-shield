"""JSON and HTML report export.

Reports contain only what the user entered during their own audit.
HTML output is a single self-contained file with inline styling,
ready to open in any browser or print.
"""

import html
import json
import os
from datetime import datetime

from .. import __version__
from ..core.auditor import full_audit

LEVEL_HEX = {
    "LOW": "#00c853",
    "MEDIUM": "#ffd600",
    "HIGH": "#ff6d00",
    "CRITICAL": "#ff1744",
}


def build_report(state):
    """Assemble the complete report dictionary from an AuditState."""
    audit = full_audit(state)
    return {
        "tool": "DARK-WA-SHIELD",
        "version": __version__,
        "author": "DARK IBRAHIM",
        "github": "github.com/darkibrahim193-tech",
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "scope": "Defensive self-audit of the user's own WhatsApp "
                 "privacy settings (or an account audited with consent).",
        "overall_exposure_score": audit["overall_score"],
        "overall_level": audit["overall_level"],
        "privacy_score": audit["privacy_score"],
        "account_protection_score": audit["protection_score"],
        "privacy_settings": audit["privacy_rows"],
        "account_protection": audit["protection_rows"],
        "scam_scans": state.scan_results,
        "contact_pattern": state.contact_analysis,
    }


def export_json(state, path):
    report = build_report(state)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
    return path


def _rows_html(rows):
    if not rows:
        return "<p class='muted'>Not checked in this session.</p>"
    parts = ["<table><tr><th>Setting</th><th>Current</th><th>Exposure</th>"
             "<th>Level</th><th>Fix</th></tr>"]
    for row in rows:
        colour = LEVEL_HEX.get(row["level"], "#ffffff")
        parts.append(
            "<tr><td>%s</td><td>%s</td><td>%d%%</td>"
            "<td style='color:%s'><b>%s</b></td><td>%s<br>"
            "<span class='muted'>%s</span></td></tr>" % (
                html.escape(row["label"]),
                html.escape(str(row["value_label"])),
                row["exposure_percent"],
                colour, html.escape(row["level"]),
                html.escape(row["fix"]),
                html.escape(row["why"]),
            )
        )
    parts.append("</table>")
    return "".join(parts)


def _scans_html(scans):
    if not scans:
        return "<p class='muted'>No messages scanned in this session.</p>"
    parts = []
    for scan in scans:
        colour = LEVEL_HEX.get(scan["level"], "#ffffff")
        parts.append("<div class='card'>")
        parts.append(
            "<p><b>Score:</b> %d/100 &nbsp; <b style='color:%s'>%s</b></p>"
            % (scan["score"], colour, html.escape(scan["level"])))
        parts.append("<p class='muted'>%s</p>"
                     % html.escape(scan.get("input_preview", "")))
        if scan["findings"]:
            parts.append("<ul>")
            for finding in scan["findings"]:
                parts.append("<li><b>%s</b> (+%d) - %s</li>" % (
                    html.escape(finding["title"]), finding["points"],
                    html.escape(finding["detail"])))
            parts.append("</ul>")
        parts.append("<p><b>%s</b></p>" % html.escape(scan["verdict"]))
        parts.append("</div>")
    return "".join(parts)


def _contact_html(contact):
    if not contact:
        return "<p class='muted'>No contact pattern analysed in this session.</p>"
    colour = LEVEL_HEX.get(contact["level"], "#ffffff")
    parts = ["<div class='card'>",
             "<p><b>Score:</b> %d/100 &nbsp; <b style='color:%s'>%s</b></p>"
             % (contact["score"], colour, html.escape(contact["level"]))]
    if contact["findings"]:
        parts.append("<ul>")
        for finding in contact["findings"]:
            parts.append("<li><b>%s</b> (+%d) - %s<br>"
                         "<span class='muted'>%s</span></li>" % (
                             html.escape(finding["title"]),
                             finding["points"],
                             html.escape(finding["detail"]),
                             html.escape(finding["advice"])))
        parts.append("</ul>")
    parts.append("<p><b>%s</b></p></div>" % html.escape(contact["verdict"]))
    return "".join(parts)


def export_html(state, path):
    report = build_report(state)
    colour = LEVEL_HEX.get(report["overall_level"], "#ffffff")
    document = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DARK-WA-SHIELD Report - DARK IBRAHIM</title>
<style>
  body { background:#0a0e0a; color:#e8f5e9; font-family:system-ui,Arial,sans-serif;
         margin:0; padding:24px; line-height:1.55; }
  .wrap { max-width:900px; margin:0 auto; }
  h1 { color:#00e676; margin-bottom:4px; letter-spacing:1px; }
  h2 { color:#00e676; border-bottom:1px solid #1b3a24; padding-bottom:6px;
       margin-top:34px; }
  .muted { color:#9db8a4; font-size:0.92em; }
  .score { font-size:2.6em; font-weight:800; }
  .card { background:#10160f; border:1px solid #1b3a24; border-radius:10px;
          padding:16px 20px; margin:14px 0; }
  table { width:100%%; border-collapse:collapse; margin:12px 0; }
  th, td { border:1px solid #1b3a24; padding:9px 11px; text-align:left;
           vertical-align:top; font-size:0.95em; }
  th { background:#12240f; color:#00e676; }
  footer { margin-top:40px; color:#9db8a4; font-size:0.9em;
           border-top:1px solid #1b3a24; padding-top:14px; }
  @media print { body { background:#fff; color:#111; }
                 .card, th, td { border-color:#bbb; }
                 h1, h2, th { color:#0a5c2e; } }
</style>
</head>
<body>
<div class="wrap">
  <h1>DARK-WA-SHIELD</h1>
  <p class="muted">WhatsApp Privacy &amp; Safety Auditor v%(version)s
     by DARK IBRAHIM<br>
     Generated: %(generated)s<br>
     %(scope)s</p>

  <div class="card">
    <div class="score" style="color:%(colour)s">%(score)d/100</div>
    <p><b>Overall exposure level:
       <span style="color:%(colour)s">%(level)s</span></b><br>
       Privacy settings score: %(privacy)d/100 &nbsp;|&nbsp;
       Account protection score: %(protection)d/100<br>
       <span class="muted">Lower is safer. 0 means fully locked down.</span></p>
  </div>

  <h2>Privacy Settings</h2>
  %(privacy_rows)s

  <h2>Account Protection</h2>
  %(protection_rows)s

  <h2>Scam / Phishing Scans</h2>
  %(scans)s

  <h2>Suspicious Contact Pattern</h2>
  %(contact)s

  <footer>
    DARK-WA-SHIELD v%(version)s - DARK IBRAHIM -
    github.com/darkibrahim193-tech<br>
    Defensive self-audit tool. For educational purposes and auditing
    your own account, or an account you have explicit consent to audit.
  </footer>
</div>
</body>
</html>
""" % {
        "version": html.escape(report["version"]),
        "generated": html.escape(report["generated_at"]),
        "scope": html.escape(report["scope"]),
        "colour": colour,
        "score": report["overall_exposure_score"],
        "level": html.escape(report["overall_level"]),
        "privacy": report["privacy_score"],
        "protection": report["account_protection_score"],
        "privacy_rows": _rows_html(report["privacy_settings"]),
        "protection_rows": _rows_html(report["account_protection"]),
        "scans": _scans_html(report["scam_scans"]),
        "contact": _contact_html(report["contact_pattern"]),
    }
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(document)
    return path


def export_both(state, directory="."):
    """Write JSON + HTML reports into a directory. Returns both paths."""
    os.makedirs(directory, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    json_path = os.path.join(directory, "dark-wa-shield-report-%s.json" % stamp)
    html_path = os.path.join(directory, "dark-wa-shield-report-%s.html" % stamp)
    export_json(state, json_path)
    export_html(state, html_path)
    return json_path, html_path
