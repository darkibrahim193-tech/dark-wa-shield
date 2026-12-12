#!/usr/bin/env python3
"""DARK-WA-SHIELD v3.0.7 - WhatsApp Privacy & Safety Auditor.

Defensive self-audit tool by DARK IBRAHIM.
Audits only the user's own WhatsApp privacy settings, or an
account the user has explicit consent to audit. It never scrapes,
tracks or fetches data about third-party numbers.

Runs on Termux, Kali NetHunter, Kali Linux, Arch Linux, Windows
and any other terminal with Python 3.9+. Pure standard library.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from wa_shield import __version__
from wa_shield.core.analyzer import analyze_contact_pattern
from wa_shield.core.auditor import (
    AUDIENCE_LABELS, PRIVACY_SETTINGS, SETTINGS_BY_KEY, AuditState,
    full_audit,
)
from wa_shield.core.guides import (
    BACKUP_GUIDE, GROUP_PRIVACY_GUIDE, LINKED_DEVICES_GUIDE, TWO_STEP_GUIDE,
)
from wa_shield.core.scanner import analyze_text
from wa_shield.reports.exporter import export_both
from wa_shield.utils import ui
from wa_shield.utils.validation import ask_choice, ask_int, ask_text, ask_yes_no


# ----------------------------------------------------------------------
# Display helpers
# ----------------------------------------------------------------------

def show_guide(title, steps):
    ui.heading(title)
    for index, step in enumerate(steps, start=1):
        ui.info("%s%2d.%s %s" % (ui.C.YELLOW, index, ui.C.RESET, step))
    print()


def show_rows(rows):
    for row in rows:
        print("  %s%s%s" % (ui.C.BOLD, row["label"], ui.C.RESET))
        print("    Current  : %s" % row["value_label"])
        print("    Exposure : %d%%  [%s]"
              % (row["exposure_percent"], ui.level_text(row["level"])))
        print("    Why      : %s" % row["why"])
        print("    Fix      : %s" % row["fix"])
        print("    Where    : %s" % row["path"])
        print()


def show_scan_result(result):
    ui.heading("Scan Result")
    print("  Score   : %d/100  [%s]"
          % (result["score"], ui.level_text(result["level"])))
    if result["urls"]:
        print("  Links   : %s" % ", ".join(result["urls"]))
    print()
    if result["findings"]:
        for finding in result["findings"]:
            print("  %s[+%d]%s %s" % (ui.C.YELLOW, finding["points"],
                                      ui.C.RESET, finding["title"]))
            print("       %s" % finding["detail"])
        print()
    else:
        ui.good("No scam patterns detected.")
        print()
    print("  %sVerdict:%s %s" % (ui.C.BOLD, ui.C.RESET, result["verdict"]))
    print()


# ----------------------------------------------------------------------
# Menu actions
# ----------------------------------------------------------------------

def option_checklist(state):
    ui.heading("Privacy Exposure Checklist")
    ui.info("Open WhatsApp > Settings > Privacy on your phone and")
    ui.info("enter what each setting currently shows.")
    ui.info("Press 0 to skip any setting.")
    print()
    for setting in PRIVACY_SETTINGS:
        options = [(value, AUDIENCE_LABELS.get(
            value, value.replace("_", " ").title()))
            for value in setting["options"]]
        chosen = ask_choice(
            "%s  (%s)" % (setting["label"], setting["path"]), options)
        if chosen is not None:
            state.set_setting(setting["key"], chosen)
        print()
    ui.good("Checklist saved for this session. "
            "Use option 2 for the risk score report.")


def option_risk_report(state):
    audit = full_audit(state)
    ui.heading("Risk Score Report")
    if not audit["privacy_rows"] and not audit["protection_rows"]:
        ui.warn("Nothing checked yet. Run option 1 (checklist), "
                "option 6 (2FA) or option 7 (backup) first.")
        return
    print("  Overall exposure score : %s%d/100%s  [%s]" % (
        ui.C.BOLD, audit["overall_score"], ui.C.RESET,
        ui.level_text(audit["overall_level"])))
    print("  Privacy settings       : %d/100 (%d of %d settings checked)"
          % (audit["privacy_score"], audit["answered_settings"],
             audit["total_settings"]))
    print("  Account protection     : %d/100" % audit["protection_score"])
    ui.info("Lower is safer. 0 means fully locked down.")
    print()
    if audit["privacy_rows"]:
        ui.heading("Privacy Settings - Who Can See What")
        show_rows(audit["privacy_rows"])
    if audit["protection_rows"]:
        ui.heading("Account Protection")
        show_rows(audit["protection_rows"])


def option_linked_devices(state):
    show_guide("Linked Devices Review Guide", LINKED_DEVICES_GUIDE)
    reviewed = ask_yes_no(
        "Have you checked Linked Devices and logged out anything unknown?")
    if reviewed is not None:
        state.linked_devices_reviewed = reviewed
        ui.good("Recorded for the report.")


def option_scanner(state):
    ui.heading("Scam/Phishing Link & Message Scanner")
    ui.info("Paste the suspicious link or message text below.")
    ui.info("The link is analysed as text only - it is never opened.")
    print()
    text = ask_text("Paste link/message")
    if not text:
        ui.warn("Nothing entered.")
        return
    result = analyze_text(text)
    state.scan_results.append(result)
    show_scan_result(result)


def option_group_advisor(state):
    show_guide("Group Privacy Advisor", GROUP_PRIVACY_GUIDE)
    setting = SETTINGS_BY_KEY["groups"]
    options = [(value, AUDIENCE_LABELS[value]) for value in setting["options"]]
    chosen = ask_choice("What is 'Who can add me to groups' set to now?",
                        options)
    if chosen is not None:
        state.set_setting("groups", chosen)
        audit = full_audit(state)
        for row in audit["privacy_rows"]:
            if row["key"] == "groups":
                print()
                show_rows([row])


def option_two_step(state):
    show_guide("Two-Step Verification (2FA) Advisor", TWO_STEP_GUIDE)
    enabled = ask_yes_no("Is Two-Step Verification (PIN) turned ON?")
    if enabled is not None:
        state.two_step_enabled = enabled
        if enabled:
            ui.good("Excellent - your account has its strongest lock.")
        else:
            ui.bad("Turn it on now: Settings > Account > "
                   "Two-step verification. This is the single most "
                   "important protection in this audit.")


def option_backup(state):
    show_guide("Backup Encryption Checker", BACKUP_GUIDE)
    encrypted = ask_yes_no("Is end-to-end encrypted backup turned ON?")
    if encrypted is not None:
        state.backup_encrypted = encrypted
        if encrypted:
            ui.good("Your cloud backup is protected.")
        else:
            ui.bad("Enable it: Settings > Chats > Chat backup > "
                   "End-to-end encrypted backup.")


CONTACT_QUESTIONS = [
    ("unknown_number", "Is this an unknown number (not in your contacts)?"),
    ("new_number_claim", "Did they claim 'this is my new number'?"),
    ("impersonation", "Do they claim to be bank/support/police/a relative?"),
    ("money_request", "Have they asked for money or payment?"),
    ("asks_for_code", "Have they asked for an OTP, PIN or password?"),
    ("sent_link_or_file", "Have they sent links or files?"),
    ("threats_or_pressure", "Threats, blackmail or heavy pressure?"),
    ("video_call_pressure", "Pushing video calls or personal photos?"),
    ("late_night_messages", "Messages late at night?"),
    ("continues_after_no", "Continuing after you told them to stop?"),
]


def option_contact_analyzer(state):
    ui.heading("Suspicious Contact Pattern Analyzer")
    ui.info("Describe the behaviour you have observed. This analyses")
    ui.info("the pattern only - it fetches no data about any number.")
    print()
    observations = {}
    for field_name, question in CONTACT_QUESTIONS:
        answer = ask_yes_no(question)
        observations[field_name] = bool(answer)
    observations["messages_per_day"] = ask_int(
        "About how many messages per day from them? [blank = 0]")
    observations["days_active"] = ask_int(
        "For how many days has this been going on? [blank = 0]")

    result = analyze_contact_pattern(observations)
    state.contact_analysis = result

    ui.heading("Pattern Analysis Result")
    print("  Score   : %d/100  [%s]"
          % (result["score"], ui.level_text(result["level"])))
    print()
    for finding in result["findings"]:
        print("  %s[+%d]%s %s" % (ui.C.YELLOW, finding["points"],
                                  ui.C.RESET, finding["title"]))
        print("       %s" % finding["detail"])
        print("       %sAdvice:%s %s" % (ui.C.CYAN, ui.C.RESET,
                                         finding["advice"]))
    if result["findings"]:
        print()
    print("  %sVerdict:%s %s" % (ui.C.BOLD, ui.C.RESET, result["verdict"]))
    print()


def option_export(state):
    ui.heading("Export Full Report (JSON/HTML)")
    audit = full_audit(state)
    if (not audit["privacy_rows"] and not audit["protection_rows"]
            and not state.scan_results and not state.contact_analysis):
        ui.warn("Nothing to export yet - run a check first "
                "(options 1, 4, 6, 7 or 8).")
        return
    directory = ask_text("Folder to save reports in [blank = current folder]")
    directory = directory or "."
    try:
        json_path, html_path = export_both(state, directory)
    except OSError as error:
        ui.bad("Could not write report: %s" % error)
        return
    ui.good("JSON report : %s" % os.path.abspath(json_path))
    ui.good("HTML report : %s" % os.path.abspath(html_path))
    ui.info("Open the HTML file in any browser to view or print it.")


ACTIONS = {
    "1": option_checklist,
    "2": option_risk_report,
    "3": option_linked_devices,
    "4": option_scanner,
    "5": option_group_advisor,
    "6": option_two_step,
    "7": option_backup,
    "8": option_contact_analyzer,
    "9": option_export,
}


def run_menu(state=None):
    state = state or AuditState()
    ui.print_banner()
    while True:
        ui.print_menu()
        try:
            choice = input("\n  %sSelect option:%s " % (ui.C.CYAN, ui.C.RESET))
        except (EOFError, KeyboardInterrupt):
            print()
            break
        choice = choice.strip()
        if choice == "10":
            break
        action = ACTIONS.get(choice)
        if action is None:
            ui.warn("Invalid option - enter a number from 1 to 10.")
            print()
            continue
        try:
            action(state)
        except (EOFError, KeyboardInterrupt):
            print()
            ui.warn("Cancelled - back to menu.")
        print()
    print("  Stay safe. - %s%s%s" % (ui.C.GREEN, ui.AUTHOR, ui.C.RESET))
    return state


def demo_state():
    """A sample audit so users can preview scoring and reports."""
    state = AuditState()
    state.set_setting("profile_photo", "everyone")
    state.set_setting("about", "everyone")
    state.set_setting("last_seen", "contacts")
    state.set_setting("online", "everyone")
    state.set_setting("status", "contacts")
    state.set_setting("read_receipts", "on")
    state.set_setting("groups", "everyone")
    state.set_setting("calls", "off")
    state.set_setting("live_location", "not_sharing")
    state.two_step_enabled = False
    state.backup_encrypted = False
    state.linked_devices_reviewed = True
    state.scan_results.append(analyze_text(
        "URGENT! Your WhatsApp account will be blocked. Verify now "
        "and send the 6 digit code: http://whatsapp-verify.xyz/login"))
    state.contact_analysis = analyze_contact_pattern({
        "unknown_number": True, "money_request": True,
        "asks_for_code": True, "messages_per_day": 25, "days_active": 3,
    })
    return state


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="dark_wa_shield",
        description="DARK-WA-SHIELD v%s - WhatsApp Privacy & Safety "
                    "Auditor by DARK IBRAHIM (defensive self-audit)."
                    % __version__)
    parser.add_argument("--version", action="version",
                        version="DARK-WA-SHIELD v%s" % __version__)
    parser.add_argument("--scan", metavar="TEXT",
                        help="scan a suspicious link/message and exit")
    parser.add_argument("--demo", action="store_true",
                        help="show a sample audit report and exit")
    parser.add_argument("--export-demo", metavar="DIR",
                        help="write sample JSON+HTML reports to DIR and exit")
    args = parser.parse_args(argv)

    if args.scan:
        show_scan_result(analyze_text(args.scan))
        return 0
    if args.export_demo:
        json_path, html_path = export_both(demo_state(), args.export_demo)
        print("JSON report : %s" % os.path.abspath(json_path))
        print("HTML report : %s" % os.path.abspath(html_path))
        return 0
    if args.demo:
        ui.print_banner()
        option_risk_report(demo_state())
        return 0
    run_menu()
    return 0


if __name__ == "__main__":
    sys.exit(main())
