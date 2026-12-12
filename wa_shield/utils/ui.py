"""Terminal UI: ASCII banner, colours and boxed output.

Pure ANSI colour codes - no external library needed, so the tool
runs identically on Termux, NetHunter, Kali, Arch, Windows and any
other terminal. Colour switches off automatically when output is
not a terminal or NO_COLOR is set.
"""

import os
import sys

VERSION = "3.0.7"
AUTHOR = "DARK IBRAHIM"
GITHUB = "github.com/darkibrahim193-tech"
TELEGRAM = "@Hunter_1B4H14"


def _colour_enabled():
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


class C:
    """ANSI colour codes, blanked when colour is disabled."""

    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    @classmethod
    def disable(cls):
        for name in ("RESET", "RED", "GREEN", "YELLOW", "CYAN",
                     "MAGENTA", "BOLD", "DIM"):
            setattr(cls, name, "")


if not _colour_enabled():
    C.disable()

LEVEL_COLOURS = {
    "LOW": lambda: C.GREEN,
    "MEDIUM": lambda: C.YELLOW,
    "HIGH": lambda: C.MAGENTA,
    "CRITICAL": lambda: C.RED,
}


def level_text(level):
    colour = LEVEL_COLOURS.get(level, lambda: C.RESET)()
    return "%s%s%s%s" % (C.BOLD, colour, level, C.RESET)


BANNER_LINES = [
    r"██████╗  █████╗ ██████╗ ██╗  ██╗",
    r"██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝",
    r"██║  ██║███████║██████╔╝█████╔╝ ",
    r"██║  ██║██╔══██║██╔══██╗██╔═██╗ ",
    r"██████╔╝██║  ██║██║  ██║██║  ██╗",
    r"╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝",
    r"██╗    ██╗ █████╗ ",
    r"██║    ██║██╔══██╗",
    r"██║ █╗ ██║███████║",
    r"██║███╗██║██╔══██║",
    r"╚███╔███╔╝██║  ██║",
    r" ╚══╝╚══╝ ╚═╝  ╚═╝",
    r"███████╗██╗  ██╗██╗███████╗██╗     ██████╗ ",
    r"██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗",
    r"███████╗███████║██║█████╗  ██║     ██║  ██║",
    r"╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║",
    r"███████║██║  ██║██║███████╗███████╗██████╔╝",
    r"╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝ ",
]


def print_banner():
    print()
    for line in BANNER_LINES:
        print("%s%s%s" % (C.GREEN, line, C.RESET))
    print("%s   WhatsApp Privacy & Safety Auditor%s" % (C.BOLD, C.RESET))
    width = 46
    print("%s+%s+%s" % (C.RED, "-" * width, C.RESET))
    rows = [
        ("Version", "v" + VERSION),
        ("Author", AUTHOR),
        ("GitHub", GITHUB),
        ("Telegram", TELEGRAM),
    ]
    for label, value in rows:
        text = " %s%-9s%s : %s" % (C.CYAN, label, C.RESET, value)
        visible = " %-9s : %s" % (label, value)
        pad = width - len(visible)
        print("%s|%s%s%s%s|%s" % (C.RED, C.RESET, text, " " * max(pad, 0),
                                  C.RED, C.RESET))
    print("%s+%s+%s" % (C.RED, "-" * width, C.RESET))
    print("%s  Defensive self-audit only - your own account, or an%s"
          % (C.DIM, C.RESET))
    print("%s  account you have explicit consent to audit.%s"
          % (C.DIM, C.RESET))
    print()


MENU_ITEMS = [
    "Privacy Exposure Checklist",
    "Risk Score Report",
    "Linked Devices Guide",
    "Scam/Phishing Link Scanner",
    "Group Privacy Advisor",
    "2FA Advisor",
    "Backup Encryption Checker",
    "Contact Pattern Analyzer",
    "Export Full Report (JSON/HTML)",
    "Exit",
]


def print_menu():
    print("%s+%s+%s" % (C.RED, "-" * 46, C.RESET))
    for index, item in enumerate(MENU_ITEMS, start=1):
        visible = "  %2d. %s" % (index, item)
        pad = 46 - len(visible)
        print("%s|%s  %s%2d%s. %s%s%s%s|%s" % (
            C.RED, C.RESET, C.YELLOW, index, C.RESET,
            C.CYAN, item, C.RESET, " " * max(pad, 0), C.RED + C.RESET))
    print("%s+%s+%s" % (C.RED, "-" * 46, C.RESET))


def heading(text):
    print()
    print("%s%s== %s ==%s" % (C.BOLD, C.CYAN, text, C.RESET))
    print()


def info(text):
    print("  %s" % text)


def warn(text):
    print("  %s%s%s" % (C.YELLOW, text, C.RESET))


def good(text):
    print("  %s%s%s" % (C.GREEN, text, C.RESET))


def bad(text):
    print("  %s%s%s" % (C.RED, text, C.RESET))
