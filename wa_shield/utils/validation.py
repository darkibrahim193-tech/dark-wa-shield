"""Input validation helpers for the interactive CLI."""


def ask_choice(prompt, options, input_fn=input):
    """Ask until the user picks one of the numbered options.

    options: list of (value, label). Returns the chosen value,
    or None if the user enters 0 / blank to skip.
    """
    print("  %s" % prompt)
    for index, (_value, label) in enumerate(options, start=1):
        print("    %d. %s" % (index, label))
    print("    0. Skip")
    while True:
        raw = input_fn("  Select: ").strip()
        if raw in ("", "0"):
            return None
        if raw.isdigit():
            number = int(raw)
            if 1 <= number <= len(options):
                return options[number - 1][0]
        print("  Invalid choice - enter a number from 0 to %d." % len(options))


def ask_yes_no(prompt, input_fn=input):
    """Ask a yes/no question. Returns True, False, or None to skip."""
    while True:
        raw = input_fn("  %s [y/n, blank = skip]: " % prompt).strip().lower()
        if raw == "":
            return None
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        print("  Please answer y or n.")


def ask_int(prompt, minimum=0, maximum=100000, input_fn=input):
    """Ask for a whole number in range. Blank returns 0."""
    while True:
        raw = input_fn("  %s: " % prompt).strip()
        if raw == "":
            return 0
        try:
            value = int(raw)
        except ValueError:
            print("  Please enter a whole number.")
            continue
        if minimum <= value <= maximum:
            return value
        print("  Enter a number between %d and %d." % (minimum, maximum))


def ask_text(prompt, input_fn=input, max_length=5000):
    """Ask for free text, trimmed and length-capped."""
    raw = input_fn("  %s: " % prompt).strip()
    return raw[:max_length]
