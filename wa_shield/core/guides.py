"""Step-by-step defensive guides shown inside the tool."""

LINKED_DEVICES_GUIDE = [
    "Open WhatsApp on your phone.",
    "Tap Settings (Android: three dots > Settings / iPhone: Settings tab).",
    "Tap 'Linked Devices'.",
    "Read every active session: device name, browser and last-active time.",
    "If ANY session is not yours, tap it and choose 'Log Out' immediately.",
    "Then enable Two-Step Verification (menu option 6) so the account "
    "cannot be re-registered by someone else.",
    "Repeat this check every week, and after lending your phone to anyone.",
    "Warning signs of an unknown session: messages marked read that you "
    "never opened, chats you did not start, or your profile photo/name "
    "changing by itself.",
]

TWO_STEP_GUIDE = [
    "Open WhatsApp > Settings > Account.",
    "Tap 'Two-step verification' > 'Turn on' (or 'Set up PIN').",
    "Choose a 6-digit PIN that is NOT your birth year or phone digits.",
    "Add a recovery email you control - it is the only way back in "
    "if you forget the PIN.",
    "WhatsApp will ask for this PIN from time to time. Never share it: "
    "no support agent, bank or 'friend' ever needs it.",
    "With the PIN on, an attacker who steals an SMS code still cannot "
    "register your number on their phone.",
]

BACKUP_GUIDE = [
    "Open WhatsApp > Settings > Chats > Chat backup.",
    "Check the last backup time and where it is stored "
    "(Google Drive on Android, iCloud on iPhone).",
    "Tap 'End-to-end encrypted backup' and turn it ON.",
    "Set a strong backup password or 64-digit key and store it safely "
    "offline - without it the backup cannot be restored.",
    "An encrypted backup means even a compromised Google/iCloud "
    "account does not expose your chat history.",
    "Review which Google/iCloud account receives the backup - it must "
    "be an account only you control.",
]

GROUP_PRIVACY_GUIDE = [
    "Open WhatsApp > Settings > Privacy > Groups.",
    "Choose who can add you: Everyone / My Contacts / "
    "My Contacts Except... / Nobody.",
    "'Everyone' lets strangers pull you into spam and scam groups, "
    "exposing your number to every member.",
    "Recommended: 'My Contacts' - or 'My Contacts Except...' to also "
    "exclude contacts you do not fully trust.",
    "With 'Nobody', group invites arrive as private requests you can "
    "accept or ignore.",
]
