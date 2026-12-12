<p align="center">
  <img src="assets/logo.jpg" alt="DARK IBRAHIM" width="160">
</p>

# DARK-WA-SHIELD v3.0.7

**WhatsApp Privacy & Safety Auditor** — a defensive self-audit tool by
**DARK IBRAHIM** (Cyber Security Expert & Bug Hunter).

<p align="center">
  <img src="assets/demo.png" alt="DARK-WA-SHIELD menu" width="520">
</p>

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![Version](https://img.shields.io/badge/Version-3.0.7-green)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Platforms](https://img.shields.io/badge/Termux%20%7C%20NetHunter%20%7C%20Kali%20%7C%20Arch%20%7C%20Windows-supported-brightgreen)

GitHub: https://github.com/darkibrahim193-tech
Website: https://darkibrahim193-tech.github.io/
Telegram: https://t.me/DarkSovereign1

## What It Does

DARK-WA-SHIELD audits the privacy and safety settings of **your own
WhatsApp account** (or an account you have explicit consent to audit)
and turns them into a clear exposure score with exact fix steps.

1. **Privacy Exposure Checklist** — Profile Photo, About, Last Seen,
   Online, Status, Read Receipts, Groups, Silence Unknown Callers and
   Live Location: who can see what.
2. **Risk Score Report** — 0–100 exposure score, Low / Medium / High /
   Critical per setting, plain-language reason + fix + exact settings path.
3. **Linked Devices Review Guide** — step-by-step walkthrough to spot
   and remove unknown WhatsApp Web/Desktop sessions.
4. **Scam/Phishing Link & Message Scanner** — paste a suspicious link
   or message; flags shortened URLs, lookalike domains, fake
   "WhatsApp Gold/Pink" lures, OTP requests, urgency pressure, prize
   scams, APK pushes and more. Links are analysed as text only.
5. **Group Privacy Advisor** — reviews who can add you to groups.
6. **2FA Advisor** — Two-Step Verification PIN setup guide.
7. **Backup Encryption Checker** — end-to-end encrypted backup guide
   for Google Drive / iCloud.
8. **Suspicious Contact Pattern Analyzer** — scores observed behaviour
   (frequency, money/code requests, impersonation, threats) with
   transparent rules and advice.
9. **Export Full Report** — styled HTML report (printable) + JSON.
10. **Exit**

Pure Python standard library — zero dependencies, fully offline,
identical on every terminal.

## Install & Run

### Kali Linux / Kali NetHunter

```bash
git clone https://github.com/darkibrahim193-tech/dark-wa-shield.git
```

```bash
cd dark-wa-shield
```

```bash
python3 dark_wa_shield.py
```

### Termux

```bash
pkg install python git
```

```bash
git clone https://github.com/darkibrahim193-tech/dark-wa-shield.git
```

```bash
cd dark-wa-shield
```

```bash
python dark_wa_shield.py
```

### Arch Linux

```bash
sudo pacman -S python git
```

```bash
git clone https://github.com/darkibrahim193-tech/dark-wa-shield.git
```

```bash
cd dark-wa-shield
```

```bash
python dark_wa_shield.py
```

### Windows

```bat
git clone https://github.com/darkibrahim193-tech/dark-wa-shield.git
```

```bat
cd dark-wa-shield
```

```bat
python dark_wa_shield.py
```

### Any other terminal

Python 3.9 or newer is all you need. Unzip the release, open a
terminal in the folder, and run `python3 dark_wa_shield.py`.

## Quick Commands

Scan one suspicious message directly:

```bash
python3 dark_wa_shield.py --scan "paste the suspicious message here"
```

Preview a sample audit report:

```bash
python3 dark_wa_shield.py --demo
```

Generate sample JSON + HTML reports:

```bash
python3 dark_wa_shield.py --export-demo reports
```

## Screenshots

![DARK-WA-SHIELD v3.0.7 menu](assets/demo.png)

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Author

**DARK IBRAHIM** — Cyber Security Expert & Bug Hunter
GitHub: https://github.com/darkibrahim193-tech
Telegram: @Hunter_1B4H14

## Disclaimer

This tool is strictly for educational purposes and defensive
self-auditing of your own account, or an account you have explicit
consent to audit. DARK IBRAHIM is not responsible for any misuse.

## License

MIT — see [LICENSE](LICENSE).
