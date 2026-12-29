# RAKSHAK for Windows (version 0.3)

On-device threat detection, APK analysis and approval-based response.

## Run or build (Windows, Python 3.11 or 3.12)
    powershell -ExecutionPolicy Bypass -File build.ps1      # makes dist\RAKSHAK\RAKSHAK.exe

The script runs the tests, builds the app, then makes the built `.exe` scan a test APK. Windows
asks for administrator permission for that last step. It stops with an error if anything fails.

Or without building:

    python -m venv .venv
    .venv\Scripts\pip install -r requirements.txt
    .venv\Scripts\python -m rakshak            # desktop window (needs Microsoft Edge WebView2)
    .venv\Scripts\python -m rakshak --browser  # default browser instead

Run as Administrator to read the Security event log and to change the firewall.
On first start a decoy file is created in `Documents\RAKSHAK-decoy`; leave it unchanged.

## Test on Windows (please report what fails)
1. The app opens, and **Monitors** shows all four as running.
2. **Run self-test** raises two alerts.
3. **Scan** an APK, open the report, save the PDF.
4. Copy a file into Downloads and see it appear under APK scans (for .apk, .exe, .zip and similar).
5. Sign in with a wrong Windows password five times: an alert should appear.
6. **Response**: propose and approve a firewall block for a test address such as 45.33.32.156, then Undo.
7. A tray icon appears and high alerts show a notification.

If something fails, send `%LOCALAPPDATA%\RAKSHAK\rakshak.log` and a screenshot.

## What was checked before this release
Run with official 64-bit Windows Python 3.12 under Wine (a compatibility layer, not real Windows):
all packages installed, all tests passed, the `.exe` was built, and the built `.exe` scanned an
uploaded APK and a new file in Downloads and produced every export. Also checked there: DPAPI key
protection, quarantine and restore, the installed-program list, the single-copy lock and the
WebView2 check. **Still unproven:** the desktop window, tray icon, event log, firewall rules,
stopping a process, Windows Sandbox and `build.ps1` itself.

## Features and how far each is tested
| Feature | State |
| --- | --- |
| Deep APK analysis: manifest, certificate, code call sites, strings, native and embedded files, YARA | Tested on real APKs |
| Sigma rules, log analysers (web, DNS, database, email, CloudTrail, user, connections, sign-in) | Tested with sample lines, not large real logs |
| Alerts, incident graph, audit trail, accounts and roles | Tested |
| PDF, STIX 2.1, Sigma export, CERT-In draft | Tested |
| Attack-path simulation (what-if model) | Tested |
| Threat intel import | Tested. Online feed update NOT tried live |
| Vulnerability check (OSV, CISA KEV) | Tested with stand-in replies, NOT against the live services |
| AI assistant (your own Anthropic or Gemini key) | Offline explanation tested. Online call NOT tried |
| Process, network, Downloads and decoy monitoring | Downloads checked under Wine; process and network only partly |
| DPAPI, quarantine, installed-program list | Checked under Wine |
| Desktop window, tray, event log, firewall, stop process, Windows Sandbox | Written, NOT proven on Windows |

## How APK results should be read
- **Threat score** counts behaviour typical of malware and needs a combination of evidence.
- **Weakness score** counts security mistakes that honest apps also make.
- Analysis is static. The app is not run, the signature is not cryptographically verified, and
  packed or downloaded code cannot be seen. A low score is not proof of safety.
- No threat-actor attribution is made: static evidence cannot support it.

## Differences from the v6 web app
- The graph neural network and simulated sandbox results are replaced by an explainable
  incident graph and a real Windows Sandbox launcher.
- The "digital twin" is a clearly labelled what-if model and never changes alerts.
- Federated learning is not included.

## Check
    pip install -r requirements-dev.txt
    pytest
    ruff check .
    bandit -r rakshak

## Known limits
- One process runs with administrator rights. Splitting it into a protected service and a
  normal-user window is the next security step.
- Process and network monitors poll, so very short activity can be missed.
- The .exe is not code-signed, so Windows SmartScreen will warn.
- Optional files in `%LOCALAPPDATA%\RAKSHAK`: `blocklist.txt` (one IP per line) and
  `sigma\*.yml` (your own rules), read at start.
