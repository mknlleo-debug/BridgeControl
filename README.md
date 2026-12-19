# BridgeControl

Phone-to-PC control with visual AI assistance. Guide proposes actions, Drive executes mouse/keyboard/scroll only after explicit PC approval, with instant stop and audit log. Optional Telegram long polling from the phone (default off, one allowed chat; PC stays LAN-only).

## Components
- `android/` — Android app (package `com.bridgecontrol.app`)
- `pc/` — Windows PC bridge (`bridge.py`, web UI in `pc/web/`)
- `tests/` — Python and Java tests

## Security
- No shell execution through the visual path; actions are allowlisted and validated on the PC.
- API keys / bot tokens are entered by the user in-app and stored locally; never commit them.
- Keep the PC on your local network; do not expose it to the internet.

## License
MIT — see [LICENSE](LICENSE).
