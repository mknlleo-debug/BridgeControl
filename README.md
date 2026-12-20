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

## Voice control (1.75.6)
- Push-to-talk on the phone: hold **🎙 دوس واتكلم**, speak Arabic or
  English, release. Speech-to-text runs on the phone (system
  recognizer); language toggle عربي / English / Auto.
- **No always-listening**: the microphone is open only while the
  button is held (or the system recognizer sheet is up).
- A transcript enters the exact same Guide/Drive pipeline as a typed
  task, including explicit PC approval before any execution.
- Say **إيقاف / stop** to stop a session, **التالي / next** for the
  next Guide proposal.
- Optional spoken reply (TTS, Arabic/English) with an on/off toggle;
  off by default.

## Chat interface (1.75.6)
WhatsApp-style chat: Arabic RTL bubbles with tail corners, timestamps,
status ticks (🕐 sending, ✓ sent, ✓✓ delivered, blue ✓✓ read, ⚠ failed),
date divider, text input that swaps the round button between
hold-to-record voice note (waveform + duration bubble) and send.

## Security notes (1.75.6)
- Cleartext http is permitted by the network security config only
  because Android domain-config cannot express private IPv4 CIDRs;
  `Api.cleartextAllowed()` enforces private/loopback-only in code
  before every request. Public http is refused.
- Provider API key, bot token and pairing token live in app-private
  storage with `allowBackup="false"`. Keystore-backed encryption is
  a considered future step; it is not in this release, so treat the
  phone's app data as sensitive.
