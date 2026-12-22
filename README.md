# MiniSOAR

A small phishing triage script. Give it the sender IP and the links from a suspicious email. It checks them with AbuseIPDB and VirusTotal, scores the result and recommends an action.

## Setup

Python 3.9 or newer, plus free API keys from [AbuseIPDB](https://www.abuseipdb.com/) and [VirusTotal](https://www.virustotal.com/).

```bash
pip install -r requirements.txt
cp .env.example .env
```

Put your keys in `.env`. Git ignores that file.

## Usage

```bash
python mini_soar.py --eml message.eml
python mini_soar.py --ip 185.220.101.45 --urls http://malware.wicar.org/ https://www.wikipedia.org/
```

Add `--output case.json` to save the full case.

Shortened output of the second command, which uses a known Tor exit node and a harmless malware test page:

```
185.220.101.45: abuse score 100%, 283 reports, country DE
http://malware.wicar.org/: flagged by 13 of 93 engines
https://www.wikipedia.org/: flagged by 0 of 93 engines
Risk score : 80/100 (HIGH)
Action     : QUARANTINE RECOMMENDED
```

## How it behaves

- If a lookup fails, the verdict is **INCONCLUSIVE**, never "safe".
- It recommends an action and does not touch your mailbox.
- The free VirusTotal plan allows 4 lookups a minute, so it waits between links when there are more than 4.
- Links are sent to VirusTotal. Do not submit private ones, such as password reset links.

## Tests

```bash
python -m unittest
```

The tests use fake responses, so they need no keys.

## Author

[Deekshant Dahal](https://deekshantdahal.com.np)
