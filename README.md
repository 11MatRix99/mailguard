# MailGuard

A simple, browser-local email triage tool for CET231 P07.

Paste email source or upload an `.eml` / `.txt` file to get **Phishing**, **Benign** or **Suspicious**, supporting evidence, and a highlighted decision path.

## Run
Open `index.html` in a modern browser. No installation, API key or server is required. Emails are processed locally, never uploaded or stored. Links stay unopened and attachments are never executed.

## Development
- Edit `engine.js` and `template.html`.
- Rebuild: `python build.py`.
- Run tests: `node tests/engine.test.cjs`.

26 local checks pass, including the project's ten synthetic samples. These are regression tests, not measured real-world detection accuracy.

## GitHub Pages
In repository **Settings → Pages**, select **Deploy from a branch**, **main**, and **/(root)**, then Save.

## Limits
Educational, pattern-based triage; false positives and negatives are possible. Missing evidence remains unresolved. Supplied authentication headers are not independently verified SPF/DKIM/DMARC. No reputation, antivirus, URL sandbox, or live DNS checks. A Benign verdict is not a guarantee of safety.

The original project decision tree relies on manually annotated facts. This web app adapts that policy using disclosed text patterns and conservative defaults. Sample IDs do not determine the verdict. ChatGPT assisted with implementation; the team should review and understand the code.
