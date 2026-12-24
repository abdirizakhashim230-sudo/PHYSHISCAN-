# PhishyScan

**Check before you trust.**

PhishyScan is a small, privacy-first web app that helps people take a second look at suspicious links, emails, text messages, and chat messages. It highlights common phishing and scam warning signs and explains why each one may be concerning.

The app is designed to help people pause and verify a message before they click a link, share information, or send money. It is an educational warning-sign checker, not a security product that can guarantee a message is safe.

## What it checks

- **Links:** URL format, IP-address hosts, shortened links, encoded domain names, unusual ports, complex addresses, and possible impersonation of a small set of familiar brands.
- **Messages:** urgency, threats, requests for passwords or verification codes, payment requests, unexpected prizes, remote-access requests, and suspicious links in the text.
- **Emails:** differences between the `From` and `Reply-To` addresses, and SPF, DKIM, or DMARC results when those results are included in the pasted headers.

Results include a rule-based risk score, the signals that affected it, practical next steps, and checks that could not be completed.

## Privacy by design

Analysis runs in your browser. PhishyScan does not open submitted links or send the text to a server. Recent results are stored in the browser's local storage on your device, where you can review or clear them.

## How it works

PhishyScan uses explainable JavaScript rules rather than a trained AI model or a remote threat-intelligence service. It has no runtime dependencies, account requirement, or backend.

The main project files are:

- `index.html` - the app page and input controls
- `app.js` - the user interface, report display, and local history
- `engine.js` - the local link, message, and email checks
- `styles.css` and `theme.css` - the visual design
- `tests/engine.test.js` - regression tests for the analyzer
- `build-site.js` and `netlify.toml` - the static-site build and Netlify settings

## Run locally

From the project folder, start a local static server:

```powershell
python -m http.server 8080
```

Then open <http://localhost:8080> in your browser. This address works while the server is running on your computer.

To run the analyzer tests, install Node.js 22 or later and run:

```powershell
node --test tests/engine.test.js
```

## Limitations

The checks are heuristics, not proof of maliciousness or safety. A low score or "No known risk" result does not guarantee that a message is legitimate. Brand recognition uses a small built-in list and can miss unfamiliar brands or legitimate regional domains.

PhishyScan does not inspect page contents, follow redirects, resolve DNS, check live reputation or domain age, validate TLS certificates, or independently verify email authentication. Supplied authentication results are only interpreted as pasted; they are not authenticated by PhishyScan.

## Publish with Netlify

Visit the published website: <https://frolicking-cannoli-4b2a4b.netlify.app/>
