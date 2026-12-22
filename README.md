# PhishyScan

PhishyScan is a dependency-free, local-first web app for checking pasted links, emails, texts, and chat messages for common scam warning signs.

## Run it

Open `index.html` in a modern browser. No install, account, server, or internet connection is required. The analyzer runs in the browser; it does not open pasted links or send the text anywhere.

For the most reliable local-server experience, start a simple static server from this folder:

```powershell
python -m http.server 8080
```

Then visit `http://localhost:8080`.

## Current checks and limitations

The first version uses explainable local rules for pressure tactics, requests for sensitive information or unusual payments, and URL structure such as shortened links, encoded domains, non-standard ports, and possible brand impersonation.

It does not include a trained AI model, browse websites in a sandbox, follow redirects, or query live reputation, domain-age, DNS, or sender-authentication services. These limitations are shown with every result. The score is a rule-based signal, not a probability or a guarantee of safety.

## Publish the website

The website is a static site with no build step or server dependency. `PhishyScan-Website.zip` contains only the website files and can be uploaded to [Netlify Drop](https://app.netlify.com/drop).

An unclaimed Netlify Drop preview is password-protected and expires after one hour. Sign in to Netlify and claim the site to keep it online and make it accessible without the temporary password.
