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

PhishyScan uses explainable local rules to check message pressure tactics, requests for sensitive information or payments, email From/Reply-To differences, supplied SPF/DKIM/DMARC results, and URL indicators such as IP addresses, shortened links, encoded domains, unusual ports, and possible brand impersonation. These checks are heuristics: brand-domain recognition is a small built-in list, and a warning or clean result is not proof either way.

It does not contact websites, validate TLS certificates, follow redirects, resolve DNS, check live reputation or domain age, or independently verify email authentication. Email authentication is only interpreted when results are included in the pasted headers; those results are not verified. Checks that cannot run offline are marked as unavailable in the report. The score is a rule-based signal, not a probability or a guarantee of safety.

Run the local rule tests with Node.js:

```powershell
node --test tests/engine.test.js
```

## Publish the website

The website is static and needs no server at runtime. Netlify is configured in `netlify.toml` to run the analyzer tests and publish only the website files.

To publish it, sign in to Netlify, choose **Add new site → Import an existing project**, connect GitHub, and select `abdirizakhashim230-sudo/PHYSHISCAN-` on the `main` branch. Netlify will build and publish the site, then provide a public `*.netlify.app` URL. Future pushes to `main` will trigger new deployments. If GitHub asks which repositories Netlify may access, grant access only to this repository.

`PhishyScan-Website.zip` contains only the website files and can also be uploaded to [Netlify Drop](https://app.netlify.com/drop). An unclaimed Drop preview is temporary and password-protected; claim it in Netlify to make it publicly accessible.
