(function () {
  "use strict";

  const RULE_VERSION = "1.0.0";
  const brands = ["paypal", "microsoft", "amazon", "apple", "google", "netflix", "bank", "chase", "dhl", "fedex"];
  const shorteners = ["bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "buff.ly", "ow.ly"];

  function hashText(value) {
    let hash = 2166136261;
    for (let i = 0; i < value.length; i += 1) {
      hash ^= value.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    return "PS-" + (hash >>> 0).toString(16).toUpperCase().padStart(8, "0");
  }

  function findUrls(text) {
    return (text.match(/https?:\/\/[^\s<>"')\]]+/gi) || []).map((url) => url.replace(/[.,!?;]+$/, ""));
  }

  function isPrivateIp(hostname) {
    const ip = hostname.replace(/^\[|\]$/g, "");
    if (ip === "localhost" || ip === "127.0.0.1" || ip.startsWith("127.") || ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("169.254.")) return true;
    const match = ip.match(/^172\.(\d{1,3})\./);
    return Boolean(match && Number(match[1]) >= 16 && Number(match[1]) <= 31);
  }

  function parseUrl(raw) {
    const trimmed = raw.trim();
    if (!trimmed) return { valid: false, reason: "No link was provided." };
    let url;
    try { url = new URL(trimmed); } catch (_) { return { valid: false, reason: "Enter a complete link, including http:// or https://." }; }
    if (!["http:", "https:"].includes(url.protocol)) return { valid: false, reason: "Only HTTP and HTTPS links can be checked." };
    if (url.username || url.password) return { valid: true, url, unsafeRedirect: true };
    if (isPrivateIp(url.hostname) || url.hostname === "localhost") return { valid: false, reason: "Private, local, and loopback addresses are not checked." };
    return { valid: true, url };
  }

  function analyzeUrl(raw) {
    const parsed = parseUrl(raw);
    const findings = [];
    const checks = [];
    let score = 0;

    if (!parsed.valid) {
      return buildReport("UNKNOWN", 0, findings, [
        { name: "URL syntax", status: "failed", reason: parsed.reason },
        { name: "Page content", status: "not_available", reason: "No safe static URL scan was possible." },
        { name: "Threat reputation", status: "not_available", reason: "External reputation lookup is not enabled." },
        { name: "DNS and redirects", status: "not_available", reason: "Network inspection is disabled in local mode." }
      ], ["Do not open the link until it has a valid public web address.", "Check the destination through an official website instead."], raw);
    }

    const url = parsed.url;
    const host = url.hostname.toLowered ? url.hostname.toLowered() : url.hostname.toLowerCase();
    const labels = host.split(".");
    const hasIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
    checks.push({ name: "URL syntax", status: "completed" });

    if (hasIp) {
      score += 18;
      findings.push(finding("URL-001", "IP address used as a hostname", "The link uses a numeric address instead of a recognizable domain.", "medium", "url"));
    }
    if (url.protocol === "https:") {
      checks.push({ name: "Transport encryption", status: "completed" });
    } else {
      score += 12;
      findings.push(finding("URL-004", "Connection is not encrypted", "This link uses HTTP. Information sent to it will not be protected by HTTPS.", "medium", "url"));
    }
    if (host.includes("xn--")) {
      score += 12;
      findings.push(finding("URL-005", "Internationalized or punycode domain", "The domain uses encoded characters that can be difficult to recognize.", "medium", "url"));
    }
    if (parsed.unsafeRedirect || raw.includes("@")) {
      score += 18;
      findings.push(finding("URL-006", "Unusual credential or redirect syntax", "The address contains an at-sign or embedded credentials that may conceal the real destination.", "high", "url"));
    }
    if (url.port && !["80", "443"].includes(url.port)) {
      score += 10;
      findings.push(finding("URL-007", "Unusual port", "The URL uses a port that is uncommon for a normal website.", "low", "url"));
    }
    if (shorteners.some((item) => host === item || host.endsWith("." + item))) {
      score += 10;
      findings.push(finding("URL-008", "Shortened link", "The destination is hidden behind a URL shortener.", "low", "url"));
    }
    if (labels.length > 4) {
      score += 8;
      findings.push(finding("URL-009", "Many subdomains", "The hostname contains more subdomains than is typical.", "low", "url"));
    }
    if (url.search.length > 80 || url.pathname.length > 180) {
      score += 8;
      findings.push(finding("URL-010", "Overly complex address", "The link has an unusually long path or query string.", "low", "url"));
    }

    const mainDomain = labels.slice(-2).join(".");
    const brandMatch = brands.find((brand) => {
      if (!host.includes(brand)) return false;
      const officialDomains = [brand + ".com", brand + ".org", brand + ".net", brand + ".co.uk"];
      return !officialDomains.includes(mainDomain) && !officialDomains.includes(host);
    });
    if (brandMatch) {
      score += 24;
      findings.push(finding("URL-002", "Possible brand impersonation", "The hostname contains “" + brandMatch + "” but is registered under a different domain.", "high", "url"));
    }

    checks.push({ name: "Static URL indicators", status: "completed" });
    checks.push({ name: "DNS resolution", status: "not_available", reason: "The link is not resolved in static local mode." });
    checks.push({ name: "Redirect behavior", status: "not_available", reason: "The page is not opened or followed." });
    checks.push({ name: "Threat reputation", status: "not_available", reason: "External lookup was not enabled." });

    if (!findings.length) findings.push(finding("URL-OK", "No common URL warning sign", "This address did not match the built-in static warning patterns.", "info", "url"));
    return buildReport(verdictForScore(score, findings, true), score, findings, checks, recommendationsFor(score), raw);
  }

  function finding(code, title, detail, severity, source) {
    return { code, title, detail, severity, source };
  }

  function analyzeMessage(text, kind) {
    const input = text.trim();
    if (!input) {
      return buildReport("UNKNOWN", 0, [], [
        { name: "Text analysis", status: "failed", reason: "No message content was provided." },
        { name: "Sender authentication", status: "not_available", reason: "No email headers were supplied." },
        { name: "Threat reputation", status: "not_available", reason: "External lookup was not enabled." }
      ], ["Paste the complete message or email before running a check."], input);
    }
    if (input.length < 12) {
      return buildReport("UNKNOWN", 0, [], [
        { name: "Text analysis", status: "failed", reason: "The message is too short for a reliable check." },
        { name: "Sender authentication", status: "not_available", reason: "No email headers were supplied." }
      ], ["Add more context, such as the full sentence and any links."], input);
    }

    const lower = input.toLowerCase();
    const findings = [];
    const checks = [];
    let score = 0;
    const urgent = /\b(urgent|immediately|within [0-9]+|act now|expire(s|d)?|final notice|suspend|locked|24 hours)\b/i.test(input);
    const sensitive = /\b(password|passcode|otp|one-time|verification code|social security|credit card|bank account)\b/i.test(input);
    const payment = /\b(pay|payment|fee|gift card|wire|bitcoin|crypto|refund|tax|invoice)\b/i.test(input);
    const prize = /\b(congratulations|you (have )?won|prize|lottery|claim your)\b/i.test(input);
    const threat = /\b(arrest|legal action|police|account closed|penalty|prosecut|deactivate)\b/i.test(input);
    const remote = /\b(remote access|teamviewer|anydesk|download app|install software)\b/i.test(input);
    const urls = findUrls(input);

    if (urgent) {
      score += 8;
      findings.push(finding("MSG-001", "Urgent deadline", "The message pressures the recipient to act quickly.", "medium", "message"));
    }
    if (sensitive) {
      score += 22;
      findings.push(finding("MSG-002", "Sensitive information request", "The message asks for passwords, codes, or account information.", "high", "message"));
    }
    if (payment) {
      score += 14;
      findings.push(finding("MSG-003", "Unusual payment request", "The message mentions a payment, fee, gift card, cryptocurrency, or transfer.", "high", "message"));
    }
    if (prize) {
      score += 12;
      findings.push(finding("MSG-004", "Unexpected prize or reward", "The message claims a prize or reward may require immediate action.", "medium", "message"));
    }
    if (threat) {
      score += 12;
      findings.push(finding("MSG-005", "Threat or consequence", "The message threatens account closure, legal action, or a penalty.", "medium", "message"));
    }
    if (remote) {
      score += 16;
      findings.push(finding("MSG-006", "Remote-access request", "The message encourages installing software or granting remote access.", "high", "message"));
    }

    if (urls.length) {
      const urlResults = urls.map(analyzeUrl);
      const mostRisky = urlResults.reduce((highest, report) => report.riskScore > highest.riskScore ? report : highest, urlResults[0]);
      checks.push({ name: "Embedded link syntax", status: "completed" });
      if (mostRisky.riskScore >= 35) {
        score += Math.min(18, mostRisky.riskScore / 2);
        findings.push(finding("MSG-007", "Suspicious link included", "One or more links in the message matched URL warning patterns.", "high", "url"));
      }
    } else {
      checks.push({ name: "Embedded link syntax", status: "completed" });
    }

    if (kind === "email") {
      const from = (lower.match(/^from:\s*(.+)$/m) || [])[1] || "";
      const replyTo = (lower.match(/^reply-to:\s*(.+)$/m) || [])[1] || "";
      const auth = lower.match(/authentication-results:[^\n]*(spf|dkim|dmarc)=([^;\s]+)/g);
      if (from && replyTo && from.replace(/.*<([^>]+)>.*/, "$1") !== replyTo.replace(/.*<([^>]+)>.*/, "$1")) {
        score += 15;
        findings.push(finding("MAIL-001", "Reply-To differs from From", "The reply address differs from the claimed sender.", "high", "email"));
      }
      if (auth) {
        auth.forEach((line) => {
          if (/=(fail|softfail|temperror|permerror)/.test(line)) {
            score += 12;
            findings.push(finding("MAIL-002", "Email authentication failure", "Raw headers show one or more SPF, DKIM, or DMARC authentication problems.", "high", "email"));
          }
        });
      } else {
        checks.push({ name: "SPF / DKIM / DMARC", status: "not_available", reason: "Complete raw email headers were not supplied." });
      }
    } else {
      checks.push({ name: "Sender authentication", status: "not_available", reason: "Text messages do not provide reliable email authentication." });
    }

    checks.push({ name: "Keyword and phrase patterns", status: "completed" });
    checks.push({ name: "Threat reputation", status: "not_available", reason: "External lookup was not enabled." });
    if (!findings.length) findings.push(finding("MSG-OK", "No common message warning sign", "The text did not match the built-in pressure and scam patterns.", "info", kind === "email" ? "email" : "message"));

    score = Math.min(100, Math.round(score));
    return buildReport(verdictForScore(score, findings, true), score, findings, checks, recommendationsFor(score), input);
  }

  function verdictForScore(score, findings, enoughChecks) {
    const critical = findings.some((item) => item.severity === "high" && ["MSG-002", "MSG-006", "MAIL-001", "MAIL-002", "URL-002", "URL-006"].includes(item.code));
    if (critical && score >= 24) return "DANGEROUS";
    if (score >= 70) return "DANGEROUS";
    if (score >= 35) return "SUSPICIOUS";
    if (enoughChecks && score < 35) return "NO_KNOWN_RISK";
    return "UNKNOWN";
  }

  function recommendationsFor(score) {
    if (score >= 70) return ["Do not open links or send passwords, codes, money, or files.", "Verify the sender through an official app or independently sourced contact.", "Report the message through the platform or organization.", "Delete it after preserving evidence if needed."];
    if (score >= 35) return ["Treat the message cautiously and do not act immediately.", "Verify claims using an official website or a known contact.", "Do not share sensitive information."];
    return ["No known warning sign was found, but this does not guarantee safety.", "Verify unfamiliar links or requests through an official channel.", "Keep personal information private."];
  }

  function buildReport(verdict, riskScore, findings, checks, recommendations, raw) {
    const score = verdict === "UNKNOWN" ? null : riskScore;
    const summaries = {
      DANGEROUS: "Strong warning signs indicate that this may be malicious.",
      SUSPICIOUS: "Several warning signs were found, but the evidence is not conclusive.",
      NO_KNOWN_RISK: "No known risk was found by the checks performed. This is not a safety guarantee.",
      UNKNOWN: "The system could not reach a reliable conclusion."
    };
    return {
      scanId: hashText(raw + Date.now()),
      verdict,
      riskScore: score,
      summary: summaries[verdict],
      findings,
      checks,
      recommendations,
      ruleVersion: RULE_VERSION,
      timestamp: new Date().toISOString()
    };
  }

  window.PhishyEngine = {
    analyzeUrl,
    analyzeMessage,
    analyzeEmail: (text) => analyzeMessage(text, "email"),
    analyze(kind, text) {
      if (kind === "url") return analyzeUrl(text);
      if (kind === "email") return analyzeMessage(text, "email");
      return analyzeMessage(text, "message");
    },
    ruleVersion: RULE_VERSION
  };
})();
