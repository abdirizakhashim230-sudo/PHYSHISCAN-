(function () {
  "use strict";

  const RULE_VERSION = "1.1.0";
  const brandDomains = {
    paypal: ["paypal.com", "paypal.co.uk", "paypal.de", "paypal.ca", "paypal.com.au"],
    microsoft: ["microsoft.com", "microsoftonline.com", "office.com", "outlook.com", "live.com", "windows.com"],
    amazon: ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "amazon.co.jp"],
    apple: ["apple.com", "icloud.com"],
    google: ["google.com", "google.co.uk", "google.ca", "google.com.au", "gmail.com"],
    netflix: ["netflix.com"],
    chase: ["chase.com"],
    dhl: ["dhl.com"],
    fedex: ["fedex.com"]
  };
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

  function isNonPublicIpv4(address) {
    const parts = address.split(".").map(Number);
    if (parts.length !== 4 || parts.some((part) => part < 0 || part > 255)) return false;
    const [first, second, third] = parts;
    return first === 0 || first === 10 || first === 127 ||
      (first === 100 && second >= 64 && second <= 127) ||
      (first === 169 && second === 254) ||
      (first === 172 && second >= 16 && second <= 31) ||
      (first === 192 && (second === 168 || second === 0 && third === 0)) ||
      (first === 198 && (second === 18 || second === 19 || second === 51 && third === 100)) ||
      (first === 203 && second === 0 && third === 113) ||
      first >= 224;
  }

  function ipv6Groups(hostname) {
    const address = hostname.slice(1, -1).toLowerCase();
    const halves = address.split("::");
    if (halves.length > 2) return null;
    const parseHalf = (half) => half ? half.split(":").map((part) => parseInt(part, 16)) : [];
    const left = parseHalf(halves[0]);
    const right = parseHalf(halves[1] || "");
    const missing = 8 - left.length - right.length;
    if (left.concat(right).some((part) => !Number.isInteger(part) || part < 0 || part > 0xffff)) return null;
    if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
    return left.concat(new Array(missing).fill(0), right);
  }

  function isIpAddress(hostname) {
    return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || /^\[[0-9a-f:.]+\]$/i.test(hostname);
  }

  function isNonPublicIpv6(hostname) {
    const groups = ipv6Groups(hostname);
    if (!groups) return false;
    if (groups.slice(0, 7).every((part) => part === 0) && groups[7] <= 1) return true;
    if ((groups[0] & 0xfe00) === 0xfc00 ||
        (groups[0] & 0xffc0) === 0xfe80 ||
        (groups[0] & 0xff00) === 0xff00 ||
        (groups[0] === 0x2001 && groups[1] === 0x0db8)) return true;
    if (groups.slice(0, 5).every((part) => part === 0) && groups[5] === 0xffff) {
      const embeddedIpv4 = [
        groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff
      ].join(".");
      return isNonPublicIpv4(embeddedIpv4);
    }
    return false;
  }

  function isNonPublicAddress(hostname) {
    const normalized = hostname.toLowerCase();
    if (normalized === "localhost" || normalized.endsWith(".localhost") || normalized.endsWith(".local")) return true;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(normalized)) return isNonPublicIpv4(normalized);
    return normalized.startsWith("[") && isNonPublicIpv6(normalized);
  }

  function parseUrl(raw) {
    const trimmed = raw.trim();
    if (!trimmed) return { valid: false, reason: "No link was provided." };
    let url;
    try { url = new URL(trimmed); } catch (_) { return { valid: false, reason: "Enter a complete link, including http:// or https://." }; }
    if (!["http:", "https:"].includes(url.protocol)) return { valid: false, reason: "Only HTTP and HTTPS links can be checked." };
    if (url.username || url.password) return { valid: true, url, unsafeRedirect: true };
    if (isNonPublicAddress(url.hostname)) return { valid: false, reason: "Private, local, and reserved addresses are not checked." };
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
    const host = url.hostname.toLowerCase();
    const labels = host.split(".");
    const hasIp = isIpAddress(host);
    checks.push({ name: "URL syntax", status: "completed" });

    if (hasIp) {
      score += 18;
      findings.push(finding("URL-001", "IP address used as a hostname", "The link uses a numeric address instead of a recognizable domain.", "medium", "url"));
    }
    checks.push({ name: "URL protocol", status: "completed" });
    if (url.protocol !== "https:") {
      score += 12;
      findings.push(finding("URL-004", "Connection is not encrypted", "This link uses HTTP. Information sent to it will not be protected by HTTPS.", "medium", "url"));
    }
    checks.push({ name: "TLS certificate", status: "not_available", reason: "The destination is not contacted, so certificate validity and connection security are not checked." });
    if (host.includes("xn--")) {
      score += 12;
      findings.push(finding("URL-005", "Internationalized or punycode domain", "The domain uses encoded characters that can be difficult to recognize.", "medium", "url"));
    }
    if (parsed.unsafeRedirect) {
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

    const brandMatch = Object.keys(brandDomains).find((brand) => {
      const appearsInLabel = labels.some((label) =>
        new RegExp("(^|[^a-z0-9])" + brand + "([^a-z0-9]|$)").test(label)
      );
      const recognizedDomain = brandDomains[brand].some((domain) => host === domain || host.endsWith("." + domain));
      return appearsInLabel && !recognizedDomain;
    });
    if (brandMatch) {
      score += 24;
      findings.push(finding("URL-002", "Possible brand impersonation", "The hostname contains “" + brandMatch + "” but is not a recognized official domain in the local check.", "high", "url"));
    }

    checks.push({ name: "Static URL indicators", status: "completed" });
    checks.push({ name: "DNS resolution", status: "not_available", reason: "The link is not resolved in local mode." });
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
    const sensitiveTerms = "(?:password|passcode|otp|one-time code|verification code|social security|credit card|bank account)";
    const requestAction = "(?:send|share|provide|enter|confirm|verify|reply with|give(?: us)?|submit|type|disclose)";
    const sensitiveRequest = new RegExp("\\b" + requestAction + "\\b.{0,50}\\b" + sensitiveTerms + "\\b|\\b" + sensitiveTerms + "\\b.{0,50}\\b" + requestAction + "\\b", "i");
    const protectiveInstruction = /\b(?:don't|do not|never|avoid|without|won't|would not|shouldn't|should not)\b.{0,60}\b(?:send|share|provide|enter|confirm|verify|reply with|give|submit|type|disclose)\b.{0,50}\b(?:password|passcode|otp|one-time code|verification code|social security|credit card|bank account)\b/i;
    const sensitive = sensitiveRequest.test(input) && !protectiveInstruction.test(input);
    const paymentRequest = /\b(?:pay|send|transfer|wire|buy|purchase|claim|collect)\b.{0,60}\b(?:money|payment|fee|gift cards?|wire transfer|bitcoin|crypto(?:currency)?|refund|tax|invoice)\b|\b(?:money|payment|fee|gift cards?|wire transfer|bitcoin|crypto(?:currency)?|refund|tax|invoice)\b.{0,60}\b(?:now|immediately|today|to claim|to receive|is due|must pay)\b/i;
    const payment = paymentRequest.test(input);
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
      const from = (input.match(/^from:\s*(.+)$/im) || [])[1] || "";
      const replyTo = (input.match(/^reply-to:\s*(.+)$/im) || [])[1] || "";
      const fromAddress = extractEmailAddress(from);
      const replyToAddress = extractEmailAddress(replyTo);
      const authHeaders = input.match(/^authentication-results:.*$/gim) || [];
      if (fromAddress && replyToAddress && fromAddress !== replyToAddress) {
        score += 15;
        findings.push(finding("MAIL-001", "Reply-To differs from From", "The reply address differs from the claimed sender.", "high", "email"));
      }
      if (authHeaders.length) {
        const failedMechanisms = [];
        authHeaders.forEach((line) => {
          const matches = line.matchAll(/\b(spf|dkim|dmarc)=(fail|softfail|temperror|permerror)\b/gi);
          for (const match of matches) failedMechanisms.push(match[1].toUpperCase());
        });
        checks.push({ name: "SPF / DKIM / DMARC", status: "completed" });
        if (failedMechanisms.length) {
          score += 12;
          findings.push(finding("MAIL-002", "Email authentication failure", "Raw headers report a failed result for " + Array.from(new Set(failedMechanisms)).join(", ") + ".", "high", "email"));
        }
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

  function extractEmailAddress(value) {
    const bracketed = value.match(/<\s*([^<>]+)\s*>/);
    const address = bracketed ? bracketed[1] : (value.match(/[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}/i) || [])[0];
    return address ? address.trim().toLowerCase() : "";
  }

  function verdictForScore(score, findings, enoughChecks) {
    const critical = findings.some((item) => item.severity === "high" && ["MSG-002", "MSG-006", "MAIL-001", "MAIL-002", "URL-002", "URL-006"].includes(item.code));
    if (critical && score >= 22) return "DANGEROUS";
    if (score >= 70) return "DANGEROUS";
    if (score >= 35 || findings.some((item) => item.severity === "high")) return "SUSPICIOUS";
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
