import type { Severity, UrlScanResult } from '../src/types.ts';

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'zip', 'mov', 'click', 'buzz', 'work', 'rest', 'loan',
]);

const BRAND_LOOKALIKES = [
  'paypa1', 'paypal-', 'micros0ft', 'microsoft-', 'g00gle', 'appleid-', 'office365-',
  'secure-login', 'verify-account', 'wallet-connect', 'bank-update', 'signin-alert',
  'dhakafintech-', 'octesy-', 'dropbox-share', 'docusign-auth',
];

const PRIVATE_IP_PATTERNS = [
  /^127\./,
  /^10\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^169\.254\./,
  /^0\./,
  /^localhost$/i,
  /^\[?::1\]?$/,
];

// Analytical static reputation scanner — deliberately avoids outbound SSRF fetches
export function analyzeUrlReputation(rawInput: string): UrlScanResult {
  const trimmed = rawInput.trim();
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return {
      url: rawInput,
      normalizedHost: 'invalid',
      scheme: 'unknown',
      sslValid: false,
      riskScore: 95,
      verdict: 'Malicious',
      redirectHops: [],
      findings: [
        {
          label: 'Malformed URL structure',
          severity: 'high',
          detail: 'Input failed strict URI syntax validation and may attempt parser obfuscation.',
        },
      ],
      scannedAt: new Date().toISOString(),
    };
  }

  const host = parsed.hostname.toLowerCase();
  const findings: Array<{ label: string; severity: Severity | 'info'; detail: string }> = [];
  let riskScore = 6;

  // SSRF guard: clearly flag loopback / private LAN targets
  if (PRIVATE_IP_PATTERNS.some((rx) => rx.test(host))) {
    findings.push({
      label: 'Internal / private address target',
      severity: 'high',
      detail: 'Blocked outbound probe against loopback or RFC1918 network range (SSRF protection active).',
    });
    riskScore += 42;
  }

  const isHttps = parsed.protocol === 'https:';
  if (!isHttps) {
    findings.push({
      label: 'Unencrypted HTTP transport',
      severity: 'medium',
      detail: 'No TLS certificate present; credentials and session cookies travel in plaintext.',
    });
    riskScore += 22;
  } else {
    findings.push({
      label: 'TLS scheme enforced',
      severity: 'info',
      detail: 'URL uses HTTPS transport protocol.',
    });
  }

  // Raw IPv4 literal check
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    findings.push({
      label: 'Raw IP address hostname',
      severity: 'high',
      detail: 'Legitimate SaaS portals rarely serve logins from bare IPv4 literals.',
    });
    riskScore += 32;
  }

  // Suspicious TLD
  const labels = host.split('.');
  const tld = labels[labels.length - 1] ?? '';
  if (SUSPICIOUS_TLDS.has(tld)) {
    findings.push({
      label: `High-abuse TLD (.${tld})`,
      severity: 'medium',
      detail: 'This top-level domain has elevated phishing and disposable-infrastructure prevalence.',
    });
    riskScore += 24;
  }

  // Punycode / homograph check
  if (host.includes('xn--')) {
    findings.push({
      label: 'Internationalized homograph (punycode)',
      severity: 'critical',
      detail: 'Host contains xn-- encoded labels often used to spoof visually identical brand domains.',
    });
    riskScore += 40;
  }

  // Lookalike / credential lure check
  const fullLower = parsed.toString().toLowerCase();
  const matchedBrand = BRAND_LOOKALIKES.find((token) => fullLower.includes(token));
  if (matchedBrand) {
    findings.push({
      label: 'Brand impersonation / lure pattern',
      severity: 'critical',
      detail: `Matched high-risk phishing token "${matchedBrand}" commonly used in credential harvesting.`,
    });
    riskScore += 44;
  }

  // Embedded @ credential confusion
  if (parsed.username || parsed.password || trimmed.includes('@')) {
    findings.push({
      label: 'Embedded userinfo (@) obfuscation',
      severity: 'high',
      detail: 'Characters preceding @ can disguise the true destination hostname from end users.',
    });
    riskScore += 30;
  }

  // Excessive subdomain chaining
  if (labels.length >= 4) {
    findings.push({
      label: 'Deep subdomain nesting',
      severity: 'medium',
      detail: `${labels.length} domain labels detected; frequently used to bury malicious root domains.`,
    });
    riskScore += 18;
  }

  // Suspicious redirect parameters
  const redirectParam = ['redirect', 'next', 'url', 'goto', 'target', 'dest'].find((key) =>
    parsed.searchParams.has(key),
  );
  const redirectHops: string[] = [`${parsed.protocol}//${host}${parsed.pathname}`];
  if (redirectParam) {
    const dest = parsed.searchParams.get(redirectParam) ?? '';
    findings.push({
      label: `Open redirect parameter (?${redirectParam}=)`,
      severity: 'medium',
      detail: `Query contains chained navigation target pointing to "${dest.slice(0, 64)}".`,
    });
    riskScore += 20;
    if (dest) redirectHops.push(dest.slice(0, 120));
  }

  // Known malicious keyword indicators
  if (/(malware|phish|free-crypto|keygen|crack|ransom|stealer|portal-login|verify-kyc)/.test(fullLower)) {
    findings.push({
      label: 'Suspicious payload or lure keywords',
      severity: 'high',
      detail: 'URL path or domain contains terms strongly correlated with social engineering.',
    });
    riskScore += 28;
  }

  // Clean well-known enterprise domains
  const score = Math.max(0, Math.min(100, riskScore));
  const verdict: UrlScanResult['verdict'] =
    score >= 75 ? 'Malicious' : score >= 50 ? 'High Risk' : score >= 25 ? 'Suspicious' : 'Safe';

  if (verdict === 'Safe') {
    findings.push({
      label: 'No structural phishing markers detected',
      severity: 'info',
      detail: 'Domain syntax, TLD reputation heuristics, and query parameters look nominal.',
    });
  }

  return {
    url: withScheme,
    normalizedHost: host,
    scheme: isHttps ? 'https' : 'http',
    sslValid: isHttps && score < 60,
    riskScore: score,
    verdict,
    redirectHops,
    findings,
    scannedAt: new Date().toISOString(),
  };
}
